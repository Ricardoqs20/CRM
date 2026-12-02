import logging
from django.contrib.auth.models import User
from django.contrib.auth.signals import user_login_failed
from django.db import transaction
from django.db.models.signals import m2m_changed, post_delete, post_save, pre_save
from django.dispatch import receiver
from core.calendar_sync import delete_visit_from_google, sync_visit_to_google
from core.models import CalendarIntegration, PropertyVisit, UserProfile
from core.security import log_security_event

logger = logging.getLogger(__name__)


@receiver(pre_save, sender=PropertyVisit)
def capture_property_visit_before_save(sender, instance, **kwargs):
    """Captura agent_id, google_event_id e google_calendar_id anteriores antes de salvar PropertyVisit."""
    if kwargs.get('raw', False) or not instance.pk:
        instance._old_agent_id = None
        instance._old_google_event_id = None
        instance._old_google_calendar_id = ''
        return
    try:
        old = (
            PropertyVisit.objects.filter(pk=instance.pk)
            .values('agent_id', 'google_event_id', 'google_calendar_id')
            .first()
        )
        instance._old_agent_id = old['agent_id'] if old else None
        instance._old_google_event_id = old['google_event_id'] if old else None
        instance._old_google_calendar_id = (old.get('google_calendar_id') or '').strip() if old else ''
    except Exception as exc:
        logger.warning('Falha ao capturar estado anterior de PropertyVisit #%s: %s', instance.pk, exc)
        instance._old_agent_id = None
        instance._old_google_event_id = None
        instance._old_google_calendar_id = ''


@receiver(post_save, sender=PropertyVisit)
def property_visit_saved_handler(sender, instance, created, **kwargs):
    """
    Sempre que uma visita for criada ou atualizada no CRM (tela de visitas, kanban ou admin),
    sincroniza automaticamente em tempo real com o Google Agenda do visit.agent após o commit.
    """
    old_agent_id = instance.__dict__.pop('_old_agent_id', None)
    old_event_id = instance.__dict__.pop('_old_google_event_id', None)
    old_calendar_id = (instance.__dict__.pop('_old_google_calendar_id', '') or '').strip()
    if kwargs.get('raw', False):
        return

    visit_id = instance.id
    agent_id = instance.agent_id
    agent_changed = not created and old_agent_id != agent_id
    expected_version = getattr(instance, 'google_sync_version', None)

    def _run_sync():
        try:
            if agent_id:
                sync_visit_to_google(
                    visit_id,
                    previous_agent_id=old_agent_id if agent_changed else None,
                    previous_event_id=old_event_id if agent_changed else None,
                    previous_calendar_id=old_calendar_id if agent_changed else None,
                    expected_version=expected_version,
                )
            elif not created and old_agent_id and old_event_id:
                prev_agent = User.objects.filter(pk=old_agent_id).first()
                removed = False
                if prev_agent:
                    removed = delete_visit_from_google(
                        prev_agent,
                        old_event_id,
                        calendar_id=old_calendar_id or None,
                        origin_calendar_confirmed=bool(old_calendar_id),
                    )
                if removed:
                    PropertyVisit.objects.filter(pk=visit_id, google_event_id=old_event_id).update(
                        google_event_id=None,
                        google_calendar_id='',
                    )
        except Exception as e:
            logger.error(f"Erro no signal post_save de PropertyVisit #{visit_id}: {e}", exc_info=True)

    transaction.on_commit(_run_sync)


@receiver(post_delete, sender=PropertyVisit)
def property_visit_deleted_handler(sender, instance, **kwargs):
    """
    Quando uma visita for excluída do CRM, remove o evento correspondente do Google Calendar
    após o commit da transação, preservando o trio (usuário, google_calendar_id, google_event_id) de origem.
    """
    agent = instance.agent
    google_event_id = (instance.google_event_id or '').strip()
    origin_calendar_id = (instance.google_calendar_id or '').strip()
    visit_id = instance.id
    if not (agent and google_event_id):
        return

    def _run_delete():
        try:
            delete_visit_from_google(
                agent,
                google_event_id,
                calendar_id=origin_calendar_id or None,
                reason='visit_canceled',
                origin_calendar_confirmed=bool(origin_calendar_id),
            )
        except Exception as e:
            logger.error(f"Erro no signal post_delete de PropertyVisit #{visit_id}: {e}", exc_info=True)

    transaction.on_commit(_run_delete)


# ==========================================
# AUDITORIA DE SEGURANÇA & PERMISSÕES (LGPD)
# ==========================================

@receiver(user_login_failed)
def audit_user_login_failed_handler(sender, credentials, request=None, **kwargs):
    """Registra falhas de autenticação no SecurityAuditLog (login frontend e Django Admin)."""
    username = ''
    if isinstance(credentials, dict):
        username = str(credentials.get('username') or credentials.get('email') or '')[:150]
    log_security_event(
        action='login_failed',
        target=username or 'credencial_desconhecida',
        details='Tentativa de autenticação com credenciais inválidas.',
        request=request,
    )


def _rotate_user_ical_token(user):
    """Rotaciona o token secreto iCal do usuário quando há revogação ou mudança de privilégios."""
    if not user or not getattr(user, 'pk', None):
        return
    try:
        integration = CalendarIntegration.objects.filter(user=user).first()
        if integration is not None:
            integration.rotate_ical_token()
    except Exception as exc:
        logger.warning('Falha ao rotacionar token iCal do usuário #%s: %s', user.pk, exc)


@receiver(pre_save, sender=UserProfile)
def capture_user_profile_role_before_save(sender, instance, **kwargs):
    """Captura role e is_approved anteriores antes de salvar UserProfile."""
    if kwargs.get('raw', False) or not instance.pk:
        instance._old_role = None
        instance._old_is_approved = None
        return
    try:
        old = UserProfile.objects.filter(pk=instance.pk).values('role', 'is_approved').first()
        instance._old_role = old['role'] if old else None
        instance._old_is_approved = old['is_approved'] if old else None
    except Exception as exc:
        logger.warning('Falha ao capturar estado anterior de UserProfile: %s', exc)
        instance._old_role = None
        instance._old_is_approved = None


@receiver(post_save, sender=UserProfile)
def audit_user_profile_role_change(sender, instance, created, **kwargs):
    """Detecta alterações de papel/aprovação no perfil do usuário, audita e rotaciona token iCal."""
    old_role = instance.__dict__.pop('_old_role', None)
    old_is_approved = instance.__dict__.pop('_old_is_approved', None)
    if kwargs.get('raw', False) or created:
        return
    try:
        role_changed = old_role is not None and old_role != instance.role
        approval_revoked = old_is_approved is True and instance.is_approved is False
        approval_changed = old_is_approved is not None and old_is_approved != instance.is_approved

        if role_changed:
            log_security_event(
                action='permission_changed',
                target=f'User #{instance.user_id} ({instance.user.username})',
                details=f"Papel UserProfile alterado de '{old_role}' para '{instance.role}'.",
            )
        if approval_changed:
            log_security_event(
                action='permission_changed',
                target=f'User #{instance.user_id} ({instance.user.username})',
                details=f'Aprovação UserProfile alterada de {old_is_approved} para {instance.is_approved}.',
            )
        if role_changed or approval_revoked:
            _rotate_user_ical_token(instance.user)
    except Exception as exc:
        logger.warning('Falha ao auditar mudança de papel em UserProfile: %s', exc)


@receiver(pre_save, sender=User)
def capture_user_privilege_before_save(sender, instance, **kwargs):
    """Captura flags sensíveis de privilégio antes de salvar User."""
    if kwargs.get('raw', False) or not instance.pk:
        instance._old_privileges = None
        return
    try:
        instance._old_privileges = (
            User.objects.filter(pk=instance.pk)
            .values('is_superuser', 'is_staff', 'is_active')
            .first()
        )
    except Exception as exc:
        logger.warning('Falha ao capturar privilégios anteriores de User: %s', exc)
        instance._old_privileges = None


@receiver(post_save, sender=User)
def audit_user_privilege_changes(sender, instance, created, **kwargs):
    """Detecta alterações em flags sensíveis de privilégio, audita e rotaciona token iCal."""
    old = instance.__dict__.pop('_old_privileges', None)
    if kwargs.get('raw', False) or created or not old:
        return
    try:
        changes = []
        for flag in ('is_superuser', 'is_staff', 'is_active'):
            new_val = getattr(instance, flag)
            if old[flag] != new_val:
                changes.append(f'{flag}: {old[flag]} -> {new_val}')
        if changes:
            log_security_event(
                action='permission_changed',
                target=f'User #{instance.pk} ({instance.username})',
                details='Flags de privilégio alteradas: ' + ', '.join(changes),
            )
        should_rotate = (
            (old['is_active'] is True and instance.is_active is False)
            or old['is_superuser'] != instance.is_superuser
            or old['is_staff'] != instance.is_staff
        )
        if should_rotate:
            _rotate_user_ical_token(instance)
    except Exception as exc:
        logger.warning('Falha ao auditar mudança de privilégio em User: %s', exc)


@receiver(m2m_changed, sender=User.groups.through)
def audit_user_groups_changed(sender, instance, action, pk_set, **kwargs):
    """Audita adição/remoção de grupos de permissões em usuários."""
    if action in ('post_add', 'post_remove', 'post_clear'):
        log_security_event(
            action='permission_changed',
            target=f'User #{instance.pk} ({instance.username})',
            details=f'Grupos alterados ({action}): IDs={sorted(pk_set) if pk_set else "all"}.',
        )


@receiver(m2m_changed, sender=User.user_permissions.through)
def audit_user_permissions_changed(sender, instance, action, pk_set, **kwargs):
    """Audita adição/remoção direta de permissões em usuários."""
    if action in ('post_add', 'post_remove', 'post_clear'):
        log_security_event(
            action='permission_changed',
            target=f'User #{instance.pk} ({instance.username})',
            details=f'Permissões diretas alteradas ({action}): IDs={sorted(pk_set) if pk_set else "all"}.',
        )
