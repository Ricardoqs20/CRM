import base64
import functools
import ipaddress
import json
import logging
import math
import pickle
import re
import threading
import time
from datetime import datetime, timezone as dt_timezone
from django.conf import settings
from django.contrib.auth.models import User
from django.core.cache import cache, caches
from django.core.cache.backends.db import DatabaseCache
from django.db import IntegrityError, OperationalError, connections, models, router, transaction
from django.db.models import Case, F, IntegerField, Q, When
from django.http import HttpResponse, JsonResponse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework.permissions import BasePermission
from core.models import (
    Activity,
    InteractionLog,
    Organization,
    Person,
    Property,
    PropertyKeyMovement,
    PropertyLead,
    PropertyVisit,
    SecurityAuditLog,
    UserProfile,
    WhatsAppTemplate,
)

logger = logging.getLogger(__name__)

_ICAL_FEED_UUID_RE = re.compile(r'(/visits/feed/)[0-9a-f-]+(\.ics)', re.IGNORECASE)
_RECEIVED_MSG_RE = re.compile(
    r"(Mensagem recebida:\s*)(?:'[^']*'|\"[^\"]*\"|[^\n]+)",
    re.IGNORECASE,
)


def sanitize_audit_text(text: str) -> str:
    """Mascara tokens UUID do feed iCal em textos gravados em logs de auditoria."""
    raw = str(text or '')
    if not raw:
        return ''
    return _ICAL_FEED_UUID_RE.sub(r'\1[REDACTED]\2', raw)


def get_client_ip(request) -> str:
    """Extrai o IP do cliente considerando a quantidade configurada de proxies confiáveis."""
    if request is None:
        return ''
    remote_addr = (request.META.get('REMOTE_ADDR') or '127.0.0.1').strip()
    try:
        trusted_proxies = max(0, int(getattr(settings, 'TRUSTED_PROXY_COUNT', 1)))
    except (TypeError, ValueError):
        trusted_proxies = 1
    if trusted_proxies == 0:
        return remote_addr
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
    if xff:
        hops = [part.strip() for part in xff.split(',') if part.strip()]
        if hops:
            idx = max(0, len(hops) - trusted_proxies)
            candidate = hops[idx]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                return remote_addr
    return remote_addr


def anonymize_ip(ip_str: str) -> str:
    """
    Anonimiza endereços IPv4 (/24) e IPv6 (/48) em conformidade com a LGPD,
    evitando armazenamento de identificadores de rede completos nos logs.
    """
    if not ip_str:
        return ''
    cleaned = str(ip_str).strip()
    try:
        addr = ipaddress.ip_address(cleaned)
        if addr.version == 4:
            net = ipaddress.ip_network(f'{cleaned}/24', strict=False)
            return str(net.network_address)
        net = ipaddress.ip_network(f'{cleaned}/48', strict=False)
        return str(net.network_address)
    except ValueError:
        return '0.0.0.0'


def log_security_event(
    action: str,
    target: str = '',
    details: str = '',
    user=None,
    request=None,
    ip_address: str = '',
):
    """Registra evento crítico em SecurityAuditLog com IP anonimizado."""
    try:
        raw_req = getattr(request, '_request', request) if request is not None else None
        resolved_user = user
        if resolved_user is None and raw_req is not None and action != 'login_failed':
            req_user = getattr(raw_req, 'user', None)
            if req_user is not None and getattr(req_user, 'is_authenticated', False):
                resolved_user = req_user

        raw_ip = ip_address or (get_client_ip(raw_req) if raw_req is not None else '')
        anon_ip = anonymize_ip(raw_ip)

        return SecurityAuditLog.objects.create(
            user=resolved_user,
            action=action,
            target=sanitize_audit_text(target)[:255],
            ip_address=anon_ip,
            details=sanitize_audit_text(details),
        )
    except Exception as exc:
        logger.error('Falha ao gravar SecurityAuditLog (%s): %s', action, exc, exc_info=True)
        return None


def _collect_digit_variants(*values: str) -> list[str]:
    """Extrai variantes somente dígitos (telefone/CPF/CNPJ) com >= 8 dígitos para scrubbing."""
    variants: set[str] = set()
    for val in values:
        digits = re.sub(r'\D', '', str(val or ''))
        if len(digits) < 8:
            continue
        variants.add(digits)
        if len(digits) in (12, 13) and digits.startswith('55'):
            variants.add(digits[2:])
        elif len(digits) in (10, 11):
            variants.add(f'55{digits}')
    return sorted(variants, key=len, reverse=True)


def _scrub_pii_text(
    text: str | None,
    *,
    anonymized_label: str,
    old_name: str,
    literal_pii: list[str],
    digit_patterns: list[re.Pattern],
    redact_received_message: bool = False,
) -> str | None:
    """Remove ocorrências de PII (nome, e-mail, telefones, CPF/CNPJ e mensagens recebidas)."""
    if not text:
        return text

    result = str(text)
    if redact_received_message:
        result = _RECEIVED_MSG_RE.sub(r"\1'[CONTEÚDO ANONIMIZADO LGPD]'", result)

    if old_name and len(old_name) >= 2 and not old_name.startswith('Titular Anonimizado #'):
        result = re.sub(re.escape(old_name), anonymized_label, result, flags=re.IGNORECASE)

    for pii_val in literal_pii:
        result = re.sub(re.escape(pii_val), '[ANONIMIZADO LGPD]', result, flags=re.IGNORECASE)

    for pattern in digit_patterns:
        result = pattern.sub('[ANONIMIZADO LGPD]', result)

    return result


def anonymize_person_lgpd(person: Person, actor=None, request=None, ip_address: str = '') -> Person:
    """
    Anonimiza dados pessoais do titular (Person) atendendo ao Art. 18 da LGPD,
    higienizando registros derivados (preferências, leads, histórico de interações,
    atividades e visitas) de forma atômica e acionando a limpeza de eventos no Google Calendar,
    preservando integralmente as métricas financeiras e estatísticas do CRM.
    """
    from core.calendar_sync import anonymize_person_google_calendar_events

    old_name = (person.name or '').strip()
    old_phone = (person.phone or '').strip()
    old_secondary_phone = (person.secondary_phone or '').strip()
    old_email = (person.email or '').strip()
    old_document = (person.document or '').strip()
    old_cpf = (person.cpf or '').strip()
    anonymized_label = f'Titular Anonimizado #{person.id}'

    literal_pii = sorted(
        {
            v for v in (old_email, old_phone, old_secondary_phone, old_document, old_cpf)
            if v and len(v) >= 4
        },
        key=len,
        reverse=True,
    )
    digit_variants = _collect_digit_variants(old_phone, old_secondary_phone, old_document, old_cpf)
    digit_patterns = [
        re.compile(r'(?<!\d)' + r'[\s.\-/()]*'.join(re.escape(ch) for ch in digits) + r'(?!\d)')
        for digits in digit_variants
    ]

    with transaction.atomic():
        person.name = anonymized_label
        person.phone = ''
        person.secondary_phone = None
        person.email = None
        person.document = None
        person.cpf = None
        person.profession = None
        person.birth_date = None
        person.notes = None
        person.lgpd_consent = False
        person.lgpd_revoked_at = timezone.now()
        person.lgpd_legal_basis = ''
        person.lgpd_origin = 'anonimizado_lgpd'
        person.save()

        # Limpa observações comportamentais mantendo estrutura estatística de preferências
        prefs = getattr(person, 'preferences', None)
        if prefs is not None and prefs.notes:
            prefs.notes = None
            prefs.save(update_fields=['notes', 'updated_at'])

        # Higieniza notas pessoais e referências PII nos leads vinculados sem apagar métricas de CRM
        for lead in person.leads.all():
            updated_fields = []
            if lead.notes:
                lead.notes = None
                updated_fields.append('notes')
            if lead.title:
                scrubbed_title = _scrub_pii_text(
                    lead.title,
                    anonymized_label=anonymized_label,
                    old_name=old_name,
                    literal_pii=literal_pii,
                    digit_patterns=digit_patterns,
                )
                if scrubbed_title != lead.title:
                    lead.title = scrubbed_title
                    updated_fields.append('title')
            if updated_fields:
                lead.save(update_fields=updated_fields + ['updated_at'])

        # Higieniza timeline de interações (incluindo mensagens recebidas via webhook/WhatsApp)
        for log_entry in InteractionLog.objects.filter(lead__client=person):
            scrubbed_content = _scrub_pii_text(
                log_entry.content,
                anonymized_label=anonymized_label,
                old_name=old_name,
                literal_pii=literal_pii,
                digit_patterns=digit_patterns,
                redact_received_message=True,
            )
            if scrubbed_content != log_entry.content:
                log_entry.content = scrubbed_content
                log_entry.save(update_fields=['content'])

        # Higieniza títulos e descrições de tarefas/atividades vinculadas
        for activity in Activity.objects.filter(lead__client=person):
            updated_fields = []
            if activity.title:
                scrubbed_title = _scrub_pii_text(
                    activity.title,
                    anonymized_label=anonymized_label,
                    old_name=old_name,
                    literal_pii=literal_pii,
                    digit_patterns=digit_patterns,
                )
                if scrubbed_title != activity.title:
                    activity.title = scrubbed_title
                    updated_fields.append('title')
            if activity.description:
                scrubbed_desc = _scrub_pii_text(
                    activity.description,
                    anonymized_label=anonymized_label,
                    old_name=old_name,
                    literal_pii=literal_pii,
                    digit_patterns=digit_patterns,
                )
                if scrubbed_desc != activity.description:
                    activity.description = scrubbed_desc
                    updated_fields.append('description')
            if updated_fields:
                activity.save(update_fields=updated_fields)

        # Limpa anotações livres de visitas vinculadas preservando métricas de visitas
        for visit in PropertyVisit.objects.filter(lead__client=person):
            updated_fields = []
            if visit.feedback_notes:
                visit.feedback_notes = None
                updated_fields.append('feedback_notes')
            if visit.proposal_details:
                visit.proposal_details = None
                updated_fields.append('proposal_details')
            if visit.key_notes:
                visit.key_notes = None
                updated_fields.append('key_notes')
            if visit.meeting_point is not None:
                visit.meeting_point = None
                updated_fields.append('meeting_point')
            if visit.rejection_reason is not None:
                visit.rejection_reason = None
                updated_fields.append('rejection_reason')
            if updated_fields:
                visit.save(update_fields=updated_fields + ['updated_at'])

        # Limpa observações em movimentações de chave vinculadas às visitas do titular
        PropertyKeyMovement.objects.filter(visit__lead__client=person).exclude(notes='').update(notes='')

    # Limpeza externa no Google Calendar fora da transação local para não reverter anonimização local
    ext_status = anonymize_person_google_calendar_events(person)
    person._lgpd_external_status = ext_status

    pending_count = len(ext_status.get('pending') or [])
    log_security_event(
        action='lgpd_anonymize',
        target=f'Person #{person.id}',
        details=(
            f'Titular anonimizado para "{anonymized_label}" preservando histórico estatístico do CRM. '
            f"Limpeza Google Calendar: status={ext_status.get('status')}, "
            f"removidos={ext_status.get('removed', 0)}, pendentes={pending_count}."
        ),
        user=actor,
        request=request,
        ip_address=ip_address,
    )
    return person


def safe_json_dumps(data) -> str:
    """Serializa JSON escapando caracteres HTML perigosos (<, >, &) contra XSS em blocos <script>."""
    raw = json.dumps(data)
    return (
        raw.replace('&', '\\u0026')
        .replace('<', '\\u003c')
        .replace('>', '\\u003e')
    )


def get_safe_redirect_url(request, candidate_url: str | None, fallback: str = '/') -> str:
    """Previne Open Redirect e XSS via javascript:/data: validando host e esquema."""
    if not candidate_url:
        return fallback
    allowed_hosts = {request.get_host()} if request is not None else set()
    if url_has_allowed_host_and_scheme(
        url=candidate_url,
        allowed_hosts=allowed_hosts,
        require_https=request.is_secure() if request is not None else False,
    ):
        return candidate_url
    return fallback


# ==========================================
# CONTROLE DE ACESSO E ANTI-IDOR (ISOLAMENTO DE CARTEIRA E TENANT)
# ==========================================

def get_user_organization_id(user) -> int | None:
    """Retorna o organization_id do UserProfile do usuário autenticado, ou None."""
    if not user or not getattr(user, 'is_authenticated', False):
        return None
    return (
        UserProfile.objects.filter(user_id=user.id, organization_id__isnull=False)
        .values_list('organization_id', flat=True)
        .first()
    )


def get_user_organization(user):
    """Retorna a Organization vinculada ao usuário autenticado, ou None."""
    if not user or not getattr(user, 'is_authenticated', False):
        return None
    profile = (
        UserProfile.objects.filter(user_id=user.id, organization__isnull=False)
        .select_related('organization')
        .first()
    )
    return profile.organization if profile else None


def is_user_org_owner(user) -> bool:
    """Retorna True se o usuário é titular ('owner') ativo de uma Organization."""
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    return UserProfile.objects.filter(
        user=user,
        role='owner',
        organization__is_active=True,
    ).exists()


def is_user_manager(user) -> bool:
    """Verifica se o usuário é Superusuário, Dono da Imobiliária ('owner') ou Gestor ('manager')."""
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if user.is_superuser:
        return True
    return (
        UserProfile.objects.filter(user=user, role__in=('owner', 'manager'))
        .filter(Q(organization__isnull=True) | Q(organization__is_active=True))
        .exists()
    )


def is_same_organization(user, obj, *, obj_org_id=None) -> bool:
    """
    Garante fronteira estrita entre organizações (Tenant Boundary).
    Usuários vinculados a uma Organization só acessam registros da mesma Organization.
    Superusuários de plataforma sem Organization mantêm visão administrativa global.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    user_org_id = get_user_organization_id(user)
    if user_org_id is None:
        return bool(getattr(user, 'is_superuser', False))
    if obj is None and obj_org_id is None:
        return False
    target_org_id = obj_org_id
    if target_org_id is None:
        if isinstance(obj, User):
            target_org_id = get_user_organization_id(obj)
        elif isinstance(obj, Organization):
            target_org_id = obj.pk
        else:
            target_org_id = getattr(obj, 'organization_id', None)
    return target_org_id is not None and target_org_id == user_org_id


def filter_queryset_by_organization(qs, user, *, org_field: str = 'organization_id'):
    """Aplica o filtro obrigatório de organização no QuerySet (fail-closed)."""
    if not user or not getattr(user, 'is_authenticated', False):
        return qs.none()
    org_id = get_user_organization_id(user)
    if org_id is not None:
        return qs.filter(**{org_field: org_id})
    if getattr(user, 'is_superuser', False):
        return qs
    return qs.none()


def get_organization_users_qs(user):
    """Retorna usuários ativos pertencentes à mesma Organization do usuário atual."""
    if not user or not getattr(user, 'is_authenticated', False):
        return User.objects.none()
    org_id = get_user_organization_id(user)
    if org_id is not None:
        return User.objects.filter(is_active=True, profile__organization_id=org_id).distinct()
    if getattr(user, 'is_superuser', False):
        return User.objects.filter(is_active=True)
    return User.objects.none()


def is_user_approved(user) -> bool:
    """Verifica se o usuário está ativo e aprovado para operação no CRM (fail-closed)."""
    if not user or not getattr(user, 'is_active', False):
        return False
    if getattr(user, 'is_superuser', False):
        return True
    approved = (
        UserProfile.objects.filter(user=user)
        .values_list('is_approved', flat=True)
        .first()
    )
    if approved is None:
        return False
    return bool(approved)


class IsApprovedUser(BasePermission):
    """Exige usuário autenticado, ativo e explicitamente aprovado via UserProfile (fail-closed)."""
    message = 'Sua conta aguarda aprovação de um administrador para acessar a API.'

    def has_permission(self, request, view):
        user = getattr(request, 'user', None)
        return bool(
            user
            and getattr(user, 'is_authenticated', False)
            and getattr(user, 'is_active', False)
            and is_user_approved(user)
        )


def get_accessible_leads_qs(user):
    """Retorna QuerySet de leads isolado por Organization e, para não-gestores, pela carteira."""
    qs = filter_queryset_by_organization(PropertyLead.objects.all(), user)
    if not is_user_manager(user):
        qs = qs.filter(agent=user)
    return qs


def can_access_lead(user, lead: PropertyLead) -> bool:
    """Garante fronteira de Organization primeiro e, para não-gestores, isolamento de carteira."""
    if not user or not getattr(user, 'is_authenticated', False) or lead is None:
        return False
    if not is_same_organization(user, lead):
        return False
    if is_user_manager(user):
        return True
    return lead.agent_id == user.id


def get_accessible_persons_qs(user):
    """
    Retorna QuerySet de Person acessíveis ao usuário conforme fronteira de Organization e Anti-IDOR.
    """
    base_qs = filter_queryset_by_organization(Person.objects.all(), user)
    if not user or not getattr(user, 'is_authenticated', False):
        return base_qs
    if is_user_manager(user):
        return base_qs
    return base_qs.filter(
        Q(assigned_agent=user)
        | Q(leads__agent=user)
        | Q(owned_properties__captured_by=user)
    ).distinct()


def get_permitted_owners_qs(user, current_owner_id=None):
    """
    Retorna QuerySet de proprietários permitidos da mesma Organization para formulários de imóveis.
    """
    base_qs = filter_queryset_by_organization(Person.objects.all(), user)
    if not user or not getattr(user, 'is_authenticated', False):
        return base_qs
    if is_user_manager(user):
        qs = base_qs
    else:
        q_filter = Q(assigned_agent=user, client_type='owner') | Q(owned_properties__captured_by=user)
        if current_owner_id:
            q_filter |= Q(pk=current_owner_id, owned_properties__captured_by=user)
        qs = base_qs.filter(q_filter).distinct()
    return qs.order_by(
        Case(When(client_type='owner', then=0), default=1, output_field=IntegerField()),
        'name',
    )


def can_access_person(user, person: Person) -> bool:
    """
    Garante fronteira de Organization e isolamento de carteira para acesso a contatos.
    """
    if not user or not getattr(user, 'is_authenticated', False) or person is None:
        return False
    if not is_same_organization(user, person):
        return False
    if is_user_manager(user):
        return True
    if person.assigned_agent_id == user.id:
        return True
    if PropertyLead.objects.filter(client=person, agent=user).exists():
        return True
    if Property.objects.filter(owner=person, captured_by=user).exists():
        return True
    return False


def can_edit_person(user, person: Person) -> bool:
    """Apenas gestores da Organization, o corretor atribuído ou com acesso quando sem responsável."""
    if not user or not getattr(user, 'is_authenticated', False) or person is None:
        return False
    if not is_same_organization(user, person):
        return False
    if is_user_manager(user):
        return True
    if person.assigned_agent_id == user.id:
        return True
    if person.assigned_agent_id is None and can_access_person(user, person):
        return True
    return False


def can_delete_person(user, person: Person) -> bool:
    """
    Exige mesma Organization e impede deleção quando há negócios vinculados (PROTECT)
    ou imóveis captados por outros corretores.
    """
    if not user or not getattr(user, 'is_authenticated', False) or person is None:
        return False
    if not is_same_organization(user, person):
        return False
    if PropertyLead.objects.filter(client=person).exists():
        return False
    if Property.objects.filter(owner=person).exclude(captured_by=user).exists():
        return False
    if is_user_manager(user):
        return True
    return person.assigned_agent_id == user.id


def find_person_by_phone(phone: str, queryset=None):
    """
    Busca determinística e indexada de contato por telefone normalizado sem varredura linear
    e sem levantar MultipleObjectsReturned.
    """
    from core.utils import normalize_phone

    qs = queryset if queryset is not None else Person.objects.all()
    raw = str(phone or '').strip()
    if not raw:
        return None
    if raw.startswith('sem-fone-'):
        return qs.filter(phone_normalized=raw[:32]).order_by('id').first()

    normalized = normalize_phone(raw)[:32]
    if not normalized:
        return None
    return qs.filter(phone_normalized=normalized).order_by('id').first()


def get_user_team_id(user) -> int | None:
    """Retorna o ID da equipe ativa da mesma Organization vinculada ao usuário autenticado, ou None."""
    if not user or not getattr(user, 'is_authenticated', False):
        return None
    return (
        UserProfile.objects.filter(
            user=user,
            team__isnull=False,
            team__is_active=True,
        )
        .filter(
            Q(organization__isnull=True)
            | Q(team__organization__isnull=True)
            | Q(team__organization_id=F('organization_id'))
        )
        .values_list('team_id', flat=True)
        .first()
    )


def get_accessible_properties_qs(user, scope: str = 'mine'):
    """
    Retorna QuerySet de Property visíveis ao usuário dentro da sua Organization,
    conforme escopo ('mine', 'team', 'mine_and_team' ou 'all').
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return Property.objects.none()

    base_qs = filter_queryset_by_organization(Property.objects.all(), user)
    team_id = get_user_team_id(user)

    if is_user_manager(user):
        if scope == 'mine':
            return base_qs.filter(captured_by=user)
        if scope == 'team':
            if team_id:
                return base_qs.filter(
                    share_with_team=True,
                    captured_by__profile__team_id=team_id,
                    captured_by__profile__team__is_active=True,
                ).exclude(captured_by=user)
            return base_qs.none()
        if scope == 'mine_and_team':
            if team_id:
                return base_qs.filter(
                    Q(captured_by=user)
                    | Q(
                        share_with_team=True,
                        captured_by__profile__team_id=team_id,
                        captured_by__profile__team__is_active=True,
                    )
                ).distinct()
            return base_qs.filter(captured_by=user)
        return base_qs

    if scope == 'mine':
        return base_qs.filter(captured_by=user)
    if scope == 'team':
        if team_id:
            return base_qs.filter(
                share_with_team=True,
                captured_by__profile__team_id=team_id,
                captured_by__profile__team__is_active=True,
            ).exclude(captured_by=user)
        return base_qs.none()
    if scope in ('mine_and_team', 'all'):
        if team_id:
            return base_qs.filter(
                Q(captured_by=user)
                | Q(
                    share_with_team=True,
                    captured_by__profile__team_id=team_id,
                    captured_by__profile__team__is_active=True,
                )
            ).distinct()
        return base_qs.filter(captured_by=user)
    return base_qs.filter(captured_by=user)


def get_visible_properties_for_user(user):
    """
    Retorna QuerySet de Property visíveis ao usuário dentro da sua Organization.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return Property.objects.none()
    if is_user_manager(user):
        return get_accessible_properties_qs(user, scope='all')
    return get_accessible_properties_qs(user, scope='mine_and_team')


def get_ranking_visible_users_qs(user):
    """
    Retorna QuerySet de usuários ativos da mesma Organization visíveis no ranking de produtividade.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return User.objects.none()

    org_users_qs = get_organization_users_qs(user)
    team_id = get_user_team_id(user)
    visibility_q = Q(pk=user.pk) | Q(profile__share_ranking_metrics=True)
    if team_id is not None:
        visibility_q |= Q(
            profile__team_id=team_id,
            profile__team__is_active=True,
        )

    return (
        org_users_qs
        .filter(visibility_q)
        .select_related('profile', 'profile__team')
        .distinct()
        .order_by('first_name', 'username')
    )


def can_view_property(user, prop: Property) -> bool:
    """Permite visualizar imóvel da mesma Organization (próprio, compartilhado na equipe ativa ou gestor)."""
    if not user or not getattr(user, 'is_authenticated', False) or prop is None:
        return False
    if not is_same_organization(user, prop):
        return False
    if is_user_manager(user) or prop.captured_by_id == user.id:
        return True
    if prop.share_with_team and prop.captured_by_id:
        user_team_id = get_user_team_id(user)
        if user_team_id is None:
            return False
        capturer_team_id = (
            UserProfile.objects.filter(
                user_id=prop.captured_by_id,
                team__isnull=False,
                team__is_active=True,
            )
            .filter(
                Q(organization__isnull=True)
                | Q(team__organization__isnull=True)
                | Q(team__organization_id=F('organization_id'))
            )
            .values_list('team_id', flat=True)
            .first()
        )
        return capturer_team_id is not None and user_team_id == capturer_team_id
    return False


def can_view_property_commission(user, prop: Property) -> bool:
    """Apenas gestores da mesma Organization ou o corretor captador podem ver a comissão."""
    return bool(
        user
        and getattr(user, 'is_authenticated', False)
        and prop is not None
        and is_same_organization(user, prop)
        and (is_user_manager(user) or prop.captured_by_id == user.id)
    )


def can_edit_property(user, prop: Property) -> bool:
    """Apenas gestores da mesma Organization ou o corretor captador podem editar/excluir o imóvel."""
    if not user or not getattr(user, 'is_authenticated', False) or prop is None:
        return False
    if not is_same_organization(user, prop):
        return False
    if is_user_manager(user):
        return True
    return prop.captured_by_id == user.id


def can_withdraw_property_key(user, prop: Property) -> bool:
    """Valida se o usuário possui autorização na Organization e carteira/equipe para movimentar a chave."""
    if not user or not getattr(user, 'is_authenticated', False) or prop is None:
        return False
    return can_view_property(user, prop)


def get_accessible_visits_qs(user):
    """Retorna QuerySet de PropertyVisit isolado por Organization e, para não-gestores, pela carteira."""
    qs = filter_queryset_by_organization(PropertyVisit.objects.all(), user)
    if not is_user_manager(user):
        qs = qs.filter(Q(agent=user) | Q(lead__agent=user)).distinct()
    return qs


def can_access_visit(user, visit) -> bool:
    """Exige mesma Organization e autorização de gestor, corretor da visita ou corretor do lead."""
    if not user or not getattr(user, 'is_authenticated', False) or visit is None:
        return False
    if not is_same_organization(user, visit):
        return False
    if is_user_manager(user):
        return True
    if visit.agent_id == user.id:
        return True
    if visit.lead_id and visit.lead.agent_id == user.id:
        return True
    return False


def get_accessible_tasks_qs(user):
    """Retorna QuerySet de Activity isolado por Organization e, para não-gestores, pela carteira."""
    qs = filter_queryset_by_organization(Activity.objects.all(), user)
    if not is_user_manager(user):
        qs = qs.filter(Q(assigned_to=user) | Q(lead__agent=user)).distinct()
    return qs


def can_access_task(user, task) -> bool:
    """Exige mesma Organization e autorização de gestor, responsável ou corretor do lead."""
    if not user or not getattr(user, 'is_authenticated', False) or task is None:
        return False
    if not is_same_organization(user, task):
        return False
    if is_user_manager(user):
        return True
    if task.assigned_to_id == user.id:
        return True
    if task.lead_id and task.lead.agent_id == user.id:
        return True
    return False


def get_accessible_whatsapp_templates_qs(user):
    """Retorna QuerySet de WhatsAppTemplate isolado por Organization e escopo global/criador."""
    qs = filter_queryset_by_organization(WhatsAppTemplate.objects.all(), user)
    if not is_user_manager(user):
        qs = qs.filter(Q(is_global=True) | Q(created_by=user))
    return qs


def can_view_whatsapp_template(user, template) -> bool:
    """Exige mesma Organization e acesso ao modelo (gestor, global da org ou criador)."""
    if not user or not getattr(user, 'is_authenticated', False) or template is None:
        return False
    if not is_same_organization(user, template):
        return False
    if is_user_manager(user):
        return True
    return bool(getattr(template, 'is_global', False) or template.created_by_id == user.id)


def can_edit_whatsapp_template(user, template) -> bool:
    """Exige mesma Organization; modelos globais apenas gestores da org, modelos próprios pelo criador."""
    if not user or not getattr(user, 'is_authenticated', False) or template is None:
        return False
    if not is_same_organization(user, template):
        return False
    if is_user_manager(user):
        return True
    return not getattr(template, 'is_global', False) and template.created_by_id == user.id


# ==========================================
# RATE LIMITING NA APLICAÇÃO (django.core.cache)
# ==========================================

def _get_rate_limit_bucket_with_end(
    request,
    key_prefix: str,
    window_seconds: int,
    scope: str = 'ip',
) -> tuple[str, int, float]:
    """Calcula a chave do bucket de janela fixa, o TTL restante e o timestamp de fim da janela."""
    req_user = getattr(request, 'user', None)
    if scope == 'user_or_ip' and req_user is not None and getattr(req_user, 'is_authenticated', False):
        identifier = f'user:{req_user.pk}'
    else:
        identifier = f'ip:{get_client_ip(request)}'

    now = time.time()
    safe_window = max(1, int(window_seconds))
    bucket = int(now // safe_window)
    window_end_ts = (bucket + 1) * safe_window
    remaining_ttl = max(1, int(math.ceil(window_end_ts - now)))
    cache_key = f'imobicrm_rl:{key_prefix}:{identifier}:{bucket}'
    return cache_key, remaining_ttl, window_end_ts


def _get_rate_limit_bucket(
    request,
    key_prefix: str,
    window_seconds: int,
    scope: str = 'ip',
) -> tuple[str, int]:
    """Calcula a chave do bucket de janela fixa e o TTL restante sem reset de janela."""
    cache_key, remaining_ttl, _ = _get_rate_limit_bucket_with_end(
        request, key_prefix, window_seconds, scope=scope
    )
    return cache_key, remaining_ttl


def _build_rate_limit_response(request, retry_after: int) -> HttpResponse:
    """Constrói resposta HTTP 429 (JSON ou texto) com cabeçalho Retry-After."""
    req_path = getattr(request, 'path', '') or ''
    retry_headers = {'Retry-After': str(max(1, int(retry_after)))}
    content_type = getattr(request, 'content_type', '') or ''
    headers = getattr(request, 'headers', {}) or {}
    accept_header = headers.get('Accept', '') if hasattr(headers, 'get') else ''
    wants_json = (
        req_path.startswith('/api/')
        or content_type == 'application/json'
        or 'application/json' in accept_header
    )
    if wants_json:
        return JsonResponse(
            {'error': 'Muitas requisições. Aguarde alguns instantes e tente novamente.'},
            status=429,
            headers=retry_headers,
        )
    return HttpResponse(
        'Muitas tentativas realizadas. Por segurança, aguarde um minuto antes de tentar novamente.',
        status=429,
        content_type='text/plain; charset=utf-8',
        headers=retry_headers,
    )


def get_rate_limit_response_if_blocked(
    request,
    key_prefix: str,
    max_requests: int,
    window_seconds: int,
    scope: str = 'ip',
) -> HttpResponse | None:
    """
    Verifica se o limite da janela fixa atual já foi atingido sem incrementar o contador.
    Retorna HTTP 429 se bloqueado (registrando SecurityAuditLog) ou None caso contrário.
    """
    cache_key, remaining_ttl = _get_rate_limit_bucket(
        request, key_prefix, window_seconds, scope=scope
    )
    current = cache.get(cache_key)
    if current is not None and int(current or 0) >= max_requests:
        req_path = getattr(request, 'path', '') or ''
        log_security_event(
            action='rate_limit_exceeded',
            target=f'{key_prefix} ({sanitize_audit_text(req_path)})',
            details=f'Bloqueio ativo: {int(current)}/{max_requests} falhas em {window_seconds}s.',
            request=request,
        )
        return _build_rate_limit_response(request, remaining_ttl)
    return None


_DB_CACHE_RL_LOCK = threading.Lock()


def _increment_database_cache_counter(
    backend: DatabaseCache,
    cache_key: str,
    remaining_ttl: int,
    *,
    window_end_ts: float | None = None,
) -> int:
    """
    Incrementa o contador de rate limit no DatabaseCache de forma atômica,
    usando lock de linha (SELECT ... FOR UPDATE quando suportado) e preservando
    o expires original enquanto a janela não expirou.
    """
    full_key = backend.make_and_validate_key(cache_key)
    db = router.db_for_write(backend.cache_model_class)
    connection = connections[db]
    quote_name = connection.ops.quote_name
    table = quote_name(backend._table)

    tz = dt_timezone.utc if settings.USE_TZ else None
    now = timezone.now()
    if not settings.USE_TZ:
        now = now.replace(tzinfo=None)

    target_ts = window_end_ts if window_end_ts is not None else backend.get_backend_timeout(remaining_ttl)
    new_exp_dt = datetime.fromtimestamp(math.ceil(target_ts), tz=tz).replace(microsecond=0)
    adapted_new_exp = connection.ops.adapt_datetimefield_value(new_exp_dt)

    def _encode_val(v):
        return base64.b64encode(pickle.dumps(v, backend.pickle_protocol)).decode('latin1')

    def _decode_val(raw_val) -> int:
        processed_val = connection.ops.process_clob(raw_val)
        return int(pickle.loads(base64.b64decode(processed_val.encode())) or 0)

    def _decode_expires(raw_exp):
        expr = models.Expression(output_field=models.DateTimeField())
        converters = connection.ops.get_db_converters(expr) + expr.get_db_converters(connection)
        exp_val = raw_exp
        for conv in converters:
            exp_val = conv(exp_val, expr, connection)
        return exp_val

    for_update_clause = (
        f' {connection.ops.for_update_sql()}'
        if connection.features.has_select_for_update
        else ''
    )
    select_sql = (
        f"SELECT {quote_name('value')}, {quote_name('expires')} "
        f"FROM {table} WHERE {quote_name('cache_key')} = %s{for_update_clause}"
    )

    def _try_insert_initial(cursor):
        if connection.vendor == 'postgresql':
            cursor.execute(
                f"INSERT INTO {table} ({quote_name('cache_key')}, {quote_name('value')}, {quote_name('expires')}) "
                f"VALUES (%s, %s, %s) ON CONFLICT ({quote_name('cache_key')}) DO NOTHING RETURNING 1",
                [full_key, _encode_val(1), adapted_new_exp],
            )
            if cursor.fetchone() is not None:
                return True, None
        else:
            try:
                with transaction.atomic(using=db):
                    cursor.execute(
                        f"INSERT INTO {table} ({quote_name('cache_key')}, {quote_name('value')}, {quote_name('expires')}) "
                        f'VALUES (%s, %s, %s)',
                        [full_key, _encode_val(1), adapted_new_exp],
                    )
                return True, None
            except IntegrityError:
                pass
        cursor.execute(select_sql, [full_key])
        return False, cursor.fetchone()

    def _reset_expired_row(cursor) -> int:
        cursor.execute(
            f"UPDATE {table} SET {quote_name('value')} = %s, {quote_name('expires')} = %s "
            f"WHERE {quote_name('cache_key')} = %s",
            [_encode_val(1), adapted_new_exp, full_key],
        )
        return 1

    with _DB_CACHE_RL_LOCK:
        for _attempt in range(5):
            try:
                with transaction.atomic(using=db):
                    with connection.cursor() as cursor:
                        cursor.execute(select_sql, [full_key])
                        row = cursor.fetchone()

                        if row is None:
                            inserted, row = _try_insert_initial(cursor)
                            if inserted:
                                return 1
                            if row is None:
                                continue

                        raw_val, raw_exp = row
                        current_exp = _decode_expires(raw_exp)
                        if current_exp <= now:
                            return _reset_expired_row(cursor)

                        new_count = _decode_val(raw_val) + 1
                        cursor.execute(
                            f"UPDATE {table} SET {quote_name('value')} = %s "
                            f"WHERE {quote_name('cache_key')} = %s",
                            [_encode_val(new_count), full_key],
                        )
                        return new_count
            except (IntegrityError, OperationalError):
                continue

        logger.warning(
            'Contenção extrema no DatabaseCache para chave de rate limit; preservando valor existente.',
            extra={'cache_key': cache_key},
        )
        with transaction.atomic(using=db):
            with connection.cursor() as cursor:
                cursor.execute(select_sql, [full_key])
                row = cursor.fetchone()
                if row is None:
                    inserted, row = _try_insert_initial(cursor)
                    if inserted:
                        return 1
                if row is not None:
                    raw_val, raw_exp = row
                    if _decode_expires(raw_exp) > now:
                        existing_val = _decode_val(raw_val) or 0
                        new_count = existing_val + 1
                        try:
                            with transaction.atomic(using=db):
                                cursor.execute(
                                    f"UPDATE {table} SET {quote_name('value')} = %s "
                                    f"WHERE {quote_name('cache_key')} = %s",
                                    [_encode_val(new_count), full_key],
                                )
                            return new_count
                        except (IntegrityError, OperationalError):
                            return existing_val or 1
                    return _reset_expired_row(cursor)

        return 1


def check_rate_limit(
    request,
    key_prefix: str,
    max_requests: int,
    window_seconds: int,
    scope: str = 'ip',
) -> HttpResponse | None:
    """
    Avalia e incrementa o contador de rate limit em janela fixa no cache (sem reset de TTL).
    Retorna uma resposta HTTP 429 quando excedido (registrando SecurityAuditLog) ou None.
    """
    cache_key, remaining_ttl, window_end_ts = _get_rate_limit_bucket_with_end(
        request, key_prefix, window_seconds, scope=scope
    )

    backend = caches['default']
    if isinstance(backend, DatabaseCache):
        current_count = _increment_database_cache_counter(
            backend, cache_key, remaining_ttl, window_end_ts=window_end_ts
        )
    elif cache.add(cache_key, 1, timeout=remaining_ttl):
        current_count = 1
    else:
        try:
            current_count = cache.incr(cache_key)
        except ValueError:
            if cache.add(cache_key, 1, timeout=remaining_ttl):
                current_count = 1
            else:
                try:
                    current_count = cache.incr(cache_key)
                except ValueError:
                    current_count = int(cache.get(cache_key) or 1)

    if current_count > max_requests:
        req_path = getattr(request, 'path', '') or ''
        log_security_event(
            action='rate_limit_exceeded',
            target=f'{key_prefix} ({sanitize_audit_text(req_path)})',
            details=f'Limite excedido: {current_count}/{max_requests} requisições em {window_seconds}s.',
            request=request,
        )
        return _build_rate_limit_response(request, remaining_ttl)

    return None


def rate_limit(
    key_prefix: str,
    max_requests: int,
    window_seconds: int,
    methods: tuple[str, ...] | list[str] | None = None,
    scope: str = 'ip',
):
    """
    Decorator de Rate Limiting baseado em django.core.cache (LocMemCache / DatabaseCache / Redis).
    Retorna HTTP 429 Too Many Requests quando o limite por janela é excedido
    e registra excessos no SecurityAuditLog.
    """
    allowed_methods = {m.upper() for m in methods} if methods else None

    def decorator(view_func):
        @functools.wraps(view_func)
        def _wrapped_view(request, *args, **kwargs):
            if allowed_methods and request.method.upper() not in allowed_methods:
                return view_func(request, *args, **kwargs)

            limited = check_rate_limit(
                request,
                key_prefix,
                max_requests,
                window_seconds,
                scope=scope,
            )
            if limited is not None:
                return limited

            return view_func(request, *args, **kwargs)

        return _wrapped_view

    return decorator
