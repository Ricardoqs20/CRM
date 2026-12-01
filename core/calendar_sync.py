import logging
from datetime import timedelta
from django.contrib.auth.models import User
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.conf import settings
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from core.models import CalendarIntegration, PendingCalendarDeletion, PropertyVisit

logger = logging.getLogger(__name__)

CALENDAR_SCOPES = ['https://www.googleapis.com/auth/calendar.events']


def _get_http_error_status(exc) -> int | None:
    """Extrai o código HTTP de exceções da Google API (HttpError ou similares)."""
    status = getattr(getattr(exc, 'resp', None), 'status', None)
    if status is None:
        status = getattr(exc, 'status_code', None)
    if status is None:
        return None
    try:
        return int(status)
    except (TypeError, ValueError):
        return None


def _build_deterministic_event_id(visit_id: int, agent_id: int) -> str:
    """Gera ID determinístico em hexadecimal puro [0-9a-f] aceito pelo Google Calendar."""
    return f'ab00{int(visit_id):012x}{int(agent_id):08x}'


def _resolve_user_calendar_id(user, fallback: str = 'primary') -> str:
    """Retorna o google_calendar_id configurado para o usuário ou fallback ('primary')."""
    if not user:
        return fallback or 'primary'
    cal_id = (
        CalendarIntegration.objects.filter(user=user)
        .values_list('google_calendar_id', flat=True)
        .first()
    )
    return (cal_id or '').strip() or (fallback or 'primary')


def _record_pending_calendar_deletion(
    user,
    google_event_id,
    *,
    visit=None,
    calendar_id=None,
    reason='agent_reassignment',
    error='',
):
    """Registra ou incrementa pendência idempotente de remoção de evento no Google Calendar."""
    if not user or not google_event_id:
        return None

    explicit_cal_id = (calendar_id or '').strip()
    cal_id = explicit_cal_id or _resolve_user_calendar_id(user)
    err_text = str(error or '')

    with transaction.atomic():
        existing = (
            PendingCalendarDeletion.objects.select_for_update(of=('self',))
            .filter(
                user=user,
                google_event_id=google_event_id,
                calendar_id=cal_id,
                resolved=False,
            )
            .first()
        )
        if existing:
            existing.attempts += 1
            existing.reason = reason
            if visit is not None:
                existing.visit = visit
            if err_text:
                existing.last_error = err_text
            existing.save(update_fields=['attempts', 'reason', 'visit', 'last_error', 'updated_at'])
            return existing

        try:
            with transaction.atomic():
                return PendingCalendarDeletion.objects.create(
                    user=user,
                    visit=visit,
                    google_event_id=google_event_id,
                    calendar_id=cal_id,
                    reason=reason,
                    last_error=err_text,
                    attempts=1,
                    resolved=False,
                )
        except IntegrityError:
            raced = (
                PendingCalendarDeletion.objects.select_for_update(of=('self',))
                .filter(
                    user=user,
                    google_event_id=google_event_id,
                    calendar_id=cal_id,
                    resolved=False,
                )
                .first()
            )
            if raced:
                raced.attempts += 1
                raced.reason = reason
                if visit is not None:
                    raced.visit = visit
                if err_text:
                    raced.last_error = err_text
                raced.save(update_fields=['attempts', 'reason', 'visit', 'last_error', 'updated_at'])
                return raced
            raise


def get_calendar_service_for_user(user):
    """
    Constrói e retorna o client do Google Calendar API para o usuário se a integração estiver ativa.
    Atualiza automaticamente o access token expirado usando o refresh_token.
    """
    if not user or not user.is_authenticated:
        return None, None

    try:
        integration = CalendarIntegration.objects.filter(user=user, google_connected=True).first()
        if not integration or not integration.google_refresh_token:
            return None, None

        creds = Credentials(
            token=integration.google_access_token,
            refresh_token=integration.google_refresh_token,
            token_uri="https://oauth2.googleapis.com/token",
            client_id=getattr(settings, 'GOOGLE_CLIENT_ID', ''),
            client_secret=getattr(settings, 'GOOGLE_CLIENT_SECRET', ''),
            scopes=CALENDAR_SCOPES
        )

        service = build('calendar', 'v3', credentials=creds, cache_discovery=False)
        return service, integration
    except Exception as e:
        logger.error(f"Erro ao obter serviço Google Calendar para usuário {user}: {e}", exc_info=True)
        return None, None


def format_visit_event_body(visit):
    """Monta o payload do evento no padrão da Google Calendar API"""
    prop = visit.visit_property
    lead = visit.lead
    client_name = lead.client.name if lead and lead.client else "Cliente"
    client_phone = lead.client.phone if lead and lead.client else ""

    summary = f"Visita Imóvel {prop.code} - {client_name}"
    
    address_parts = [prop.street, prop.number, prop.neighborhood, prop.city, prop.state]
    location = ", ".join([p for p in address_parts if p]) or (prop.neighborhood or "Imóvel")
    
    start_dt = visit.scheduled_date
    end_dt = start_dt + timedelta(hours=1)

    description = (
        f"Visita agendada pelo ImobiCRM\n"
        f"-----------------------------\n"
        f"Imóvel: [{prop.code}] {prop.title}\n"
        f"Endereço: {location}\n"
        f"Ponto de Encontro: {visit.meeting_point or 'No imóvel'}\n"
        f"Cliente: {client_name}\n"
        f"Telefone: {client_phone}\n"
        f"Status da Visita: {visit.get_status_display()}\n"
        f"Controle de Chaves: {visit.get_key_status_display()}\n"
    )

    return {
        'summary': summary,
        'location': location,
        'description': description,
        'start': {
            'dateTime': start_dt.isoformat(),
        },
        'end': {
            'dateTime': end_dt.isoformat(),
        },
    }


def sync_visit_to_google(visit_id, previous_agent_id=None, previous_event_id=None):
    """
    Sincroniza uma visita específica com o Google Calendar do corretor responsável.
    Insere, atualiza (patch) ou remove (delete) conforme o status e google_event_id.
    """
    with transaction.atomic():
        try:
            visit = (
                PropertyVisit.objects.select_for_update(of=('self',))
                .select_related('agent', 'visit_property', 'lead', 'lead__client')
                .filter(pk=visit_id)
                .first()
            )
            if not visit:
                return None

            if previous_agent_id and previous_event_id and previous_agent_id != visit.agent_id:
                prev_agent = User.objects.filter(pk=previous_agent_id).first()
                if prev_agent:
                    delete_visit_from_google(
                        prev_agent,
                        previous_event_id,
                        calendar_id=(visit.google_calendar_id or '').strip() or _resolve_user_calendar_id(prev_agent),
                        visit=visit,
                        reason='agent_reassignment',
                    )
                if visit.google_event_id == previous_event_id:
                    visit.google_event_id = None
                    visit.google_calendar_id = ''
                    PropertyVisit.objects.filter(pk=visit.pk, google_event_id=previous_event_id).update(
                        google_event_id=None,
                        google_calendar_id='',
                    )

            if not visit.agent:
                return None

            service, integration = get_calendar_service_for_user(visit.agent)
            if not service or not integration:
                return None

            calendar_id = (integration.google_calendar_id or '').strip() or 'primary'

            # Se visita foi cancelada e possui evento no Google, removemos o evento
            if visit.status == 'canceled':
                if visit.google_event_id:
                    removed = delete_visit_from_google(
                        visit.agent,
                        visit.google_event_id,
                        calendar_id=(visit.google_calendar_id or '').strip() or _resolve_user_calendar_id(visit.agent),
                        visit=visit,
                        reason='visit_canceled',
                    )
                    if removed:
                        visit.google_event_id = None
                        visit.google_calendar_id = ''
                        PropertyVisit.objects.filter(pk=visit.pk).update(
                            google_event_id=None,
                            google_calendar_id='',
                        )
                return None

            event_body = format_visit_event_body(visit)

            if visit.google_event_id:
                target_cal_id = (visit.google_calendar_id or '').strip() or calendar_id
                try:
                    updated_event = service.events().patch(
                        calendarId=target_cal_id,
                        eventId=visit.google_event_id,
                        body=event_body,
                    ).execute()
                    if visit.google_calendar_id != target_cal_id:
                        visit.google_calendar_id = target_cal_id
                        PropertyVisit.objects.filter(pk=visit.pk).update(google_calendar_id=target_cal_id)
                    return updated_event.get('id')
                except Exception as e:
                    status_code = _get_http_error_status(e)
                    if status_code in (404, 410):
                        logger.warning(
                            f"Evento {visit.google_event_id} não encontrado no Google Calendar (HTTP {status_code}), recriando: {e}"
                        )
                        visit.google_event_id = None
                        visit.google_calendar_id = ''
                        PropertyVisit.objects.filter(pk=visit.pk).update(
                            google_event_id=None,
                            google_calendar_id='',
                        )
                    else:
                        logger.warning(
                            f"Erro ao atualizar evento {visit.google_event_id} no Google Calendar (status={status_code}), mantendo ID sem recriar: {e}"
                        )
                        return None

            if not visit.google_event_id:
                deterministic_id = _build_deterministic_event_id(visit.pk, visit.agent_id)
                insert_body = {**event_body, 'id': deterministic_id}
                try:
                    created_event = service.events().insert(
                        calendarId=calendar_id,
                        body=insert_body,
                    ).execute()
                except Exception as exc:
                    if _get_http_error_status(exc) == 409:
                        created_event = service.events().patch(
                            calendarId=calendar_id,
                            eventId=deterministic_id,
                            body=event_body,
                        ).execute()
                    else:
                        raise
                new_id = created_event.get('id') or deterministic_id
                if new_id:
                    visit.google_event_id = new_id
                    visit.google_calendar_id = calendar_id
                    PropertyVisit.objects.filter(pk=visit.pk).update(
                        google_event_id=new_id,
                        google_calendar_id=calendar_id,
                    )
                return new_id

        except Exception as e:
            logger.error(f"Erro ao sincronizar visita {visit_id} com Google Calendar: {e}", exc_info=True)
            return None


def delete_visit_from_google(
    agent,
    google_event_id,
    calendar_id=None,
    *,
    visit=None,
    reason='visit_canceled',
) -> bool:
    """Remove o evento do Google Calendar e registra pendência em caso de falha ou falta de integração."""
    if not agent or not google_event_id:
        return False

    cal_id = (calendar_id or '').strip() or 'primary'
    try:
        effective_cal_id = (calendar_id or '').strip() or _resolve_user_calendar_id(agent)
        cal_id = effective_cal_id
        service, integration = get_calendar_service_for_user(agent)
        if not service or not integration:
            _record_pending_calendar_deletion(
                agent,
                google_event_id,
                visit=visit,
                calendar_id=effective_cal_id,
                reason=reason,
                error='google_calendar_unavailable',
            )
            return False
        cal_id = (
            (calendar_id or '').strip()
            or (integration.google_calendar_id or '').strip()
            or effective_cal_id
            or 'primary'
        )
        service.events().delete(calendarId=cal_id, eventId=google_event_id).execute()
        return True
    except Exception as e:
        status_code = _get_http_error_status(e)
        if status_code in (404, 410):
            return True
        logger.warning(f"Falha ao deletar evento {google_event_id} do Google Calendar: {e}")
        _record_pending_calendar_deletion(
            agent,
            google_event_id,
            visit=visit,
            calendar_id=cal_id,
            reason=reason,
            error=str(e),
        )
        return False


def resolve_pending_calendar_deletions(user=None) -> int:
    """
    Reprocessa exclusões pendentes de eventos no Google Calendar.
    Retorna a quantidade de pendências resolvidas.
    """
    qs = PendingCalendarDeletion.objects.filter(resolved=False).select_related('user', 'visit', 'visit__agent')
    if user is not None:
        qs = qs.filter(user=user)

    resolved_count = 0
    service_cache: dict[int, tuple] = {}

    for item in qs:
        uid = item.user_id
        if uid not in service_cache:
            service_cache[uid] = get_calendar_service_for_user(item.user)
        service, integration = service_cache[uid]
        if not service or not integration:
            continue

        cal_id = (item.calendar_id or '').strip() or (integration.google_calendar_id or '').strip() or 'primary'
        try:
            service.events().delete(calendarId=cal_id, eventId=item.google_event_id).execute()
        except Exception as exc:
            status_code = _get_http_error_status(exc)
            if status_code not in (404, 410):
                item.attempts += 1
                item.last_error = str(exc)
                item.save(update_fields=['attempts', 'last_error', 'updated_at'])
                continue

        with transaction.atomic():
            item.resolved = True
            item.resolved_at = timezone.now()
            item.save(update_fields=['resolved', 'resolved_at', 'updated_at'])
            if item.visit_id:
                locked_visit = (
                    PropertyVisit.objects.select_for_update(of=('self',))
                    .select_related('agent')
                    .filter(pk=item.visit_id)
                    .first()
                )
                if (
                    locked_visit is not None
                    and locked_visit.agent_id == item.user_id
                    and locked_visit.google_event_id == item.google_event_id
                ):
                    stored_cal = (locked_visit.google_calendar_id or '').strip()
                    cal_matches = stored_cal == cal_id or (
                        stored_cal == '' and _resolve_user_calendar_id(locked_visit.agent) == cal_id
                    )
                    if (
                        cal_matches
                        and not PendingCalendarDeletion.objects.filter(
                            visit_id=item.visit_id,
                            google_event_id=item.google_event_id,
                            calendar_id=cal_id,
                            resolved=False,
                        ).exists()
                    ):
                        PropertyVisit.objects.filter(
                            pk=locked_visit.pk,
                            agent_id=item.user_id,
                            google_event_id=item.google_event_id,
                            google_calendar_id=locked_visit.google_calendar_id,
                        ).update(google_event_id=None, google_calendar_id='')
        resolved_count += 1

    return resolved_count


def initial_sync_future_visits(user):
    """
    Executa a carga inicial enviando todas as visitas futuras do usuário para o Google Calendar.
    Também tenta resolver pendências de exclusão de eventos do usuário.
    Retorna o total de visitas sincronizadas.
    """
    service, integration = get_calendar_service_for_user(user)
    if not service or not integration:
        return 0

    resolve_pending_calendar_deletions(user=user)

    now = timezone.now()
    future_visits = PropertyVisit.objects.filter(
        agent=user,
        scheduled_date__gte=now
    ).exclude(status='canceled').select_related('visit_property', 'lead', 'lead__client')

    synced_count = 0
    for visit in future_visits:
        res = sync_visit_to_google(visit.id)
        if res:
            synced_count += 1

    return synced_count


def anonymize_person_google_calendar_events(person) -> dict:
    """
    Remove eventos sincronizados no Google Calendar vinculados às visitas do titular
    durante o fluxo de anonimização LGPD. Em caso de credencial ausente/revogada ou erro
    de API, registra a pendência sem interromper a anonimização local.
    """
    visits = (
        PropertyVisit.objects.filter(lead__client=person)
        .exclude(google_event_id__isnull=True)
        .exclude(google_event_id='')
        .select_related('agent', 'visit_property', 'lead', 'lead__client')
    )

    total = 0
    removed = 0
    pending: list[dict] = []

    for visit in visits:
        total += 1
        event_id = visit.google_event_id

        if not visit.agent:
            _record_pending_calendar_deletion(
                visit.agent,
                event_id,
                visit=visit,
                reason='lgpd_anonymization',
                error='google_calendar_unavailable',
            )
            pending.append({
                'visit_id': visit.id,
                'google_event_id': event_id,
                'reason': 'google_calendar_unavailable',
            })
            continue

        resolved_cal_id = _resolve_user_calendar_id(visit.agent)
        service, integration = get_calendar_service_for_user(visit.agent)
        if not service or not integration:
            _record_pending_calendar_deletion(
                visit.agent,
                event_id,
                visit=visit,
                calendar_id=resolved_cal_id,
                reason='lgpd_anonymization',
                error='google_calendar_unavailable',
            )
            pending.append({
                'visit_id': visit.id,
                'google_event_id': event_id,
                'reason': 'google_calendar_unavailable',
            })
            continue

        cal_id = (integration.google_calendar_id or '').strip() or resolved_cal_id or 'primary'
        try:
            service.events().delete(calendarId=cal_id, eventId=event_id).execute()
            PropertyVisit.objects.filter(pk=visit.pk).update(google_event_id=None)
            removed += 1
        except Exception as exc:
            status_code = _get_http_error_status(exc)
            if status_code in (404, 410):
                PropertyVisit.objects.filter(pk=visit.pk).update(google_event_id=None)
                removed += 1
                continue
            logger.warning(
                'Falha ao remover evento Google Calendar na anonimização LGPD (visit_id=%s, event_id=%s): %s',
                visit.id,
                event_id,
                exc,
            )
            _record_pending_calendar_deletion(
                visit.agent,
                event_id,
                visit=visit,
                calendar_id=cal_id,
                reason='lgpd_anonymization',
                error=str(exc),
            )
            pending.append({
                'visit_id': visit.id,
                'google_event_id': event_id,
                'reason': str(exc),
            })

    return {
        'total_synced_events': total,
        'removed': removed,
        'pending': pending,
        'status': 'completed' if not pending else 'pending_external_cleanup',
    }
