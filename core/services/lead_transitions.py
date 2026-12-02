from django.db import transaction
from django.utils import timezone

from core.models.activities import InteractionLog
from core.models.leads import PropertyLead, Stage


class LeadTransitionError(ValueError):
    """Erro de validação na transição de etapa de um lead."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def sync_lead_initial_stage_state(lead, *, user=None):
    """Sincroniza e valida status, datas e motivo de perda conforme o estágio inicial do lead."""
    stage = lead.stage
    if stage is None or stage.pipeline_id != lead.pipeline_id:
        raise LeadTransitionError(
            'A etapa inicial não pertence ao funil selecionado.',
            status_code=400,
        )

    if stage.stage_type == 'won':
        lead.status = 'won'
        if not lead.closed_at:
            lead.closed_at = timezone.now()
        lead.lost_reason = ''
    elif stage.stage_type == 'lost':
        reason = str(lead.lost_reason or '').strip()
        if not reason:
            raise LeadTransitionError('Informe o motivo da perda.', status_code=400)
        lead.status = 'lost'
        if not lead.closed_at:
            lead.closed_at = timezone.now()
        lead.lost_reason = reason[:255]
    else:
        lead.status = 'open'
        lead.closed_at = None
        lead.lost_reason = ''

    lead.save()
    return lead


def transition_lead_stage(
    lead,
    new_stage,
    *,
    user=None,
    lost_reason='',
    lost_notes='',
    closed_value=None,
    commission_rate=None,
    record_log=True,
    allow_reopen=True,
    check_permission=True,
):
    """Realiza transição atômica e validada de etapa de um PropertyLead."""
    from core.security import can_access_lead

    with transaction.atomic():
        try:
            locked_lead = (
                PropertyLead.objects.select_for_update(of=('self',))
                .select_related('stage', 'pipeline')
                .get(pk=lead.pk)
            )
        except PropertyLead.DoesNotExist as exc:
            raise LeadTransitionError('Lead não encontrado.', status_code=404) from exc

        if check_permission and user is not None and not can_access_lead(user, locked_lead):
            raise LeadTransitionError(
                'Este lead não pertence mais à sua carteira.',
                status_code=403,
            )

        if new_stage.pipeline_id != locked_lead.pipeline_id:
            raise LeadTransitionError(
                'A etapa de destino não pertence ao funil deste lead.',
                status_code=400,
            )

        if not allow_reopen and locked_lead.status in ('won', 'lost') and new_stage.stage_type == 'open':
            raise LeadTransitionError(
                'Não é permitido reabrir automaticamente um negócio já encerrado.',
                status_code=400,
            )

        reason = str(lost_reason or '').strip()
        notes = str(lost_notes or '').strip()
        if reason and notes and notes not in reason:
            full_lost_reason = f'{reason} ({notes})'
        else:
            full_lost_reason = reason or notes

        if new_stage.stage_type == 'lost' and not full_lost_reason:
            raise LeadTransitionError('Informe o motivo da perda.', status_code=400)

        old_stage_id = locked_lead.stage_id
        old_stage_name = locked_lead.stage.name
        locked_lead.stage = new_stage
        update_fields = ['stage', 'status', 'closed_at', 'lost_reason', 'last_contact_at', 'updated_at']

        if new_stage.stage_type == 'won':
            locked_lead.status = 'won'
            if old_stage_id != new_stage.id or not locked_lead.closed_at:
                locked_lead.closed_at = timezone.now()
            locked_lead.lost_reason = ''
            if closed_value is not None:
                locked_lead.closed_value = closed_value
                update_fields.append('closed_value')
            if commission_rate is not None:
                locked_lead.commission_rate = commission_rate
                update_fields.append('commission_rate')
        elif new_stage.stage_type == 'lost':
            locked_lead.status = 'lost'
            if old_stage_id != new_stage.id or not locked_lead.closed_at:
                locked_lead.closed_at = timezone.now()
            locked_lead.lost_reason = full_lost_reason[:255]
        else:
            locked_lead.status = 'open'
            locked_lead.closed_at = None
            locked_lead.lost_reason = ''

        locked_lead.last_contact_at = timezone.now()
        locked_lead.save(update_fields=update_fields)

        if record_log and old_stage_id != new_stage.id:
            log_text = f"Movido de '{old_stage_name}' para '{new_stage.name}'"
            if new_stage.stage_type == 'lost' and locked_lead.lost_reason:
                log_text += f'. Motivo da perda: {locked_lead.lost_reason}'
            InteractionLog.objects.create(
                lead=locked_lead,
                user=user,
                action_type='stage_change',
                content=log_text,
            )

        return locked_lead, old_stage_id, old_stage_name


def advance_lead_to_visit_stage_if_open(lead, *, user=None):
    """Avança o lead em aberto para a etapa de visita do mesmo funil, se existir."""
    if lead.status != 'open' or lead.stage.stage_type != 'open':
        return None

    visit_stage = (
        Stage.objects.filter(
            pipeline_id=lead.pipeline_id,
            stage_type='open',
            name__icontains='Visita',
        )
        .order_by('order')
        .first()
    )
    if visit_stage and visit_stage.id != lead.stage_id:
        return transition_lead_stage(lead, visit_stage, user=user, allow_reopen=False)
    return None
