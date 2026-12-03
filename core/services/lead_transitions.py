from datetime import date, datetime
from decimal import Decimal
import re

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from core.models.activities import InteractionLog
from core.models.leads import PropertyLead, Stage
from core.models.properties import Property


class LeadTransitionError(ValueError):
    """Erro de validação na transição de etapa ou fechamento de um lead."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


WON_LEAD_Q = Q(status='won') | Q(stage__stage_type='won')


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
    allow_won_transition=True,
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

        if not allow_won_transition and new_stage.stage_type == 'won':
            raise LeadTransitionError(
                'Não é permitido mover diretamente para Fechado. Avance o lead para Proposta e utilize o fluxo oficial "Confirmar Venda".',
                status_code=400,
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


def _resolve_property_default_price(prop: Property, transaction_type: str) -> Decimal:
    if transaction_type == 'rent' and prop.rental_price and prop.rental_price > 0:
        return prop.rental_price
    if prop.sale_price and prop.sale_price > 0:
        return prop.sale_price
    if prop.rental_price and prop.rental_price > 0:
        return prop.rental_price
    return Decimal('0.00')


def _resolve_closed_datetime(raw_closed_at):
    now = timezone.now()
    if raw_closed_at is None or raw_closed_at == '':
        return now
    if isinstance(raw_closed_at, datetime):
        if timezone.is_naive(raw_closed_at):
            return timezone.make_aware(raw_closed_at, timezone.get_current_timezone())
        return raw_closed_at
    if isinstance(raw_closed_at, date):
        local_time = timezone.localtime(now).time()
        combined = datetime.combine(raw_closed_at, local_time)
        return timezone.make_aware(combined, timezone.get_current_timezone())
    raw_str = str(raw_closed_at).strip()
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', raw_str):
        parsed_date = date.fromisoformat(raw_str)
        local_time = timezone.localtime(now).time()
        return timezone.make_aware(
            datetime.combine(parsed_date, local_time),
            timezone.get_current_timezone(),
        )
    try:
        parsed_dt = datetime.fromisoformat(raw_str)
    except ValueError as exc:
        raise LeadTransitionError('Data de fechamento inválida.', status_code=400) from exc
    if timezone.is_naive(parsed_dt):
        return timezone.make_aware(parsed_dt, timezone.get_current_timezone())
    return parsed_dt


def confirm_lead_sale(
    lead,
    *,
    user,
    property_id=None,
    closed_value=None,
    closed_at=None,
    commission_rate=None,
    closing_notes='',
    target_stage=None,
    request=None,
):
    """
    Confirma explicitamente uma venda/locação fechada de forma atômica:
    - Atualiza PropertyLead (status='won', stage won, closed_value, closed_at, closed_property, closing_notes)
    - Atualiza Property vinculado para 'sold' (ou 'rented') dentro da mesma Organization
    - Garante idempotência (409 se já confirmado) e registra auditoria LGPD/Segurança.
    """
    from core.security import can_access_lead, can_view_property, log_security_event

    unauthorized_audit: tuple[str, str] | None = None

    if user is not None and not can_access_lead(user, lead):
        log_security_event(
            action='unauthorized_access',
            target=f'PropertyLead #{lead.pk}',
            details='Tentativa bloqueada de confirmar venda de lead fora da carteira/organização.',
            user=user,
            request=request,
        )
        raise LeadTransitionError(
            'Você não tem permissão para confirmar venda deste lead.',
            status_code=403,
        )

    try:
        with transaction.atomic():
            try:
                locked_lead = (
                    PropertyLead.objects.select_for_update(of=('self',))
                    .select_related('stage', 'pipeline', 'client', 'closed_property')
                    .get(pk=lead.pk)
                )
            except PropertyLead.DoesNotExist as exc:
                raise LeadTransitionError('Lead não encontrado.', status_code=404) from exc

            if user is not None and not can_access_lead(user, locked_lead):
                unauthorized_audit = (
                    f'PropertyLead #{locked_lead.pk}',
                    'Tentativa bloqueada sob lock de confirmar venda de lead fora da carteira/organização.',
                )
                raise LeadTransitionError(
                    'Você não tem permissão para confirmar venda deste lead.',
                    status_code=403,
                )

            if locked_lead.status == 'won' or (locked_lead.stage_id and locked_lead.stage.stage_type == 'won'):
                raise LeadTransitionError(
                    'Esta venda já foi confirmada anteriormente.',
                    status_code=409,
                )

            if not locked_lead.can_confirm_sale:
                raise LeadTransitionError(
                    'A venda só pode ser confirmada quando o lead estiver na etapa Proposta / Negociação.',
                    status_code=400,
                )

            if target_stage is not None:
                if target_stage.pipeline_id != locked_lead.pipeline_id or target_stage.stage_type != 'won':
                    raise LeadTransitionError(
                        'Etapa de destino inválida para confirmação de venda fechada.',
                        status_code=400,
                    )
                won_stage = target_stage
            else:
                won_stage = (
                    Stage.objects.filter(pipeline_id=locked_lead.pipeline_id, stage_type='won')
                    .order_by('order', 'id')
                    .first()
                )
                if won_stage is None:
                    raise LeadTransitionError(
                        'Nenhuma etapa de fechamento (Ganho) configurada neste funil.',
                        status_code=400,
                    )

            locked_prop = None
            if property_id not in (None, ''):
                try:
                    prop_pk = int(property_id)
                except (TypeError, ValueError) as exc:
                    raise LeadTransitionError('Imóvel selecionado inválido.', status_code=400) from exc

                locked_prop = (
                    Property.objects.select_for_update(of=('self',))
                    .filter(pk=prop_pk)
                    .first()
                )
                if locked_prop is None:
                    raise LeadTransitionError('Imóvel selecionado não encontrado.', status_code=404)

                if locked_prop.organization_id != locked_lead.organization_id or (
                    user is not None and not can_view_property(user, locked_prop)
                ):
                    unauthorized_audit = (
                        f'Property #{prop_pk}',
                        'Tentativa bloqueada de vincular imóvel de outra organização/equipe no fechamento de venda.',
                    )
                    raise LeadTransitionError(
                        'Imóvel fora da organização ou escopo permitido.',
                        status_code=403,
                    )

                if locked_prop.status in ('sold', 'rented'):
                    raise LeadTransitionError(
                        f'O imóvel {locked_prop.code} já está marcado como vendido/alugado.',
                        status_code=409,
                    )

            resolved_value = closed_value
            if resolved_value is None:
                if locked_prop is not None:
                    resolved_value = _resolve_property_default_price(locked_prop, locked_lead.transaction_type)
                if not resolved_value or resolved_value <= Decimal('0.00'):
                    resolved_value = locked_lead.budget

            if resolved_value is None or Decimal(str(resolved_value)) <= Decimal('0.00'):
                raise LeadTransitionError(
                    'Informe um valor final de venda maior que zero.',
                    status_code=400,
                )
            resolved_value = Decimal(str(resolved_value)).quantize(Decimal('0.01'))

            resolved_commission = None
            if commission_rate not in (None, ''):
                resolved_commission = Decimal(str(commission_rate)).quantize(Decimal('0.01'))
                if resolved_commission < Decimal('0.00') or resolved_commission > Decimal('100.00'):
                    raise LeadTransitionError(
                        'A taxa de comissão deve estar entre 0% e 100%.',
                        status_code=400,
                    )

            resolved_closed_at = _resolve_closed_datetime(closed_at)
            cleaned_notes = str(closing_notes or '').strip()
            now = timezone.now()

            old_stage_name = locked_lead.stage.name if locked_lead.stage else ''
            locked_lead.stage = won_stage
            locked_lead.status = 'won'
            locked_lead.closed_value = resolved_value
            locked_lead.closed_at = resolved_closed_at
            locked_lead.closed_property = locked_prop
            locked_lead.closing_notes = cleaned_notes
            locked_lead.lost_reason = ''
            locked_lead.last_contact_at = now

            update_fields = [
                'stage',
                'status',
                'closed_value',
                'closed_at',
                'closed_property',
                'closing_notes',
                'lost_reason',
                'last_contact_at',
                'updated_at',
            ]
            if resolved_commission is not None:
                locked_lead.commission_rate = resolved_commission
                update_fields.append('commission_rate')

            locked_lead.save(update_fields=update_fields)

            if locked_prop is not None:
                locked_lead.interested_properties.add(locked_prop)
                target_prop_status = 'rented' if locked_lead.transaction_type == 'rent' else 'sold'
                locked_prop.status = target_prop_status
                locked_prop.save(update_fields=['status', 'updated_at'])

            prop_note = f' Imóvel: [{locked_prop.code}].' if locked_prop is not None else ''
            obs_note = f' Obs.: {cleaned_notes}' if cleaned_notes else ''
            InteractionLog.objects.create(
                lead=locked_lead,
                user=user,
                action_type='stage_change',
                content=(
                    f"Venda confirmada de '{old_stage_name}' para '{won_stage.name}' "
                    f"(Valor: R$ {resolved_value}).{prop_note}{obs_note}"
                ),
            )
    except LeadTransitionError:
        if unauthorized_audit is not None:
            log_security_event(
                action='unauthorized_access',
                target=unauthorized_audit[0],
                details=unauthorized_audit[1],
                user=user,
                request=request,
            )
        raise

    log_security_event(
        action='permission_changed',
        target=f'PropertyLead #{locked_lead.id}',
        details=(
            f'Venda fechada confirmada (lead_id={locked_lead.id}, '
            f'property_id={locked_lead.closed_property_id}, closed_value={locked_lead.closed_value}).'
        ),
        user=user,
        request=request,
    )
    return locked_lead


def reopen_closed_lead(lead, *, user, reason='', request=None):
    """
    Estorna/reabre uma venda fechada por engano (restrito a owner/manager da mesma Organization):
    - Volta o PropertyLead para etapa aberta ('open') limpando métricas de fechamento;
    - Libera Property vinculado de 'sold'/'rented' para 'available' quando aplicável;
    - Registra InteractionLog e SecurityAuditLog.
    """
    from core.security import is_same_organization, is_user_manager, log_security_event

    unauthorized_audit: tuple[str, str] | None = None

    if not is_user_manager(user) or not is_same_organization(user, lead):
        log_security_event(
            action='unauthorized_access',
            target=f'PropertyLead #{lead.pk}',
            details='Tentativa bloqueada de estorno/reabertura de venda fechada sem permissão gerencial ou cross-tenant.',
            user=user,
            request=request,
        )
        raise LeadTransitionError(
            'Apenas o titular (owner) ou gestor da organização pode estornar uma venda fechada.',
            status_code=403,
        )

    try:
        with transaction.atomic():
            try:
                locked_lead = (
                    PropertyLead.objects.select_for_update(of=('self',))
                    .select_related('stage', 'pipeline', 'closed_property')
                    .get(pk=lead.pk)
                )
            except PropertyLead.DoesNotExist as exc:
                raise LeadTransitionError('Lead não encontrado.', status_code=404) from exc

            if not is_user_manager(user) or not is_same_organization(user, locked_lead):
                unauthorized_audit = (
                    f'PropertyLead #{locked_lead.pk}',
                    'Tentativa bloqueada sob lock de estorno/reabertura de venda.',
                )
                raise LeadTransitionError(
                    'Apenas o titular (owner) ou gestor da organização pode estornar uma venda fechada.',
                    status_code=403,
                )

            if locked_lead.status != 'won' and not (
                locked_lead.stage_id and locked_lead.stage.stage_type == 'won'
            ):
                raise LeadTransitionError(
                    'Somente vendas fechadas (ganhas) podem ser estornadas.',
                    status_code=409,
                )

            open_qs = Stage.objects.filter(pipeline_id=locked_lead.pipeline_id, stage_type='open')
            reopen_stage = (
                open_qs.filter(Q(name__icontains='Proposta') | Q(name__icontains='Negocia'))
                .order_by('-order', 'id')
                .first()
                or open_qs.order_by('-order', 'id').first()
            )
            if reopen_stage is None:
                raise LeadTransitionError(
                    'Nenhuma etapa em aberto configurada neste funil para reabrir o lead.',
                    status_code=400,
                )

            reopened_prop_code = None
            if locked_lead.closed_property_id:
                locked_prop = (
                    Property.objects.select_for_update(of=('self',))
                    .filter(pk=locked_lead.closed_property_id)
                    .first()
                )
                if (
                    locked_prop is not None
                    and locked_prop.organization_id == locked_lead.organization_id
                    and locked_prop.status in ('sold', 'rented')
                ):
                    other_won_exists = (
                        PropertyLead.objects.filter(closed_property_id=locked_prop.pk, status='won')
                        .exclude(pk=locked_lead.pk)
                        .exists()
                    )
                    if not other_won_exists:
                        locked_prop.status = 'available'
                        locked_prop.save(update_fields=['status', 'updated_at'])
                        reopened_prop_code = locked_prop.code

            prev_value = locked_lead.closed_value
            locked_lead.stage = reopen_stage
            locked_lead.status = 'open'
            locked_lead.closed_at = None
            locked_lead.closed_value = None
            locked_lead.commission_rate = None
            locked_lead.closed_property = None
            locked_lead.closing_notes = ''
            locked_lead.lost_reason = ''
            locked_lead.last_contact_at = timezone.now()
            locked_lead.save(
                update_fields=[
                    'stage',
                    'status',
                    'closed_at',
                    'closed_value',
                    'commission_rate',
                    'closed_property',
                    'closing_notes',
                    'lost_reason',
                    'last_contact_at',
                    'updated_at',
                ]
            )

            cleaned_reason = str(reason or '').strip()
            reason_suffix = f' Motivo: {cleaned_reason}' if cleaned_reason else ''
            prop_suffix = f' Imóvel [{reopened_prop_code}] devolvido ao estoque.' if reopened_prop_code else ''
            InteractionLog.objects.create(
                lead=locked_lead,
                user=user,
                action_type='stage_change',
                content=(
                    f"Venda estornada/reaberta para '{reopen_stage.name}' "
                    f"(Valor anterior: R$ {prev_value or Decimal('0.00')}).{prop_suffix}{reason_suffix}"
                ),
            )
    except LeadTransitionError:
        if unauthorized_audit is not None:
            log_security_event(
                action='unauthorized_access',
                target=unauthorized_audit[0],
                details=unauthorized_audit[1],
                user=user,
                request=request,
            )
        raise

    log_security_event(
        action='permission_changed',
        target=f'PropertyLead #{locked_lead.id}',
        details=(
            f'Estorno/reabertura de venda executada (lead_id={locked_lead.id}, '
            f'reopened_property={reopened_prop_code or "none"}).'
        ),
        user=user,
        request=request,
    )
    return locked_lead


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
