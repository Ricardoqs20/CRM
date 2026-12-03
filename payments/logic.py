import calendar
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import logging
from typing import Any

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from payments.models import Payment, Subscription
from payments.plans import (
    ACCOUNT_AGENCY,
    ACCOUNT_INDIVIDUAL,
    CYCLE_ANNUAL,
    CYCLE_MONTHLY,
    PLAN_AGENCY_MONTHLY,
    PLAN_INDIVIDUAL_MONTHLY,
    VALID_PLAN_CODES,
    get_plan_spec,
)

logger = logging.getLogger(__name__)


class DowngradeBlockedError(Exception):
    """Lançada quando uma Organização Imobiliária tenta fazer downgrade com mais de 1 membro ativo."""


def add_billing_months(base_dt, months: int):
    """Soma meses calendário completos preservando horário e ajustando o último dia do mês."""
    total_months = int(months)
    if total_months <= 0:
        return base_dt
    month_zero = (base_dt.month - 1) + total_months
    target_year = base_dt.year + (month_zero // 12)
    target_month = (month_zero % 12) + 1
    max_day = calendar.monthrange(target_year, target_month)[1]
    target_day = min(base_dt.day, max_day)
    return base_dt.replace(year=target_year, month=target_month, day=target_day)


def build_external_reference(subscription_id: int, plan_code: str = '') -> str:
    """Monta external_reference determinístico vinculando Subscription e plan_code."""
    cleaned_code = str(plan_code or '').strip()
    if cleaned_code in VALID_PLAN_CODES:
        return f'sub:{subscription_id}|plan:{cleaned_code}'
    return f'sub:{subscription_id}'


def parse_external_reference(external_reference: str | None) -> tuple[int | None, str]:
    """
    Extrai (subscription_id, plan_code) a partir de external_reference
    (ex: 'sub:12|plan:agency_annual', 'sub:12', 'sub_12', '12').
    """
    raw = str(external_reference or '').strip()
    if not raw:
        return None, ''

    plan_code = ''
    parts = [part.strip() for part in raw.split('|') if part.strip()]
    sub_part = parts[0]
    for extra in parts[1:]:
        if extra.startswith('plan:'):
            candidate = extra[5:].strip().lower()
            if candidate in VALID_PLAN_CODES:
                plan_code = candidate

    if sub_part.startswith('sub_') or sub_part.startswith('sub:'):
        sub_part = sub_part[4:].strip()

    sub_id = int(sub_part) if sub_part.isdigit() else None
    return sub_id, plan_code


def parse_subscription_id(external_reference: str | None) -> int | None:
    """Extrai o ID numérico da assinatura a partir de external_reference."""
    sub_id, _ = parse_external_reference(external_reference)
    return sub_id


def extract_payment_method(mp_payment_data: dict[str, Any]) -> str:
    """Extrai e normaliza o identificador do meio de pagamento retornado pelo Mercado Pago."""
    pm_obj = mp_payment_data.get('payment_method')
    if isinstance(pm_obj, dict):
        method = pm_obj.get('id') or pm_obj.get('type') or ''
        if method:
            return str(method).strip()[:40]
    method = (
        mp_payment_data.get('payment_method_id')
        or mp_payment_data.get('payment_type_id')
        or ''
    )
    return str(method).strip()[:40]


def normalize_payment_status(raw_status: str | None) -> str:
    """Mapeia status de cobranças recorrentes e pagamentos MP para os choices locais."""
    status_value = str(raw_status or '').strip().lower()
    mapping = {
        'processed': Payment.STATUS_APPROVED,
        'approved': Payment.STATUS_APPROVED,
        'failed': Payment.STATUS_REJECTED,
        'rejected': Payment.STATUS_REJECTED,
        'refunded': Payment.STATUS_REFUNDED,
        'charged_back': Payment.STATUS_REFUNDED,
        'cancelled': Payment.STATUS_CANCELLED,
        'canceled': Payment.STATUS_CANCELLED,
        'expired': Payment.STATUS_CANCELLED,
        'action_required': Payment.STATUS_PENDING,
        'in_process': Payment.STATUS_PENDING,
        'pending': Payment.STATUS_PENDING,
        'created': Payment.STATUS_PENDING,
        'authorized': Payment.STATUS_PENDING,
        'scheduled': Payment.STATUS_PENDING,
        'in_mediation': Payment.STATUS_PENDING,
    }
    return mapping.get(status_value, Payment.STATUS_PENDING)


def _parse_amount(raw_amount: Any) -> Decimal:
    try:
        return Decimal(str(raw_amount if raw_amount is not None else '0.00')).quantize(Decimal('0.01'))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal('0.00')


def _get_cycle_months(subscription: Subscription) -> int:
    if subscription.billing_cycle == CYCLE_ANNUAL or str(subscription.plan_code).endswith('_annual'):
        return 12
    return 1


def extend_subscription_expiration(
    subscription: Subscription,
    *,
    now=None,
    months: int | None = None,
) -> None:
    """
    Estende current_period_end (+1 mês no mensal, +12 meses no anual),
    preservando dias ainda válidos quando a assinatura está ativa.
    """
    current_time = now or timezone.now()
    cycle_months = months if months is not None else _get_cycle_months(subscription)
    existing_end = subscription.effective_period_end
    base_dt = existing_end if (existing_end is not None and existing_end > current_time) else current_time
    new_end = add_billing_months(base_dt, cycle_months)
    subscription.current_period_end = new_end
    subscription.expires_at = new_end


def get_organization_subscription(organization) -> Subscription | None:
    """Retorna a assinatura da Organização (priorizando assinatura com acesso ativo)."""
    if organization is None or getattr(organization, 'pk', None) is None:
        return None
    subs = list(
        Subscription.objects.filter(organization_id=organization.pk)
        .select_related('user', 'organization')
        .order_by('-updated_at', '-id')
    )
    for sub in subs:
        if sub.is_active:
            return sub
    return subs[0] if subs else None


def is_subscription_titular(user, organization=None) -> bool:
    """
    Determina se o usuário é o titular/responsável financeiro da Organização:
    - superusers da plataforma;
    - contas 'individual': o usuário vinculado (salvo se outro owner explícito existir);
    - contas 'agency': somente o titular ('owner') da organização.
    Corretores ('agent') e gestores não-titulares ('manager') em 'agency' retornam False.
    """
    if user is None or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superuser', False):
        return True

    from core.models import UserProfile
    from core.security import get_user_organization

    org = organization if organization is not None else get_user_organization(user)
    if org is None:
        return False

    if org.account_type == ACCOUNT_INDIVIDUAL:
        return org.owner_id is None or org.owner_id == user.pk

    if org.owner_id == user.pk:
        return True
    return UserProfile.objects.filter(
        user_id=user.pk,
        organization_id=org.pk,
        role='owner',
    ).exists()


def validate_plan_change_for_organization(organization, target_plan) -> None:
    """
    Bloqueia downgrade de Imobiliária ('agency') para Individual ('individual')
    quando a organização possuir mais de 1 usuário ativo.
    """
    if organization is None:
        return
    if organization.account_type == ACCOUNT_AGENCY and target_plan.account_type == ACCOUNT_INDIVIDUAL:
        active_members = organization.active_members_count()
        if active_members > 1:
            raise DowngradeBlockedError(
                f'Não é possível mudar para o plano Individual enquanto houver {active_members} '
                'usuários ativos na imobiliária. Suspenda ou desvincule os excedentes antes em Equipe da Imobiliária.'
            )


def apply_organization_plan_sync(subscription: Subscription) -> None:
    """
    Sincroniza tipo de conta e limite de assentos da Organization após ativação/upgrade:
    - Upgrade individual -> agency define account_type='agency', max_active_users >= 30 e promove titular a 'owner'.
    - Downgrade agency -> individual (quando permitido com <= 1 ativo) redefine account_type='individual' e limite 1.
    """
    if not subscription.organization_id:
        return

    from core.models import Organization, UserProfile

    plan = subscription.plan_spec
    if plan is None:
        return

    org = Organization.objects.select_for_update().filter(pk=subscription.organization_id).first()
    if org is None:
        return

    if plan.account_type == ACCOUNT_AGENCY:
        org_changed = []
        if org.account_type != ACCOUNT_AGENCY:
            org.account_type = ACCOUNT_AGENCY
            org_changed.append('account_type')
        if (org.max_active_users or 0) < 30:
            org.max_active_users = 30
            org_changed.append('max_active_users')
        if org.owner_id is None and subscription.user_id:
            org.owner_id = subscription.user_id
            org_changed.append('owner')
        if org_changed:
            org_changed.append('updated_at')
            org.save(update_fields=org_changed)

        if subscription.user_id:
            profile = (
                UserProfile.objects.select_for_update()
                .filter(user_id=subscription.user_id, organization_id=org.pk)
                .first()
            )
            if profile is not None and profile.role in ('agent', 'assistant'):
                profile.role = 'owner'
                profile.save(update_fields=['role'])
    elif plan.account_type == ACCOUNT_INDIVIDUAL:
        if org.account_type == ACCOUNT_AGENCY and org.active_members_count() <= 1:
            org.account_type = ACCOUNT_INDIVIDUAL
            org.max_active_users = 1
            org.save(update_fields=['account_type', 'max_active_users', 'updated_at'])


def verify_mp_webhook_signature(
    *,
    x_signature: str | None,
    x_request_id: str | None,
    data_id: str | None,
    secret: str | None = None,
) -> bool:
    """Valida a assinatura HMAC SHA-256 do webhook do Mercado Pago usando comparação em tempo constante."""
    resolved_secret = (
        secret if secret is not None else getattr(settings, 'MP_WEBHOOK_SECRET', '')
    ).strip()
    if not resolved_secret or not x_signature or not data_id:
        return False

    ts = ''
    v1 = ''
    for part in str(x_signature).split(','):
        if '=' not in part:
            continue
        key, value = part.split('=', 1)
        cleaned_key = key.strip().lower()
        cleaned_value = value.strip()
        if cleaned_key == 'ts':
            ts = cleaned_value
        elif cleaned_key == 'v1':
            v1 = cleaned_value

    if not ts or not v1:
        return False

    cleaned_data_id = str(data_id).strip()
    cleaned_req_id = str(x_request_id or '').strip()
    data_id_variants = [cleaned_data_id]
    lowered_id = cleaned_data_id.lower()
    if lowered_id != cleaned_data_id:
        data_id_variants.append(lowered_id)

    manifests: list[str] = []
    for id_variant in data_id_variants:
        if cleaned_req_id:
            manifests.append(f'id:{id_variant};request-id:{cleaned_req_id};ts:{ts};')
        else:
            manifests.append(f'id:{id_variant};ts:{ts};')
            manifests.append(f'id:{id_variant};request-id:;ts:{ts};')

    secret_bytes = resolved_secret.encode('utf-8')
    received_sig = v1.lower()
    for manifest in manifests:
        expected_sig = hmac.new(
            secret_bytes,
            manifest.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
        if hmac.compare_digest(expected_sig, received_sig):
            return True

    return False


def _resolve_plan_code_for_subscription(
    locked_sub: Subscription,
    *,
    explicit_plan_code: str = '',
    external_reference: str = '',
) -> str:
    if explicit_plan_code in VALID_PLAN_CODES:
        return explicit_plan_code
    _, ref_plan_code = parse_external_reference(external_reference)
    if ref_plan_code in VALID_PLAN_CODES:
        return ref_plan_code
    if locked_sub.plan_code in VALID_PLAN_CODES:
        return locked_sub.plan_code
    if locked_sub.organization_id:
        from core.models import Organization

        org_type = (
            Organization.objects.filter(pk=locked_sub.organization_id)
            .values_list('account_type', flat=True)
            .first()
        )
        if org_type == ACCOUNT_AGENCY:
            return PLAN_AGENCY_MONTHLY
    return PLAN_INDIVIDUAL_MONTHLY


def _record_payment_and_update_subscription(
    *,
    mp_payment_id: str,
    external_reference: str,
    raw_status: str | None,
    raw_amount: Any,
    payment_method: str,
    raw_response: dict[str, Any],
    subscription: Subscription | None = None,
    preapproval_id: str = '',
) -> Payment | None:
    """Persiste cobrança recorrente Payment e renova current_period_end com idempotência estrita."""
    sub_id, ref_plan_code = parse_external_reference(external_reference)
    if subscription is not None:
        sub_id = subscription.id

    if sub_id is None and preapproval_id:
        sub_id = (
            Subscription.objects.filter(mp_preapproval_id=preapproval_id)
            .values_list('id', flat=True)
            .first()
        )

    if sub_id is None:
        sub_id = (
            Payment.objects.filter(mp_payment_id=mp_payment_id)
            .values_list('subscription_id', flat=True)
            .first()
        )

    if sub_id is None:
        logger.warning(
            'Cobrança MP %s recebida sem assinatura vinculável (external_reference=%r, preapproval_id=%r); ignorada.',
            mp_payment_id,
            external_reference,
            preapproval_id,
        )
        return None

    new_status = normalize_payment_status(raw_status)
    amount = _parse_amount(raw_amount)
    cleaned_method = str(payment_method or '').strip()[:40]

    with transaction.atomic():
        locked_sub = (
            Subscription.objects.select_for_update(of=('self',))
            .filter(pk=sub_id)
            .first()
        )
        if locked_sub is None:
            logger.warning('Subscription #%s não encontrada para cobrança MP %s.', sub_id, mp_payment_id)
            return None

        existing_payment = (
            Payment.objects.select_for_update(of=('self',))
            .filter(mp_payment_id=mp_payment_id)
            .first()
        )
        was_already_approved = (
            existing_payment is not None
            and existing_payment.status == Payment.STATUS_APPROVED
        )

        if existing_payment is None:
            try:
                with transaction.atomic():
                    payment = Payment.objects.create(
                        subscription=locked_sub,
                        mp_payment_id=mp_payment_id,
                        external_reference=external_reference or build_external_reference(locked_sub.id, locked_sub.plan_code),
                        amount=amount,
                        payment_method=cleaned_method,
                        status=new_status,
                        raw_response=raw_response,
                    )
            except IntegrityError:
                payment = (
                    Payment.objects.select_for_update(of=('self',))
                    .get(mp_payment_id=mp_payment_id)
                )
                was_already_approved = payment.status == Payment.STATUS_APPROVED
        else:
            payment = existing_payment
            if not (was_already_approved and new_status == Payment.STATUS_APPROVED):
                payment.external_reference = external_reference or payment.external_reference
                if amount > Decimal('0.00'):
                    payment.amount = amount
                if cleaned_method:
                    payment.payment_method = cleaned_method
                payment.status = new_status
                payment.raw_response = raw_response
                payment.save(
                    update_fields=[
                        'external_reference',
                        'amount',
                        'payment_method',
                        'status',
                        'raw_response',
                        'updated_at',
                    ]
                )

        if new_status == Payment.STATUS_APPROVED and not was_already_approved:
            resolved_plan = _resolve_plan_code_for_subscription(
                locked_sub,
                explicit_plan_code=ref_plan_code,
                external_reference=external_reference,
            )
            spec = get_plan_spec(resolved_plan)
            locked_sub.plan_code = spec.code
            locked_sub.billing_cycle = spec.billing_cycle
            locked_sub.plan_type = Subscription.PLAN_MONTHLY_CARD
            locked_sub.status = Subscription.STATUS_ACTIVE
            locked_sub.auto_renew = True
            locked_sub.cancel_at_period_end = False
            extend_subscription_expiration(locked_sub)
            locked_sub.save(
                update_fields=[
                    'plan_code',
                    'billing_cycle',
                    'plan_type',
                    'status',
                    'auto_renew',
                    'cancel_at_period_end',
                    'current_period_end',
                    'expires_at',
                    'updated_at',
                ]
            )
            apply_organization_plan_sync(locked_sub)
        elif was_already_approved and new_status in (Payment.STATUS_REFUNDED, Payment.STATUS_CANCELLED):
            locked_sub.status = Subscription.STATUS_CANCELED
            locked_sub.auto_renew = False
            locked_sub.cancel_at_period_end = False
            locked_sub.save(update_fields=['status', 'auto_renew', 'cancel_at_period_end', 'updated_at'])

        return payment


def process_authorized_payment(
    mp_invoice_data: dict[str, Any],
    *,
    subscription: Subscription | None = None,
) -> Payment | None:
    """
    Processa uma cobrança recorrente (/authorized_payments/{id}) disparada pelo webhook
    `subscription_authorized_payment`, renovando `current_period_end` de forma idempotente.
    """
    payment_obj = mp_invoice_data.get('payment') if isinstance(mp_invoice_data.get('payment'), dict) else {}
    mp_payment_id = str(payment_obj.get('id') or mp_invoice_data.get('id') or '').strip()
    if not mp_payment_id:
        raise ValueError('Payload de cobrança recorrente sem identificador id.')

    preapproval_id = str(mp_invoice_data.get('preapproval_id') or '').strip()
    external_reference = str(mp_invoice_data.get('external_reference') or '').strip()
    raw_status = payment_obj.get('status') or mp_invoice_data.get('status')
    raw_amount = (
        payment_obj.get('transaction_amount')
        if payment_obj.get('transaction_amount') is not None
        else mp_invoice_data.get('transaction_amount')
    )
    payment_method = extract_payment_method(payment_obj or mp_invoice_data) or 'credit_card'

    return _record_payment_and_update_subscription(
        mp_payment_id=mp_payment_id,
        external_reference=external_reference,
        preapproval_id=preapproval_id,
        raw_status=raw_status,
        raw_amount=raw_amount,
        payment_method=payment_method,
        raw_response=mp_invoice_data,
        subscription=subscription,
    )


def process_approved_payment(
    mp_payment_data: dict[str, Any],
    *,
    subscription: Subscription | None = None,
) -> Payment | None:
    """Processa evento /v1/payments associado a uma assinatura recorrente existente."""
    mp_payment_id = str(mp_payment_data.get('id') or '').strip()
    if not mp_payment_id:
        raise ValueError('Payload de pagamento do Mercado Pago sem campo id.')

    preapproval_id = str(
        mp_payment_data.get('preapproval_id')
        or (mp_payment_data.get('metadata') or {}).get('preapproval_id')
        or ''
    ).strip()

    return _record_payment_and_update_subscription(
        mp_payment_id=mp_payment_id,
        external_reference=str(mp_payment_data.get('external_reference') or '').strip(),
        preapproval_id=preapproval_id,
        raw_status=mp_payment_data.get('status'),
        raw_amount=mp_payment_data.get('transaction_amount'),
        payment_method=extract_payment_method(mp_payment_data),
        raw_response=mp_payment_data,
        subscription=subscription,
    )


def sync_subscription_from_mp(
    mp_preapproval_data: dict[str, Any],
    *,
    subscription: Subscription | None = None,
    plan_code: str = '',
) -> Subscription | None:
    """
    Sincroniza Subscription local com os dados oficiais de /preapproval do Mercado Pago.
    Preserva o acesso pago até current_period_end mesmo após cancelamento da renovação automática.
    """
    preapproval_id = str(mp_preapproval_data.get('id') or '').strip()
    external_reference = str(mp_preapproval_data.get('external_reference') or '').strip()
    mp_status = str(mp_preapproval_data.get('status') or '').strip().lower()

    sub_id, ref_plan_code = parse_external_reference(external_reference)
    if subscription is not None:
        sub_id = subscription.id

    with transaction.atomic():
        qs = Subscription.objects.select_for_update(of=('self',))
        if sub_id is not None:
            locked_sub = qs.filter(pk=sub_id).first()
        elif preapproval_id:
            locked_sub = qs.filter(mp_preapproval_id=preapproval_id).first()
        else:
            locked_sub = None

        if locked_sub is None:
            logger.warning(
                'Assinatura local não encontrada para preapproval_id=%s external_reference=%r.',
                preapproval_id,
                external_reference,
            )
            return None

        resolved_plan_code = _resolve_plan_code_for_subscription(
            locked_sub,
            explicit_plan_code=plan_code or ref_plan_code,
            external_reference=external_reference,
        )
        spec = get_plan_spec(resolved_plan_code)

        update_fields = ['plan_type', 'plan_code', 'billing_cycle', 'updated_at']
        locked_sub.plan_type = Subscription.PLAN_MONTHLY_CARD
        locked_sub.plan_code = spec.code
        locked_sub.billing_cycle = spec.billing_cycle

        if preapproval_id and locked_sub.mp_preapproval_id != preapproval_id:
            locked_sub.mp_preapproval_id = preapproval_id
            update_fields.append('mp_preapproval_id')

        now = timezone.now()
        period_end = locked_sub.effective_period_end
        if mp_status == 'authorized':
            already_active_for_same_preapproval = (
                locked_sub.status == Subscription.STATUS_ACTIVE
                and locked_sub.mp_preapproval_id == preapproval_id
                and period_end is not None
                and period_end > now
            )
            locked_sub.status = Subscription.STATUS_ACTIVE
            locked_sub.auto_renew = True
            locked_sub.cancel_at_period_end = False
            update_fields.extend(['status', 'auto_renew', 'cancel_at_period_end'])
            if not already_active_for_same_preapproval:
                extend_subscription_expiration(locked_sub, now=now, months=spec.frequency)
                update_fields.extend(['current_period_end', 'expires_at'])
        elif mp_status == 'paused':
            locked_sub.status = Subscription.STATUS_PAST_DUE
            locked_sub.auto_renew = False
            update_fields.extend(['status', 'auto_renew'])
        elif mp_status in ('cancelled', 'canceled'):
            locked_sub.status = Subscription.STATUS_CANCELED
            locked_sub.auto_renew = False
            has_paid_period_remaining = period_end is not None and period_end > now
            locked_sub.cancel_at_period_end = has_paid_period_remaining
            update_fields.extend(['status', 'auto_renew', 'cancel_at_period_end'])
        elif mp_status == 'pending' and not locked_sub.is_active:
            locked_sub.status = Subscription.STATUS_PENDING
            update_fields.append('status')

        locked_sub.save(update_fields=list(dict.fromkeys(update_fields)))
        if mp_status == 'authorized':
            apply_organization_plan_sync(locked_sub)
        return locked_sub


def cancel_subscription_auto_renew(subscription: Subscription) -> Subscription:
    """
    Desativa a renovação automática mantendo o acesso pago intacto até current_period_end.
    """
    with transaction.atomic():
        locked_sub = Subscription.objects.select_for_update(of=('self',)).get(pk=subscription.pk)
        now = timezone.now()
        period_end = locked_sub.effective_period_end
        has_paid_period_remaining = period_end is not None and period_end > now
        locked_sub.auto_renew = False
        locked_sub.cancel_at_period_end = has_paid_period_remaining
        locked_sub.status = Subscription.STATUS_CANCELED
        locked_sub.save(
            update_fields=['auto_renew', 'cancel_at_period_end', 'status', 'updated_at']
        )
        return locked_sub
