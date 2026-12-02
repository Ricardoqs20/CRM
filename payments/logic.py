from datetime import timedelta
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import logging
from typing import Any

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from payments.models import Payment, Subscription

logger = logging.getLogger(__name__)


def parse_subscription_id(external_reference: str | None) -> int | None:
    """Extrai o ID numérico da assinatura a partir de external_reference (ex: 'sub_12', 'sub:12' ou '12')."""
    raw = str(external_reference or '').strip()
    if not raw:
        return None
    if raw.startswith('sub_') or raw.startswith('sub:'):
        raw = raw[4:].strip()
    if raw.isdigit():
        return int(raw)
    return None


def extract_payment_method(mp_payment_data: dict[str, Any]) -> str:
    """Extrai e normaliza o identificador do meio de pagamento retornado pelo Mercado Pago."""
    method = (
        mp_payment_data.get('payment_method_id')
        or mp_payment_data.get('payment_type_id')
        or ''
    )
    return str(method).strip()[:40]


def extract_order_first_payment(mp_order_data: dict[str, Any]) -> dict[str, Any]:
    """Retorna o primeiro pagamento de transactions.payments de uma Order, se presente."""
    transactions = mp_order_data.get('transactions')
    if not isinstance(transactions, dict):
        return {}
    payments = transactions.get('payments')
    if isinstance(payments, list) and payments and isinstance(payments[0], dict):
        return payments[0]
    return {}


def extract_order_pix_data(mp_order_data: dict[str, Any]) -> dict[str, str]:
    """Extrai qr_code, qr_code_base64 e ticket_url de uma Order (ou fallback legado)."""
    first_payment = extract_order_first_payment(mp_order_data)
    pm_obj = first_payment.get('payment_method') if isinstance(first_payment.get('payment_method'), dict) else {}

    poi_root = mp_order_data.get('point_of_interaction')
    poi_payment = first_payment.get('point_of_interaction')
    tx_data = (
        (poi_payment.get('transaction_data') if isinstance(poi_payment, dict) else None)
        or (poi_root.get('transaction_data') if isinstance(poi_root, dict) else None)
        or {}
    )
    if not isinstance(tx_data, dict):
        tx_data = {}

    qr_code = pm_obj.get('qr_code') or tx_data.get('qr_code') or ''
    qr_code_base64 = pm_obj.get('qr_code_base64') or tx_data.get('qr_code_base64') or ''
    ticket_url = pm_obj.get('ticket_url') or tx_data.get('ticket_url') or ''

    return {
        'qr_code': str(qr_code),
        'qr_code_base64': str(qr_code_base64),
        'ticket_url': str(ticket_url),
    }


def normalize_payment_status(raw_status: str | None) -> str:
    """Mapeia status de Orders (/v1/orders) e Payments (/v1/payments) para os choices locais."""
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
        'in_mediation': Payment.STATUS_PENDING,
    }
    return mapping.get(status_value, Payment.STATUS_PENDING)


def _parse_amount(raw_amount: Any) -> Decimal:
    try:
        return Decimal(str(raw_amount if raw_amount is not None else '0.00')).quantize(Decimal('0.01'))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal('0.00')


def extend_subscription_expiration(
    subscription: Subscription,
    *,
    now=None,
    days: int | None = None,
) -> None:
    """Estende expires_at preservando dias ainda válidos quando a assinatura está ativa."""
    current_time = now or timezone.now()
    duration_days = days if days is not None else int(getattr(settings, 'MP_PLAN_DURATION_DAYS', 30))
    base_dt = (
        subscription.expires_at
        if (subscription.expires_at is not None and subscription.expires_at > current_time)
        else current_time
    )
    subscription.expires_at = base_dt + timedelta(days=duration_days)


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


def _record_payment_and_update_subscription(
    *,
    mp_payment_id: str,
    external_reference: str,
    raw_status: str | None,
    raw_amount: Any,
    payment_method: str,
    raw_response: dict[str, Any],
    subscription: Subscription | None = None,
) -> Payment | None:
    """Persiste Payment e atualiza Subscription com lock transacional e idempotência estrita."""
    sub_id = subscription.id if subscription is not None else parse_subscription_id(external_reference)

    if sub_id is None:
        sub_id = (
            Payment.objects.filter(mp_payment_id=mp_payment_id)
            .values_list('subscription_id', flat=True)
            .first()
        )

    if sub_id is None:
        logger.warning(
            'Registro MP %s recebido sem external_reference válida (%r); ignorado.',
            mp_payment_id,
            external_reference,
        )
        return None

    new_status = normalize_payment_status(raw_status)
    amount = _parse_amount(raw_amount)
    cleaned_method = str(payment_method or '').strip()[:40]

    with transaction.atomic():
        # Ordem fixa de locks (Subscription -> Payment) compatível com PostgreSQL
        locked_sub = (
            Subscription.objects.select_for_update(of=('self',))
            .filter(pk=sub_id)
            .first()
        )
        if locked_sub is None:
            logger.warning('Subscription #%s não encontrada para registro MP %s.', sub_id, mp_payment_id)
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
                        external_reference=external_reference or f'sub_{locked_sub.id}',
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
            locked_sub.status = Subscription.STATUS_ACTIVE
            if locked_sub.plan_type != Subscription.PLAN_MONTHLY_CARD:
                if 'pix' in cleaned_method.lower():
                    locked_sub.plan_type = Subscription.PLAN_MONTHLY_PIX
                elif not locked_sub.plan_type:
                    locked_sub.plan_type = Subscription.PLAN_ONE_OFF
            extend_subscription_expiration(locked_sub)
            locked_sub.save(update_fields=['status', 'plan_type', 'expires_at', 'updated_at'])
        elif was_already_approved and new_status in (Payment.STATUS_REFUNDED, Payment.STATUS_CANCELLED):
            locked_sub.status = Subscription.STATUS_CANCELED
            locked_sub.save(update_fields=['status', 'updated_at'])

        return payment


def process_order_status(
    mp_order_data: dict[str, Any],
    *,
    subscription: Subscription | None = None,
) -> Payment | None:
    """
    Interpreta uma resposta da API de Orders (/v1/orders), extrai a transação principal
    e aplica a atualização transacional e idempotente na assinatura.
    """
    order_id = str(mp_order_data.get('id') or '').strip()
    if not order_id:
        raise ValueError('Payload de Order do Mercado Pago sem campo id.')

    first_payment = extract_order_first_payment(mp_order_data)
    tx_payment_id = str(first_payment.get('id') or '').strip()
    mp_payment_id = tx_payment_id or order_id

    pm_obj = first_payment.get('payment_method') if isinstance(first_payment.get('payment_method'), dict) else {}
    payment_method = str(pm_obj.get('id') or pm_obj.get('type') or '').strip()[:40]

    raw_amount = (
        first_payment.get('amount')
        if first_payment.get('amount') is not None
        else mp_order_data.get('total_amount')
    )
    raw_status = mp_order_data.get('status') or first_payment.get('status')
    external_reference = str(mp_order_data.get('external_reference') or '').strip()

    return _record_payment_and_update_subscription(
        mp_payment_id=mp_payment_id,
        external_reference=external_reference,
        raw_status=raw_status,
        raw_amount=raw_amount,
        payment_method=payment_method,
        raw_response=mp_order_data,
        subscription=subscription,
    )


def process_approved_payment(
    mp_payment_data: dict[str, Any],
    *,
    subscription: Subscription | None = None,
) -> Payment | None:
    """Processa payload legado /v1/payments (ex.: cobranças recorrentes de assinatura)."""
    mp_payment_id = str(mp_payment_data.get('id') or '').strip()
    if not mp_payment_id:
        raise ValueError('Payload de pagamento do Mercado Pago sem campo id.')

    return _record_payment_and_update_subscription(
        mp_payment_id=mp_payment_id,
        external_reference=str(mp_payment_data.get('external_reference') or '').strip(),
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
) -> Subscription | None:
    """Sincroniza Subscription local com os dados oficiais de /preapproval do Mercado Pago."""
    preapproval_id = str(mp_preapproval_data.get('id') or '').strip()
    external_reference = str(mp_preapproval_data.get('external_reference') or '').strip()
    mp_status = str(mp_preapproval_data.get('status') or '').strip().lower()

    sub_id = subscription.id if subscription is not None else parse_subscription_id(external_reference)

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

        update_fields = ['plan_type', 'updated_at']
        locked_sub.plan_type = Subscription.PLAN_MONTHLY_CARD

        if preapproval_id and locked_sub.mp_preapproval_id != preapproval_id:
            locked_sub.mp_preapproval_id = preapproval_id
            update_fields.append('mp_preapproval_id')

        now = timezone.now()
        if mp_status == 'authorized':
            already_active_for_same_preapproval = (
                locked_sub.status == Subscription.STATUS_ACTIVE
                and locked_sub.mp_preapproval_id == preapproval_id
                and locked_sub.expires_at is not None
                and locked_sub.expires_at > now
            )
            locked_sub.status = Subscription.STATUS_ACTIVE
            update_fields.append('status')
            if not already_active_for_same_preapproval:
                extend_subscription_expiration(locked_sub, now=now)
                update_fields.append('expires_at')
        elif mp_status == 'paused':
            locked_sub.status = Subscription.STATUS_PAST_DUE
            update_fields.append('status')
        elif mp_status in ('cancelled', 'canceled'):
            locked_sub.status = Subscription.STATUS_CANCELED
            update_fields.append('status')
        elif mp_status == 'pending' and locked_sub.status != Subscription.STATUS_ACTIVE:
            locked_sub.status = Subscription.STATUS_PENDING
            update_fields.append('status')

        locked_sub.save(update_fields=list(dict.fromkeys(update_fields)))
        return locked_sub
