import json
import logging
import uuid
from typing import Any

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt, ensure_csrf_cookie
from django.views.decorators.http import require_GET, require_POST

from core.security import rate_limit
from payments.logic import (
    extract_order_first_payment,
    extract_order_pix_data,
    process_approved_payment,
    process_order_status,
    sync_subscription_from_mp,
    verify_mp_webhook_signature,
)
from payments.models import Subscription
from payments.services import MercadoPagoError, MercadoPagoService

logger = logging.getLogger(__name__)


def _parse_json_body(request, *, allow_empty: bool = False) -> tuple[dict[str, Any] | None, JsonResponse | None]:
    raw_body = request.body or b''
    if not raw_body.strip():
        if allow_empty:
            return {}, None
        return None, JsonResponse({'error': 'Corpo JSON obrigatório.'}, status=400)

    try:
        data = json.loads(raw_body.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, JsonResponse({'error': 'JSON inválido.'}, status=400)

    if not isinstance(data, dict):
        return None, JsonResponse({'error': 'Payload JSON deve ser um objeto.'}, status=400)

    return data, None


def _mp_error_response(exc: MercadoPagoError) -> JsonResponse:
    status_code = exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else 502
    return JsonResponse(
        {
            'error': str(exc),
            'details': exc.payload,
        },
        status=status_code,
    )


@login_required(login_url='crm_login')
@require_GET
@ensure_csrf_cookie
def checkout_view(request):
    """Exibe a página de checkout embutida com Mercado Pago Checkout Bricks."""
    subscription = Subscription.objects.filter(user=request.user).first()
    plan_price_decimal = settings.MP_MONTHLY_PLAN_PRICE
    plan_price_brl = f'{plan_price_decimal:,.2f}'.replace(',', 'X').replace('.', ',').replace('X', '.')
    plan_duration_days = settings.MP_PLAN_DURATION_DAYS
    user_email = (request.user.email or '').strip()

    checkout_config = {
        'publicKey': settings.MP_PUBLIC_KEY,
        'planPrice': float(plan_price_decimal),
        'planPriceBrl': plan_price_brl,
        'planDurationDays': plan_duration_days,
        'userEmail': user_email,
        'processPaymentUrl': reverse('payments:process_payment'),
        'createSubscriptionUrl': reverse('payments:create_subscription'),
        'dashboardUrl': reverse('dashboard'),
    }

    context = {
        'mp_public_key': settings.MP_PUBLIC_KEY,
        'plan_price': float(plan_price_decimal),
        'plan_price_brl': plan_price_brl,
        'plan_duration_days': plan_duration_days,
        'user_email': user_email,
        'subscription': subscription,
        'checkout_config': checkout_config,
    }
    return render(request, 'payments/checkout.html', context)


@login_required(login_url='crm_login')
@require_POST
def process_payment_view(request):
    """Processa pagamento avulso (Cartão ou Pix) via API de Orders (/v1/orders) com preço do servidor."""
    payload, error_response = _parse_json_body(request)
    if error_response is not None:
        return error_response

    payment_method_id = str(payload.get('payment_method_id') or '').strip()
    if not payment_method_id:
        return JsonResponse({'error': 'payment_method_id é obrigatório.'}, status=400)

    raw_payer = payload.get('payer') if isinstance(payload.get('payer'), dict) else {}
    payer_email = str(raw_payer.get('email') or payload.get('payer_email') or request.user.email or '').strip()
    if not payer_email:
        return JsonResponse({'error': 'payer_email é obrigatório.'}, status=400)

    selected_method = str(
        payload.get('selected_payment_method')
        or payload.get('payment_type_id')
        or ''
    ).strip().lower()

    if payment_method_id.lower() == 'pix' or selected_method == 'bank_transfer':
        pm_type = 'bank_transfer'
    elif selected_method in ('credit_card', 'debit_card'):
        pm_type = selected_method
    elif payment_method_id.lower().startswith('deb'):
        pm_type = 'debit_card'
    else:
        pm_type = 'credit_card'

    payment_method_payload: dict[str, Any] = {
        'id': payment_method_id,
        'type': pm_type,
    }

    if pm_type != 'bank_transfer':
        token = str(payload.get('token') or '').strip()
        if not token:
            return JsonResponse({'error': 'token do cartão é obrigatório.'}, status=400)
        payment_method_payload['token'] = token

        raw_installments = payload.get('installments')
        try:
            installments = max(1, int(raw_installments)) if raw_installments is not None else 1
        except (TypeError, ValueError):
            return JsonResponse({'error': 'installments inválido.'}, status=400)
        payment_method_payload['installments'] = installments

    subscription, _ = Subscription.objects.get_or_create(user=request.user)
    server_amount = settings.MP_MONTHLY_PLAN_PRICE
    total_amount_str = f'{server_amount:.2f}'

    payer_payload: dict[str, Any] = {'email': payer_email}
    if isinstance(raw_payer.get('identification'), dict):
        payer_payload['identification'] = raw_payer['identification']
    if raw_payer.get('first_name'):
        payer_payload['first_name'] = str(raw_payer['first_name']).strip()
    if raw_payer.get('last_name'):
        payer_payload['last_name'] = str(raw_payer['last_name']).strip()

    order_data: dict[str, Any] = {
        'type': 'online',
        'processing_mode': 'automatic',
        'total_amount': total_amount_str,
        'external_reference': f'sub_{subscription.id}',
        'description': str(payload.get('description') or 'Assinatura Mensal ImobiCRM').strip()[:255],
        'payer': payer_payload,
        'transactions': {
            'payments': [
                {
                    'amount': total_amount_str,
                    'payment_method': payment_method_payload,
                }
            ]
        },
    }

    idempotency_key = str(uuid.uuid4())

    try:
        service = MercadoPagoService()
        mp_response = service.create_one_off_order(order_data, idempotency_key=idempotency_key)
    except MercadoPagoError as exc:
        return _mp_error_response(exc)

    payment = process_order_status(mp_response, subscription=subscription)
    sub_status = payment.subscription.status if payment is not None else subscription.status

    first_tx = extract_order_first_payment(mp_response)
    pix_data = extract_order_pix_data(mp_response)
    order_id = str(mp_response.get('id') or '')
    tx_payment_id = str(first_tx.get('id') or '')

    return JsonResponse(
        {
            'order_id': order_id,
            'payment_id': tx_payment_id or order_id,
            'status': str(mp_response.get('status') or first_tx.get('status') or ''),
            'status_detail': str(mp_response.get('status_detail') or first_tx.get('status_detail') or ''),
            'amount': total_amount_str,
            'subscription_status': sub_status,
            'qr_code': pix_data['qr_code'],
            'qr_code_base64': pix_data['qr_code_base64'],
            'ticket_url': pix_data['ticket_url'],
        },
        status=200,
    )


@login_required(login_url='crm_login')
@require_POST
def create_subscription_view(request):
    """Cria assinatura mensal recorrente no cartão (/preapproval) com preço definido no servidor."""
    payload, error_response = _parse_json_body(request)
    if error_response is not None:
        return error_response

    card_token_id = str(payload.get('card_token_id') or payload.get('token') or '').strip()
    if not card_token_id:
        return JsonResponse({'error': 'card_token_id é obrigatório.'}, status=400)

    raw_payer = payload.get('payer') if isinstance(payload.get('payer'), dict) else {}
    payer_email = str(payload.get('payer_email') or raw_payer.get('email') or request.user.email or '').strip()
    if not payer_email:
        return JsonResponse({'error': 'payer_email é obrigatório.'}, status=400)

    subscription, _ = Subscription.objects.get_or_create(user=request.user)
    server_amount = settings.MP_MONTHLY_PLAN_PRICE
    back_url = (getattr(settings, 'MP_BACK_URL', '') or '').strip() or request.build_absolute_uri('/dashboard/')

    try:
        service = MercadoPagoService()
        mp_response = service.create_card_subscription(
            payer_email=payer_email,
            card_token_id=card_token_id,
            reason='Assinatura Mensal ImobiCRM',
            amount=float(server_amount),
            external_reference=f'sub:{subscription.id}',
            back_url=back_url,
        )
    except MercadoPagoError as exc:
        return _mp_error_response(exc)

    synced_sub = sync_subscription_from_mp(mp_response, subscription=subscription)

    return JsonResponse(
        {
            'preapproval_id': str(mp_response.get('id') or ''),
            'status': mp_response.get('status') or '',
            'amount': str(server_amount),
            'subscription_status': synced_sub.status if synced_sub is not None else subscription.status,
        },
        status=200,
    )


@csrf_exempt
@require_POST
@rate_limit('webhook_mercadopago', max_requests=120, window_seconds=60, scope='ip')
def mercadopago_webhook_view(request):
    """Recebe notificações de webhook do Mercado Pago, valida HMAC e consulta a API oficial."""
    payload, error_response = _parse_json_body(request, allow_empty=True)
    if error_response is not None:
        return error_response

    body_data = payload.get('data') if isinstance(payload.get('data'), dict) else {}
    data_id = (
        request.GET.get('data.id')
        or request.GET.get('id')
        or body_data.get('id')
        or payload.get('id')
    )
    data_id_str = str(data_id).strip() if data_id is not None else ''

    is_valid_signature = verify_mp_webhook_signature(
        x_signature=request.headers.get('x-signature'),
        x_request_id=request.headers.get('x-request-id'),
        data_id=data_id_str,
    )
    if not is_valid_signature:
        logger.warning('Webhook Mercado Pago rejeitado por assinatura inválida (data_id=%r).', data_id_str)
        return JsonResponse({'error': 'Assinatura do webhook inválida.'}, status=401)

    topic = str(
        request.GET.get('type')
        or request.GET.get('topic')
        or payload.get('type')
        or payload.get('topic')
        or ''
    ).strip().lower()
    action = str(payload.get('action') or '').strip().lower()

    try:
        service = MercadoPagoService()
        if topic in ('order', 'orders') or (not topic and action.startswith('order.')):
            mp_order_data = service.get_order(data_id_str)
            process_order_status(mp_order_data)
        elif topic in ('payment', 'payments') or (not topic and action.startswith('payment.')):
            mp_payment_data = service.get_payment(data_id_str)
            process_approved_payment(mp_payment_data)
        elif topic in ('subscription_preapproval', 'preapproval') or 'preapproval' in topic:
            mp_preapproval_data = service.get_subscription(data_id_str)
            sync_subscription_from_mp(mp_preapproval_data)
        else:
            logger.info('Webhook Mercado Pago recebido com tópico não tratado: type=%r action=%r', topic, action)
    except MercadoPagoError as exc:
        logger.warning('Erro ao consultar API oficial no webhook Mercado Pago (data_id=%s): %s', data_id_str, exc)
        return JsonResponse({'error': 'Falha temporária ao consultar Mercado Pago.'}, status=502)

    return JsonResponse({'status': 'ok'}, status=200)
