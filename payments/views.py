import json
import logging
from typing import Any

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt, ensure_csrf_cookie
from django.views.decorators.http import require_POST

from core.models import UserProfile, get_or_create_default_organization
from core.security import get_user_organization, is_user_manager, log_security_event, rate_limit
from payments.logic import (
    DowngradeBlockedError,
    build_external_reference,
    cancel_subscription_auto_renew,
    get_organization_subscription,
    is_subscription_titular,
    process_approved_payment,
    process_authorized_payment,
    sync_subscription_from_mp,
    validate_plan_change_for_organization,
    verify_mp_webhook_signature,
)
from payments.models import Subscription
from payments.plans import (
    ACCOUNT_AGENCY,
    PLAN_AGENCY_ANNUAL,
    PLAN_AGENCY_MONTHLY,
    PLAN_INDIVIDUAL_MONTHLY,
    VALID_PLAN_CODES,
    build_whatsapp_support_url,
    get_plan_catalog,
    get_plan_spec,
)
from payments.services import MercadoPagoError, MercadoPagoService

logger = logging.getLogger(__name__)


def _parse_json_body(request) -> dict[str, Any]:
    if not request.body:
        return {}
    try:
        parsed = json.loads(request.body.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('JSON inválido no corpo da requisição.') from exc
    if not isinstance(parsed, dict):
        raise ValueError('O payload JSON deve ser um objeto.')
    return parsed


def _wants_json(request) -> bool:
    accept_hdr = (request.headers.get('Accept') or '').lower()
    content_type = (request.content_type or '').lower()
    return 'application/json' in accept_hdr or 'application/json' in content_type


def _ensure_user_organization(user):
    org = get_user_organization(user)
    if org is not None:
        return org
    profile, _ = UserProfile.objects.get_or_create(user=user)
    if profile.organization is None:
        profile.organization = get_or_create_default_organization()
        profile.save(update_fields=['organization'])
    return profile.organization


def _resolve_back_url(request) -> str:
    configured = (getattr(settings, 'MP_BACK_URL', '') or '').strip()
    if configured:
        return configured
    return request.build_absolute_uri(reverse('dashboard'))


def translate_mercadopago_error(exc: MercadoPagoError) -> str:
    """Converte erros técnicos do Mercado Pago em mensagens seguras e claras em português."""
    payload = exc.payload if isinstance(exc.payload, dict) else {}
    parts: list[str] = [
        str(payload.get('status_detail') or ''),
        str(payload.get('message') or ''),
        str(payload.get('error') or ''),
    ]
    causes = payload.get('cause')
    if isinstance(causes, list):
        for item in causes:
            if isinstance(item, dict):
                parts.append(str(item.get('code') or ''))
                parts.append(str(item.get('description') or ''))
    parts.append(str(exc))
    haystack = ' '.join(parts).lower()

    if 'insufficient' in haystack or 'cc_rejected_insufficient_amount' in haystack:
        return 'Saldo ou limite insuficiente no cartão para autorizar a assinatura.'
    if 'cc_rejected_card_expired' in haystack or 'expired' in haystack:
        return 'Cartão expirado. Confira a data de validade ou utilize outro cartão.'
    if 'cc_rejected_bad_filled' in haystack or 'bad_filled' in haystack or 'invalid_card' in haystack:
        return 'Dados do cartão inválidos. Confira número, validade, CVV e CPF do titular.'
    if (
        'cc_rejected_card_disabled' in haystack
        or 'cc_rejected_call_for_authorize' in haystack
        or 'cc_rejected_blacklist' in haystack
        or 'cc_rejected_high_risk' in haystack
    ):
        return 'Cartão não autorizado ou bloqueado pelo banco emissor. Contate o emissor ou use outro cartão.'
    if 'payer_email' in haystack or 'invalid_email' in haystack:
        return 'Informe um e-mail válido do pagador para ativar a assinatura.'
    if 'card_token' in haystack or 'invalid_token' in haystack or 'token' in haystack:
        return 'Não foi possível validar o token seguro do cartão. Preencha os dados novamente.'
    if 'cc_rejected' in haystack or 'rejected' in haystack or 'declined' in haystack:
        return 'Cartão recusado pela operadora. Tente novamente ou utilize outro cartão de crédito.'
    if exc.status_code is None or exc.status_code >= 500:
        return 'Não foi possível concluir a comunicação com o Mercado Pago no momento. Tente novamente em instantes.'
    return 'Não foi possível aprovar a assinatura recorrente com este cartão. Revise os dados ou tente outro cartão.'


def _get_or_create_org_subscription(user, org, plan) -> Subscription:
    existing = get_organization_subscription(org)
    if existing is not None:
        return existing
    sub, _ = Subscription.objects.get_or_create(
        user=user,
        defaults={
            'organization': org,
            'status': Subscription.STATUS_PENDING,
            'plan_code': plan.code,
            'billing_cycle': plan.billing_cycle,
            'plan_type': Subscription.PLAN_MONTHLY_CARD,
            'auto_renew': True,
            'cancel_at_period_end': False,
        },
    )
    if sub.organization_id != org.id:
        sub.organization = org
        sub.save(update_fields=['organization', 'updated_at'])
    return sub


@login_required
@never_cache
@ensure_csrf_cookie
def checkout_view(request):
    """Renderiza o checkout 100% recorrente (Individual / Imobiliária, Mensal / Anual + Enterprise)."""
    org = _ensure_user_organization(request.user)
    subscription = get_organization_subscription(org)

    if not is_subscription_titular(request.user, org):
        log_security_event(
            action='unauthorized_access',
            target=f'Organization #{org.id}',
            details='Membro não-titular tentou acessar o checkout financeiro da organização.',
            user=request.user,
            request=request,
        )
        if subscription is None or not subscription.is_active:
            return redirect('payments:subscription_pending')
        return render(
            request,
            'payments/subscription_pending.html',
            {
                'organization': org,
                'subscription': subscription,
                'is_org_active': True,
                'can_contact_whatsapp': is_user_manager(request.user),
            },
            status=403,
        )

    catalog = get_plan_catalog()
    plans_public = {code: spec.to_public_dict() for code, spec in catalog.items()}

    requested_plan = (request.GET.get('plan') or '').strip().lower()
    if requested_plan in VALID_PLAN_CODES:
        default_plan_code = requested_plan
    elif subscription and subscription.plan_code in VALID_PLAN_CODES:
        default_plan_code = subscription.plan_code
    elif org.account_type == ACCOUNT_AGENCY:
        default_plan_code = PLAN_AGENCY_MONTHLY
    else:
        default_plan_code = PLAN_INDIVIDUAL_MONTHLY

    active_members_count = org.active_members_count()
    downgrade_blocked = bool(org.account_type == ACCOUNT_AGENCY and active_members_count > 1)
    mp_public_key = (getattr(settings, 'MP_PUBLIC_KEY', '') or '').strip()

    enterprise_whatsapp_url = build_whatsapp_support_url(
        f'Olá! Gostaria de contratar o plano ImobiCRM Enterprise (31+ corretores) para a organização {org.name}.'
    )
    support_whatsapp_url = build_whatsapp_support_url(
        f'Olá! Preciso de suporte com a assinatura da organização {org.name} no ImobiCRM.'
    )

    checkout_config = {
        'publicKey': mp_public_key,
        'createSubscriptionUrl': reverse('payments:create_subscription'),
        'statusUrl': reverse('payments:subscription_status'),
        'subscriptionDetailUrl': reverse('payments:subscription_detail'),
        'dashboardUrl': reverse('dashboard'),
        'userEmail': request.user.email or '',
        'defaultPlanCode': default_plan_code,
        'accountType': org.account_type,
        'activeMembersCount': active_members_count,
        'downgradeBlocked': downgrade_blocked,
        'plans': plans_public,
    }

    return render(
        request,
        'payments/checkout.html',
        {
            'mp_public_key': mp_public_key,
            'plans': catalog,
            'plans_json': plans_public,
            'default_plan_code': default_plan_code,
            'organization': org,
            'subscription': subscription,
            'active_members_count': active_members_count,
            'downgrade_blocked': downgrade_blocked,
            'is_expired_redirect': request.GET.get('expired') == '1',
            'user_email': request.user.email or '',
            'enterprise_whatsapp_url': enterprise_whatsapp_url,
            'support_whatsapp_url': support_whatsapp_url,
            'checkout_config': checkout_config,
        },
    )


@login_required
@require_POST
@never_cache
@rate_limit('payments_create_subscription', 10, 60, methods=('POST',), scope='user_ip')
def create_subscription_view(request):
    """Cria assinatura recorrente via /preapproval usando exclusivamente preços e regras do servidor."""
    org = _ensure_user_organization(request.user)
    if not is_subscription_titular(request.user, org):
        log_security_event(
            action='unauthorized_access',
            target=f'Organization #{org.id}',
            details='Membro não-titular tentou contratar assinatura da organização.',
            user=request.user,
            request=request,
        )
        return JsonResponse(
            {'error': 'Apenas o titular responsável da conta pode gerenciar ou contratar a assinatura.'},
            status=403,
        )

    try:
        payload = _parse_json_body(request)
    except ValueError as exc:
        return JsonResponse({'error': str(exc)}, status=400)

    if any(k in payload for k in ('card_number', 'cardNumber', 'cvv', 'security_code', 'securityCode')):
        return JsonResponse(
            {'error': 'Dados brutos de cartão não são aceitos pelo servidor. Utilize o formulário seguro do Mercado Pago.'},
            status=400,
        )

    raw_plan_code = payload.get('plan_code')
    try:
        plan = get_plan_spec(raw_plan_code)
    except ValueError:
        return JsonResponse(
            {'error': 'Selecione um plano recorrente válido (Individual ou Imobiliária, Mensal ou Anual).'},
            status=400,
        )

    try:
        validate_plan_change_for_organization(org, plan)
    except DowngradeBlockedError as exc:
        return JsonResponse({'error': str(exc)}, status=409)

    card_token_id = str(payload.get('card_token_id') or payload.get('token') or '').strip()
    if not card_token_id:
        return JsonResponse(
            {'error': 'Token do cartão não informado para criar a assinatura recorrente.'},
            status=400,
        )

    payer_email = str(payload.get('payer_email') or request.user.email or '').strip()
    if not payer_email:
        return JsonResponse(
            {'error': 'Informe um e-mail válido do pagador para a assinatura.'},
            status=400,
        )

    subscription = _get_or_create_org_subscription(request.user, org, plan)

    try:
        service = MercadoPagoService()
        mp_response = service.create_card_subscription(
            payer_email=payer_email,
            card_token_id=card_token_id,
            reason=plan.reason,
            amount=float(plan.price),
            frequency=plan.frequency,
            frequency_type=plan.frequency_type,
            external_reference=build_external_reference(subscription.id, plan.code),
            back_url=_resolve_back_url(request),
        )
    except MercadoPagoError as exc:
        return JsonResponse(
            {'error': translate_mercadopago_error(exc)},
            status=exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else 502,
        )

    synced = sync_subscription_from_mp(mp_response, subscription=subscription, plan_code=plan.code)
    if synced is None:
        return JsonResponse({'error': 'Falha ao sincronizar assinatura local.'}, status=500)

    org.refresh_from_db()
    log_security_event(
        action='permission_changed',
        target=f'Subscription #{synced.id}',
        details=(
            f'Assinatura recorrente {synced.plan_code} ({mp_response.get("status", "")}) '
            f'vinculada à Organization #{org.id}.'
        ),
        user=request.user,
        request=request,
    )

    return JsonResponse(
        {
            'preapproval_id': synced.mp_preapproval_id or mp_response.get('id', ''),
            'status': mp_response.get('status', ''),
            'subscription_status': synced.status,
            'is_active': synced.is_active,
            'plan_code': synced.plan_code,
            'plan_name': plan.name,
            'plan_price_brl': plan.price_brl,
            'billing_cycle': synced.billing_cycle,
            'auto_renew': synced.auto_renew,
            'cancel_at_period_end': synced.cancel_at_period_end,
            'current_period_end': synced.current_period_end.isoformat() if synced.current_period_end else None,
            'organization_account_type': org.account_type,
            'organization_max_active_users': org.max_active_users,
            'dashboard_url': reverse('dashboard'),
            'status_url': reverse('payments:subscription_status'),
        }
    )


@login_required
@never_cache
@rate_limit('payments_subscription_status', 60, 60, methods=('GET',), scope='user_ip')
def subscription_status_view(request):
    """Retorna o estado atual da assinatura estritamente da Organization do usuário autenticado (polling)."""
    org = _ensure_user_organization(request.user)
    subscription = get_organization_subscription(org)
    plan_spec = subscription.plan_spec if subscription else None
    effective_end = subscription.effective_period_end if subscription else None

    return JsonResponse(
        {
            'organization_id': org.id,
            'organization_name': org.name,
            'has_subscription': subscription is not None,
            'status': subscription.status if subscription else 'none',
            'is_active': bool(subscription and subscription.is_active),
            'plan_code': subscription.plan_code if subscription else '',
            'plan_name': plan_spec.name if plan_spec else '',
            'billing_cycle': subscription.billing_cycle if subscription else '',
            'auto_renew': bool(subscription and subscription.auto_renew),
            'cancel_at_period_end': bool(subscription and subscription.cancel_at_period_end),
            'current_period_end': effective_end.isoformat() if effective_end else None,
            'dashboard_url': reverse('dashboard'),
        }
    )


@login_required
@never_cache
@ensure_csrf_cookie
def subscription_detail_view(request):
    """Aba Assinatura: status do plano recorrente, próxima cobrança, cancelamento self-serve e suporte."""
    org = _ensure_user_organization(request.user)
    subscription = get_organization_subscription(org)
    is_titular = is_subscription_titular(request.user, org)
    payments_history = list(subscription.payments.all()[:12]) if subscription else []
    plan_spec = subscription.plan_spec if subscription else None
    active_members_count = org.active_members_count()
    seat_limit = org.get_seat_limit()
    seat_usage_percent = min(100, int(round((active_members_count / max(1, seat_limit)) * 100)))

    enterprise_whatsapp_url = build_whatsapp_support_url(
        f'Olá! Gostaria de saber mais sobre o plano ImobiCRM Enterprise (31+ corretores) para {org.name}.'
    )
    support_whatsapp_url = build_whatsapp_support_url(
        f'Olá! Preciso de suporte sobre minha assinatura ImobiCRM ({org.name}).'
    )

    return render(
        request,
        'payments/subscription_detail.html',
        {
            'organization': org,
            'subscription': subscription,
            'plan_spec': plan_spec,
            'is_titular': is_titular,
            'active_members_count': active_members_count,
            'seat_limit': seat_limit,
            'seat_usage_percent': seat_usage_percent,
            'upgrade_agency_url': f"{reverse('payments:checkout')}?plan={PLAN_AGENCY_ANNUAL}",
            'can_contact_whatsapp': is_titular or is_user_manager(request.user),
            'payments_history': payments_history,
            'enterprise_whatsapp_url': enterprise_whatsapp_url,
            'support_whatsapp_url': support_whatsapp_url,
        },
    )


@login_required
@require_POST
@never_cache
@rate_limit('payments_cancel_subscription', 10, 60, methods=('POST',), scope='user_ip')
def cancel_subscription_view(request):
    """
    Cancela a renovação automática no Mercado Pago (PUT /preapproval/{id} com status='cancelled')
    e mantém o acesso ativo até o término de current_period_end.
    """
    org = _ensure_user_organization(request.user)
    if not is_subscription_titular(request.user, org):
        log_security_event(
            action='unauthorized_access',
            target=f'Organization #{org.id}',
            details='Membro não-titular tentou cancelar a assinatura da organização.',
            user=request.user,
            request=request,
        )
        if _wants_json(request):
            return JsonResponse(
                {'error': 'Apenas o titular responsável da conta pode cancelar a renovação automática.'},
                status=403,
            )
        return HttpResponseForbidden('Apenas o titular responsável da conta pode cancelar a renovação automática.')

    subscription = get_organization_subscription(org)
    if subscription is None:
        if _wants_json(request):
            return JsonResponse({'error': 'Nenhuma assinatura encontrada para esta organização.'}, status=404)
        messages.warning(request, 'Nenhuma assinatura encontrada para esta organização.')
        return redirect('payments:checkout')

    if subscription.mp_preapproval_id:
        try:
            service = MercadoPagoService()
            service.cancel_subscription(subscription.mp_preapproval_id)
        except MercadoPagoError as exc:
            if _wants_json(request):
                return JsonResponse({'error': str(exc)}, status=502)
            messages.error(request, f'Não foi possível cancelar no Mercado Pago: {exc}')
            return redirect('payments:subscription_detail')

    updated_sub = cancel_subscription_auto_renew(subscription)
    period_end_str = (
        updated_sub.current_period_end.strftime('%d/%m/%Y')
        if updated_sub.current_period_end
        else 'o fim do ciclo atual'
    )
    log_security_event(
        action='permission_changed',
        target=f'Subscription #{updated_sub.id}',
        details=(
            f'Renovação automática cancelada pelo titular ({request.user.username}); '
            f'acesso mantido até {updated_sub.current_period_end}.'
        ),
        user=request.user,
        request=request,
    )

    if _wants_json(request):
        return JsonResponse(
            {
                'status': updated_sub.status,
                'auto_renew': updated_sub.auto_renew,
                'cancel_at_period_end': updated_sub.cancel_at_period_end,
                'is_active': updated_sub.is_active,
                'current_period_end': (
                    updated_sub.current_period_end.isoformat() if updated_sub.current_period_end else None
                ),
            }
        )

    messages.success(
        request,
        f'Renovação automática cancelada com sucesso. Seu acesso permanece ativo até {period_end_str}.',
    )
    return redirect('payments:subscription_detail')


@login_required
@never_cache
def subscription_pending_view(request):
    """Tela amigável exibida a corretores/gestores não-titulares quando a assinatura da imobiliária está pendente."""
    org = _ensure_user_organization(request.user)
    subscription = get_organization_subscription(org)
    is_titular = is_subscription_titular(request.user, org)

    if subscription is not None and subscription.is_active:
        return redirect('dashboard')
    if is_titular:
        return redirect('payments:checkout')

    support_whatsapp_url = build_whatsapp_support_url(
        f'Olá! Preciso de ajuda sobre a pendência da assinatura da imobiliária {org.name} no ImobiCRM.'
    )
    return render(
        request,
        'payments/subscription_pending.html',
        {
            'organization': org,
            'subscription': subscription,
            'is_org_active': False,
            'can_contact_whatsapp': is_user_manager(request.user),
            'support_whatsapp_url': support_whatsapp_url,
        },
    )


@csrf_exempt
@require_POST
def mercadopago_webhook_view(request):
    """
    Endpoint oficial de webhooks recorrentes do Mercado Pago.
    Processa exclusivamente assinaturas recorrentes (subscription_preapproval,
    subscription_authorized_payment e payment recorrente) validando assinatura HMAC SHA-256.
    """
    try:
        payload = _parse_json_body(request)
    except ValueError:
        payload = {}

    data_obj = payload.get('data') if isinstance(payload.get('data'), dict) else {}
    data_id = str(
        request.GET.get('data.id')
        or request.GET.get('id')
        or data_obj.get('id')
        or payload.get('id')
        or ''
    ).strip()

    event_type = str(
        payload.get('type')
        or payload.get('topic')
        or request.GET.get('type')
        or request.GET.get('topic')
        or ''
    ).strip().lower()

    x_signature = request.headers.get('X-Signature') or request.META.get('HTTP_X_SIGNATURE')
    x_request_id = request.headers.get('X-Request-Id') or request.META.get('HTTP_X_REQUEST_ID')

    if not verify_mp_webhook_signature(
        x_signature=x_signature,
        x_request_id=x_request_id,
        data_id=data_id,
    ):
        log_security_event(
            action='webhook_rejected',
            target=f'mercadopago:{event_type or "unknown"}:{data_id or "none"}',
            details='Assinatura HMAC X-Signature ausente ou inválida no webhook do Mercado Pago.',
            request=request,
        )
        return JsonResponse({'error': 'Assinatura de webhook inválida.'}, status=401)

    if not data_id:
        return JsonResponse({'received': True, 'ignored': True})

    if event_type in ('order', 'orders', 'merchant_order'):
        logger.info('Evento legado avulso (%s, id=%s) ignorado: apenas recorrência é aceita.', event_type, data_id)
        return JsonResponse({'received': True, 'ignored': True})

    try:
        service = MercadoPagoService()
        if event_type == 'subscription_preapproval':
            mp_subscription = service.get_subscription(data_id)
            sync_subscription_from_mp(mp_subscription)
        elif event_type == 'subscription_authorized_payment':
            mp_invoice = service.get_authorized_payment(data_id)
            process_authorized_payment(mp_invoice)
        elif event_type == 'payment':
            mp_payment = service.get_payment(data_id)
            process_approved_payment(mp_payment)
        else:
            logger.info('Evento Mercado Pago ignorado (type=%s, id=%s).', event_type, data_id)
    except MercadoPagoError as exc:
        logger.warning('Erro ao consultar Mercado Pago no webhook (%s %s): %s', event_type, data_id, exc)
        return JsonResponse({'error': 'Erro ao sincronizar evento com Mercado Pago.'}, status=502)

    return JsonResponse({'received': True})
