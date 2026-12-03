import re

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse

from .models import UserProfile
from .security import (
    check_rate_limit,
    get_rate_limit_response_if_blocked,
    get_user_organization,
    is_user_approved,
    log_security_event,
)
from payments.logic import get_organization_subscription, is_subscription_titular


class AuthenticatedNoStoreMiddleware:
    """
    Garante cabeçalhos anti-cache (no-store) em respostas autenticadas e rotas
    sensíveis do CRM, prevenindo exposição de dados pessoais (LGPD) em caches
    de navegador, proxies compartilhados ou histórico pós-logout.
    """

    EXEMPT_PREFIXES = (
        '/static/',
        '/integrations/feed-portais.xml',
        '/privacidade/',
        '/robots.txt',
        '/sitemap.xml',
    )

    SENSITIVE_PREFIXES = (
        '/funil/',
        '/contatos/',
        '/leads/',
        '/dashboard/',
        '/visits/',
        '/tasks/',
        '/relatorios/',
        '/templates/',
        '/properties/',
        '/imobiliaria/',
        '/conta/',
        '/api/',
        '/admin/',
        '/logout/',
        '/payments/',
    )

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def _matches_prefix(cls, path: str, prefixes: tuple[str, ...]) -> bool:
        for prefix in prefixes:
            if path.startswith(prefix) or path == prefix.rstrip('/'):
                return True
        return False

    def __call__(self, request):
        response = self.get_response(request)

        path = getattr(request, 'path', '') or ''
        if self._matches_prefix(path, self.EXEMPT_PREFIXES):
            return response

        user = getattr(request, 'user', None)
        is_authenticated = bool(user is not None and getattr(user, 'is_authenticated', False))

        if is_authenticated or self._matches_prefix(path, self.SENSITIVE_PREFIXES):
            response['Cache-Control'] = 'no-store, no-cache, must-revalidate, private, max-age=0'
            response['Pragma'] = 'no-cache'
            response['Expires'] = '0'

        return response


class ContentSecurityPolicyMiddleware:
    """
    Aplica cabeçalho Content-Security-Policy cirúrgico nas rotas de /payments/,
    liberando estritamente os domínios do Mercado Pago SDK v2 (Card Payment Brick)
    sem usar 'unsafe-eval' nem enfraquecer proteções XSS/clickjacking.
    """

    PAYMENTS_CSP_POLICY = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://sdk.mercadopago.com https://*.mercadopago.com https://*.mlstatic.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://*.mercadopago.com https://*.mlstatic.com; "
        "font-src 'self' https://fonts.gstatic.com https://*.mlstatic.com data:; "
        "img-src 'self' data: https://*.mercadopago.com https://*.mercadopago.com.br https://*.mlstatic.com; "
        "frame-src 'self' https://*.mercadopago.com https://*.mercadopago.com.br https://*.mercadolibre.com; "
        "connect-src 'self' https://api.mercadopago.com https://*.mercadopago.com https://*.mercadopago.com.br https://*.mlstatic.com; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'self'"
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        path = getattr(request, 'path', '') or ''
        if path.startswith('/payments/'):
            response.setdefault('Content-Security-Policy', self.PAYMENTS_CSP_POLICY)
        return response


class AuthRateLimitMiddleware:
    """
    Aplica rate limiting nas rotas de autenticação do Django Admin (/admin/login),
    DRF (/api-auth/login) e tentativas de autenticação/falhas 401 na API (/api/),
    isolando o contador de integrações/webhooks (/api/webhooks/, /api/webhook/) do fluxo de usuários.
    """

    INTEGRATION_AUTH_PREFIXES = (
        '/api/webhooks/',
        '/api/webhook/',
    )
    USER_API_AUTH_BUCKET = 'drf_auth_failed'
    INTEGRATION_AUTH_BUCKET = 'integration_auth_failed'
    USER_API_AUTH_LIMIT = 10
    USER_API_AUTH_WINDOW = 60
    INTEGRATION_AUTH_LIMIT = 10
    INTEGRATION_AUTH_WINDOW = 60

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def _is_integration_api_path(cls, path: str) -> bool:
        for prefix in cls.INTEGRATION_AUTH_PREFIXES:
            if path.startswith(prefix) or path == prefix.rstrip('/'):
                return True
        return False

    def __call__(self, request):
        path = getattr(request, 'path', '') or ''
        method = (getattr(request, 'method', '') or '').upper()

        if method == 'POST' and path.startswith('/admin/login'):
            limited = check_rate_limit(request, 'admin_login_post', 5, 60, scope='ip')
            if limited is not None:
                return limited

        if path.startswith('/api-auth/login') and method == 'POST':
            limited = check_rate_limit(request, 'drf_auth', 10, 60, scope='ip')
            if limited is not None:
                return limited

        is_integration_path = self._is_integration_api_path(path)
        is_user_api_path = path.startswith('/api/') and not is_integration_path

        if is_integration_path:
            limited = get_rate_limit_response_if_blocked(
                request,
                self.INTEGRATION_AUTH_BUCKET,
                self.INTEGRATION_AUTH_LIMIT,
                self.INTEGRATION_AUTH_WINDOW,
                scope='ip',
            )
            if limited is not None:
                return limited
        elif is_user_api_path:
            limited = get_rate_limit_response_if_blocked(
                request,
                self.USER_API_AUTH_BUCKET,
                self.USER_API_AUTH_LIMIT,
                self.USER_API_AUTH_WINDOW,
                scope='ip',
            )
            if limited is not None:
                return limited

        response = self.get_response(request)

        status_code = getattr(response, 'status_code', None)
        if is_integration_path:
            if status_code == 401:
                limited = check_rate_limit(
                    request,
                    self.INTEGRATION_AUTH_BUCKET,
                    self.INTEGRATION_AUTH_LIMIT,
                    self.INTEGRATION_AUTH_WINDOW,
                    scope='ip',
                )
                if limited is not None:
                    return limited
        elif is_user_api_path:
            meta = getattr(request, 'META', {}) or {}
            has_auth_header = bool((meta.get('HTTP_AUTHORIZATION') or '').strip())
            user = getattr(request, 'user', None)
            is_authenticated = bool(user is not None and getattr(user, 'is_authenticated', False))
            if status_code == 401 or (status_code == 403 and has_auth_header and not is_authenticated):
                limited = check_rate_limit(
                    request,
                    self.USER_API_AUTH_BUCKET,
                    self.USER_API_AUTH_LIMIT,
                    self.USER_API_AUTH_WINDOW,
                    scope='ip',
                )
                if limited is not None:
                    return limited

        return response


class ApprovedUserMiddleware:
    """
    Revoga automaticamente sessões autenticadas cujo usuário não esteja aprovado
    (is_user_approved fail-closed), impedindo acesso de contas pendentes ou sem perfil.
    """

    EXEMPT_EXACT_PATHS = {
        '/',
        '/favicon.ico',
        '/robots.txt',
        '/sitemap.xml',
        '/cadastro/',
        '/cadastro',
        '/sw.js',
        '/manifest.json',
        '/api/webhooks/leads/',
        '/api/webhooks/leads',
        '/api/webhook/leads/',
        '/api/webhook/leads',
        '/payments/checkout/',
        '/payments/checkout',
        '/payments/assinatura/',
        '/payments/assinatura',
        '/payments/assinatura-pendente/',
        '/payments/assinatura-pendente',
        '/payments/api/create-subscription/',
        '/payments/api/create-subscription',
        '/payments/api/subscription-status/',
        '/payments/api/subscription-status',
        '/payments/api/cancel-subscription/',
        '/payments/api/cancel-subscription',
        '/payments/webhooks/mercadopago/',
        '/payments/webhooks/mercadopago',
        '/integrations/feed-portais.xml',
    }

    EXEMPT_PREFIXES = (
        '/login/',
        '/logout/',
        '/health/',
        '/privacidade/',
        '/login/google/',
        '/auth/google/',
        '/admin/login/',
        '/admin/logout/',
        '/static/',
    )

    _ICAL_FEED_PATH_RE = re.compile(
        r'^/visits/feed/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.ics$'
    )
    _PORTAL_MEDIA_PATH_RE = re.compile(r'^/integrations/portal-media/[0-9]+/?$')

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def _is_exempt_path(cls, path: str) -> bool:
        if (
            path in cls.EXEMPT_EXACT_PATHS
            or cls._ICAL_FEED_PATH_RE.match(path)
            or cls._PORTAL_MEDIA_PATH_RE.match(path)
        ):
            return True
        for prefix in cls.EXEMPT_PREFIXES:
            if path.startswith(prefix) or path == prefix.rstrip('/'):
                return True
        return False

    def __call__(self, request):
        path = getattr(request, 'path', '') or ''
        user = getattr(request, 'user', None)

        if (
            user is not None
            and getattr(user, 'is_authenticated', False)
            and not self._is_exempt_path(path)
            and not is_user_approved(user)
        ):
            log_security_event(
                action='unauthorized_access',
                target=f'session_revoked:{getattr(user, "username", user.pk)}',
                details='Sessão encerrada automaticamente: conta pendente de aprovação ou sem UserProfile.',
                request=request,
            )
            logout(request)

            headers = getattr(request, 'headers', {}) or {}
            hx_request = headers.get('HX-Request') if hasattr(headers, 'get') else None
            accept_header = (headers.get('Accept') or '') if hasattr(headers, 'get') else ''
            if (
                path.startswith('/api/')
                or hx_request == 'true'
                or 'application/json' in accept_header
            ):
                response = JsonResponse(
                    {'detail': 'Sua conta aguarda aprovação de um administrador.'},
                    status=403,
                )
                response['Cache-Control'] = 'no-store'
                return response

            try:
                messages.error(
                    request,
                    'Sua conta aguarda aprovação de um administrador para acessar o CRM.',
                )
            except Exception:
                pass
            response = redirect('crm_login')
            response['Cache-Control'] = 'no-store'
            return response

        if (
            user is not None
            and getattr(user, 'is_authenticated', False)
            and not getattr(user, 'is_superuser', False)
            and not self._is_exempt_path(path)
            and not path.startswith('/conta/alterar-senha')
            and UserProfile.objects.filter(user_id=user.pk, must_change_password=True).exists()
        ):
            headers = getattr(request, 'headers', {}) or {}
            hx_request = headers.get('HX-Request') if hasattr(headers, 'get') else None
            accept_header = (headers.get('Accept') or '') if hasattr(headers, 'get') else ''
            if (
                path.startswith('/api/')
                or hx_request == 'true'
                or 'application/json' in accept_header
            ):
                response = JsonResponse(
                    {'detail': 'Troca de senha obrigatória no primeiro acesso antes de continuar.'},
                    status=403,
                )
                response['Cache-Control'] = 'no-store'
                return response
            response = redirect('account_change_password')
            response['Cache-Control'] = 'no-store'
            return response

        return self.get_response(request)


class OrganizationSubscriptionMiddleware:
    """
    Aplica herança de assinatura da Organization:
    - Se a organização possui assinatura ativa, todos os membros ativos acessam normalmente.
    - Se a assinatura estiver vencida/pendente (ou ausente com REQUIRE_ORGANIZATION_SUBSCRIPTION=True):
      - O titular (owner/individual) é redirecionado para /payments/checkout/;
      - Membros vinculados (agent/manager não-titulares) vão para /payments/assinatura-pendente/.
    """

    EXEMPT_EXACT_PATHS = {
        '/',
        '/favicon.ico',
        '/robots.txt',
        '/sitemap.xml',
        '/cadastro/',
        '/cadastro',
        '/sw.js',
        '/manifest.json',
        '/api/webhooks/leads/',
        '/api/webhooks/leads',
        '/api/webhook/leads/',
        '/api/webhook/leads',
        '/integrations/feed-portais.xml',
    }

    EXEMPT_PREFIXES = (
        '/login/',
        '/logout/',
        '/health/',
        '/privacidade/',
        '/login/google/',
        '/auth/google/',
        '/admin/',
        '/static/',
        '/payments/',
        '/conta/alterar-senha/',
    )

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def _is_exempt_path(cls, path: str) -> bool:
        if (
            path in cls.EXEMPT_EXACT_PATHS
            or ApprovedUserMiddleware._ICAL_FEED_PATH_RE.match(path)
            or ApprovedUserMiddleware._PORTAL_MEDIA_PATH_RE.match(path)
        ):
            return True
        for prefix in cls.EXEMPT_PREFIXES:
            if path.startswith(prefix) or path == prefix.rstrip('/'):
                return True
        return False

    @staticmethod
    def _is_api_or_async_request(request, path: str) -> bool:
        headers = getattr(request, 'headers', {}) or {}
        hx_request = headers.get('HX-Request') if hasattr(headers, 'get') else None
        accept_header = (headers.get('Accept') or '').lower() if hasattr(headers, 'get') else ''
        return (
            path.startswith('/api/')
            or hx_request == 'true'
            or 'application/json' in accept_header
        )

    def __call__(self, request):
        path = getattr(request, 'path', '') or ''
        user = getattr(request, 'user', None)

        if (
            user is None
            or not getattr(user, 'is_authenticated', False)
            or getattr(user, 'is_superuser', False)
            or self._is_exempt_path(path)
        ):
            return self.get_response(request)

        org = get_user_organization(user)
        if org is None:
            return self.get_response(request)

        org_sub = get_organization_subscription(org)
        if org_sub is not None and org_sub.is_active:
            return self.get_response(request)

        require_all = bool(getattr(settings, 'REQUIRE_ORGANIZATION_SUBSCRIPTION', False))
        should_block = (org_sub is not None and not org_sub.is_active) or (org_sub is None and require_all)
        if not should_block:
            return self.get_response(request)

        is_titular = is_subscription_titular(user, org)
        if self._is_api_or_async_request(request, path):
            if is_titular:
                response = JsonResponse(
                    {
                        'error': 'Sua assinatura está pendente ou expirada. Regularize no checkout.',
                        'redirect_url': reverse('payments:checkout'),
                    },
                    status=402,
                )
            else:
                response = JsonResponse(
                    {
                        'error': 'A assinatura da sua imobiliária está pendente. Entre em contato com o responsável pela conta.',
                        'redirect_url': reverse('payments:subscription_pending'),
                    },
                    status=402,
                )
            response['Cache-Control'] = 'no-store'
            return response

        if is_titular:
            response = redirect(f"{reverse('payments:checkout')}?expired=1")
        else:
            response = redirect('payments:subscription_pending')
        response['Cache-Control'] = 'no-store'
        return response
