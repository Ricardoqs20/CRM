import re

from django.contrib import messages
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect

from .security import (
    check_rate_limit,
    get_rate_limit_response_if_blocked,
    is_user_approved,
    log_security_event,
)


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
    )

    SENSITIVE_PREFIXES = (
        '/contatos/',
        '/leads/',
        '/dashboard/',
        '/visits/',
        '/tasks/',
        '/relatorios/',
        '/templates/',
        '/properties/',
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
        '/favicon.ico',
        '/robots.txt',
        '/sw.js',
        '/manifest.json',
        '/api/webhooks/leads/',
        '/api/webhooks/leads',
        '/api/webhook/leads/',
        '/api/webhook/leads',
        '/payments/checkout/',
        '/payments/checkout',
        '/payments/api/process-payment/',
        '/payments/api/process-payment',
        '/payments/api/create-subscription/',
        '/payments/api/create-subscription',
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

        return self.get_response(request)
