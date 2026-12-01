from .security import check_rate_limit, get_rate_limit_response_if_blocked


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
    DRF (/api-auth/login) e tentativas de autenticação/falhas 401 na API (/api/).
    """

    def __init__(self, get_response):
        self.get_response = get_response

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

        is_api_path = path.startswith('/api/')
        if is_api_path:
            limited = get_rate_limit_response_if_blocked(
                request, 'drf_auth_failed', 10, 60, scope='ip'
            )
            if limited is not None:
                return limited

        response = self.get_response(request)

        if is_api_path:
            status_code = getattr(response, 'status_code', None)
            meta = getattr(request, 'META', {}) or {}
            has_auth_header = bool((meta.get('HTTP_AUTHORIZATION') or '').strip())
            user = getattr(request, 'user', None)
            is_authenticated = bool(user is not None and getattr(user, 'is_authenticated', False))
            if status_code == 401 or (status_code == 403 and has_auth_header and not is_authenticated):
                limited = check_rate_limit(request, 'drf_auth_failed', 10, 60, scope='ip')
                if limited is not None:
                    return limited

        return response
