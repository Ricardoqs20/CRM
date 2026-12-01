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
