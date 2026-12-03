from decimal import Decimal, InvalidOperation
import os
from pathlib import Path
from django.core.exceptions import ImproperlyConfigured

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

if load_dotenv is not None:
    load_dotenv(BASE_DIR / '.env')

# Valores padrão exclusivos para desenvolvimento local (bloqueados quando DEBUG=False)
DEV_DEFAULT_SECRET_KEY = 'dev-only-local-secret-key-change-in-production'
DEV_DEFAULT_WEBHOOK_KEY = 'dev-local-webhook-key'

INSECURE_SECRET_KEYS = {
    '',
    DEV_DEFAULT_SECRET_KEY,
    'your-secret-key-here',
    'changeme',
    'secret',
}
INSECURE_WEBHOOK_KEYS = {
    '',
    DEV_DEFAULT_WEBHOOK_KEY,
    'your-webhook-api-key-here',
    'changeme',
}


def validate_production_database(debug: bool, database_url: str) -> None:
    """Garante no startup que DEBUG=False nunca faça fallback silencioso para SQLite."""
    if debug:
        return
    cleaned_url = (database_url or '').strip()
    if not cleaned_url:
        raise ImproperlyConfigured(
            'Configuração insegura: DATABASE_URL ausente com DEBUG=False. '
            'Configure o banco de produção (PostgreSQL/RDS); fallback para SQLite é proibido em produção.'
        )
    lower_url = cleaned_url.lower()
    scheme = lower_url.split('://', 1)[0] if '://' in lower_url else lower_url
    if lower_url.startswith('sqlite:') or 'sqlite3' in scheme or scheme == 'sqlite':
        raise ImproperlyConfigured(
            'Configuração insegura: DATABASE_URL aponta para SQLite com DEBUG=False. '
            'Configure o banco de produção (PostgreSQL/RDS); uso de SQLite é proibido em produção.'
        )


def validate_production_media(
    debug: bool,
    bucket_name: str,
    allow_local_media: bool = False,
) -> None:
    """Garante em produção que mídias usem S3 ou permissão explícita para disco local."""
    if debug:
        return
    if not (bucket_name or '').strip() and not allow_local_media:
        raise ImproperlyConfigured(
            'Configuração insegura: AWS_STORAGE_BUCKET_NAME ausente com DEBUG=False. '
            'Configure o bucket S3 de mídia ou defina ALLOW_LOCAL_MEDIA_IN_PROD=True explicitamente.'
        )


def normalize_cloudfront_key(raw_key: str | None) -> str | None:
    """Normaliza chave privada PEM do CloudFront vinda de variável de ambiente (suportando \\n escapado)."""
    cleaned = (raw_key or '').strip()
    if not cleaned:
        return None
    if '\\n' in cleaned and '\n' not in cleaned:
        cleaned = cleaned.replace('\\n', '\n')
    return cleaned


def validate_s3_cloudfront_config(
    bucket_name: str | None,
    custom_domain: str | None,
    querystring_auth: bool,
    cloudfront_key_id: str | None,
    cloudfront_key: str | None,
) -> None:
    """
    Valida que distribuição S3/CloudFront privada (AWS_S3_CUSTOM_DOMAIN + AWS_QUERYSTRING_AUTH=True)
    possua o par completo de chaves de assinatura do CloudFront ou que o par não fique incompleto.
    """
    if not (bucket_name or '').strip():
        return

    has_domain = bool((custom_domain or '').strip())
    has_key_id = bool((cloudfront_key_id or '').strip())
    has_key = bool((cloudfront_key or '').strip())

    if has_key_id != has_key:
        raise ImproperlyConfigured(
            'Configuração incompleta de assinatura CloudFront: informe simultaneamente '
            'AWS_CLOUDFRONT_KEY_ID e AWS_CLOUDFRONT_KEY.'
        )

    if has_domain and bool(querystring_auth) and not (has_key_id and has_key):
        raise ImproperlyConfigured(
            'Configuração incompatível de mídia S3/CloudFront: AWS_S3_CUSTOM_DOMAIN com '
            'AWS_QUERYSTRING_AUTH=True exige AWS_CLOUDFRONT_KEY_ID e AWS_CLOUDFRONT_KEY para gerar URLs assinadas; '
            'configure o assinador CloudFront ou remova AWS_S3_CUSTOM_DOMAIN para usar URLs pré-assinadas diretas do S3.'
        )


def validate_production_secrets(
    debug: bool,
    secret_key: str,
    webhook_api_key: str,
    database_url: str | None = None,
) -> None:
    """Garante no startup que segredos padrão de desenvolvimento nunca rodem com DEBUG=False."""
    if debug:
        return
    if (
        not secret_key
        or secret_key in INSECURE_SECRET_KEYS
        or secret_key.startswith('django-insecure-')
    ):
        raise ImproperlyConfigured(
            'Configuração insegura: SECRET_KEY ausente ou usando valor padrão de desenvolvimento '
            'com DEBUG=False. Defina uma SECRET_KEY forte nas variáveis de ambiente.'
        )
    if not webhook_api_key or webhook_api_key in INSECURE_WEBHOOK_KEYS:
        raise ImproperlyConfigured(
            'Configuração insegura: WEBHOOK_API_KEY ausente ou usando valor padrão de desenvolvimento '
            'com DEBUG=False. Defina WEBHOOK_API_KEY nas variáveis de ambiente.'
        )
    if database_url is not None:
        validate_production_database(debug, database_url)


# Ambiente e Segredos Principais (estritamente via variáveis de ambiente)
DEBUG = os.environ.get('DEBUG', 'False').strip().lower() in ('1', 'true', 'yes', 'on')
SECRET_KEY = os.environ.get('SECRET_KEY', DEV_DEFAULT_SECRET_KEY)
WEBHOOK_API_KEY = os.environ.get('WEBHOOK_API_KEY', DEV_DEFAULT_WEBHOOK_KEY)
FIELD_ENCRYPTION_KEY = os.environ.get('FIELD_ENCRYPTION_KEY', '').strip()
FIELD_ENCRYPTION_KEY_VERSION = os.environ.get('FIELD_ENCRYPTION_KEY_VERSION', 'v1').strip() or 'v1'
FIELD_ENCRYPTION_KEYS = [k.strip() for k in os.environ.get('FIELD_ENCRYPTION_KEYS', '').split(',') if k.strip()]
FIELD_ENCRYPTION_LEGACY_KEYS = [k.strip() for k in os.environ.get('FIELD_ENCRYPTION_LEGACY_KEYS', '').split(',') if k.strip()]
# Em ausência de FIELD_BLIND_INDEX_KEY, faz fallback estável para SECRET_KEY
# (mantido desacoplado da rotação de FIELD_ENCRYPTION_KEY / FIELD_ENCRYPTION_KEYS).
FIELD_BLIND_INDEX_KEY = os.environ.get('FIELD_BLIND_INDEX_KEY', '').strip()

validate_production_secrets(DEBUG, SECRET_KEY, WEBHOOK_API_KEY)

_default_hosts = '*' if DEBUG else 'localhost,127.0.0.1,18.220.198.164.sslip.io'
ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get('ALLOWED_HOSTS', _default_hosts).split(',')
    if h.strip()
]

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'core',
    'payments',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'core.middleware.AuthenticatedNoStoreMiddleware',
    'core.middleware.ContentSecurityPolicyMiddleware',
    'core.middleware.AuthRateLimitMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'core.middleware.ApprovedUserMiddleware',
    'core.middleware.OrganizationSubscriptionMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'crm_api.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'core.context_processors.user_role_context',
            ],
        },
    },
]

WSGI_APPLICATION = 'crm_api.wsgi.application'

# Database (RDS PostgreSQL via DATABASE_URL ou fallback local SQLite apenas em DEBUG=True)
DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
validate_production_database(DEBUG, DATABASE_URL)
if DATABASE_URL:
    import dj_database_url
    DATABASES = {
        'default': dj_database_url.parse(
            DATABASE_URL,
            conn_max_age=int(os.environ.get('DB_CONN_MAX_AGE', '600')),
            ssl_require=os.environ.get('DB_SSL_REQUIRE', 'False').strip().lower() in ('1', 'true', 'yes'),
        )
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }

# Cache (usado pelo Rate Limiting e controles de segurança)
REDIS_URL = os.environ.get('REDIS_URL', '').strip()
_explicit_cache_backend = os.environ.get('CACHE_BACKEND', '').strip()

if REDIS_URL:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.redis.RedisCache',
            'LOCATION': REDIS_URL,
        }
    }
elif _explicit_cache_backend:
    CACHES = {
        'default': {
            'BACKEND': _explicit_cache_backend,
            'LOCATION': os.environ.get('CACHE_LOCATION', 'imobicrm-security-cache'),
        }
    }
elif not DEBUG:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
            'LOCATION': os.environ.get('CACHE_LOCATION', 'imobicrm_security_cache'),
        }
    }
else:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': os.environ.get('CACHE_LOCATION', 'imobicrm-security-cache'),
        }
    }

# Quantidade de proxies reversos confiáveis à frente da aplicação (ex: Nginx/ALB)
try:
    TRUSTED_PROXY_COUNT = max(0, int(os.environ.get('TRUSTED_PROXY_COUNT', '1')))
except ValueError:
    TRUSTED_PROXY_COUNT = 1

# Django REST Framework — Autenticação exigida por padrão e rate limit uniforme
REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
        'core.security.IsApprovedUser',
    ],
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework.authentication.SessionAuthentication',
        'rest_framework.authentication.BasicAuthentication',
    ],
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.AnonRateThrottle',
        'rest_framework.throttling.UserRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'anon': os.environ.get('DRF_THROTTLE_ANON', '30/minute'),
        'user': os.environ.get('DRF_THROTTLE_USER', '120/minute'),
    },
}
if not DEBUG:
    REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'] = [
        'rest_framework.renderers.JSONRenderer',
    ]

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Internationalization
LANGUAGE_CODE = 'pt-br'
TIME_ZONE = 'America/Sao_Paulo'
USE_I18N = True
USE_TZ = True

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Static files (CSS, JavaScript, Images)
STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [
    BASE_DIR / 'static',
]

# Media files & AWS S3 Storage (estritamente via variáveis de ambiente)
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'

AWS_ACCESS_KEY_ID = os.environ.get('AWS_ACCESS_KEY_ID', '').strip()
AWS_SECRET_ACCESS_KEY = os.environ.get('AWS_SECRET_ACCESS_KEY', '').strip()
AWS_STORAGE_BUCKET_NAME = os.environ.get('AWS_STORAGE_BUCKET_NAME', '').strip()
ALLOW_LOCAL_MEDIA_IN_PROD = os.environ.get('ALLOW_LOCAL_MEDIA_IN_PROD', 'False').strip().lower() in ('1', 'true', 'yes', 'on')
validate_production_media(DEBUG, AWS_STORAGE_BUCKET_NAME, ALLOW_LOCAL_MEDIA_IN_PROD)
AWS_S3_REGION_NAME = os.environ.get('AWS_S3_REGION_NAME', 'us-east-1').strip()
AWS_S3_CUSTOM_DOMAIN = os.environ.get('AWS_S3_CUSTOM_DOMAIN', '').strip() or None
AWS_S3_FILE_OVERWRITE = False
AWS_DEFAULT_ACL = None
AWS_QUERYSTRING_AUTH = os.environ.get('AWS_QUERYSTRING_AUTH', 'True').strip().lower() in ('1', 'true', 'yes')
AWS_CLOUDFRONT_KEY_ID = os.environ.get('AWS_CLOUDFRONT_KEY_ID', '').strip() or None
AWS_CLOUDFRONT_KEY = normalize_cloudfront_key(os.environ.get('AWS_CLOUDFRONT_KEY', ''))
PORTAL_MEDIA_BASE_URL = os.environ.get('PORTAL_MEDIA_BASE_URL', '').strip().rstrip('/')
PORTAL_CONTACT_EMAIL = os.environ.get('PORTAL_CONTACT_EMAIL', '').strip()
try:
    AWS_QUERYSTRING_EXPIRE = max(300, int(os.environ.get('AWS_QUERYSTRING_EXPIRE', '604800')))
except ValueError:
    AWS_QUERYSTRING_EXPIRE = 604800

if AWS_STORAGE_BUCKET_NAME:
    validate_s3_cloudfront_config(
        AWS_STORAGE_BUCKET_NAME,
        AWS_S3_CUSTOM_DOMAIN,
        AWS_QUERYSTRING_AUTH,
        AWS_CLOUDFRONT_KEY_ID,
        AWS_CLOUDFRONT_KEY,
    )
    if 'storages' not in INSTALLED_APPS:
        INSTALLED_APPS.append('storages')
    s3_options = {
        'bucket_name': AWS_STORAGE_BUCKET_NAME,
        'region_name': AWS_S3_REGION_NAME,
        'file_overwrite': AWS_S3_FILE_OVERWRITE,
        'default_acl': AWS_DEFAULT_ACL,
        'querystring_auth': AWS_QUERYSTRING_AUTH,
        'querystring_expire': AWS_QUERYSTRING_EXPIRE,
    }
    if AWS_S3_CUSTOM_DOMAIN:
        s3_options['custom_domain'] = AWS_S3_CUSTOM_DOMAIN
    if AWS_CLOUDFRONT_KEY_ID and AWS_CLOUDFRONT_KEY:
        s3_options['cloudfront_key_id'] = AWS_CLOUDFRONT_KEY_ID
        s3_options['cloudfront_key'] = AWS_CLOUDFRONT_KEY
    if AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY:
        s3_options['access_key'] = AWS_ACCESS_KEY_ID
        s3_options['secret_key'] = AWS_SECRET_ACCESS_KEY
    STORAGES = {
        'default': {
            'BACKEND': 'storages.backends.s3.S3Storage',
            'OPTIONS': s3_options,
        },
        'staticfiles': {
            'BACKEND': 'django.contrib.staticfiles.storage.StaticFilesStorage',
        },
    }

# Email
EMAIL_BACKEND = os.environ.get('EMAIL_BACKEND', 'django.core.mail.backends.console.EmailBackend')

# Origens confiáveis CSRF
_env_csrf_origins = [
    o.strip()
    for o in os.environ.get('CSRF_TRUSTED_ORIGINS', '').split(',')
    if o.strip()
]
CSRF_TRUSTED_ORIGINS = _env_csrf_origins or [
    'https://18.220.198.164.sslip.io',
]

CSRF_COOKIE_HTTPONLY = False
CSRF_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = False
SESSION_COOKIE_SECURE = False
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'

if DEBUG:
    CSRF_TRUSTED_ORIGINS = list(set(CSRF_TRUSTED_ORIGINS + [
        'http://localhost:8000',
        'http://127.0.0.1:8000',
        'http://192.168.0.10:8000',
        'http://192.168.1.10:8000',
    ]))
else:
    # Endurecimento completo de cabeçalhos e cookies em Produção (DEBUG=False)
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
    X_FRAME_OPTIONS = 'DENY'
    SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'

# Login
LOGIN_URL = '/login/'
LOGIN_REDIRECT_URL = '/'
LOGOUT_REDIRECT_URL = '/login/'

# Credenciais Google OAuth (estritamente via variáveis de ambiente)
GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '').strip()
GOOGLE_CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '').strip()
GOOGLE_REDIRECT_URI = os.environ.get('GOOGLE_REDIRECT_URI', '').strip()

# Credenciais Mercado Pago (Checkout Bricks e Assinaturas)
MP_PUBLIC_KEY = os.environ.get('MP_PUBLIC_KEY', '').strip()
MP_ACCESS_TOKEN = os.environ.get('MP_ACCESS_TOKEN', '').strip()
MP_WEBHOOK_SECRET = os.environ.get('MP_WEBHOOK_SECRET', '').strip()
MP_BACK_URL = os.environ.get('MP_BACK_URL', '').strip()


def _parse_decimal_env(name: str, default: str) -> Decimal:
    raw = os.environ.get(name, default).strip() or default
    try:
        value = Decimal(raw)
    except (InvalidOperation, ValueError):
        return Decimal(default)
    return value if value > 0 else Decimal(default)


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, '').strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


MP_INDIVIDUAL_MONTHLY_PRICE = _parse_decimal_env('MP_INDIVIDUAL_MONTHLY_PRICE', '249.99')
MP_INDIVIDUAL_ANNUAL_PRICE = _parse_decimal_env('MP_INDIVIDUAL_ANNUAL_PRICE', '2499.90')
MP_AGENCY_MONTHLY_PRICE = _parse_decimal_env('MP_AGENCY_MONTHLY_PRICE', '2499.99')
MP_AGENCY_ANNUAL_PRICE = _parse_decimal_env('MP_AGENCY_ANNUAL_PRICE', '24999.90')

# Controle de acesso por assinatura da Organização e Suporte WhatsApp
REQUIRE_ORGANIZATION_SUBSCRIPTION = (
    os.environ.get('REQUIRE_ORGANIZATION_SUBSCRIPTION', 'False').strip().lower() in ('1', 'true', 'yes', 'on')
)
SUPPORT_WHATSAPP_NUMBER = os.environ.get('SUPPORT_WHATSAPP_NUMBER', '5598992216778').strip() or '5598992216778'
