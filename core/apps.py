from django.apps import AppConfig
from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured


@checks.register('storage', 'security')
def check_s3_cloudfront_signing_config(app_configs, **kwargs):
    """System check validando combinação S3 custom_domain + querystring_auth com chaves CloudFront."""
    from crm_api.settings import normalize_cloudfront_key, validate_s3_cloudfront_config

    bucket_name = getattr(settings, 'AWS_STORAGE_BUCKET_NAME', '')
    custom_domain = getattr(settings, 'AWS_S3_CUSTOM_DOMAIN', None)
    querystring_auth = getattr(settings, 'AWS_QUERYSTRING_AUTH', True)
    cf_key_id = (getattr(settings, 'AWS_CLOUDFRONT_KEY_ID', None) or '').strip() or None
    cf_key = normalize_cloudfront_key(getattr(settings, 'AWS_CLOUDFRONT_KEY', None))

    try:
        validate_s3_cloudfront_config(
            bucket_name,
            custom_domain,
            querystring_auth,
            cf_key_id,
            cf_key,
        )
    except ImproperlyConfigured as exc:
        return [
            checks.Error(
                str(exc),
                hint=(
                    'Configure AWS_CLOUDFRONT_KEY_ID e AWS_CLOUDFRONT_KEY para assinar URLs '
                    'ou remova AWS_S3_CUSTOM_DOMAIN para usar URLs pré-assinadas diretas do S3.'
                ),
                id='core.E001',
            )
        ]
    return []


class CoreConfig(AppConfig):
    name = 'core'

    def ready(self):
        import core.signals  # noqa
