from django.apps import AppConfig


class PaymentsConfig(AppConfig):
    """Configuração do app de pagamentos e assinaturas."""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'payments'
    verbose_name = 'Pagamentos e Assinaturas'
