from django.conf import settings
from django.db import models
from django.utils import timezone


class Subscription(models.Model):
    """Assinatura de acesso ao CRM vinculada à conta do usuário."""

    STATUS_ACTIVE = 'active'
    STATUS_PENDING = 'pending'
    STATUS_PAST_DUE = 'past_due'
    STATUS_CANCELED = 'canceled'
    STATUS_EXPIRED = 'expired'

    STATUS_CHOICES = [
        (STATUS_ACTIVE, 'Ativa'),
        (STATUS_PENDING, 'Pendente'),
        (STATUS_PAST_DUE, 'Em atraso'),
        (STATUS_CANCELED, 'Cancelada'),
        (STATUS_EXPIRED, 'Expirada'),
    ]

    PLAN_MONTHLY_CARD = 'monthly_card'
    PLAN_MONTHLY_PIX = 'monthly_pix'
    PLAN_ONE_OFF = 'one_off'

    PLAN_TYPE_CHOICES = [
        (PLAN_MONTHLY_CARD, 'Mensal (Cartão)'),
        (PLAN_MONTHLY_PIX, 'Mensal (Pix)'),
        (PLAN_ONE_OFF, 'Avulso'),
    ]

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='subscription',
        verbose_name='Usuário',
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        db_index=True,
        verbose_name='Status',
    )
    plan_type = models.CharField(
        max_length=20,
        choices=PLAN_TYPE_CHOICES,
        blank=True,
        default='',
        verbose_name='Tipo de Plano',
    )
    mp_preapproval_id = models.CharField(
        max_length=120,
        unique=True,
        null=True,
        blank=True,
        verbose_name='ID da Assinatura no Mercado Pago',
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Expira em',
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criado em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Assinatura'
        verbose_name_plural = 'Assinaturas'
        ordering = ['-updated_at', '-id']

    def __str__(self) -> str:
        return f'Assinatura #{self.pk or "nova"} - {self.user} ({self.get_status_display()})'

    @property
    def is_active(self) -> bool:
        """Indica se a assinatura está ativa e dentro do prazo de validade."""
        return bool(
            self.status == self.STATUS_ACTIVE
            and self.expires_at is not None
            and self.expires_at > timezone.now()
        )


class Payment(models.Model):
    """Registro idempotente de pagamento processado pelo Mercado Pago."""

    STATUS_PENDING = 'pending'
    STATUS_APPROVED = 'approved'
    STATUS_REJECTED = 'rejected'
    STATUS_REFUNDED = 'refunded'
    STATUS_CANCELLED = 'cancelled'

    STATUS_CHOICES = [
        (STATUS_PENDING, 'Pendente'),
        (STATUS_APPROVED, 'Aprovado'),
        (STATUS_REJECTED, 'Rejeitado'),
        (STATUS_REFUNDED, 'Reembolsado'),
        (STATUS_CANCELLED, 'Cancelado'),
    ]

    subscription = models.ForeignKey(
        Subscription,
        on_delete=models.CASCADE,
        related_name='payments',
        verbose_name='Assinatura',
    )
    mp_payment_id = models.CharField(
        max_length=120,
        unique=True,
        db_index=True,
        verbose_name='ID do Pagamento no Mercado Pago',
    )
    external_reference = models.CharField(
        max_length=120,
        db_index=True,
        blank=True,
        default='',
        verbose_name='Referência Externa',
    )
    amount = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        verbose_name='Valor (R$)',
    )
    payment_method = models.CharField(
        max_length=40,
        blank=True,
        default='',
        verbose_name='Método de Pagamento',
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        db_index=True,
        verbose_name='Status',
    )
    raw_response = models.JSONField(
        default=dict,
        blank=True,
        verbose_name='Resposta Bruta MP',
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criado em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Pagamento'
        verbose_name_plural = 'Pagamentos'
        ordering = ['-created_at', '-id']

    def __str__(self) -> str:
        return f'Pagamento {self.mp_payment_id} - R$ {self.amount} ({self.status})'
