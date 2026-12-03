from django.conf import settings
from django.db import models
from django.utils import timezone

from payments.plans import (
    BILLING_CYCLE_CHOICES,
    CYCLE_ANNUAL,
    CYCLE_MONTHLY,
    PLAN_AGENCY_MONTHLY,
    PLAN_CODE_CHOICES,
    PLAN_INDIVIDUAL_MONTHLY,
    VALID_PLAN_CODES,
    get_plan_spec,
)


class Subscription(models.Model):
    """Assinatura SaaS recorrente de acesso ao CRM vinculada à Organização e ao titular."""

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

    # Mantido no schema apenas para compatibilidade retroativa com registros históricos.
    PLAN_MONTHLY_CARD = 'monthly_card'
    PLAN_MONTHLY_PIX = 'monthly_pix'
    PLAN_ONE_OFF = 'one_off'

    PLAN_TYPE_CHOICES = [
        (PLAN_MONTHLY_CARD, 'Assinatura Recorrente'),
        (PLAN_MONTHLY_PIX, 'Legado'),
        (PLAN_ONE_OFF, 'Legado Avulso'),
    ]

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='subscription',
        verbose_name='Titular / Pagador',
    )
    organization = models.ForeignKey(
        'core.Organization',
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='subscriptions',
        verbose_name='Organização',
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        db_index=True,
        verbose_name='Status',
    )
    plan_code = models.CharField(
        max_length=32,
        choices=PLAN_CODE_CHOICES,
        blank=True,
        default='',
        db_index=True,
        verbose_name='Código do Plano',
    )
    billing_cycle = models.CharField(
        max_length=16,
        choices=BILLING_CYCLE_CHOICES,
        blank=True,
        default=CYCLE_MONTHLY,
        verbose_name='Ciclo de Cobrança',
    )
    plan_type = models.CharField(
        max_length=20,
        choices=PLAN_TYPE_CHOICES,
        blank=True,
        default=PLAN_MONTHLY_CARD,
        verbose_name='Tipo de Plano (Legado)',
    )
    mp_preapproval_id = models.CharField(
        max_length=120,
        unique=True,
        null=True,
        blank=True,
        verbose_name='ID da Assinatura no Mercado Pago',
    )
    auto_renew = models.BooleanField(
        default=True,
        verbose_name='Renovação Automática',
    )
    cancel_at_period_end = models.BooleanField(
        default=False,
        verbose_name='Cancelar ao Fim do Período',
    )
    current_period_end = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Fim do Período Atual',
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

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        deferred = self.get_deferred_fields()
        if 'current_period_end' not in deferred and 'expires_at' not in deferred:
            if self.current_period_end is None and self.expires_at is not None:
                self.current_period_end = self.expires_at
            elif self.expires_at is None and self.current_period_end is not None:
                self.expires_at = self.current_period_end
            self._initial_current_period_end = self.current_period_end
            self._initial_expires_at = self.expires_at
        else:
            self._initial_current_period_end = None
            self._initial_expires_at = None

    def __str__(self) -> str:
        org_label = f'Org #{self.organization_id}' if self.organization_id else str(self.user)
        return f'Assinatura #{self.pk or "nova"} - {org_label} ({self.get_status_display()})'

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        fields_set = set(update_fields) if update_fields is not None else None

        if self.organization_id is None and self.user_id is not None and (
            fields_set is None or 'organization' in fields_set or 'organization_id' in fields_set
        ):
            from core.models import Organization, UserProfile, get_or_create_default_organization

            resolved_org_id = (
                UserProfile.objects.filter(user_id=self.user_id, organization_id__isnull=False)
                .values_list('organization_id', flat=True)
                .first()
            )
            if resolved_org_id is None:
                resolved_org_id = (
                    Organization.objects.filter(owner_id=self.user_id)
                    .values_list('id', flat=True)
                    .first()
                )
            if resolved_org_id is not None:
                self.organization_id = resolved_org_id
            else:
                self.organization = get_or_create_default_organization()

        if self.plan_code in VALID_PLAN_CODES:
            expected_cycle = CYCLE_ANNUAL if self.plan_code.endswith('_annual') else CYCLE_MONTHLY
            if self.billing_cycle != expected_cycle:
                self.billing_cycle = expected_cycle
                if fields_set is not None:
                    fields_set.add('billing_cycle')
        elif not self.plan_code and self.organization_id is not None:
            from core.models import Organization

            org_type = (
                Organization.objects.filter(pk=self.organization_id)
                .values_list('account_type', flat=True)
                .first()
            )
            self.plan_code = (
                PLAN_AGENCY_MONTHLY if org_type == 'agency' else PLAN_INDIVIDUAL_MONTHLY
            )
            self.billing_cycle = CYCLE_MONTHLY

        if self.current_period_end != self._initial_current_period_end:
            self.expires_at = self.current_period_end
        elif self.expires_at != self._initial_expires_at:
            self.current_period_end = self.expires_at
        elif self.current_period_end is None and self.expires_at is not None:
            self.current_period_end = self.expires_at
        elif self.expires_at is None and self.current_period_end is not None:
            self.expires_at = self.current_period_end

        if fields_set is not None:
            if 'current_period_end' in fields_set or 'expires_at' in fields_set:
                fields_set.add('current_period_end')
                fields_set.add('expires_at')
            kwargs['update_fields'] = list(fields_set)

        super().save(*args, **kwargs)
        self._initial_current_period_end = self.current_period_end
        self._initial_expires_at = self.expires_at

    @property
    def effective_period_end(self):
        return self.current_period_end if self.current_period_end is not None else self.expires_at

    @property
    def plan_spec(self):
        if self.plan_code in VALID_PLAN_CODES:
            return get_plan_spec(self.plan_code)
        return None

    @property
    def is_active(self) -> bool:
        """
        Indica se a assinatura garante acesso ativo ao CRM.
        Assinaturas com renovação automática cancelada (cancel_at_period_end=True)
        mantêm acesso liberado até o término do período já pago.
        """
        period_end = self.effective_period_end
        if period_end is None or period_end <= timezone.now():
            return False
        if self.status == self.STATUS_ACTIVE:
            return True
        if self.status == self.STATUS_CANCELED and self.cancel_at_period_end:
            return True
        return False


class Payment(models.Model):
    """Registro idempotente de pagamento recorrente processado pelo Mercado Pago."""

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
