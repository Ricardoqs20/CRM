from decimal import Decimal
from django.db import models
from django.contrib.auth.models import User


DEFAULT_ORGANIZATION_NAME = 'Imobiliária Padrão'


class Organization(models.Model):
    """Tenant / Conta de Imobiliária ou Corretor Autônomo."""

    ACCOUNT_TYPE_CHOICES = [
        ('individual', 'Corretor Autônomo'),
        ('agency', 'Imobiliária'),
    ]

    name = models.CharField(max_length=150, verbose_name='Nome da Organização')
    account_type = models.CharField(
        max_length=20,
        choices=ACCOUNT_TYPE_CHOICES,
        default='individual',
        verbose_name='Tipo de Conta',
    )
    cnpj = models.CharField(max_length=20, blank=True, default='', verbose_name='CNPJ')
    owner = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='owned_organizations',
        verbose_name='Titular (Owner)',
    )
    max_active_users = models.PositiveIntegerField(
        default=1,
        verbose_name='Limite de Usuários Ativos',
    )
    is_active = models.BooleanField(default=True, verbose_name='Ativa')
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criada em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizada em')

    class Meta:
        verbose_name = 'Organização'
        verbose_name_plural = 'Organizações'
        ordering = ['name', 'id']

    def __init__(self, *args, **kwargs):
        self._max_active_users_explicit = 'max_active_users' in kwargs
        super().__init__(*args, **kwargs)

    def __str__(self):
        return f"{self.name} ({self.get_account_type_display()})"

    def save(self, *args, **kwargs):
        if (
            self._state.adding
            and self.account_type == 'agency'
            and not getattr(self, '_max_active_users_explicit', False)
            and self.max_active_users == 1
        ):
            self.max_active_users = 30
        super().save(*args, **kwargs)

    def get_seat_limit(self) -> int:
        """Retorna 1 para conta individual e max_active_users para conta imobiliária."""
        if self.account_type == 'individual':
            return 1
        return max(1, int(self.max_active_users or 1))

    def active_members_count(self) -> int:
        """Retorna a quantidade de membros ativos vinculados a esta organização."""
        return self.members.filter(user__is_active=True).count()

    def has_available_seat(self) -> bool:
        """Indica se ainda há assento disponível respeitando o limite do plano/organização."""
        return self.active_members_count() < self.get_seat_limit()


def get_or_create_default_organization() -> Organization:
    """Obtém ou cria a organização padrão inicial para compatibilidade legada e testes."""
    org = Organization.objects.filter(name=DEFAULT_ORGANIZATION_NAME).order_by('id').first()
    if org is not None:
        return org
    return Organization.objects.create(
        name=DEFAULT_ORGANIZATION_NAME,
        account_type='agency',
        max_active_users=30,
        is_active=True,
    )


def _resolve_user_org_id(user_or_id) -> int | None:
    """Resolve o organization_id de um User ou user_id via UserProfile."""
    if not user_or_id:
        return None
    user_id = getattr(user_or_id, 'pk', user_or_id)
    if not user_id:
        return None
    return (
        UserProfile.objects.filter(user_id=user_id, organization_id__isnull=False)
        .values_list('organization_id', flat=True)
        .first()
    )


class Team(models.Model):
    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='teams',
        verbose_name='Organização',
    )
    name = models.CharField(max_length=120, verbose_name='Nome da Equipe')
    is_active = models.BooleanField(default=True, verbose_name='Ativa')
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criada em')

    class Meta:
        verbose_name = 'Equipe'
        verbose_name_plural = 'Equipes'
        ordering = ['name']
        constraints = [
            models.UniqueConstraint(
                fields=['organization', 'name'],
                name='uniq_team_organization_name',
            ),
        ]

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        if self.organization_id is None and (
            update_fields is None or 'organization' in update_fields or 'organization_id' in update_fields
        ):
            self.organization = get_or_create_default_organization()
        super().save(*args, **kwargs)

    def __str__(self):
        return self.name


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ('owner', 'Dono da Imobiliária'),
        ('manager', 'Gestor / Administrador'),
        ('agent', 'Corretor de Imóveis'),
        ('assistant', 'Assistente / Atendimento'),
    ]

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    organization = models.ForeignKey(
        'Organization',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='members',
        verbose_name='Organização',
    )
    team = models.ForeignKey(
        Team,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='members',
        verbose_name='Equipe',
    )
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='agent', verbose_name='Papel')
    creci = models.CharField(max_length=30, blank=True, null=True, verbose_name='CRECI')
    phone = models.CharField(max_length=30, blank=True, null=True, verbose_name='Telefone / WhatsApp')
    monthly_goal = models.DecimalField(max_digits=12, decimal_places=2, default=Decimal('0.00'), verbose_name='Meta Mensal de VGV (R$)')
    bio = models.TextField(blank=True, null=True, verbose_name='Biografia / Especialidade')
    google_sub = models.CharField(
        max_length=255,
        unique=True,
        null=True,
        blank=True,
        verbose_name='Google OIDC Subject (sub)',
    )
    is_approved = models.BooleanField(default=True, verbose_name='Aprovado para Operação / Roleta')
    must_change_password = models.BooleanField(
        default=False,
        db_default=False,
        verbose_name='Exigir Troca de Senha no Primeiro Acesso',
    )
    share_ranking_metrics = models.BooleanField(
        default=False,
        db_default=False,
        verbose_name='Compartilhar Produtividade no Ranking',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Perfil de Usuário'
        verbose_name_plural = 'Perfis de Usuários'

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        if self.organization_id is None and (
            update_fields is None or 'organization' in update_fields or 'organization_id' in update_fields
        ):
            if self.team_id and getattr(self.team, 'organization_id', None):
                self.organization_id = self.team.organization_id
            else:
                self.organization = get_or_create_default_organization()
        # Regra de segurança: o papel 'owner' atua somente na própria Organization e
        # nunca concede privilégios globais de plataforma (is_superuser/is_staff).
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user.get_full_name() or self.user.username} ({self.get_role_display()})"

    @property
    def is_org_owner(self):
        return self.role == 'owner'

    @property
    def is_manager(self):
        return self.role in ('owner', 'manager') or self.user.is_superuser
