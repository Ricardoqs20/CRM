from decimal import Decimal
from django.db import models
from django.contrib.auth.models import User


class Team(models.Model):
    name = models.CharField(max_length=120, unique=True, verbose_name='Nome da Equipe')
    is_active = models.BooleanField(default=True, verbose_name='Ativa')
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criada em')

    class Meta:
        verbose_name = 'Equipe'
        verbose_name_plural = 'Equipes'
        ordering = ['name']

    def __str__(self):
        return self.name


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ('manager', 'Gestor / Administrador'),
        ('agent', 'Corretor de Imóveis'),
        ('assistant', 'Assistente / Atendimento'),
    ]

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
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
    share_ranking_metrics = models.BooleanField(
        default=False,
        db_default=False,
        verbose_name='Compartilhar Produtividade no Ranking',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Perfil de Usuário'
        verbose_name_plural = 'Perfis de Usuários'

    def __str__(self):
        return f"{self.user.get_full_name() or self.user.username} ({self.get_role_display()})"

    @property
    def is_manager(self):
        return self.role == 'manager' or self.user.is_superuser
