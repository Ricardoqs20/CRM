import unicodedata
import urllib.parse
from decimal import Decimal

from django.db import models
from django.db.models import Sum
from django.contrib.auth.models import User
from django.utils import timezone
from core.utils import format_whatsapp_phone
from .clients import Person
from .properties import Property
from .users import Organization, _resolve_user_org_id, get_or_create_default_organization

class Pipeline(models.Model):
    """Funil de Vendas / Locação / Captação"""
    name = models.CharField(max_length=100, verbose_name='Nome do Funil')
    is_default = models.BooleanField(default=False, verbose_name='Funil Padrão')
    is_active = models.BooleanField(default=True, verbose_name='Ativo')

    class Meta:
        verbose_name = 'Funil de Negócios (Pipeline)'
        verbose_name_plural = 'Funis de Negócios (Pipelines)'

    def __str__(self):
        return self.name


class Stage(models.Model):
    """Etapas do Funil (ex: Novo Lead, Visita Agendada, etc.)"""
    STAGE_TYPES = [
        ('open', 'Em Aberto / Em Andamento'),
        ('won', 'Ganho / Fechado com Sucesso'),
        ('lost', 'Perdido / Arquivado'),
    ]

    pipeline = models.ForeignKey(Pipeline, related_name='stages', on_delete=models.CASCADE, verbose_name='Funil')
    name = models.CharField(max_length=100, verbose_name='Nome da Etapa')
    order = models.PositiveIntegerField(default=0, verbose_name='Ordem de Exibição')
    stage_type = models.CharField(max_length=10, choices=STAGE_TYPES, default='open', verbose_name='Tipo de Estágio')
    color = models.CharField(max_length=30, default='#6366f1', verbose_name='Cor de Destaque (Hex)')

    class Meta:
        ordering = ['order', 'id']
        verbose_name = 'Etapa do Funil (Stage)'
        verbose_name_plural = 'Etapas do Funil (Stages)'

    def __str__(self):
        return f"{self.pipeline.name} - {self.name}"

    @staticmethod
    def _normalize_stage_label(name: str) -> str:
        """Normaliza o nome da etapa removendo acentos e convertendo para minúsculas."""
        return (
            unicodedata.normalize('NFKD', str(name or ''))
            .encode('ascii', 'ignore')
            .decode('ascii')
            .strip()
            .lower()
        )

    @property
    def is_proposal_stage(self) -> bool:
        """Indica se a etapa representa Proposta / Negociação em aberto."""
        if self.stage_type != 'open':
            return False
        norm = self._normalize_stage_label(self.name)
        return 'proposta' in norm or 'negociacao' in norm

    @property
    def total_budget(self):
        """Soma financeira do orçamento acumulado nesta etapa"""
        val = self.leads.aggregate(total=Sum('budget'))['total']
        return val or Decimal('0.00')


class PropertyLead(models.Model):
    """Lead Imobiliário / Oportunidade de Negócio"""
    TRANSACTION_TYPES = [
        ('buy', 'Compra'),
        ('rent', 'Aluguel'),
        ('invest', 'Investimento'),
    ]
    PROPERTY_TYPES = [
        ('apartment', 'Apartamento'),
        ('house', 'Casa / Sobrado'),
        ('penthouse', 'Cobertura'),
        ('land', 'Terreno'),
        ('commercial', 'Comercial'),
        ('other', 'Outro'),
    ]
    STATUS_CHOICES = [
        ('open', 'Em Negociação'),
        ('won', 'Fechado (Ganho)'),
        ('lost', 'Perdido (Arquivado)'),
    ]
    ORIGIN_CHOICES = [
        ('instagram_ads', 'Instagram / Meta Ads'),
        ('portal_zap', 'Portal ZAP'),
        ('portal_vivareal', 'VivaReal'),
        ('portal_olx', 'OLX'),
        ('portal_chaves', 'Chaves na Mão'),
        ('whatsapp', 'WhatsApp Direto'),
        ('site', 'Site da Imobiliária'),
        ('referral', 'Indicação'),
        ('walk_in', 'Balcão / Telefone'),
        ('manual', 'Cadastro Manual'),
    ]

    title = models.CharField(max_length=255, verbose_name='Título do Negócio')
    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='leads',
        verbose_name='Organização',
    )
    client = models.ForeignKey(Person, related_name='leads', on_delete=models.PROTECT, verbose_name='Cliente')
    pipeline = models.ForeignKey(Pipeline, related_name='leads', on_delete=models.CASCADE, verbose_name='Funil')
    stage = models.ForeignKey(Stage, related_name='leads', on_delete=models.PROTECT, verbose_name='Etapa Atual')
    agent = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='leads', verbose_name='Corretor Responsável'
    )
    
    transaction_type = models.CharField(max_length=10, choices=TRANSACTION_TYPES, default='buy', verbose_name='Interesse')
    property_type = models.CharField(max_length=20, choices=PROPERTY_TYPES, default='apartment', verbose_name='Tipo de Imóvel')
    budget = models.DecimalField(max_digits=12, decimal_places=2, default=0.00, verbose_name='Orçamento / Valor Previsto (R$)')
    closed_value = models.DecimalField(max_digits=12, decimal_places=2, blank=True, null=True, verbose_name='Valor Fechado Real (R$)')
    commission_rate = models.DecimalField(max_digits=5, decimal_places=2, blank=True, null=True, verbose_name='Taxa de Comissão Efetiva (%)')
    closed_property = models.ForeignKey(
        Property,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='closed_leads',
        verbose_name='Imóvel Fechado (Vendido/Alugado)',
    )
    closing_notes = models.TextField(
        blank=True,
        default='',
        db_default='',
        verbose_name='Observação de Fechamento',
    )
    preferred_location = models.CharField(max_length=255, blank=True, null=True, verbose_name='Bairro / Região de Busca')
    
    # Imóveis do catálogo que o lead demonstrou interesse
    interested_properties = models.ManyToManyField(
        Property, blank=True, related_name='interested_leads', verbose_name='Imóveis Vinculados / Ofertados'
    )
    
    origin = models.CharField(max_length=30, choices=ORIGIN_CHOICES, default='manual', verbose_name='Origem do Lead')
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='open', verbose_name='Status do Negócio')
    lost_reason = models.CharField(max_length=255, blank=True, null=True, verbose_name='Motivo de Perda / Arquivamento')
    notes = models.TextField(blank=True, null=True, verbose_name='Anotações Rápidas')

    last_contact_at = models.DateTimeField(default=timezone.now, verbose_name='Último Contato Realizado')
    closed_at = models.DateTimeField(blank=True, null=True, verbose_name='Data de Fechamento / Perda')
    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criado em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Lead Imobiliário'
        verbose_name_plural = 'Leads Imobiliários'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['agent', 'status', 'created_at'], name='lead_agent_status_idx'),
            models.Index(fields=['status', 'closed_at'], name='lead_status_closed_idx'),
        ]

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        if self.organization_id is None and (
            update_fields is None
            or 'organization' in update_fields
            or 'organization_id' in update_fields
        ):
            org_id = _resolve_user_org_id(self.agent_id)
            if org_id is None and self.client_id:
                org_id = (
                    Person.objects.filter(pk=self.client_id, organization_id__isnull=False)
                    .values_list('organization_id', flat=True)
                    .first()
                )
            if org_id is not None:
                self.organization_id = org_id
            else:
                self.organization = get_or_create_default_organization()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.title} - {self.client.name} (R$ {self.budget})"

    @property
    def cycle_time_days(self):
        """Calcula o tempo de ciclo em dias (da criação até o fechamento)"""
        end_time = self.closed_at or timezone.now()
        return max(1, (end_time - self.created_at).days)

    @property
    def is_followup_overdue(self):
        """Retorna True se faz mais de 48 horas desde o último contato e o lead continua em aberto"""
        if self.status != 'open':
            return False
        delta = timezone.now() - self.last_contact_at
        return delta.total_seconds() > (48 * 3600)

    @property
    def realized_closed_value(self):
        """Retorna exclusivamente o valor fechado real informado no negócio (ou None)."""
        if self.closed_value is not None:
            return self.closed_value
        return None

    @property
    def realized_commission_rate(self):
        """Retorna exclusivamente a taxa de comissão efetiva do lead, sem fallback estimado."""
        if self.commission_rate is not None:
            return self.commission_rate
        return Decimal('0.00')

    @property
    def realized_commission_value(self):
        """Retorna a comissão realizada quando valor fechado e taxa efetiva estão preenchidos."""
        if self.closed_value is not None and self.commission_rate is not None:
            return (self.closed_value * self.commission_rate / Decimal('100')).quantize(Decimal('0.01'))
        return Decimal('0.00')

    @property
    def effective_closed_value(self):
        """Retorna o valor fechado real ou fallback estimado para o orçamento previsto (compatibilidade legada)."""
        if self.closed_value is not None:
            return self.closed_value
        return self.budget or Decimal('0.00')

    def get_estimated_commission_rate_for_user(self, user=None):
        """
        Retorna a taxa de comissão efetiva do lead ou a primeira taxa acordada de imóvel
        vinculado que o usuário atual esteja autorizado a consultar pela regra de sigilo.
        Retorna None quando não há base autorizada para o cálculo.
        """
        if self.commission_rate is not None:
            return self.commission_rate

        from core.security import can_view_property_commission

        for prop in self.interested_properties.all():
            if prop.agreed_commission_rate is not None:
                if user is None or can_view_property_commission(user, prop):
                    return prop.agreed_commission_rate
        return None

    def get_estimated_commission_value_for_user(self, user=None, *, base_value=None):
        """
        Calcula a comissão estimada respeitando a regra de sigilo da comissão do captador.
        Retorna None quando não há taxa autorizada disponível para o usuário.
        """
        rate = self.get_estimated_commission_rate_for_user(user=user)
        if rate is None:
            return None
        value = self.effective_closed_value if base_value is None else (base_value or Decimal('0.00'))
        if rate > 0:
            return (value * rate / Decimal('100')).quantize(Decimal('0.01'))
        return Decimal('0.00')

    @property
    def estimated_commission_rate(self):
        """Retorna a taxa efetiva do lead ou a primeira taxa acordada nos imóveis de interesse."""
        rate = self.get_estimated_commission_rate_for_user(user=None)
        return rate if rate is not None else Decimal('0.00')

    @property
    def estimated_commission_value(self):
        """Retorna o valor estimado da comissão com base no valor efetivo e taxa estimada."""
        val = self.get_estimated_commission_value_for_user(user=None)
        return val if val is not None else Decimal('0.00')

    @property
    def effective_commission_rate(self):
        """Alias legado que delega para estimated_commission_rate para compatibilidade de callers/serializers."""
        return self.estimated_commission_rate

    @property
    def is_won_closed(self) -> bool:
        """Indica se o lead está encerrado como ganho (status 'won' ou etapa won)."""
        return bool(self.status == 'won' or (self.stage_id is not None and self.stage.stage_type == 'won'))

    @property
    def can_confirm_sale(self) -> bool:
        """Permite confirmar venda apenas quando o lead está em aberto na etapa Proposta."""
        return bool(self.status == 'open' and self.stage_id is not None and self.stage.is_proposal_stage)

    @property
    def agent_display_name(self):
        """Retorna o nome completo/usuário do corretor ou 'Não atribuído'."""
        if not self.agent:
            return 'Não atribuído'
        return self.agent.get_full_name() or self.agent.username

    @property
    def clean_phone(self):
        """Retorna apenas os dígitos do telefone para links"""
        if not self.client_id or not self.client.phone:
            return ""
        return format_whatsapp_phone(self.client.phone)

    @property
    def whatsapp_url(self):
        """Gera link direto para iniciar conversa no WhatsApp com mensagem de boas-vindas"""
        phone = self.clean_phone
        if not phone:
            return "#"
        corretor_nome = (self.agent.get_full_name() or self.agent.username) if self.agent else "nossa equipe"
        msg = f"Olá {self.client.name}, tudo bem? Sou o {corretor_nome} da imobiliária. Vi seu interesse no imóvel '{self.title}' e gostaria de tirar suas dúvidas."
        encoded_msg = urllib.parse.quote(msg)
        return f"https://wa.me/{phone}?text={encoded_msg}"
