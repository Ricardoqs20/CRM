import urllib.parse
import uuid
from django.db import models
from django.contrib.auth.models import User
from core.crypto import EncryptedTextField
from core.utils import format_brl, format_whatsapp_phone
from .users import Organization, _resolve_user_org_id, get_or_create_default_organization


class CalendarIntegration(models.Model):
    """Integração de Calendário (Google Agenda OAuth2 e Feed Apple Calendar / iCal)"""
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='calendar_integration', verbose_name='Usuário')
    google_access_token = EncryptedTextField(blank=True, null=True, verbose_name='Google Access Token')
    google_refresh_token = EncryptedTextField(blank=True, null=True, verbose_name='Google Refresh Token')
    google_token_expiry = models.DateTimeField(blank=True, null=True, verbose_name='Expiração do Token Google')
    google_calendar_id = models.CharField(max_length=255, default='primary', verbose_name='ID do Calendário Google')
    google_connected = models.BooleanField(default=False, verbose_name='Google Agenda Conectado')
    ical_token = models.UUIDField(default=uuid.uuid4, unique=True, editable=False, verbose_name='Token do Feed iCal/Apple')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Integração de Calendário'
        verbose_name_plural = 'Integrações de Calendários'

    def __str__(self):
        status = "Conectado" if self.google_connected else "Desconectado"
        return f"Calendário de {self.user.username} ({status})"

    def rotate_ical_token(self, save: bool = True):
        """Gera um novo token secreto UUID4 para o feed iCal, revogando imediatamente o anterior."""
        self.ical_token = uuid.uuid4()
        if save:
            self.save(update_fields=['ical_token', 'updated_at'])
        return self.ical_token


class WhatsAppTemplate(models.Model):
    """Modelos de Mensagens Rápidas do WhatsApp com Interpolação de Variáveis"""
    CATEGORY_CHOICES = [
        ('welcome', '👋 Primeiro Contato / Boas-vindas'),
        ('match', '🏠 Apresentação de Imóvel (Match)'),
        ('visit', '📅 Confirmação / Agendamento de Visita'),
        ('credit_doc', '📄 Documentação & Análise de Crédito'),
        ('proposal', '🤝 Proposta & Negociação'),
        ('follow_up', '⏰ Reativação / Follow-up'),
        ('general', '💬 Mensagem Geral'),
    ]

    title = models.CharField(max_length=255, verbose_name='Título do Modelo')
    category = models.CharField(max_length=30, choices=CATEGORY_CHOICES, default='welcome', verbose_name='Categoria')
    content = models.TextField(
        verbose_name='Conteúdo da Mensagem',
        help_text='Tags disponíveis: {nome_cliente}, {primeiro_nome}, {codigo_imovel}, {titulo_imovel}, {bairro}, {valor}, {nome_corretor}, {telefone_corretor}'
    )
    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='whatsapp_templates',
        verbose_name='Organização',
    )
    created_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='whatsapp_templates', verbose_name='Criado por'
    )
    is_global = models.BooleanField(default=False, verbose_name='Modelo Global da Imobiliária')
    is_active = models.BooleanField(default=True, verbose_name='Ativo')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Modelo de Mensagem WhatsApp'
        verbose_name_plural = 'Modelos de Mensagens WhatsApp'
        ordering = ['category', 'title']

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        if self.organization_id is None and (
            update_fields is None or 'organization' in update_fields or 'organization_id' in update_fields
        ):
            org_id = _resolve_user_org_id(self.created_by_id)
            if org_id is not None:
                self.organization_id = org_id
            else:
                self.organization = get_or_create_default_organization()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"[{self.get_category_display()}] {self.title}"

    def render_text(self, lead, property_obj=None, agent=None, *, user=None):
        """Interpola as variáveis dinâmicas com os dados reais do lead e do imóvel autorizado ao usuário."""
        from core.security import can_view_property

        text = self.content
        viewer = user or agent or (lead.agent if lead else None)

        # Dados do Cliente
        client_name = lead.client.name if lead and lead.client and lead.client.name else "Cliente"
        first_name = client_name.split()[0] if client_name.strip() else "Cliente"

        # Imóvel (revalida visibilidade de carteira/equipe para o usuário atual)
        prop = None
        if property_obj is not None:
            if viewer is None or can_view_property(viewer, property_obj):
                prop = property_obj
        elif lead:
            for candidate in lead.interested_properties.all():
                if viewer is None or can_view_property(viewer, candidate):
                    prop = candidate
                    break

        property_code = prop.code if prop else "imóvel selecionado"
        property_title = prop.title if prop else (lead.title if lead else "")
        property_label = f"[{prop.code}] {prop.title}" if prop else (lead.title if lead else "")
        bairro = prop.neighborhood if prop and prop.neighborhood else (lead.preferred_location if lead and lead.preferred_location else "ótima localização")

        # Valor
        want_rent = (lead.transaction_type == 'rent') if lead else (prop.transaction_type == 'rent' if prop else False)
        valor = None
        if prop:
            sale_price = prop.sale_price or 0
            rental_price = prop.rental_price or 0
            if want_rent:
                if rental_price > 0:
                    valor = f"R$ {format_brl(rental_price)}/mês"
                elif sale_price > 0:
                    valor = f"R$ {format_brl(sale_price)}"
            else:
                if sale_price > 0:
                    valor = f"R$ {format_brl(sale_price)}"
                elif rental_price > 0:
                    valor = f"R$ {format_brl(rental_price)}/mês"

        if not valor:
            if lead and lead.budget and lead.budget > 0:
                valor = f"R$ {format_brl(lead.budget)}"
            else:
                valor = "sob consulta"

        # Corretor
        ag = agent or (lead.agent if lead else None)
        agent_name = (ag.get_full_name() or ag.username) if ag else "Nosso consultor"
        agent_phone = ag.profile.phone if ag and hasattr(ag, 'profile') and ag.profile.phone else ""

        # Substituição de Tags
        text = text.replace('{nome_cliente}', client_name)
        text = text.replace('{cliente}', client_name)
        text = text.replace('{nome}', client_name)
        text = text.replace('{primeiro_nome}', first_name)
        text = text.replace('{codigo_imovel}', property_code)
        text = text.replace('{titulo_imovel}', property_title)
        text = text.replace('{titulo}', property_title)
        text = text.replace('{imovel}', property_label)
        text = text.replace('{bairro}', bairro)
        text = text.replace('{valor}', valor)
        text = text.replace('{nome_corretor}', agent_name)
        text = text.replace('{corretor}', agent_name)
        text = text.replace('{telefone_corretor}', agent_phone)

        return text

    def render_url(self, lead, property_obj=None, agent=None, *, user=None):
        """Retorna o link https://wa.me/55... pronto para envio com o texto interpolado"""
        if not lead or not lead.client or not lead.client.phone:
            return "#"

        digits = format_whatsapp_phone(lead.client.phone)
        if not digits:
            return "#"

        rendered_text = self.render_text(lead, property_obj, agent, user=user)
        encoded_msg = urllib.parse.quote(rendered_text)
        return f"https://wa.me/{digits}?text={encoded_msg}"


class WebhookDelivery(models.Model):
    """Registro idempotente de entregas de webhooks de entrada"""
    STATUS_CHOICES = [
        ('processing', 'Em Processamento'),
        ('processed', 'Processado'),
    ]

    source = models.CharField(max_length=64, default='webhook', db_index=True, verbose_name='Origem / Canal')
    external_event_id = models.CharField(max_length=255, verbose_name='ID Externo / Idempotência')
    payload_hash = models.CharField(max_length=64, blank=True, default='', verbose_name='Hash do Payload')
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='processing',
        db_default='processed',
        db_index=True,
        verbose_name='Estado da Entrega',
    )
    lead = models.ForeignKey(
        'core.PropertyLead',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='webhook_deliveries',
        verbose_name='Lead Criado',
    )
    lead_id_snapshot = models.PositiveBigIntegerField(
        null=True,
        blank=True,
        verbose_name='ID do Lead Criado (Snapshot)',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Entrega de Webhook'
        verbose_name_plural = 'Entregas de Webhook'
        constraints = [
            models.UniqueConstraint(fields=['source', 'external_event_id'], name='uniq_webhook_source_event_id'),
        ]
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.source}:{self.external_event_id}"


class PendingCalendarDeletion(models.Model):
    """Pendência persistida para remoção posterior de evento no Google Calendar."""
    REASON_CHOICES = [
        ('lgpd_anonymization', 'Anonimização LGPD'),
        ('agent_reassignment', 'Troca de Corretor'),
        ('visit_canceled', 'Visita Cancelada / Excluída'),
    ]

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='pending_calendar_deletions',
        verbose_name='Usuário',
    )
    visit = models.ForeignKey(
        'core.PropertyVisit',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='pending_calendar_deletions',
        verbose_name='Visita',
    )
    google_event_id = models.CharField(max_length=255, db_index=True, verbose_name='ID do Evento Google')
    calendar_id = models.CharField(max_length=255, default='primary', verbose_name='ID do Calendário')
    origin_calendar_confirmed = models.BooleanField(
        default=True,
        db_default=True,
        verbose_name='Calendário de Origem Confirmado',
    )
    reason = models.CharField(
        max_length=32,
        choices=REASON_CHOICES,
        default='agent_reassignment',
        verbose_name='Motivo',
    )
    last_error = models.TextField(blank=True, default='', verbose_name='Último Erro')
    attempts = models.PositiveIntegerField(default=1, verbose_name='Tentativas')
    resolved = models.BooleanField(default=False, db_index=True, verbose_name='Resolvido')
    resolved_at = models.DateTimeField(null=True, blank=True, verbose_name='Resolvido em')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Exclusão Pendente no Calendário'
        verbose_name_plural = 'Exclusões Pendentes no Calendário'
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'google_event_id', 'calendar_id'],
                condition=models.Q(resolved=False),
                name='uniq_pending_calendar_deletion_user_event_cal',
            ),
        ]
        ordering = ['-created_at']

    def __str__(self):
        status_label = 'Resolvido' if self.resolved else 'Pendente'
        return f"{self.user_id}:{self.google_event_id} ({self.reason} - {status_label})"


class LeadRouterState(models.Model):
    """Estado persistente e transacional da roleta de distribuição de leads"""
    scope = models.CharField(max_length=64, unique=True, default='default', verbose_name='Escopo da Roleta')
    last_agent = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='+',
        verbose_name='Último Corretor Atribuído',
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Estado da Roleta de Leads'
        verbose_name_plural = 'Estados da Roleta de Leads'

    def __str__(self):
        return f"Roleta ({self.scope}) -> {self.last_agent or 'Nenhum'}"
