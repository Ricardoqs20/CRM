import urllib.parse
from django.db import IntegrityError, models, transaction
from django.contrib.auth.models import User
from django.utils import timezone
from core.utils import format_whatsapp_phone
from .leads import PropertyLead
from .properties import Property
from .users import Organization, _resolve_user_org_id, get_or_create_default_organization

class PropertyVisit(models.Model):
    """Gestão de Visitas a Imóveis, Controle de Chaves e Feedback"""
    STATUS_CHOICES = [
        ('scheduled', 'Agendada'),
        ('confirmed', 'Confirmada com Cliente'),
        ('completed', 'Visita Realizada'),
        ('canceled', 'Cancelada'),
        ('no_show', 'Cliente Não Compareceu'),
    ]
    KEY_STATUS_CHOICES = [
        ('concierge', 'Chave na Portaria do Condomínio'),
        ('with_owner', 'Proprietário Recebe no Local'),
        ('at_agency', 'Chave Disponível na Imobiliária'),
        ('with_agent', 'Chave Retirada pelo Corretor'),
        ('returned', 'Chave Devolvida na Imobiliária'),
    ]
    RATING_CHOICES = [
        (1, '⭐ 1 - Muito Fraco / Desistiu'),
        (2, '⭐⭐ 2 - Não Gostou'),
        (3, '⭐⭐⭐ 3 - Razoável / Considera'),
        (4, '⭐⭐⭐⭐ 4 - Gostou Muito'),
        (5, '⭐⭐⭐⭐⭐ 5 - Excelente / Alto Interesse'),
    ]
    GOOGLE_SYNC_STATUS_CHOICES = [
        ('idle', 'Não pendente'),
        ('pending', 'Pendente de sincronização'),
        ('synced', 'Sincronizado'),
        ('failed', 'Falha transitória (aguardando retentativa)'),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='visits',
        verbose_name='Organização',
    )
    lead = models.ForeignKey(PropertyLead, on_delete=models.CASCADE, related_name='visits', verbose_name='Lead / Cliente')
    visit_property = models.ForeignKey(Property, on_delete=models.PROTECT, related_name='visits', verbose_name='Imóvel a Visitar')
    agent = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='visits_conducted', verbose_name='Corretor Acompanhante')
    
    scheduled_date = models.DateTimeField(verbose_name='Data e Hora Agendada')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='scheduled', verbose_name='Status da Visita')
    meeting_point = models.CharField(max_length=255, blank=True, null=True, default='No próprio imóvel', verbose_name='Ponto de Encontro')

    # Controle de Chaves
    key_status = models.CharField(max_length=20, choices=KEY_STATUS_CHOICES, default='concierge', verbose_name='Status da Chave')
    key_withdrawn_at = models.DateTimeField(blank=True, null=True, verbose_name='Chave Retirada em')
    key_returned_at = models.DateTimeField(blank=True, null=True, verbose_name='Chave Devolvida em')
    key_notes = models.CharField(max_length=255, blank=True, null=True, verbose_name='Observações da Chave')

    # Registro de Feedback Pós-Visita
    client_rating = models.PositiveSmallIntegerField(choices=RATING_CHOICES, blank=True, null=True, verbose_name='Avaliação do Cliente')
    feedback_notes = models.TextField(blank=True, null=True, verbose_name='Parecer / O que o cliente achou?')
    will_make_proposal = models.BooleanField(default=False, verbose_name='Cliente fará proposta?')
    proposal_details = models.TextField(blank=True, null=True, verbose_name='Condições ou Valores da Proposta')
    rejection_reason = models.CharField(max_length=255, blank=True, null=True, verbose_name='Motivo de Descarte (Preço, Planta, Localização, etc.)')

    # Sincronização Externa (Google Calendar)
    google_event_id = models.CharField(max_length=255, blank=True, null=True, verbose_name='ID do Evento no Google Agenda')
    google_calendar_id = models.CharField(
        max_length=255,
        blank=True,
        default='',
        db_default='',
        verbose_name='ID do Calendário no Google Agenda',
    )
    google_sync_status = models.CharField(
        max_length=16,
        choices=GOOGLE_SYNC_STATUS_CHOICES,
        default='pending',
        db_default='idle',
        db_index=True,
        verbose_name='Estado de Sincronização Google',
    )
    google_sync_version = models.PositiveIntegerField(
        default=1,
        db_default=1,
        verbose_name='Versão de Sincronização Google',
    )
    google_sync_attempts = models.PositiveIntegerField(
        default=0,
        db_default=0,
        verbose_name='Tentativas de Sincronização Google',
    )
    google_sync_last_error = models.TextField(
        blank=True,
        default='',
        db_default='',
        verbose_name='Último Erro de Sincronização Google',
    )
    google_sync_next_retry_at = models.DateTimeField(
        null=True,
        blank=True,
        db_index=True,
        verbose_name='Próxima Retentativa Google',
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Visita a Imóvel'
        verbose_name_plural = 'Visitas a Imóveis'
        ordering = ['-scheduled_date']
        indexes = [
            models.Index(fields=['agent', 'status', 'scheduled_date'], name='visit_agent_status_dt_idx'),
            models.Index(fields=['google_sync_status', 'google_sync_next_retry_at'], name='visit_gsync_status_retry_idx'),
        ]

    def save(self, *args, **kwargs):
        sync_only_fields = {
            'google_event_id',
            'google_calendar_id',
            'google_sync_status',
            'google_sync_version',
            'google_sync_attempts',
            'google_sync_last_error',
            'google_sync_next_retry_at',
            'updated_at',
        }
        update_fields = kwargs.get('update_fields')
        is_sync_only_update = (
            update_fields is not None
            and bool(update_fields)
            and set(update_fields).issubset(sync_only_fields)
        )
        if not is_sync_only_update:
            if self._state.adding:
                self.google_sync_version = max(1, int(self.google_sync_version or 1))
            else:
                current_ver = (
                    PropertyVisit.objects.filter(pk=self.pk)
                    .values_list('google_sync_version', flat=True)
                    .first()
                )
                self.google_sync_version = int(current_ver or self.google_sync_version or 0) + 1
            self.google_sync_status = 'pending'
            self.google_sync_last_error = ''
            self.google_sync_next_retry_at = None
            if update_fields is not None:
                uf = set(update_fields)
                uf.update({
                    'google_sync_version',
                    'google_sync_status',
                    'google_sync_last_error',
                    'google_sync_next_retry_at',
                })
                kwargs['update_fields'] = list(uf)
        if self.organization_id is None and (
            update_fields is None
            or 'organization' in update_fields
            or 'organization_id' in update_fields
        ):
            org_id = None
            if self.lead_id:
                org_id = (
                    PropertyLead.objects.filter(pk=self.lead_id, organization_id__isnull=False)
                    .values_list('organization_id', flat=True)
                    .first()
                )
            if org_id is None and self.visit_property_id:
                org_id = (
                    Property.objects.filter(pk=self.visit_property_id, organization_id__isnull=False)
                    .values_list('organization_id', flat=True)
                    .first()
                )
            if org_id is None:
                org_id = _resolve_user_org_id(self.agent_id)
            if org_id is not None:
                self.organization_id = org_id
            else:
                self.organization = get_or_create_default_organization()
        super().save(*args, **kwargs)

    def __str__(self):
        local_dt = timezone.localtime(self.scheduled_date) if timezone.is_aware(self.scheduled_date) else self.scheduled_date
        return f"Visita: {self.visit_property.code} por {self.lead.client.name} em {local_dt.strftime('%d/%m/%Y %H:%M')}"

    @property
    def is_key_overdue(self):
        """
        Retorna True se a chave está com o corretor e:
        - Passou mais de 4 horas desde a retirada, OU
        - Já passou 2 horas após o horário agendado da visita
        """
        if self.key_status != 'with_agent' or not self.key_withdrawn_at:
            return False
        now = timezone.now()
        hours_since_withdrawal = (now - self.key_withdrawn_at).total_seconds() / 3600
        hours_after_visit = (now - self.scheduled_date).total_seconds() / 3600
        return hours_since_withdrawal > 4 or hours_after_visit > 2

    @property
    def client_clean_phone(self):
        """Retorna apenas os dígitos do telefone do cliente para links WhatsApp"""
        phone = self.lead.client.phone if self.lead and self.lead.client else ""
        if not phone:
            return ""
        return format_whatsapp_phone(phone)

    @property
    def whatsapp_confirmation_url(self):
        """
        Gera link para enviar confirmação de visita no WhatsApp do cliente.
        Template: "Olá, [Nome]! Confirmada a nossa visita para o imóvel no [Bairro] ([Endereço]) 
                   no dia [Data] às [Horário]. Te encontro lá!"
        """
        phone = self.client_clean_phone
        if not phone:
            return "#"

        bairro = self.visit_property.neighborhood or "ótima localização"
        endereco = self.visit_property.street or ""
        numero = self.visit_property.number or ""
        local = f"{endereco}, {numero}".strip(', ') if endereco else bairro
        local_dt = timezone.localtime(self.scheduled_date) if timezone.is_aware(self.scheduled_date) else self.scheduled_date
        data = local_dt.strftime('%d/%m/%Y')
        horario = local_dt.strftime('%H:%M')
        ponto = self.meeting_point or "no próprio imóvel"

        msg = (
            f"Olá, {self.lead.client.name}! "
            f"Confirmada a nossa visita para o imóvel no {bairro} ({local}) "
            f"no dia {data} às {horario}. "
            f"Ponto de encontro: {ponto}. Te encontro lá! 🏠"
        )

        encoded_msg = urllib.parse.quote(msg)
        return f"https://wa.me/{phone}?text={encoded_msg}"

    @property
    def is_feedback_pending(self):
        """Retorna True se a visita foi realizada mas o feedback ainda não foi preenchido"""
        return self.status == 'completed' and self.client_rating is None

    @property
    def is_past(self):
        """Retorna True se o horário agendado já passou"""
        return self.scheduled_date < timezone.now()


class KeyCustodyConflictError(ValueError):
    """Erro de conflito operacional na custódia transacional da chave do imóvel."""
    pass


class PropertyKeyCustody(models.Model):
    """Estado atual da custódia da chave física de um imóvel."""
    STATUS_CHOICES = [
        ('available', 'Disponível na Imobiliária / Portaria'),
        ('with_agent', 'Em Posse do Corretor'),
    ]

    property = models.OneToOneField(
        Property,
        on_delete=models.PROTECT,
        related_name='key_custody',
        verbose_name='Imóvel',
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='available',
        verbose_name='Estado Atual da Chave',
    )
    current_holder = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='held_property_keys',
        verbose_name='Corretor em Posse',
    )
    current_visit = models.ForeignKey(
        PropertyVisit,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='active_key_custodies',
        verbose_name='Visita Vinculada',
    )
    withdrawn_at = models.DateTimeField(null=True, blank=True, verbose_name='Última Retirada em')
    returned_at = models.DateTimeField(null=True, blank=True, verbose_name='Última Devolução em')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Custódia de Chave do Imóvel'
        verbose_name_plural = 'Custódias de Chaves dos Imóveis'

    def __str__(self):
        return f"Chave {self.property.code} ({self.get_status_display()})"


class PropertyKeyMovement(models.Model):
    """Histórico imutável de retiradas e devoluções de chaves de imóveis."""
    ACTION_CHOICES = [
        ('withdraw', 'Retirada'),
        ('return', 'Devolução'),
    ]

    custody = models.ForeignKey(
        PropertyKeyCustody,
        on_delete=models.CASCADE,
        related_name='movements',
        verbose_name='Custódia',
    )
    property = models.ForeignKey(
        Property,
        on_delete=models.PROTECT,
        related_name='key_movements',
        verbose_name='Imóvel',
    )
    visit = models.ForeignKey(
        PropertyVisit,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='key_movements',
        verbose_name='Visita',
    )
    action = models.CharField(max_length=16, choices=ACTION_CHOICES, verbose_name='Ação')
    actor = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='key_actions_performed',
        verbose_name='Operador',
    )
    holder = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='key_movements_as_holder',
        verbose_name='Corretor Portador',
    )
    notes = models.CharField(max_length=255, blank=True, default='', verbose_name='Observações')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Movimentação de Chave'
        verbose_name_plural = 'Movimentações de Chaves'
        ordering = ['-created_at', '-id']

    def __str__(self):
        return f"{self.get_action_display()} - {self.property.code} ({self.created_at:%d/%m/%Y %H:%M})"


def _get_or_create_locked_custody(prop):
    """Obtém ou cria a custódia do imóvel sob lock transacional (select_for_update)."""
    try:
        return PropertyKeyCustody.objects.select_for_update().get(property=prop)
    except PropertyKeyCustody.DoesNotExist:
        try:
            with transaction.atomic():
                PropertyKeyCustody.objects.create(property=prop)
        except IntegrityError:
            pass
        return PropertyKeyCustody.objects.select_for_update().get(property=prop)


def withdraw_property_key(
    prop,
    *,
    holder,
    actor=None,
    visit=None,
    notes='',
    withdrawn_at=None,
    sync_visit=True,
):
    """Registra a retirada transacional da chave de um imóvel, impedindo dupla retirada."""
    if not holder:
        raise KeyCustodyConflictError('Informe o corretor responsável pela retirada da chave.')

    with transaction.atomic():
        custody = _get_or_create_locked_custody(prop)
        if custody.status == 'with_agent':
            if custody.current_holder_id == holder.id:
                raise KeyCustodyConflictError(
                    'A chave deste imóvel já está retirada com você. Registre a devolução antes de nova retirada.'
                )
            holder_name = (
                (custody.current_holder.get_full_name() or custody.current_holder.username)
                if custody.current_holder
                else 'outro corretor'
            )
            raise KeyCustodyConflictError(f'A chave deste imóvel já está em posse de {holder_name}.')

        now = withdrawn_at or timezone.now()
        custody.status = 'with_agent'
        custody.current_holder = holder
        custody.current_visit = visit
        custody.withdrawn_at = now
        custody.save(
            update_fields=['status', 'current_holder', 'current_visit', 'withdrawn_at', 'updated_at']
        )

        movement = PropertyKeyMovement.objects.create(
            custody=custody,
            property=prop,
            visit=visit,
            action='withdraw',
            actor=actor or holder,
            holder=holder,
            notes=(notes or '')[:255],
        )

        if visit is not None and sync_visit:
            visit.key_status = 'with_agent'
            visit.key_withdrawn_at = now
            visit.key_returned_at = None
            visit.save(update_fields=['key_status', 'key_withdrawn_at', 'key_returned_at', 'updated_at'])

        return custody, movement


def return_property_key(
    prop,
    *,
    actor=None,
    visit=None,
    notes='',
    allow_manager_override=False,
    returned_at=None,
    sync_visit=True,
):
    """Registra a devolução transacional da chave de um imóvel."""
    with transaction.atomic():
        custody = _get_or_create_locked_custody(prop)
        if custody.status != 'with_agent':
            raise KeyCustodyConflictError('A chave deste imóvel não consta como retirada no momento.')

        if visit is not None and custody.current_visit_id is not None and custody.current_visit_id != visit.id:
            raise KeyCustodyConflictError(
                'Esta chave foi retirada por outra visita ativa. Registre a devolução na visita correspondente à retirada.'
            )

        if not allow_manager_override and custody.current_holder_id and actor and custody.current_holder_id != actor.id:
            raise KeyCustodyConflictError(
                'Apenas o corretor em posse da chave ou um gestor pode registrar a devolução.'
            )

        target_visit = (
            visit
            if (visit is not None and (custody.current_visit_id is None or custody.current_visit_id == visit.id))
            else custody.current_visit
        )
        prev_holder = custody.current_holder
        now = returned_at or timezone.now()
        custody.status = 'available'
        custody.current_holder = None
        custody.current_visit = None
        custody.returned_at = now
        custody.save(
            update_fields=['status', 'current_holder', 'current_visit', 'returned_at', 'updated_at']
        )

        movement = PropertyKeyMovement.objects.create(
            custody=custody,
            property=prop,
            visit=target_visit,
            action='return',
            actor=actor or prev_holder,
            holder=prev_holder,
            notes=(notes or '')[:255],
        )

        if sync_visit and target_visit is not None:
            target_visit.key_status = 'returned'
            target_visit.key_returned_at = now
            target_visit.save(update_fields=['key_status', 'key_returned_at', 'updated_at'])

        return custody, movement


class PropertyDeletionBlockedError(ValueError):
    """Erro lançado ao tentar excluir/arquivar imóvel com custódia ativa de chave."""
    pass


def delete_or_archive_property(prop) -> tuple[str, Property]:
    """
    Executa exclusão segura ou arquivamento de imóvel protegendo custódia ativa e histórico:
    1. Se houver custódia ativa de chave ('with_agent'), bloqueia com PropertyDeletionBlockedError.
    2. Se houver histórico operacional (visitas ou movimentações de chave), inativa/arquiva o imóvel.
    3. Caso contrário, remove eventual custódia vazia ('available') e exclui o imóvel fisicamente.
    """
    if prop is None or not getattr(prop, 'pk', None):
        raise ValueError('Imóvel inválido para exclusão.')

    with transaction.atomic():
        locked_prop = Property.objects.select_for_update(of=('self',)).get(pk=prop.pk)
        custody = (
            PropertyKeyCustody.objects.select_for_update(of=('self',))
            .filter(property=locked_prop)
            .first()
        )
        has_active_custody = (
            (custody is not None and custody.status == 'with_agent')
            or PropertyVisit.objects.filter(visit_property=locked_prop, key_status='with_agent').exists()
        )
        if has_active_custody:
            raise PropertyDeletionBlockedError(
                f'Não é possível excluir o imóvel {locked_prop.code} enquanto houver chave retirada em custódia ativa.'
            )

        has_history = (
            PropertyVisit.objects.filter(visit_property=locked_prop).exists()
            or PropertyKeyMovement.objects.filter(property=locked_prop).exists()
        )
        if has_history:
            if locked_prop.status != 'inactive':
                locked_prop.status = 'inactive'
                locked_prop.save(update_fields=['status', 'updated_at'])
            return 'archived', locked_prop

        if custody is not None:
            custody.delete()
        locked_prop.delete()
        return 'deleted', locked_prop
