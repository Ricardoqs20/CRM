from django.db import models
from django.contrib.auth.models import User
from core.crypto import EncryptedTextField, compute_blind_index, mask_document
from core.utils import normalize_phone
from .users import Organization, _resolve_user_org_id, get_or_create_default_organization


class Person(models.Model):
    """Cadastro de Contatos / Clientes / Proprietários"""
    CLIENT_TYPES = [
        ('buyer', 'Comprador'),
        ('renter', 'Inquilino'),
        ('owner', 'Proprietário'),
        ('investor', 'Investidor'),
        ('partner', 'Parceiro / Outro'),
    ]
    LEGAL_BASIS_CHOICES = [
        ('', 'Não informada'),
        ('consent', 'Consentimento do Titular (Art. 7º, I)'),
        ('contract_execution', 'Execução de Contrato / Procedimentos Preliminares (Art. 7º, V)'),
        ('legitimate_interest', 'Legítimo Interesse (Art. 7º, IX)'),
        ('legal_obligation', 'Cumprimento de Obrigação Legal (Art. 7º, II)'),
    ]

    name = models.CharField(max_length=255, verbose_name='Nome Completo')
    email = models.EmailField(blank=True, null=True, verbose_name='E-mail')
    phone = models.CharField(max_length=50, blank=True, default='', verbose_name='Telefone / WhatsApp')
    phone_normalized = models.CharField(
        max_length=32,
        blank=True,
        default='',
        db_index=True,
        editable=False,
        verbose_name='Telefone Normalizado',
    )
    secondary_phone = models.CharField(max_length=50, blank=True, null=True, verbose_name='Telefone Secundário')
    document = EncryptedTextField(blank=True, null=True, verbose_name='CPF / CNPJ')
    document_hash = models.CharField(max_length=64, blank=True, default='', db_index=True, editable=False, verbose_name='Índice Cego Documento')
    cpf = EncryptedTextField(blank=True, null=True, verbose_name='CPF')
    cpf_hash = models.CharField(max_length=64, blank=True, default='', db_index=True, editable=False, verbose_name='Índice Cego CPF')
    profession = models.CharField(max_length=120, blank=True, null=True, verbose_name='Profissão')
    birth_date = models.DateField(blank=True, null=True, verbose_name='Data de Nascimento')
    client_type = models.CharField(max_length=20, choices=CLIENT_TYPES, default='buyer', blank=True, verbose_name='Tipo de Contato')

    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='persons',
        verbose_name='Organização',
    )
    assigned_agent = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='assigned_clients', verbose_name='Corretor Responsável'
    )
    notes = models.TextField(blank=True, null=True, verbose_name='Observações Gerais')

    # Rastreabilidade de Consentimento LGPD (Lei nº 13.709/2018)
    lgpd_consent = models.BooleanField(default=False, verbose_name='Consentimento LGPD')
    lgpd_consent_at = models.DateTimeField(null=True, blank=True, verbose_name='Data do Consentimento LGPD')
    lgpd_origin = models.CharField(max_length=100, blank=True, default='', verbose_name='Origem do Consentimento LGPD')
    lgpd_legal_basis = models.CharField(max_length=40, choices=LEGAL_BASIS_CHOICES, blank=True, default='', verbose_name='Base Legal LGPD')
    lgpd_revoked_at = models.DateTimeField(null=True, blank=True, verbose_name='Data da Revogação LGPD')

    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Criado em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Contato / Cliente'
        verbose_name_plural = 'Contatos e Clientes'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['assigned_agent', 'created_at'], name='person_agent_created_idx'),
            models.Index(fields=['client_type', 'created_at'], name='person_type_created_idx'),
            models.Index(fields=['assigned_agent', 'phone_normalized'], name='person_agent_phone_norm_idx'),
        ]

    def save(self, *args, **kwargs):
        self.phone_normalized = normalize_phone(self.phone)[:32]
        self.document_hash = compute_blind_index(self.document)
        self.cpf_hash = compute_blind_index(self.cpf)
        update_fields = kwargs.get('update_fields')
        if self.organization_id is None and (
            update_fields is None or 'organization' in update_fields or 'organization_id' in update_fields
        ):
            org_id = _resolve_user_org_id(self.assigned_agent_id)
            if org_id is not None:
                self.organization_id = org_id
            else:
                self.organization = get_or_create_default_organization()
        if update_fields is not None:
            uf = set(update_fields)
            if 'phone' in uf:
                uf.add('phone_normalized')
            if 'document' in uf:
                uf.add('document_hash')
            if 'cpf' in uf:
                uf.add('cpf_hash')
            kwargs['update_fields'] = list(uf)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.name} ({self.get_client_type_display()} - {self.phone})"

    @property
    def masked_document(self) -> str:
        """Retorna o CPF/CNPJ mascarado para exibição segura."""
        return mask_document(self.document or self.cpf)

    @property
    def masked_cpf(self) -> str:
        """Retorna o CPF mascarado para exibição segura."""
        return mask_document(self.cpf or self.document)

    @property
    def is_anonymized(self) -> bool:
        """Indica se o titular já teve seus dados pessoais anonimizados via LGPD."""
        return bool(
            (self.name and self.name.startswith('Titular Anonimizado #'))
            or self.lgpd_origin == 'anonimizado_lgpd'
        )


class Company(models.Model):
    """Cadastro de Empresas, Imobiliárias Parceiras e Construtoras"""
    name = models.CharField(max_length=255, verbose_name='Razão Social / Nome')
    trade_name = models.CharField(max_length=255, blank=True, null=True, verbose_name='Nome Fantasia')
    cnpj = EncryptedTextField(blank=True, null=True, verbose_name='CNPJ')
    contact_name = models.CharField(max_length=255, blank=True, null=True, verbose_name='Pessoa de Contato')
    email = models.EmailField(blank=True, null=True, verbose_name='E-mail')
    phone = models.CharField(max_length=50, blank=True, null=True, verbose_name='Telefone')
    notes = models.TextField(blank=True, null=True, verbose_name='Observações')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Empresa / Parceiro'
        verbose_name_plural = 'Empresas e Parceiros'

    def __str__(self):
        return self.trade_name or self.name

    @property
    def masked_cnpj(self) -> str:
        return mask_document(self.cnpj)


class ClientPreference(models.Model):
    """Bloco de Preferências Detalhado do Cliente para Cruzamento (Match)"""
    TRANSACTION_CHOICES = [
        ('buy', 'Compra / Venda'),
        ('rent', 'Locação'),
        ('invest', 'Investimento'),
        ('both', 'Ambos (Compra e Locação)'),
    ]
    PAYMENT_METHODS = [
        ('any', 'Qualquer / Indiferente'),
        ('cash', 'À Vista (Recursos Próprios)'),
        ('financing', 'Financiamento Bancário'),
        ('consortium', 'Consórcio'),
        ('exchange', 'Aceita Permuta'),
        ('installments', 'Parcelamento Direto / Construtora'),
    ]
    LEGACY_PAYMENT_METHOD_MAP = {
        'trade_in': 'exchange',
        'installment': 'installments',
    }

    person = models.OneToOneField(Person, on_delete=models.CASCADE, related_name='preferences', verbose_name='Cliente')
    transaction_type = models.CharField(max_length=10, choices=TRANSACTION_CHOICES, default='buy', verbose_name='Tipo de Negócio')

    # Preferência de tipologia (ex: ['apartment', 'house', 'penthouse'])
    property_types = models.JSONField(default=list, blank=True, verbose_name='Tipos de Imóveis de Interesse')

    # Bairros/regiões aceitos (ex: ["Ponta D'Areia", "Renascença", "Calhau"])
    preferred_locations = models.JSONField(default=list, blank=True, verbose_name='Bairros / Regiões de Interesse')

    # Faixa de Preço
    min_price = models.DecimalField(max_digits=12, decimal_places=2, default=0.00, verbose_name='Preço Mínimo (R$)')
    max_price = models.DecimalField(max_digits=12, decimal_places=2, default=0.00, verbose_name='Preço Máximo (R$)')

    # Condição de Pagamento
    payment_method = models.CharField(max_length=20, choices=PAYMENT_METHODS, default='any', verbose_name='Forma de Pagamento Preferida')

    # Características Físicas Mínimas
    min_bedrooms = models.PositiveIntegerField(default=0, verbose_name='Mínimo de Quartos')
    min_suites = models.PositiveIntegerField(default=0, verbose_name='Mínimo de Suítes')
    min_bathrooms = models.PositiveIntegerField(default=0, verbose_name='Mínimo de Banheiros')
    min_parking_spaces = models.PositiveIntegerField(default=0, verbose_name='Mínimo de Vagas')
    min_area_m2 = models.DecimalField(max_digits=8, decimal_places=2, default=0.00, verbose_name='Metragem Mínima (m²)')

    # Diferenciais / Exigências
    pets_allowed = models.BooleanField(default=False, verbose_name='Aceita Pet (Obrigatório)')
    gourmet_balcony = models.BooleanField(default=False, verbose_name='Varanda Gourmet (Obrigatório)')
    pool_or_leisure = models.BooleanField(default=False, verbose_name='Lazer Completo no Condomínio')
    morning_sun = models.BooleanField(default=False, verbose_name='Sol da Manhã (Nascente)')
    elevator = models.BooleanField(default=False, verbose_name='Precisa de Elevador')

    # Filtros customizados pelo próprio corretor (armazenados dinamicamente)
    custom_filters = models.JSONField(default=dict, blank=True, verbose_name='Filtros Customizados do Corretor')

    # Notas comportamentais
    notes = models.TextField(blank=True, null=True, verbose_name='Observações Comportamentais / Específicas')

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Preferência do Cliente'
        verbose_name_plural = 'Preferências dos Clientes'

    @classmethod
    def normalize_preference_values(cls, transaction_type: str | None, payment_method: str | None) -> tuple[str, str]:
        """Normaliza códigos de finalidade e forma de pagamento, mapeando valores legados."""
        tx = (transaction_type or 'buy').strip()
        if tx not in dict(cls.TRANSACTION_CHOICES):
            tx = 'buy'
        pm = (payment_method or 'any').strip()
        pm = cls.LEGACY_PAYMENT_METHOD_MAP.get(pm, pm)
        if pm not in dict(cls.PAYMENT_METHODS):
            pm = 'any'
        return tx, pm

    def save(self, *args, **kwargs):
        self.transaction_type, self.payment_method = self.normalize_preference_values(
            self.transaction_type,
            self.payment_method,
        )
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Preferências de {self.person.name} ({self.get_transaction_type_display()})"
