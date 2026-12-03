import contextvars
import logging
import os
import re
from contextlib import contextmanager
from io import BytesIO

from PIL import Image, UnidentifiedImageError
from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile
from django.db import IntegrityError, models, transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.contrib.auth.models import User
from core.utils import format_cep
from .clients import Person
from .users import Organization, _resolve_user_org_id, get_or_create_default_organization

logger = logging.getLogger(__name__)


ALLOWED_IMAGE_FORMATS = {'JPEG', 'PNG', 'WEBP'}
MAX_IMAGE_FILE_SIZE = 10 * 1024 * 1024
MAX_IMAGE_DIMENSION = 10000
MAX_IMAGE_PIXELS = 40_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


def _safe_delete_storage_file(storage, file_name):
    """Remove o arquivo físico do storage tratando falhas de I/O sem interromper o fluxo."""
    if not (storage and file_name):
        return
    try:
        storage.delete(file_name)
    except Exception as exc:
        logger.warning('Falha ao remover arquivo de imagem %s do storage: %s', file_name, exc)


_ACTIVE_STORAGE_TRACKER: contextvars.ContextVar[list | None] = contextvars.ContextVar(
    'property_image_storage_tracker',
    default=None,
)


@contextmanager
def track_property_image_writes():
    """Rastreia arquivos recém-gravados por PropertyImage.save() e remove órfãos em exceção/rollback."""
    parent = _ACTIVE_STORAGE_TRACKER.get()
    if parent is not None:
        yield parent
        return

    written: list[tuple] = []
    token = _ACTIVE_STORAGE_TRACKER.set(written)
    failed = False
    try:
        yield written
    except Exception:
        failed = True
        raise
    finally:
        _ACTIVE_STORAGE_TRACKER.reset(token)
        should_cleanup = failed
        if not should_cleanup:
            try:
                should_cleanup = bool(transaction.get_rollback())
            except Exception:
                should_cleanup = False
        if should_cleanup:
            for st, fname in reversed(written):
                _safe_delete_storage_file(st, fname)


def validate_and_process_property_image(uploaded_file):
    """Valida formato/dimensões/tamanho e normaliza imagem de imóvel para JPEG."""
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

    file_size = getattr(uploaded_file, 'size', None)
    if file_size is not None and file_size > MAX_IMAGE_FILE_SIZE:
        raise ValidationError(
            'Arquivo de imagem inválido ou maior que o limite permitido de 10 MB.'
        )

    if hasattr(uploaded_file, 'seek'):
        uploaded_file.seek(0)

    buf = bytearray()
    if hasattr(uploaded_file, 'chunks'):
        for chunk in uploaded_file.chunks():
            if not chunk:
                continue
            if len(buf) + len(chunk) > MAX_IMAGE_FILE_SIZE:
                raise ValidationError(
                    'Arquivo de imagem inválido ou maior que o limite permitido de 10 MB.'
                )
            buf.extend(chunk)
    else:
        while True:
            chunk = uploaded_file.read(65536)
            if not chunk:
                break
            if len(buf) + len(chunk) > MAX_IMAGE_FILE_SIZE:
                raise ValidationError(
                    'Arquivo de imagem inválido ou maior que o limite permitido de 10 MB.'
                )
            buf.extend(chunk)

    raw = bytes(buf)
    if not raw or len(raw) > MAX_IMAGE_FILE_SIZE:
        raise ValidationError(
            'Arquivo de imagem inválido ou maior que o limite permitido de 10 MB.'
        )

    try:
        with Image.open(BytesIO(raw)) as header_img:
            if header_img.format not in ALLOWED_IMAGE_FORMATS:
                raise ValidationError(
                    'Arquivo de imagem inválido ou corrompido. Envie JPEG, PNG ou WEBP válido.'
                )
            w, h = header_img.size
            if not (
                1 <= w <= MAX_IMAGE_DIMENSION
                and 1 <= h <= MAX_IMAGE_DIMENSION
                and (w * h) <= MAX_IMAGE_PIXELS
            ):
                raise ValidationError(
                    'Arquivo de imagem inválido ou corrompido. Envie JPEG, PNG ou WEBP válido.'
                )
            header_img.verify()

        with Image.open(BytesIO(raw)) as img:
            if img.format not in ALLOWED_IMAGE_FORMATS:
                raise ValidationError(
                    'Arquivo de imagem inválido ou corrompido. Envie JPEG, PNG ou WEBP válido.'
                )
            w, h = img.size
            if not (
                1 <= w <= MAX_IMAGE_DIMENSION
                and 1 <= h <= MAX_IMAGE_DIMENSION
                and (w * h) <= MAX_IMAGE_PIXELS
            ):
                raise ValidationError(
                    'Arquivo de imagem inválido ou corrompido. Envie JPEG, PNG ou WEBP válido.'
                )
            img.load()

            if img.mode in ('RGBA', 'LA') or (img.mode == 'P' and 'transparency' in img.info):
                rgba = img.convert('RGBA')
                background = Image.new('RGB', rgba.size, (255, 255, 255))
                background.paste(rgba, mask=rgba.split()[3])
                img = background
            elif img.mode != 'RGB':
                img = img.convert('RGB')

            max_width = 1600
            if img.width > max_width:
                ratio = max_width / float(img.width)
                new_height = max(1, int(float(img.height) * ratio))
                img = img.resize((max_width, new_height), Image.Resampling.LANCZOS)

            buffer = BytesIO()
            img.save(buffer, format='JPEG', quality=80, optimize=True)
            buffer.seek(0)
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ValidationError(
            'Arquivo de imagem inválido ou corrompido. Envie JPEG, PNG ou WEBP válido.'
        ) from exc

    original_name = getattr(uploaded_file, 'name', '') or 'image.jpg'
    base_name = os.path.splitext(os.path.basename(original_name))[0] or 'image'
    normalized_filename = f'{base_name}.jpg'
    return normalized_filename, ContentFile(buffer.read())

class Property(models.Model):
    """Cadastro Detalhado de Imóveis (Estoque & Captação)"""
    PROPERTY_TYPES = [
        ('apartment', 'Apartamento'),
        ('house', 'Casa / Sobrado'),
        ('penthouse', 'Cobertura'),
        ('land', 'Terreno / Lote'),
        ('studio', 'Flat / Studio'),
        ('commercial_room', 'Sala Comercial'),
        ('commercial', 'Imóvel Comercial'),
        ('inn', 'Pousada'),
        ('hotel', 'Hotel'),
        ('rural', 'Chácara / Fazenda'),
        ('other', 'Outro'),
    ]
    PROPERTY_CODE_PREFIXES = [
        ('AP', 'AP — Apartamento'),
        ('CA', 'CA — Casa'),
        ('TE', 'TE — Terreno'),
        ('FL', 'FL — Flat'),
        ('SC', 'SC — Sala comercial'),
        ('IC', 'IC — Imóvel comercial'),
        ('PO', 'PO — Pousada'),
        ('HT', 'HT — Hotel'),
        ('CH', 'CH — Chácara'),
        ('CO', 'CO — Cobertura'),
        ('OT', 'OT — Outro'),
    ]
    PROPERTY_TYPE_TO_PREFIX = {
        'apartment': 'AP',
        'house': 'CA',
        'land': 'TE',
        'studio': 'FL',
        'commercial_room': 'SC',
        'commercial': 'IC',
        'inn': 'PO',
        'hotel': 'HT',
        'rural': 'CH',
        'penthouse': 'CO',
        'other': 'OT',
    }
    SUN_POSITION_CHOICES = [
        ('morning_sun', 'Sol da Manhã'),
        ('afternoon_sun', 'Sol da Tarde'),
        ('all_day_sun', 'Sol o Dia Todo'),
        ('no_direct_sun', 'Sem Sol Direto'),
    ]
    DIFFERENTIAL_CHOICES = [
        ('pets_allowed', 'Aceita pet'),
        ('near_beach', 'Próximo da praia'),
        ('near_public_transport', 'Próximo de transporte público'),
        ('near_schools', 'Próximo de escolas'),
        ('near_college', 'Próximo de faculdade'),
        ('near_hospital', 'Próximo de hospital'),
        ('near_supermarket', 'Próximo de supermercado'),
        ('near_gym', 'Próximo de academia'),
        ('elevator', 'Elevador'),
        ('furnished', 'Mobiliado'),
    ]
    EXTERNAL_FEATURE_CHOICES = [
        ('churrasqueira', 'Churrasqueira'),
        ('espaco_gourmet', 'Espaço gourmet'),
        ('piscina', 'Piscina'),
        ('academia', 'Academia'),
        ('playground', 'Playground'),
        ('salao_de_jogos', 'Salão de jogos'),
        ('salao_de_festas', 'Salão de festas'),
        ('quadra_poliesportiva', 'Quadra poliesportiva'),
        ('quintal', 'Quintal'),
        ('varanda_gourmet', 'Varanda gourmet'),
        ('varanda', 'Varanda'),
        ('terraco', 'Terraço'),
        ('estacionamento', 'Estacionamento'),
        ('estacionamento_visitante', 'Estacionamento visitante'),
    ]
    TRANSACTION_TYPES = [
        ('sale', 'Venda'),
        ('rent', 'Locação'),
        ('both', 'Venda e Locação'),
    ]
    STATUS_CHOICES = [
        ('available', 'Disponível'),
        ('draft', 'Rascunho / Cadastro Rápido'),
        ('under_negotiation', 'Em Negociação'),
        ('reserved', 'Reservado'),
        ('sold', 'Vendido'),
        ('rented', 'Alugado'),
        ('inactive', 'Inativo / Arquivado'),
    ]

    # Identificação
    code = models.CharField(
        max_length=50,
        blank=True,
        default='',
        verbose_name='Código de Referência (ex: AP0001)',
    )
    title = models.CharField(max_length=255, verbose_name='Título do Anúncio')
    description = models.TextField(blank=True, null=True, verbose_name='Descrição Completa')
    observations = models.TextField(blank=True, default='', db_default='', verbose_name='Observações')
    property_type = models.CharField(max_length=20, choices=PROPERTY_TYPES, default='apartment', verbose_name='Tipo de Imóvel')
    transaction_type = models.CharField(max_length=10, choices=TRANSACTION_TYPES, default='sale', verbose_name='Finalidade')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='available', verbose_name='Status')

    # Valores Financeiros
    sale_price = models.DecimalField(max_digits=12, decimal_places=2, default=0.00, verbose_name='Valor de Venda (R$)')
    rental_price = models.DecimalField(max_digits=12, decimal_places=2, default=0.00, verbose_name='Valor de Locação (R$)')
    condo_fee = models.DecimalField(max_digits=10, decimal_places=2, default=0.00, verbose_name='Condomínio (R$)')
    iptu = models.DecimalField(max_digits=10, decimal_places=2, default=0.00, verbose_name='IPTU Anual / Mensal (R$)')

    # Localização
    building_name = models.CharField(max_length=150, blank=True, null=True, verbose_name='Nome do Edifício / Condomínio')
    street = models.CharField(max_length=255, blank=True, null=True, verbose_name='Endereço / Rua')
    number = models.CharField(max_length=20, blank=True, null=True, verbose_name='Número')
    complement = models.CharField(max_length=100, blank=True, null=True, verbose_name='Complemento / Bloco / Apt')
    neighborhood = models.CharField(max_length=100, verbose_name='Bairro')
    city = models.CharField(max_length=100, default='São Luís', verbose_name='Cidade')
    state = models.CharField(max_length=2, default='MA', verbose_name='UF')
    cep = models.CharField(max_length=9, blank=True, default='', db_default='', verbose_name='CEP')
    zip_code = models.CharField(max_length=20, blank=True, null=True, verbose_name='CEP')

    # Dimensões e Distribuição
    usable_area = models.DecimalField(max_digits=8, decimal_places=2, default=0.00, verbose_name='Área Privativa (m²)')
    total_area = models.DecimalField(max_digits=8, decimal_places=2, default=0.00, verbose_name='Área Total (m²)')
    bedrooms = models.PositiveIntegerField(default=0, verbose_name='Quartos')
    suites = models.PositiveIntegerField(default=0, verbose_name='Suítes')
    bathrooms = models.PositiveIntegerField(default=1, verbose_name='Banheiros')
    parking_spaces = models.PositiveIntegerField(default=0, verbose_name='Vagas de Garagem')
    floor = models.CharField(max_length=30, blank=True, null=True, verbose_name='Andar / Posição')

    # Características e Diferenciais
    pets_allowed = models.BooleanField(default=False, verbose_name='Aceita Pets')
    gourmet_balcony = models.BooleanField(default=False, verbose_name='Varanda Gourmet')
    pool = models.BooleanField(default=False, verbose_name='Piscina')
    gym = models.BooleanField(default=False, verbose_name='Academia')
    elevator = models.BooleanField(default=False, verbose_name='Elevador')
    morning_sun = models.BooleanField(default=False, verbose_name='Sol da Manhã (Nascente)')
    sun_position = models.CharField(max_length=20, choices=SUN_POSITION_CHOICES, blank=True, default='', db_default='', verbose_name='Vista do Sol')
    furnished = models.BooleanField(default=False, verbose_name='Mobiliado / Semi-mobiliado')
    extra_features = models.JSONField(default=list, blank=True, verbose_name='Diferenciais Extras')
    external_features = models.JSONField(default=list, db_default=[], blank=True, verbose_name='Características Externas')

    # Controle de Captação & Proprietário
    organization = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='properties',
        verbose_name='Organização',
    )
    owner = models.ForeignKey(
        Person, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='owned_properties', verbose_name='Proprietário'
    )
    captured_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='captured_properties', verbose_name='Corretor Captador'
    )
    share_with_team = models.BooleanField(default=False, db_default=False, verbose_name='Compartilhar com a equipe')
    is_exclusive = models.BooleanField(default=False, verbose_name='Contrato de Exclusividade')
    exclusivity_start = models.DateField(blank=True, null=True, verbose_name='Início da Exclusividade')
    exclusivity_end = models.DateField(blank=True, null=True, verbose_name='Fim da Exclusividade')
    agreed_commission_rate = models.DecimalField(max_digits=5, decimal_places=2, default=5.00, verbose_name='Comissão Combinada (%)')
    share_owner_contact = models.BooleanField(default=False, verbose_name='Compartilhar Contato do Proprietário com Outros Corretores')
    key_location = models.CharField(max_length=200, default='Portaria', verbose_name='Localização das Chaves')

    created_at = models.DateTimeField(auto_now_add=True, verbose_name='Cadastrado em')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Imóvel'
        verbose_name_plural = 'Imóveis (Estoque)'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['captured_by', 'status', 'created_at'], name='prop_captor_status_idx'),
            models.Index(fields=['status', 'transaction_type'], name='prop_status_tx_idx'),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['organization', 'code'],
                name='uniq_property_organization_code',
            ),
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        deferred = self.get_deferred_fields()
        if self.pk is not None and 'code' not in deferred:
            self._original_code = self.code
        else:
            self._original_code = None

    def __str__(self):
        return f"[{self.code}] {self.title} - {self.neighborhood} (R$ {self.sale_price if self.sale_price > 0 else self.rental_price})"

    @classmethod
    def get_prefix_for_type(cls, property_type: str | None) -> str:
        """Retorna o prefixo de código correspondente ao tipo de imóvel."""
        return cls.PROPERTY_TYPE_TO_PREFIX.get((property_type or '').strip(), 'IM')

    @classmethod
    def _get_max_code_number(cls, clean_prefix: str, organization_id: int | None = None) -> int:
        resolved_org_id = PropertyCodeSequence._resolve_org_id(organization_id)
        pattern = re.compile(rf'{re.escape(clean_prefix)}(\d+)', re.IGNORECASE)
        max_num = 0
        for code in cls.objects.filter(
            organization_id=resolved_org_id,
            code__istartswith=clean_prefix,
        ).values_list('code', flat=True):
            match = pattern.fullmatch(str(code or '').strip())
            if match:
                num = int(match.group(1))
                if num > max_num:
                    max_num = num
        return max_num

    @classmethod
    def get_next_code_for_prefix(cls, prefix: str | None, organization=None) -> str:
        """Retorna a prévia do próximo código sequencial da Organização para um prefixo (ex.: AP0001)."""
        clean_prefix = PropertyCodeSequence.normalize_prefix(prefix)
        org_id = PropertyCodeSequence._resolve_org_id(organization)
        max_existing = cls._get_max_code_number(clean_prefix, organization_id=org_id)
        seq_last = (
            PropertyCodeSequence.objects.filter(organization_id=org_id, prefix=clean_prefix)
            .values_list('last_number', flat=True)
            .first()
            or 0
        )
        return f'{clean_prefix}{max(max_existing, seq_last) + 1:04d}'

    @staticmethod
    def _normalize_feature_list(values) -> list[str]:
        if not values:
            return []
        if isinstance(values, str):
            items = [values]
        elif isinstance(values, (list, tuple, set)):
            items = list(values)
        else:
            return []
        seen: set[str] = set()
        result: list[str] = []
        for item in items:
            cleaned = str(item or '').strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                result.append(cleaned)
        return result

    def save(self, *args, **kwargs):
        update_fields = kwargs.get('update_fields')
        update_fields_set = set(update_fields) if update_fields is not None else None

        if update_fields_set is not None and 'zip_code' in update_fields_set and 'cep' not in update_fields_set:
            formatted_zip = format_cep(self.zip_code)
            self.cep = formatted_zip
            if formatted_zip:
                self.zip_code = formatted_zip
            update_fields_set.add('cep')
        else:
            formatted_cep = format_cep(self.cep)
            if formatted_cep:
                self.cep = formatted_cep
                if not self.zip_code or self.zip_code != formatted_cep:
                    self.zip_code = formatted_cep
            elif self.zip_code:
                self.cep = format_cep(self.zip_code)
            if update_fields_set is not None and ('cep' in update_fields_set or 'zip_code' in update_fields_set):
                update_fields_set.update({'cep', 'zip_code'})

        if update_fields_set is not None and 'morning_sun' in update_fields_set and 'sun_position' not in update_fields_set:
            if self.morning_sun:
                self.sun_position = 'morning_sun'
            elif self.sun_position == 'morning_sun':
                self.sun_position = ''
            update_fields_set.add('sun_position')
        else:
            if self.sun_position == 'morning_sun':
                self.morning_sun = True
            elif self.sun_position in ('afternoon_sun', 'all_day_sun', 'no_direct_sun'):
                self.morning_sun = False
            elif self.morning_sun and not self.sun_position:
                self.sun_position = 'morning_sun'
            if update_fields_set is not None and ('sun_position' in update_fields_set or 'morning_sun' in update_fields_set):
                update_fields_set.update({'sun_position', 'morning_sun'})

        self.extra_features = self._normalize_feature_list(self.extra_features)
        self.external_features = self._normalize_feature_list(self.external_features)

        if self.organization_id is None and (
            update_fields_set is None
            or 'organization' in update_fields_set
            or 'organization_id' in update_fields_set
        ):
            org_id = _resolve_user_org_id(self.captured_by_id)
            if org_id is None and self.owner_id:
                org_id = (
                    Person.objects.filter(pk=self.owner_id, organization_id__isnull=False)
                    .values_list('organization_id', flat=True)
                    .first()
                )
            if org_id is not None:
                self.organization_id = org_id
            else:
                self.organization = get_or_create_default_organization()

        if self._state.adding:
            if not (self.code or '').strip():
                prefix = self.get_prefix_for_type(self.property_type)
                self.code = PropertyCodeSequence.allocate_next_code(self.organization_id, prefix)
                if update_fields_set is not None:
                    update_fields_set.add('code')
        else:
            orig_code = self._original_code
            if orig_code is None and self.pk is not None:
                orig_code = Property.objects.filter(pk=self.pk).values_list('code', flat=True).first()
            if orig_code:
                self.code = orig_code
            if update_fields_set is not None:
                update_fields_set.discard('code')

        if update_fields_set is not None:
            kwargs['update_fields'] = list(update_fields_set)

        super().save(*args, **kwargs)
        self._original_code = self.code

    def get_differential_labels(self) -> list[str]:
        """Retorna rótulos legíveis e sem duplicatas dos diferenciais ativos do imóvel."""
        labels: list[str] = []
        seen: set[str] = set()
        choices_map = dict(self.DIFFERENTIAL_CHOICES)

        def _add(label: str):
            text = str(label or '').strip()
            if text and text not in seen:
                seen.add(text)
                labels.append(text)

        if self.sun_position:
            _add(self.get_sun_position_display())
        elif self.morning_sun:
            _add(dict(self.SUN_POSITION_CHOICES).get('morning_sun', 'Sol da Manhã'))

        if self.pets_allowed:
            _add(choices_map.get('pets_allowed', 'Aceita pet'))
        if self.elevator:
            _add(choices_map.get('elevator', 'Elevador'))
        if self.furnished:
            _add(choices_map.get('furnished', 'Mobiliado'))

        for item in (self.extra_features or []):
            key = str(item or '').strip()
            if not key:
                continue
            _add(choices_map.get(key, key))

        return labels

    def get_external_feature_labels(self) -> list[str]:
        """Retorna rótulos legíveis e sem duplicatas das características externas do imóvel."""
        labels: list[str] = []
        seen: set[str] = set()
        choices_map = dict(self.EXTERNAL_FEATURE_CHOICES)

        def _add(label: str):
            text = str(label or '').strip()
            if text and text not in seen:
                seen.add(text)
                labels.append(text)

        for item in (self.external_features or []):
            key = str(item or '').strip()
            if not key:
                continue
            _add(choices_map.get(key, key))

        if self.pool:
            _add(choices_map.get('piscina', 'Piscina'))
        if self.gym:
            _add(choices_map.get('academia', 'Academia'))
        if self.gourmet_balcony:
            _add(choices_map.get('varanda_gourmet', 'Varanda gourmet'))

        return labels

    def can_view_owner(self, user):
        """Verifica se o usuário pode visualizar os dados de contato do proprietário"""
        from core.security import is_same_organization, is_user_manager

        if not user or not user.is_authenticated:
            return False
        if not is_same_organization(user, self):
            return False
        if is_user_manager(user):
            return True
        if self.captured_by_id is not None and self.captured_by_id == user.id:
            return True
        return False

    @property
    def cover_image(self):
        """Retorna a imagem de capa ou a primeira imagem cadastrada"""
        imgs = list(self.images.all())
        if not imgs:
            return None
        featured = next((img for img in imgs if img.is_featured), None)
        return (featured or imgs[0]).image.url


class PropertyCodeSequence(models.Model):
    """Sequência atômica e isolada por Organização para geração de códigos de imóveis."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name='property_code_sequences',
        verbose_name='Organização',
    )
    prefix = models.CharField(max_length=4, verbose_name='Prefixo')
    last_number = models.PositiveIntegerField(default=0, verbose_name='Último Número Gerado')
    updated_at = models.DateTimeField(auto_now=True, verbose_name='Atualizado em')

    class Meta:
        verbose_name = 'Sequência de Código de Imóvel'
        verbose_name_plural = 'Sequências de Códigos de Imóveis'
        constraints = [
            models.UniqueConstraint(
                fields=['organization', 'prefix'],
                name='uniq_property_code_sequence_org_prefix',
            ),
        ]

    def __str__(self):
        return f'Org #{self.organization_id} [{self.prefix}] -> {self.last_number}'

    @classmethod
    def normalize_prefix(cls, prefix: str | None) -> str:
        return re.sub(r'[^A-Z]', '', str(prefix or '').strip().upper())[:4] or 'AP'

    @classmethod
    def _resolve_org_id(cls, organization_or_id) -> int:
        if organization_or_id is None:
            return get_or_create_default_organization().pk
        if isinstance(organization_or_id, Organization):
            return organization_or_id.pk
        return int(organization_or_id)

    @classmethod
    def allocate_next_code(cls, organization_or_id, prefix: str | None) -> str:
        """
        Aloca o próximo código sequencial de forma transacional e atômica por (organization, prefix).
        Usa select_for_update() para segurança sob concorrência e nunca reutiliza códigos excluídos.
        """
        clean_prefix = cls.normalize_prefix(prefix)
        org_id = cls._resolve_org_id(organization_or_id)
        with transaction.atomic():
            seq = (
                cls.objects.select_for_update()
                .filter(organization_id=org_id, prefix=clean_prefix)
                .first()
            )
            if seq is None:
                try:
                    with transaction.atomic():
                        seq = cls.objects.create(
                            organization_id=org_id,
                            prefix=clean_prefix,
                            last_number=0,
                        )
                except IntegrityError:
                    pass
                seq = cls.objects.select_for_update().get(
                    organization_id=org_id,
                    prefix=clean_prefix,
                )
            max_existing = Property._get_max_code_number(clean_prefix, organization_id=org_id)
            next_num = max(seq.last_number, max_existing) + 1
            seq.last_number = next_num
            seq.save(update_fields=['last_number', 'updated_at'])
            return f'{clean_prefix}{next_num:04d}'


class PropertyImage(models.Model):
    """Fotos do Imóvel"""
    property = models.ForeignKey(Property, on_delete=models.CASCADE, related_name='images', verbose_name='Imóvel')
    image = models.ImageField(upload_to='properties/%Y/%m/', verbose_name='Arquivo de Imagem')
    caption = models.CharField(max_length=255, blank=True, null=True, verbose_name='Legenda / Ambiente')
    is_featured = models.BooleanField(default=False, verbose_name='Foto Principal de Capa')
    order = models.PositiveIntegerField(default=0, verbose_name='Ordem de Exibição')

    class Meta:
        verbose_name = 'Foto do Imóvel'
        verbose_name_plural = 'Fotos dos Imóveis'
        ordering = ['order', 'id']

    def save(self, *args, **kwargs):
        """Valida, converte e redimensiona a imagem usando Pillow antes de salvar."""
        update_fields = kwargs.get('update_fields')
        should_process_image = (
            (update_fields is None or 'image' in update_fields)
            and self.image
            and (self._state.adding or not getattr(self.image, '_committed', True))
        )
        old_image_name = None
        old_storage = None
        if should_process_image and not self._state.adding:
            old_image_name = PropertyImage.objects.filter(pk=self.pk).values_list('image', flat=True).first()
            old_storage = self.image.storage

        written_storage = None
        written_name = None
        if should_process_image:
            normalized_name, processed_file = validate_and_process_property_image(self.image)
            self.image.save(normalized_name, processed_file, save=False)
            written_storage = self.image.storage
            written_name = self.image.name

        try:
            super().save(*args, **kwargs)
        except Exception:
            if should_process_image and written_storage and written_name:
                _safe_delete_storage_file(written_storage, written_name)
            raise

        if should_process_image and written_storage and written_name:
            tracker = _ACTIVE_STORAGE_TRACKER.get()
            if tracker is not None:
                tracker.append((written_storage, written_name))

        if old_image_name and old_image_name != self.image.name:
            transaction.on_commit(lambda: _safe_delete_storage_file(old_storage, old_image_name))


@receiver(post_delete, sender=PropertyImage)
def delete_property_image_file_on_commit(sender, instance, **kwargs):
    """Remove o arquivo físico do storage após commit bem-sucedido da exclusão."""
    file_name = instance.image.name if instance.image else ''
    storage = instance.image.storage if instance.image else None
    if not (file_name and storage):
        return

    transaction.on_commit(lambda: _safe_delete_storage_file(storage, file_name))

