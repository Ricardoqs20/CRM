import logging
import os
from io import BytesIO

from PIL import Image, UnidentifiedImageError
from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile
from django.db import models, transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.contrib.auth.models import User
from .clients import Person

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
        ('commercial', 'Sala / Ponto Comercial'),
        ('studio', 'Studio / Flat'),
        ('rural', 'Chácara / Fazenda'),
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
    code = models.CharField(max_length=50, unique=True, verbose_name='Código de Referência (ex: AP0102)')
    title = models.CharField(max_length=255, verbose_name='Título do Anúncio')
    description = models.TextField(blank=True, null=True, verbose_name='Descrição Completa')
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
    furnished = models.BooleanField(default=False, verbose_name='Mobiliado / Semi-mobiliado')
    extra_features = models.JSONField(default=list, blank=True, verbose_name='Diferenciais Extras')

    # Controle de Captação & Proprietário
    owner = models.ForeignKey(
        Person, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='owned_properties', verbose_name='Proprietário'
    )
    captured_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name='captured_properties', verbose_name='Corretor Captador'
    )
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

    def __str__(self):
        return f"[{self.code}] {self.title} - {self.neighborhood} (R$ {self.sale_price if self.sale_price > 0 else self.rental_price})"

    def can_view_owner(self, user):
        """Verifica se o usuário pode visualizar os dados de contato do proprietário"""
        if not user or not user.is_authenticated:
            return False
        if user.is_superuser:
            return True
        if hasattr(user, 'profile') and user.profile.is_manager:
            return True
        if self.captured_by == user:
            return True
        return self.share_owner_contact

    @property
    def cover_image(self):
        """Retorna a imagem de capa ou a primeira imagem cadastrada"""
        imgs = list(self.images.all())
        if not imgs:
            return None
        featured = next((img for img in imgs if img.is_featured), None)
        return (featured or imgs[0]).image.url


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

        if should_process_image:
            normalized_name, processed_file = validate_and_process_property_image(self.image)
            self.image.save(normalized_name, processed_file, save=False)

        super().save(*args, **kwargs)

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

