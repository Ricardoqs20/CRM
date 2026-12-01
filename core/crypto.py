import base64
import hashlib
import hmac
import logging
import re
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.db import models

logger = logging.getLogger(__name__)

ENC_PREFIX = 'enc::'
_VERSIONED_ENC_RE = re.compile(r'^enc::(v[0-9a-zA-Z_-]+)::(.+)$')
_HKDF_SALT = b'imobicrm-field-encryption-salt-v1'
_HKDF_INFO = b'imobicrm-fernet-at-rest-key'


class DecryptionError(ValueError):
    """Erro explícito quando um valor cifrado não pode ser decifrado com as chaves configuradas."""


def _derive_fernet_key(secret_material: str) -> bytes:
    """Deriva uma chave Fernet URL-safe de 32 bytes via HKDF-SHA256."""
    if not secret_material:
        raise ValueError('Material criptográfico vazio para derivação HKDF.')
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    raw_key = hkdf.derive(secret_material.encode('utf-8'))
    return base64.urlsafe_b64encode(raw_key)


def _normalize_key_entries(raw_value) -> list[str]:
    """Extrai materiais de chave de uma lista/tupla ou string separada por vírgula."""
    if not raw_value:
        return []
    if isinstance(raw_value, str):
        items = raw_value.split(',')
    else:
        items = list(raw_value)
    result = []
    for item in items:
        cleaned = str(item or '').strip()
        if cleaned:
            result.append(cleaned)
    return result


def _get_key_materials() -> list[str]:
    """
    Agrega materiais de chave em ordem de prioridade sem duplicatas:
    1. FIELD_ENCRYPTION_KEYS (lista ou string separada por vírgula)
    2. FIELD_ENCRYPTION_KEY
    3. FIELD_ENCRYPTION_LEGACY_KEYS (opcional)
    4. SECRET_KEY (fallback secundário de rotação suave)
    """
    materials: list[str] = []
    seen: set[str] = set()

    sources = [
        _normalize_key_entries(getattr(settings, 'FIELD_ENCRYPTION_KEYS', None)),
        _normalize_key_entries(getattr(settings, 'FIELD_ENCRYPTION_KEY', '')),
        _normalize_key_entries(getattr(settings, 'FIELD_ENCRYPTION_LEGACY_KEYS', None)),
        _normalize_key_entries(getattr(settings, 'SECRET_KEY', '')),
    ]
    for entries in sources:
        for material in entries:
            if material not in seen:
                seen.add(material)
                materials.append(material)
    return materials


def _get_active_key_version() -> str:
    """Retorna o identificador de versão ativo da chave de criptografia em repouso."""
    return (getattr(settings, 'FIELD_ENCRYPTION_KEY_VERSION', 'v1') or 'v1').strip() or 'v1'


def _get_fernet_instances() -> list[Fernet]:
    """
    Retorna a lista ordenada de instâncias Fernet derivadas das chaves configuradas.
    A primeira instância é a chave primária ativa para novas cifragens.
    """
    return [Fernet(_derive_fernet_key(material)) for material in _get_key_materials()]


def _get_multi_fernet() -> MultiFernet | None:
    """Retorna uma instância MultiFernet combinando todas as chaves configuradas."""
    fernets = _get_fernet_instances()
    if not fernets:
        return None
    return MultiFernet(fernets)


def is_encrypted(val) -> bool:
    """Verifica se a string já possui o prefixo de criptografia em repouso."""
    return isinstance(val, str) and val.startswith(ENC_PREFIX)


def get_encryption_version(val) -> str | None:
    """
    Retorna a tag de versão de um valor cifrado ('v1', 'v2', etc.),
    'legacy' para formato 'enc::<token>' sem versão, ou None se não cifrado.
    """
    if not is_encrypted(val):
        return None
    match = _VERSIONED_ENC_RE.match(val)
    if match:
        return match.group(1)
    return 'legacy'


def encrypt_value(val, *, force_reencrypt: bool = False):
    """
    Criptografa um valor textual usando Fernet (AES-128-CBC + HMAC-SHA256) com versão de chave.
    - Preserva None e strings vazias.
    - Idempotente por padrão: não criptografa novamente valores já criptografados.
    - Com force_reencrypt=True: decifra o valor atual antes de cifrar com a chave/versão ativa.
    """
    if val is None or val == '':
        return val

    text = str(val)
    if is_encrypted(text):
        if not force_reencrypt:
            return text
        text = decrypt_value(text)

    fernets = _get_fernet_instances()
    if not fernets:
        return text

    token = fernets[0].encrypt(text.encode('utf-8')).decode('utf-8')
    return f'{ENC_PREFIX}{_get_active_key_version()}::{token}'


def decrypt_value(val):
    """
    Descriptografa um valor cifrado por encrypt_value() usando MultiFernet (rotação de chaves).
    - Suporta formato versionado ('enc::v1::<token>'), legado ('enc::<token>') e Fernet puro.
    - Suporta leitura retroativa transparente para texto plano legado.
    - Em falha de decifragem de valor cifrado, loga erro sem vazar dados e levanta DecryptionError.
    """
    if val is None or val == '':
        return val

    text = str(val)
    fernets = _get_fernet_instances()

    if text.startswith(ENC_PREFIX):
        match = _VERSIONED_ENC_RE.match(text)
        if match:
            version_tag, raw_token = match.group(1), match.group(2)
        else:
            version_tag, raw_token = 'legacy', text[len(ENC_PREFIX):]

        if not fernets:
            logger.error(
                'Falha ao decifrar campo sensível (versao=%s, chaves_carregadas=%d).',
                version_tag,
                0,
            )
            raise DecryptionError(
                f'Nenhuma chave configurada para decifrar campo sensível (versao={version_tag}).'
            )

        try:
            return MultiFernet(fernets).decrypt(raw_token.encode('utf-8')).decode('utf-8')
        except (InvalidToken, ValueError, TypeError) as exc:
            logger.error(
                'Falha ao decifrar campo sensível (versao=%s, chaves_carregadas=%d).',
                version_tag,
                len(fernets),
            )
            raise DecryptionError(
                f'Falha ao decifrar campo sensível (versao={version_tag}).'
            ) from exc

    # Suporte caso exista token Fernet puro sem prefixo enc::
    if text.startswith('gAAAAA') and len(text) >= 80:
        if not fernets:
            logger.error(
                'Falha ao decifrar campo sensível (versao=%s, chaves_carregadas=%d).',
                'raw_fernet',
                0,
            )
            raise DecryptionError(
                'Nenhuma chave configurada para decifrar campo sensível (versao=raw_fernet).'
            )
        try:
            return MultiFernet(fernets).decrypt(text.encode('utf-8')).decode('utf-8')
        except (InvalidToken, ValueError, TypeError) as exc:
            logger.error(
                'Falha ao decifrar campo sensível (versao=%s, chaves_carregadas=%d).',
                'raw_fernet',
                len(fernets),
            )
            raise DecryptionError(
                'Falha ao decifrar campo sensível (versao=raw_fernet).'
            ) from exc

    # Texto plano legado: leitura retroativa transparente
    return text


def needs_reencryption(raw_val) -> bool:
    """
    Indica se um valor cru armazenado no banco precisa ser cifrado/recifrado:
    - Não vazio e ainda em texto plano (sem prefixo enc::)
    - Versão diferente da versão ativa (FIELD_ENCRYPTION_KEY_VERSION)
    - Cifrado com chave secundária/antiga (chave primária fernets[0] não decifra diretamente)
    """
    if raw_val is None or raw_val == '':
        return False

    text = str(raw_val)
    if not is_encrypted(text):
        return True

    if get_encryption_version(text) != _get_active_key_version():
        return True

    match = _VERSIONED_ENC_RE.match(text)
    if not match:
        return True
    raw_token = match.group(2)

    fernets = _get_fernet_instances()
    if not fernets:
        return True

    try:
        fernets[0].decrypt(raw_token.encode('utf-8'))
        return False
    except (InvalidToken, ValueError, TypeError):
        return True


def reencrypt_value(raw_val) -> tuple[str | None, bool]:
    """
    Recifra um valor cru caso necessário, retornando (valor_final, foi_alterado).
    Propaga DecryptionError se o valor cifrado não puder ser decifrado com as chaves atuais.
    """
    if raw_val in (None, ''):
        return raw_val, False
    if not needs_reencryption(raw_val):
        return str(raw_val), False
    plain = decrypt_value(raw_val)
    new_cipher = encrypt_value(plain, force_reencrypt=True)
    return new_cipher, True


def mask_document(val) -> str:
    """
    Mascara CPF/CNPJ ou documento pessoal para exibição segura em tela (LGPD).
    Exemplos:
      - CPF (11 dígitos): ***.456.789-**
      - CNPJ (14 dígitos): **.345.678/0001-**
    """
    plain = decrypt_value(val)
    if not plain:
        return ''
    plain_str = str(plain).strip()
    if not plain_str:
        return ''

    digits = re.sub(r'\D', '', plain_str)
    if len(digits) == 11:
        return f'***.{digits[3:6]}.{digits[6:9]}-**'
    if len(digits) == 14:
        return f'**.{digits[2:5]}.{digits[5:8]}/{digits[8:12]}-**'

    if len(plain_str) <= 4:
        return '*' * len(plain_str)
    return f"{'*' * (len(plain_str) - 4)}{plain_str[-4:]}"


def mask_email(val) -> str:
    """Mascara endereço de e-mail para exibição reduzida."""
    plain = decrypt_value(val)
    if not plain or '@' not in str(plain):
        return str(plain or '')
    local, domain = str(plain).split('@', 1)
    if len(local) <= 2:
        masked_local = local[:1] + '***'
    else:
        masked_local = local[:2] + '***'
    return f'{masked_local}@{domain}'


def _get_blind_index_key() -> str:
    """
    Retorna a chave dedicada para blind index (FIELD_BLIND_INDEX_KEY), fazendo fallback
    estável para SECRET_KEY (nunca FIELD_ENCRYPTION_KEY) ou chave padrão local.
    """
    dedicated = str(getattr(settings, 'FIELD_BLIND_INDEX_KEY', '') or '').strip()
    if dedicated:
        return dedicated
    secret_key = str(getattr(settings, 'SECRET_KEY', '') or '').strip()
    if secret_key:
        return secret_key
    return 'imobicrm-default-blind-index-key'


def compute_blind_index(val) -> str:
    """Calcula blind index determinístico (HMAC-SHA256) sobre dígitos de CPF/CNPJ."""
    digits = re.sub(r'\D', '', str(val or ''))
    if not digits:
        return ''
    key_material = _get_blind_index_key()
    return hmac.new(
        key_material.encode('utf-8'),
        b'imobicrm-doc-bidx-v1:' + digits.encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()


class EncryptedTextField(models.TextField):
    """Campo TextField com criptografia transparente em repouso via Fernet."""

    def from_db_value(self, value, expression, connection):
        return decrypt_value(value)

    def to_python(self, value):
        val = super().to_python(value)
        return decrypt_value(val)

    def get_db_prep_save(self, value, connection):
        prepared = super().get_db_prep_save(value, connection=connection)
        return encrypt_value(prepared)


class EncryptedCharField(models.CharField):
    """Campo CharField com criptografia transparente em repouso via Fernet."""

    def from_db_value(self, value, expression, connection):
        return decrypt_value(value)

    def to_python(self, value):
        val = super().to_python(value)
        return decrypt_value(val)

    def get_db_prep_save(self, value, connection):
        prepared = super().get_db_prep_save(value, connection=connection)
        return encrypt_value(prepared)
