import re
from datetime import date, datetime, time
from decimal import Decimal, InvalidOperation

from django.utils import timezone


def normalize_phone(phone: str) -> str:
    """Normaliza telefone removendo pontuação, 0 de tronco e DDI +55 (quando aplicável)."""
    raw = str(phone or '').strip()
    if not raw:
        return ''
    if raw.startswith('sem-fone-'):
        return raw
    digits = re.sub(r'\D', '', raw)
    if not digits:
        return raw
    if len(digits) in (11, 12) and digits.startswith('0'):
        digits = digits[1:]
    if digits.startswith('55') and len(digits) in (12, 13):
        digits = digits[2:]
    return digits


def format_whatsapp_phone(phone: str) -> str:
    """Formata telefone com DDI 55 para links wa.me, preservando DDD 55."""
    raw = str(phone or '').strip()
    if not raw or raw.startswith('sem-fone-'):
        return ''
    digits = re.sub(r'\D', '', raw)
    if not digits:
        return ''
    if len(digits) in (11, 12) and digits.startswith('0'):
        digits = digits[1:]
    if len(digits) in (10, 11):
        return f'55{digits}'
    if len(digits) in (12, 13) and digits.startswith('55'):
        return digits
    return digits if len(digits) >= 8 else ''


def parse_brl_decimal(value, default: Decimal = Decimal('0.00')) -> Decimal:
    """
    Converte strings monetárias brasileiras ou numéricas em Decimal válido.
    Exemplos:
      - "500.000" -> Decimal('500000')
      - "1.250.000" -> Decimal('1250000')
      - "1.250,50" -> Decimal('1250.50')
      - "85,50" -> Decimal('85.50')
      - "1250.50" -> Decimal('1250.50')
      - "1.250," -> Decimal('1250')
      - "" / None -> default
    """
    if value is None:
        return default
    if isinstance(value, Decimal):
        return value
    if isinstance(value, (int, float)):
        try:
            return Decimal(str(value))
        except InvalidOperation:
            return default

    raw = str(value).replace('\xa0', '').replace(' ', '').strip()
    if not raw:
        return default

    cleaned = raw.replace('R$', '').strip()
    if cleaned.endswith(','):
        cleaned = cleaned.rstrip(',')
    if not cleaned:
        return default

    if ',' in cleaned and '.' in cleaned:
        # Formato pt-BR completo: 1.250.000,50
        cleaned = cleaned.replace('.', '').replace(',', '.')
    elif ',' in cleaned:
        # Formato com vírgula decimal: 85,50 / 0,50 / 4,75
        cleaned = cleaned.replace(',', '.')
    elif '.' in cleaned:
        parts = cleaned.split('.')
        # Se houver múltiplos pontos (1.250.000) ou exatamente 3 dígitos após o ponto (500.000),
        # trata como separador de milhar brasileiro.
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and parts[1].isdigit()):
            cleaned = ''.join(parts)

    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return default


def format_brl(value, force_cents: bool = False) -> str:
    """
    Formata número no padrão brasileiro com pontos de milhar:
      - 500000 -> "500.000" (ou "500.000,00" se force_cents=True)
      - 500000.50 -> "500.000,50"
    """
    dec = parse_brl_decimal(value, default=Decimal('0.00'))
    is_negative = dec < 0
    dec = abs(dec)

    quantized = dec.quantize(Decimal('0.01'))
    has_cents = (quantized % 1) != 0

    if force_cents or has_cents:
        formatted = f"{quantized:,.2f}".replace(',', 'X').replace('.', ',').replace('X', '.')
    else:
        int_val = int(quantized)
        formatted = f"{int_val:,}".replace(',', '.')

    return f"-{formatted}" if is_negative else formatted


def parse_split_datetime(post_data, field_name: str, *, required: bool = True):
    """
    Monta datetime timezone-aware a partir de campos separados
    `<field_name>_date` (YYYY-MM-DD) e `<field_name>_time` (HH:MM ou HH:MM:SS),
    com fallback para o campo combinado legado `<field_name>`.
    """
    date_str = (post_data.get(f'{field_name}_date') or '').strip() if post_data else ''
    time_str = (post_data.get(f'{field_name}_time') or '').strip() if post_data else ''
    combined = (post_data.get(field_name) or '').strip() if post_data else ''

    if date_str or time_str:
        if not date_str or not time_str:
            raise ValueError('Informe data e hora válidas e completas.')
        try:
            date.fromisoformat(date_str)
            time.fromisoformat(time_str)
            dt = datetime.fromisoformat(f"{date_str}T{time_str}")
        except ValueError as exc:
            raise ValueError('Data ou hora inválida.') from exc
    elif combined:
        sep = 'T' if 'T' in combined else (' ' if ' ' in combined else '')
        if not sep:
            raise ValueError('Data e hora inválidas.')
        date_part, time_part = combined.split(sep, 1)
        if not date_part.strip() or not time_part.strip():
            raise ValueError('Data e hora inválidas.')
        try:
            dt = datetime.fromisoformat(combined)
        except ValueError as exc:
            raise ValueError('Data e hora inválidas.') from exc
    else:
        if required:
            raise ValueError('Data e hora são obrigatórias.')
        return None

    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, timezone.get_current_timezone())
    return dt


def parse_strict_bool(value, default: bool = False) -> bool:
    """
    Converte valores textuais, numéricos ou booleanos de forma estrita,
    evitando que strings como "false" ou "0" sejam avaliadas como True.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if value == 1:
            return True
        if value == 0:
            return False
        return default
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ('true', '1', 'yes', 'sim', 'on'):
            return True
        if s in ('false', '0', 'no', 'nao', 'não', 'off', ''):
            return False
        return default
    return default
