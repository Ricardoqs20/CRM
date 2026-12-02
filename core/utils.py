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


def parse_brl_decimal(
    value,
    default: Decimal = Decimal('0.00'),
    *,
    strict: bool = True,
    allow_negative: bool = False,
) -> Decimal:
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
    def _invalid() -> Decimal:
        if strict:
            raise ValueError(f'Valor monetário inválido: "{value}".')
        return default

    if value is None:
        return default
    if isinstance(value, bool):
        return _invalid()
    if isinstance(value, Decimal):
        if not value.is_finite() or (not allow_negative and value < 0):
            return _invalid()
        return value
    if isinstance(value, (int, float)):
        try:
            dec = Decimal(str(value))
        except (InvalidOperation, ValueError):
            return _invalid()
        if not dec.is_finite() or (not allow_negative and dec < 0):
            return _invalid()
        return dec
    if not isinstance(value, str):
        return _invalid()

    cleaned = re.sub(r'[\s\xa0]+', '', value)
    if not cleaned:
        return default

    sign = ''
    if cleaned.startswith(('+', '-')):
        sign = cleaned[0]
        cleaned = cleaned[1:]

    if cleaned.startswith('R$'):
        cleaned = cleaned[2:]
        if not sign and cleaned.startswith(('+', '-')):
            sign = cleaned[0]
            cleaned = cleaned[1:]

    if not cleaned:
        return default if not sign else _invalid()

    if sign == '-' and not allow_negative:
        return _invalid()

    normalized = None
    if re.fullmatch(r'\d+', cleaned):
        normalized = cleaned
    elif re.fullmatch(r'\d{1,3}(?:\.\d{3})+,\d*', cleaned):
        normalized = cleaned.replace('.', '').replace(',', '.').rstrip('.')
    elif re.fullmatch(r'\d+,\d*', cleaned):
        normalized = cleaned.replace(',', '.').rstrip('.')
    elif re.fullmatch(r'\d{1,3}(?:\.\d{3}){2,}', cleaned):
        normalized = cleaned.replace('.', '')
    elif re.fullmatch(r'\d+\.\d+', cleaned):
        left, right = cleaned.split('.')
        if len(right) == 3 and len(left) <= 3 and int(left) > 0:
            normalized = f'{left}{right}'
        else:
            normalized = cleaned

    if not normalized:
        return _invalid()

    try:
        dec = Decimal(f'{sign}{normalized}')
    except (InvalidOperation, ValueError):
        return _invalid()

    if not dec.is_finite() or (not allow_negative and dec < 0):
        return _invalid()
    return dec


def format_brl(value, force_cents: bool = False) -> str:
    """
    Formata número no padrão brasileiro com pontos de milhar:
      - 500000 -> "500.000" (ou "500.000,00" se force_cents=True)
      - 500000.50 -> "500.000,50"
    """
    dec = parse_brl_decimal(value, default=Decimal('0.00'), strict=False, allow_negative=True)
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


_OTHER_CHOICE_RE = re.compile(r'\boutr[oa]s?\b', re.IGNORECASE)


def format_cep(raw_value: str | None) -> str:
    """Normaliza CEP brasileiro para XXXXX-XXX quando houver 8 dígitos."""
    cleaned = str(raw_value or '').strip()
    if not cleaned:
        return ''
    digits = re.sub(r'\D', '', cleaned)
    if len(digits) == 8:
        return f'{digits[:5]}-{digits[5:8]}'
    return cleaned[:9]


def order_choices_other_last(choices, *, alphabetical: bool = False) -> list[tuple[str, str]]:
    """
    Ordena choices preservando placeholders no topo e mantendo opções 'Outro/Outros'
    sempre ao final da lista.
    """
    placeholders: list[tuple[str, str]] = []
    regulars: list[tuple[str, str]] = []
    others: list[tuple[str, str]] = []

    for val, label in choices:
        if val == '':
            placeholders.append((val, label))
            continue
        val_norm = str(val).strip().lower()
        if val_norm in ('other', 'others', 'outro', 'outros') or _OTHER_CHOICE_RE.search(str(label)):
            others.append((val, label))
        else:
            regulars.append((val, label))

    if alphabetical:
        regulars.sort(key=lambda item: str(item[1]).strip().lower())

    return placeholders + regulars + others


ILLEGAL_XML_CONTROL_CHARS_RE = re.compile(
    r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]'
)


def sanitize_xml_control_chars(value) -> str:
    """Remove caracteres de controle ilegais para XML 1.0 e OpenPyXL (preservando \\t, \\n e \\r)."""
    if value is None:
        return ''
    return ILLEGAL_XML_CONTROL_CHARS_RE.sub('', str(value))
