from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
import re
from urllib.parse import quote

from django.conf import settings

PLAN_INDIVIDUAL_MONTHLY = 'individual_monthly'
PLAN_INDIVIDUAL_ANNUAL = 'individual_annual'
PLAN_AGENCY_MONTHLY = 'agency_monthly'
PLAN_AGENCY_ANNUAL = 'agency_annual'

CYCLE_MONTHLY = 'monthly'
CYCLE_ANNUAL = 'annual'

ACCOUNT_INDIVIDUAL = 'individual'
ACCOUNT_AGENCY = 'agency'

VALID_PLAN_CODES = (
    PLAN_INDIVIDUAL_MONTHLY,
    PLAN_INDIVIDUAL_ANNUAL,
    PLAN_AGENCY_MONTHLY,
    PLAN_AGENCY_ANNUAL,
)

PLAN_CODE_CHOICES = [
    (PLAN_INDIVIDUAL_MONTHLY, 'Individual Mensal'),
    (PLAN_INDIVIDUAL_ANNUAL, 'Individual Anual'),
    (PLAN_AGENCY_MONTHLY, 'Imobiliária Mensal'),
    (PLAN_AGENCY_ANNUAL, 'Imobiliária Anual'),
]

BILLING_CYCLE_CHOICES = [
    (CYCLE_MONTHLY, 'Mensal'),
    (CYCLE_ANNUAL, 'Anual'),
]

DEFAULT_SUPPORT_WHATSAPP_NUMBER = '5598992216778'


def format_brl(value: Decimal | int | float | str) -> str:
    """Formata um valor numérico em padrão monetário brasileiro (ex.: 2.499,90)."""
    dec = Decimal(str(value)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    formatted = f'{dec:,.2f}'
    return formatted.replace(',', 'X').replace('.', ',').replace('X', '.')


def get_support_whatsapp_digits() -> str:
    """Retorna somente os dígitos do número de suporte do WhatsApp configurado."""
    raw = str(getattr(settings, 'SUPPORT_WHATSAPP_NUMBER', DEFAULT_SUPPORT_WHATSAPP_NUMBER) or '')
    digits = re.sub(r'\D+', '', raw)
    return digits or DEFAULT_SUPPORT_WHATSAPP_NUMBER


def build_whatsapp_support_url(message: str = '') -> str:
    """Gera o link oficial https://wa.me/<numero>?text=... para suporte via WhatsApp."""
    digits = get_support_whatsapp_digits()
    base_url = f'https://wa.me/{digits}'
    cleaned_msg = (message or '').strip()
    if cleaned_msg:
        return f'{base_url}?text={quote(cleaned_msg)}'
    return base_url


@dataclass(frozen=True)
class PlanSpec:
    """Especificação imutável de um plano SaaS recorrente do ImobiCRM."""

    code: str
    name: str
    account_type: str
    billing_cycle: str
    price: Decimal
    frequency: int
    frequency_type: str
    seat_limit: int
    reason: str
    highlight_badge: str = ''
    monthly_equivalent: Decimal | None = None
    annual_savings: Decimal | None = None
    discount_percent: Decimal = Decimal('0')

    @property
    def price_brl(self) -> str:
        return format_brl(self.price)

    @property
    def monthly_equivalent_brl(self) -> str:
        val = self.monthly_equivalent if self.monthly_equivalent is not None else self.price
        return format_brl(val)

    @property
    def annual_savings_brl(self) -> str:
        val = self.annual_savings if self.annual_savings is not None else Decimal('0.00')
        return format_brl(val)

    def to_public_dict(self) -> dict:
        return {
            'code': self.code,
            'name': self.name,
            'account_type': self.account_type,
            'billing_cycle': self.billing_cycle,
            'price': float(self.price),
            'price_str': f'{self.price:.2f}',
            'price_brl': self.price_brl,
            'frequency': self.frequency,
            'frequency_type': self.frequency_type,
            'seat_limit': self.seat_limit,
            'reason': self.reason,
            'highlight_badge': self.highlight_badge,
            'monthly_equivalent': float(self.monthly_equivalent or self.price),
            'monthly_equivalent_brl': self.monthly_equivalent_brl,
            'annual_savings': float(self.annual_savings or Decimal('0.00')),
            'annual_savings_brl': self.annual_savings_brl,
            'discount_percent': float(self.discount_percent),
        }


def _decimal_setting(attr_name: str, default: str) -> Decimal:
    raw = getattr(settings, attr_name, None)
    if raw is None:
        return Decimal(default)
    return Decimal(str(raw)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)


def get_plan_catalog() -> dict[str, PlanSpec]:
    """
    Retorna o catálogo completo de planos 100% recorrentes lendo os preços de settings.
    Não inclui plano semestral nem qualquer modalidade avulsa.
    """
    ind_monthly_price = _decimal_setting('MP_INDIVIDUAL_MONTHLY_PRICE', '249.99')
    ind_annual_price = _decimal_setting('MP_INDIVIDUAL_ANNUAL_PRICE', '2499.90')
    ag_monthly_price = _decimal_setting('MP_AGENCY_MONTHLY_PRICE', '2499.99')
    ag_annual_price = _decimal_setting('MP_AGENCY_ANNUAL_PRICE', '24999.90')

    ind_annual_equiv = (ind_annual_price / Decimal('12')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    ind_annual_savings = ((ind_monthly_price * Decimal('12')) - ind_annual_price).quantize(
        Decimal('0.01'), rounding=ROUND_HALF_UP
    )

    ag_annual_equiv = (ag_annual_price / Decimal('12')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    ag_annual_savings = ((ag_monthly_price * Decimal('12')) - ag_annual_price).quantize(
        Decimal('0.01'), rounding=ROUND_HALF_UP
    )

    return {
        PLAN_INDIVIDUAL_MONTHLY: PlanSpec(
            code=PLAN_INDIVIDUAL_MONTHLY,
            name='Plano Individual Mensal',
            account_type=ACCOUNT_INDIVIDUAL,
            billing_cycle=CYCLE_MONTHLY,
            price=ind_monthly_price,
            frequency=1,
            frequency_type='months',
            seat_limit=1,
            reason='ImobiCRM Individual - Assinatura Mensal',
            monthly_equivalent=ind_monthly_price,
        ),
        PLAN_INDIVIDUAL_ANNUAL: PlanSpec(
            code=PLAN_INDIVIDUAL_ANNUAL,
            name='Plano Individual Anual',
            account_type=ACCOUNT_INDIVIDUAL,
            billing_cycle=CYCLE_ANNUAL,
            price=ind_annual_price,
            frequency=12,
            frequency_type='months',
            seat_limit=1,
            reason='ImobiCRM Individual - Assinatura Anual',
            highlight_badge='Ganhe 2 meses grátis',
            monthly_equivalent=ind_annual_equiv,
            annual_savings=max(Decimal('0.00'), ind_annual_savings),
            discount_percent=Decimal('16.67'),
        ),
        PLAN_AGENCY_MONTHLY: PlanSpec(
            code=PLAN_AGENCY_MONTHLY,
            name='Plano Imobiliária Mensal',
            account_type=ACCOUNT_AGENCY,
            billing_cycle=CYCLE_MONTHLY,
            price=ag_monthly_price,
            frequency=1,
            frequency_type='months',
            seat_limit=30,
            reason='ImobiCRM Imobiliária (até 30 corretores) - Assinatura Mensal',
            monthly_equivalent=ag_monthly_price,
        ),
        PLAN_AGENCY_ANNUAL: PlanSpec(
            code=PLAN_AGENCY_ANNUAL,
            name='Plano Imobiliária Anual',
            account_type=ACCOUNT_AGENCY,
            billing_cycle=CYCLE_ANNUAL,
            price=ag_annual_price,
            frequency=12,
            frequency_type='months',
            seat_limit=30,
            reason='ImobiCRM Imobiliária (até 30 corretores) - Assinatura Anual',
            highlight_badge='Ganhe 2 meses grátis',
            monthly_equivalent=ag_annual_equiv,
            annual_savings=max(Decimal('0.00'), ag_annual_savings),
            discount_percent=Decimal('16.67'),
        ),
    }


def get_plan_spec(plan_code: str) -> PlanSpec:
    """Retorna a especificação de um plano recorrente válido ou levanta ValueError."""
    cleaned = str(plan_code or '').strip().lower()
    catalog = get_plan_catalog()
    if cleaned not in catalog:
        raise ValueError(f'Plano inválido ou não suportado: {plan_code!r}.')
    return catalog[cleaned]
