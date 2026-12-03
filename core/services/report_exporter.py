import io
import json
import re
from datetime import date, datetime
from decimal import Decimal
from xml.sax.saxutils import escape as xml_escape

from django.contrib.auth.models import User
from django.core.paginator import Paginator
from django.db.models import Avg, Case, Count, DecimalField, Exists, OuterRef, Q, Sum, Value, When
from django.db.models.functions import Coalesce
from django.utils import timezone

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.models import (
    Activity,
    Person,
    Pipeline,
    Property,
    PropertyLead,
    PropertyVisit,
    Stage,
)
from core.security import (
    filter_queryset_by_organization,
    get_accessible_persons_qs,
    get_organization_users_qs,
    is_user_manager,
)
from core.utils import format_brl, sanitize_xml_control_chars


DATASET_CHOICES = [
    ('overview', 'Visão Geral Consolidada'),
    ('leads', 'Leads / Funil de Vendas'),
    ('properties', 'Imóveis'),
    ('contacts', 'Contatos / Clientes'),
    ('visits', 'Visitas & Controle de Chaves'),
    ('tasks', 'Atividades / Tarefas'),
]

DATASET_MAP = dict(DATASET_CHOICES)

DEFAULT_REPORT_PAGE_SIZE = 25
MAX_XLSX_EXPORT_ROWS = 5000
MAX_PDF_EXPORT_ROWS = 500

PROPERTY_SORT_OPTIONS = [
    ('', 'Padrão (mais recentes)'),
    ('price_desc', 'Maior valor'),
    ('price_asc', 'Menor valor'),
]
PROPERTY_SORT_MAP = dict(PROPERTY_SORT_OPTIONS)

DATASET_SUPPORTED_FILTERS = {
    'overview': {'date', 'agent', 'stage', 'status', 'transaction_type', 'property_type', 'neighborhood', 'q'},
    'leads': {'date', 'agent', 'stage', 'status', 'transaction_type', 'property_type', 'neighborhood', 'q'},
    'properties': {'date', 'agent', 'status', 'transaction_type', 'property_type', 'neighborhood', 'q', 'sort'},
    'contacts': {'date', 'agent', 'status', 'transaction_type', 'q'},
    'visits': {'date', 'agent', 'stage', 'status', 'transaction_type', 'property_type', 'neighborhood', 'q'},
    'tasks': {'date', 'agent', 'stage', 'status', 'neighborhood', 'q'},
}

_LEADS_STATUS_GROUP = ('Leads / Funil', list(PropertyLead.STATUS_CHOICES))
_PROPERTIES_STATUS_GROUP = ('Imóveis', [
    ('available', 'Disponível'),
    ('under_negotiation', 'Em Negociação (Imóvel)'),
    ('reserved', 'Reservado'),
    ('sold', 'Vendido'),
    ('rented', 'Alugado'),
    ('draft', 'Rascunho'),
    ('inactive', 'Inativo / Arquivado'),
])
_VISITS_STATUS_GROUP = ('Visitas', list(PropertyVisit.STATUS_CHOICES))
_TASKS_STATUS_GROUP = ('Tarefas / Atividades', [
    ('pending', 'Pendente'),
    ('overdue', 'Em Atraso'),
    ('completed', 'Concluída'),
])
_CONTACTS_STATUS_GROUP = ('Contatos (Tipo)', list(Person.CLIENT_TYPES))

DATASET_STATUS_GROUPS = {
    'overview': [
        _LEADS_STATUS_GROUP,
        _PROPERTIES_STATUS_GROUP,
        _VISITS_STATUS_GROUP,
        _TASKS_STATUS_GROUP,
        _CONTACTS_STATUS_GROUP,
    ],
    'leads': [_LEADS_STATUS_GROUP],
    'properties': [_PROPERTIES_STATUS_GROUP],
    'contacts': [_CONTACTS_STATUS_GROUP],
    'visits': [_VISITS_STATUS_GROUP],
    'tasks': [_TASKS_STATUS_GROUP],
}

DATASET_DATE_REF_LABELS = {
    'overview': 'Criação/Agendamento/Vencimento (VGV ganho por Fechamento)',
    'leads': 'Criação do Lead (VGV ganho por Fechamento)',
    'properties': 'Cadastro do Imóvel',
    'contacts': 'Cadastro do Contato',
    'visits': 'Data Agendada da Visita',
    'tasks': 'Vencimento da Tarefa',
}

TRANSACTION_FILTER_LABELS = {
    'buy': 'Compra',
    'sale': 'Venda',
    'rent': 'Locação / Aluguel',
    'invest': 'Investimento',
    'both': 'Venda e Locação',
}

STATUS_FILTER_LABELS = {
    # Leads
    'open': 'Em Negociação',
    'won': 'Fechado (Ganho)',
    'lost': 'Perdido (Arquivado)',
    # Imóveis
    'available': 'Disponível',
    'draft': 'Rascunho',
    'under_negotiation': 'Em Negociação',
    'reserved': 'Reservado',
    'sold': 'Vendido',
    'rented': 'Alugado',
    'inactive': 'Inativo / Arquivado',
    # Visitas
    'scheduled': 'Agendada',
    'confirmed': 'Confirmada com Cliente',
    'completed': 'Visita Realizada',
    'canceled': 'Cancelada',
    'no_show': 'Cliente Não Compareceu',
    # Tarefas
    'pending': 'Pendente',
    'overdue': 'Em Atraso',
}

TASK_TYPE_CLEAN_LABELS = {
    'call': 'Ligar para Cliente',
    'visit_followup': 'Follow-up de Visita',
    'document': 'Documentação / Certidões',
    'credit_analysis': 'Análise de Crédito',
    'proposal': 'Elaborar Proposta',
    'general': 'Tarefa Geral',
}

RATING_CLEAN_LABELS = {
    1: '1 - Muito Fraco / Desistiu',
    2: '2 - Não Gostou',
    3: '3 - Razoável / Considera',
    4: '4 - Gostou Muito',
    5: '5 - Excelente / Alto Interesse',
}

NAVY_HEX = '01125B'
ZEBRA_HEX = 'F8FAFC'
BORDER_HEX = 'E2E8F0'
MUTED_HEX = '475569'
CARD_BG_HEX = 'F1F5F9'


def _parse_date(raw_value):
    val = str(raw_value or '').strip()
    if not val:
        return None
    try:
        return datetime.strptime(val, '%Y-%m-%d').date()
    except ValueError:
        return None


def _parse_positive_int(raw_value):
    val = str(raw_value or '').strip()
    if not val or not val.isdigit():
        return None
    return int(val)


def _format_dt(dt_val, with_time=True):
    if not dt_val:
        return '-'
    if isinstance(dt_val, datetime):
        if timezone.is_aware(dt_val):
            dt_val = timezone.localtime(dt_val)
        return dt_val.strftime('%d/%m/%Y %H:%M' if with_time else '%d/%m/%Y')
    return dt_val.strftime('%d/%m/%Y')


def _to_excel_dt(dt_val, with_time=True):
    if not dt_val:
        return None
    if isinstance(dt_val, datetime):
        if timezone.is_aware(dt_val):
            dt_val = timezone.localtime(dt_val)
        dt_val = dt_val.replace(tzinfo=None)
        return dt_val if with_time else dt_val.date()
    if isinstance(dt_val, date):
        return dt_val
    return None


def _format_money(val):
    dec = val if isinstance(val, Decimal) else Decimal(str(val or '0'))
    return f"R$ {format_brl(dec, force_cents=True)}"


def _user_display(user_obj):
    if not user_obj:
        return 'Não atribuído'
    full = (user_obj.get_full_name() or '').strip()
    return full or user_obj.username


def _apply_date_range(qs, field_name, date_from, date_to):
    if date_from:
        qs = qs.filter(**{f'{field_name}__date__gte': date_from})
    if date_to:
        qs = qs.filter(**{f'{field_name}__date__lte': date_to})
    return qs


def _apply_date_range_with_fallback(qs, primary_field, fallback_field, date_from, date_to):
    if not (date_from or date_to):
        return qs
    primary_q = Q(**{f'{primary_field}__isnull': False})
    fallback_q = Q(**{f'{primary_field}__isnull': True})
    if date_from:
        primary_q &= Q(**{f'{primary_field}__date__gte': date_from})
        fallback_q &= Q(**{f'{fallback_field}__date__gte': date_from})
    if date_to:
        primary_q &= Q(**{f'{primary_field}__date__lte': date_to})
        fallback_q &= Q(**{f'{fallback_field}__date__lte': date_to})
    return qs.filter(primary_q | fallback_q)


class _MappedReportPage:
    """Wrapper leve compatível com django.core.paginator.Page para linhas serializadas."""

    def __init__(self, page_obj, mapped_rows):
        self._page_obj = page_obj
        self.object_list = mapped_rows
        self.number = page_obj.number
        self.paginator = page_obj.paginator

    def has_previous(self):
        return self._page_obj.has_previous()

    def has_next(self):
        return self._page_obj.has_next()

    def previous_page_number(self):
        return self._page_obj.previous_page_number()

    def next_page_number(self):
        return self._page_obj.next_page_number()

    def has_other_pages(self):
        return self._page_obj.has_other_pages()

    def start_index(self):
        return self._page_obj.start_index()

    def end_index(self):
        return self._page_obj.end_index()

    def __iter__(self):
        return iter(self.object_list)

    def __len__(self):
        return len(self.object_list)

    def __getitem__(self, index):
        return self.object_list[index]


def _materialize_dataset_rows(
    ordered_qs,
    total_count,
    row_mapper,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    """Pagina ou aplica limite de exportação em SQL e serializa apenas o recorte necessário."""
    mapped_page_obj = None
    truncated = False

    if page is not None:
        paginator = Paginator(ordered_qs, page_size)
        raw_page = paginator.get_page(page)
        items = list(raw_page.object_list)
    elif max_rows is not None:
        truncated = total_count > max_rows
        items = list(ordered_qs[:max_rows])
    else:
        items = list(ordered_qs)

    rows = []
    excel_rows = [] if include_excel_rows else None
    for item in items:
        row, excel_row = row_mapper(item)
        rows.append(row)
        if include_excel_rows:
            excel_rows.append(excel_row)

    if page is not None:
        mapped_page_obj = _MappedReportPage(raw_page, rows)

    return rows, excel_rows, mapped_page_obj, truncated


def _apply_lead_filters(qs, user, filters, *, apply_status=True, date_mode='created'):
    """Aplica isolamento por Organization, Anti-IDOR e filtros de negócio sobre QuerySets de PropertyLead."""
    qs = filter_queryset_by_organization(qs, user)
    is_mgr = filters['is_manager']
    agent_id = filters['agent_id']
    date_from = filters['date_from']
    date_to = filters['date_to']
    stage_id = filters['stage_id']
    status = filters['status']
    transaction_type = filters['transaction_type']
    property_type = filters['property_type']
    neighborhood = filters['neighborhood']
    q = filters['q']

    if not is_mgr:
        qs = qs.filter(agent=user)
    elif agent_id is not None:
        qs = qs.filter(agent_id=agent_id)

    if date_mode == 'closed':
        qs = _apply_date_range_with_fallback(qs, 'closed_at', 'created_at', date_from, date_to)
    else:
        qs = _apply_date_range(qs, 'created_at', date_from, date_to)

    if stage_id is not None:
        qs = qs.filter(stage_id=stage_id)
    if apply_status and status in dict(PropertyLead.STATUS_CHOICES):
        qs = qs.filter(status=status)
    if transaction_type:
        if transaction_type in ('sale', 'buy'):
            qs = qs.filter(transaction_type='buy')
        elif transaction_type == 'both':
            qs = qs.filter(transaction_type__in=['buy', 'rent'])
        elif transaction_type in dict(PropertyLead.TRANSACTION_TYPES):
            qs = qs.filter(transaction_type=transaction_type)
    if property_type:
        if property_type in dict(PropertyLead.PROPERTY_TYPES):
            qs = qs.filter(property_type=property_type)
        elif property_type in dict(Property.PROPERTY_TYPES):
            qs = qs.filter(property_type='other')
    if neighborhood:
        qs = qs.filter(
            Q(preferred_location__icontains=neighborhood)
            | Exists(
                Property.objects.filter(
                    interested_leads=OuterRef('pk'),
                    neighborhood__icontains=neighborhood,
                )
            )
        )
    if q:
        qs = qs.filter(
            Q(title__icontains=q)
            | Q(client__name__icontains=q)
            | Q(client__phone__icontains=q)
            | Q(preferred_location__icontains=q)
            | Q(notes__icontains=q)
        )
    return qs


def _build_filtered_querysets(user, filters):
    """Constrói os QuerySets isolados (Anti-IDOR) e filtrados para cada módulo."""
    is_mgr = filters['is_manager']
    agent_id = filters['agent_id']
    date_from = filters['date_from']
    date_to = filters['date_to']
    stage_id = filters['stage_id']
    status = filters['status']
    transaction_type = filters['transaction_type']
    property_type = filters['property_type']
    neighborhood = filters['neighborhood']
    q = filters['q']

    # 1. Leads (criados no período) e Leads ganhos (fechados no período)
    leads_qs = _apply_lead_filters(
        PropertyLead.objects.select_related('client', 'stage', 'pipeline', 'agent'),
        user,
        filters,
        apply_status=True,
        date_mode='created',
    )
    if status in ('open', 'lost'):
        won_leads_qs = PropertyLead.objects.none()
    else:
        won_leads_qs = _apply_lead_filters(
            PropertyLead.objects.filter(status='won'),
            user,
            filters,
            apply_status=False,
            date_mode='closed',
        )

    # 2. Imóveis
    props_qs = filter_queryset_by_organization(
        Property.objects.select_related('captured_by', 'owner'),
        user,
    )
    if not is_mgr:
        props_qs = props_qs.filter(captured_by=user)
    elif agent_id is not None:
        props_qs = props_qs.filter(captured_by_id=agent_id)
    props_qs = _apply_date_range(props_qs, 'created_at', date_from, date_to)
    if status in dict(Property.STATUS_CHOICES):
        props_qs = props_qs.filter(status=status)
    if transaction_type:
        if transaction_type in ('sale', 'buy'):
            props_qs = props_qs.filter(Q(transaction_type='sale') | Q(transaction_type='both'))
        elif transaction_type == 'rent':
            props_qs = props_qs.filter(Q(transaction_type='rent') | Q(transaction_type='both'))
        elif transaction_type == 'both':
            props_qs = props_qs.filter(transaction_type='both')
    if property_type in dict(Property.PROPERTY_TYPES):
        props_qs = props_qs.filter(property_type=property_type)
    if neighborhood:
        props_qs = props_qs.filter(neighborhood__iexact=neighborhood)
    if q:
        props_qs = props_qs.filter(
            Q(code__icontains=q)
            | Q(title__icontains=q)
            | Q(building_name__icontains=q)
            | Q(neighborhood__icontains=q)
            | Q(street__icontains=q)
        )

    # 3. Contatos
    contacts_qs = get_accessible_persons_qs(user).select_related('assigned_agent').order_by('-created_at')
    if is_mgr and agent_id is not None:
        contacts_qs = contacts_qs.filter(
            Q(assigned_agent_id=agent_id)
            | Q(leads__agent_id=agent_id)
            | Q(owned_properties__captured_by_id=agent_id)
        ).distinct()
    contacts_qs = _apply_date_range(contacts_qs, 'created_at', date_from, date_to)
    if status in dict(Person.CLIENT_TYPES):
        contacts_qs = contacts_qs.filter(client_type=status)
    if transaction_type:
        if transaction_type in ('sale', 'buy'):
            contacts_qs = contacts_qs.filter(preferences__transaction_type__in=['buy', 'both'])
        elif transaction_type == 'rent':
            contacts_qs = contacts_qs.filter(preferences__transaction_type__in=['rent', 'both'])
        elif transaction_type == 'invest':
            contacts_qs = contacts_qs.filter(preferences__transaction_type='invest')
        elif transaction_type == 'both':
            contacts_qs = contacts_qs.filter(preferences__transaction_type='both')
    if q:
        contacts_qs = contacts_qs.filter(
            Q(name__icontains=q)
            | Q(email__icontains=q)
            | Q(phone__icontains=q)
            | Q(profession__icontains=q)
        )

    # 4. Visitas
    visits_qs = filter_queryset_by_organization(
        PropertyVisit.objects.select_related(
            'lead', 'lead__client', 'lead__stage', 'visit_property', 'agent'
        ),
        user,
    )
    if not is_mgr:
        visits_qs = visits_qs.filter(agent=user)
    elif agent_id is not None:
        visits_qs = visits_qs.filter(agent_id=agent_id)
    visits_qs = _apply_date_range(visits_qs, 'scheduled_date', date_from, date_to)
    if stage_id is not None:
        visits_qs = visits_qs.filter(lead__stage_id=stage_id)
    if status in dict(PropertyVisit.STATUS_CHOICES):
        visits_qs = visits_qs.filter(status=status)
    if transaction_type:
        if transaction_type in ('sale', 'buy'):
            visits_qs = visits_qs.filter(visit_property__transaction_type__in=['sale', 'both'])
        elif transaction_type == 'rent':
            visits_qs = visits_qs.filter(visit_property__transaction_type__in=['rent', 'both'])
        elif transaction_type == 'both':
            visits_qs = visits_qs.filter(visit_property__transaction_type='both')
    if property_type in dict(Property.PROPERTY_TYPES):
        visits_qs = visits_qs.filter(visit_property__property_type=property_type)
    if neighborhood:
        visits_qs = visits_qs.filter(visit_property__neighborhood__iexact=neighborhood)
    if q:
        visits_qs = visits_qs.filter(
            Q(lead__client__name__icontains=q)
            | Q(lead__title__icontains=q)
            | Q(visit_property__code__icontains=q)
            | Q(visit_property__title__icontains=q)
            | Q(visit_property__neighborhood__icontains=q)
        )

    # 5. Tarefas / Atividades
    tasks_qs = filter_queryset_by_organization(
        Activity.objects.select_related(
            'assigned_to', 'lead', 'lead__client', 'related_property'
        ),
        user,
    )
    if not is_mgr:
        tasks_qs = tasks_qs.filter(assigned_to=user)
    elif agent_id is not None:
        tasks_qs = tasks_qs.filter(assigned_to_id=agent_id)
    tasks_qs = _apply_date_range(tasks_qs, 'due_date', date_from, date_to)
    if stage_id is not None:
        tasks_qs = tasks_qs.filter(lead__stage_id=stage_id)
    if status == 'completed':
        tasks_qs = tasks_qs.filter(is_completed=True)
    elif status == 'pending':
        tasks_qs = tasks_qs.filter(is_completed=False)
    elif status == 'overdue':
        tasks_qs = tasks_qs.filter(is_completed=False, due_date__lt=timezone.now())
    if neighborhood:
        tasks_qs = tasks_qs.filter(
            Q(related_property__neighborhood__iexact=neighborhood)
            | Q(lead__preferred_location__icontains=neighborhood)
        )
    if q:
        tasks_qs = tasks_qs.filter(
            Q(title__icontains=q)
            | Q(description__icontains=q)
            | Q(lead__client__name__icontains=q)
            | Q(related_property__code__icontains=q)
        )

    return {
        'leads': leads_qs,
        'won_leads': won_leads_qs,
        'properties': props_qs,
        'contacts': contacts_qs,
        'visits': visits_qs,
        'tasks': tasks_qs,
    }


def _build_filter_summary(user, filters):
    dataset = filters['dataset']
    summary = [f"Conjunto: {DATASET_MAP.get(dataset, dataset)}"]

    date_from = filters['date_from']
    date_to = filters['date_to']
    if date_from and date_to:
        summary.append(f"Período: {date_from:%d/%m/%Y} a {date_to:%d/%m/%Y}")
    elif date_from:
        summary.append(f"Período: a partir de {date_from:%d/%m/%Y}")
    elif date_to:
        summary.append(f"Período: até {date_to:%d/%m/%Y}")
    else:
        summary.append('Período: Todo o histórico')

    summary.append(f"Ref. de data: {DATASET_DATE_REF_LABELS[dataset]}")

    if not filters['is_manager']:
        summary.append(f"Corretor: {_user_display(user)}")
    elif filters['agent_id'] is not None:
        agent_obj = get_organization_users_qs(user).filter(pk=filters['agent_id']).first()
        agent_name = _user_display(agent_obj) if agent_obj else f"ID #{filters['agent_id']}"
        summary.append(f"Corretor: {agent_name}")
    else:
        summary.append('Corretor: Todos os Corretores')

    if filters['stage_id'] is not None:
        stg = Stage.objects.filter(pk=filters['stage_id']).first()
        if stg:
            summary.append(f"Etapa: {stg.name}")

    if filters['status']:
        dataset_status_map = {
            val: label
            for _, items in DATASET_STATUS_GROUPS.get(dataset, [])
            for val, label in items
        }
        status_label = dataset_status_map.get(
            filters['status'],
            STATUS_FILTER_LABELS.get(filters['status'], filters['status']),
        )
        summary.append(f"Status: {status_label}")

    if filters['transaction_type']:
        trans_label = TRANSACTION_FILTER_LABELS.get(
            filters['transaction_type'], filters['transaction_type']
        )
        summary.append(f"Finalidade: {trans_label}")

    if filters['property_type']:
        prop_types = {**dict(PropertyLead.PROPERTY_TYPES), **dict(Property.PROPERTY_TYPES)}
        summary.append(f"Tipo: {prop_types.get(filters['property_type'], filters['property_type'])}")

    if filters['neighborhood']:
        summary.append(f"Bairro: {filters['neighborhood']}")

    if filters['q']:
        summary.append(f"Busca: {filters['q']}")

    if dataset == 'properties':
        sort_val = filters.get('sort', '')
        if sort_val and sort_val in PROPERTY_SORT_MAP:
            summary.append(f"Ordenação: {PROPERTY_SORT_MAP[sort_val]}")

    return summary


def _build_audit_filters_metadata(filters: dict) -> dict:
    """Extrai metadados minimizados dos filtros aplicados sem expor busca livre ou PII."""
    applied_keys = []
    if filters.get('date_from'):
        applied_keys.append('date_from')
    if filters.get('date_to'):
        applied_keys.append('date_to')
    if filters.get('agent_id') is not None:
        applied_keys.append('agent')
    if filters.get('stage_id') is not None:
        applied_keys.append('stage')
    if filters.get('status'):
        applied_keys.append('status')
    if filters.get('transaction_type'):
        applied_keys.append('transaction_type')
    if filters.get('property_type'):
        applied_keys.append('property_type')
    if filters.get('neighborhood'):
        applied_keys.append('neighborhood')
    if filters.get('q'):
        applied_keys.append('q')
    if filters.get('sort'):
        applied_keys.append('sort')

    return {
        'applied_keys': applied_keys,
        'search_applied': bool(filters.get('q')),
        'date_range_applied': bool(filters.get('date_from') or filters.get('date_to')),
        'scope': (
            'all_agents'
            if (filters.get('is_manager') and filters.get('agent_id') is None)
            else 'filtered_agent'
        ),
    }


def format_export_audit_details(report: dict, *, export_format: str, actor=None) -> str:
    """Formata metadados minimizados da exportação para gravação segura no SecurityAuditLog."""
    audit_filters = report.get('audit_filters') or {}
    actor_label = (
        getattr(actor, 'username', None)
        or (f'user#{actor.pk}' if getattr(actor, 'pk', None) else 'anonymous')
    )
    payload = {
        'actor': actor_label,
        'dataset': str(report.get('dataset') or ''),
        'dataset_label': str(report.get('dataset_label') or ''),
        'format': str(export_format or '').strip().upper(),
        'exported_count': int(report.get('exported_count', 0)),
        'total_count': int(report.get('total_count', 0)),
        'truncated': bool(report.get('truncated', False)),
        'filters_applied': list(audit_filters.get('applied_keys') or []),
        'search_applied': bool(audit_filters.get('search_applied', False)),
        'scope': str(audit_filters.get('scope') or ''),
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _build_overview_dataset(
    qsets,
    filters,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    leads_qs = qsets['leads']
    won_leads_qs = qsets['won_leads']
    props_qs = qsets['properties']
    contacts_qs = qsets['contacts']
    visits_qs = qsets['visits']
    tasks_qs = qsets['tasks']

    now = timezone.now()

    lead_agg = leads_qs.aggregate(
        total=Count('id'),
        open_cnt=Count('id', filter=Q(status='open')),
        won_cnt=Count('id', filter=Q(status='won')),
        lost_cnt=Count('id', filter=Q(status='lost')),
        vgv_open=Sum('budget', filter=Q(status='open')),
    )
    total_leads = lead_agg['total'] or 0
    open_leads = lead_agg['open_cnt'] or 0
    won_leads = lead_agg['won_cnt'] or 0
    lost_leads = lead_agg['lost_cnt'] or 0
    vgv_open = lead_agg['vgv_open'] or Decimal('0.00')

    if filters.get('status') in ('open', 'lost'):
        vgv_won = Decimal('0.00')
    else:
        won_agg = won_leads_qs.aggregate(
            vgv_won=Sum(Coalesce('closed_value', 'budget')),
        )
        vgv_won = won_agg['vgv_won'] or Decimal('0.00')

    concluded = won_leads + lost_leads
    conv_rate = round((won_leads / concluded) * 100, 1) if concluded > 0 else (
        round((won_leads / total_leads) * 100, 1) if total_leads > 0 else 0.0
    )

    prop_agg = props_qs.aggregate(
        total=Count('id'),
        avail_cnt=Count('id', filter=Q(status='available')),
        closed_cnt=Count('id', filter=Q(status__in=['sold', 'rented'])),
        excl_cnt=Count('id', filter=Q(is_exclusive=True)),
        total_sale=Sum('sale_price'),
    )
    total_props = prop_agg['total'] or 0
    avail_props = prop_agg['avail_cnt'] or 0
    closed_props = prop_agg['closed_cnt'] or 0
    excl_props = prop_agg['excl_cnt'] or 0
    total_sale = prop_agg['total_sale'] or Decimal('0.00')

    contact_agg = contacts_qs.aggregate(
        total=Count('id', distinct=True),
        buyers=Count('id', filter=Q(client_type__in=['buyer', 'investor']), distinct=True),
        owners=Count('id', filter=Q(client_type='owner'), distinct=True),
        lgpd_ok=Count('id', filter=Q(lgpd_consent=True), distinct=True),
    )
    total_contacts = contact_agg['total'] or 0
    buyers_cnt = contact_agg['buyers'] or 0
    owners_cnt = contact_agg['owners'] or 0
    lgpd_ok = contact_agg['lgpd_ok'] or 0

    visit_agg = visits_qs.aggregate(
        total=Count('id'),
        active_cnt=Count('id', filter=Q(status__in=['scheduled', 'confirmed'])),
        completed_cnt=Count('id', filter=Q(status='completed')),
        keys_agent=Count('id', filter=Q(key_status='with_agent')),
    )
    total_visits = visit_agg['total'] or 0
    active_visits = visit_agg['active_cnt'] or 0
    completed_visits = visit_agg['completed_cnt'] or 0
    keys_agent = visit_agg['keys_agent'] or 0

    task_agg = tasks_qs.aggregate(
        total=Count('id'),
        pending_cnt=Count('id', filter=Q(is_completed=False)),
        completed_cnt=Count('id', filter=Q(is_completed=True)),
        overdue_cnt=Count('id', filter=Q(is_completed=False, due_date__lt=now)),
    )
    total_tasks = task_agg['total'] or 0
    pending_tasks = task_agg['pending_cnt'] or 0
    completed_tasks = task_agg['completed_cnt'] or 0
    overdue_tasks = task_agg['overdue_cnt'] or 0

    summary_cards = [
        {'label': 'Leads no Período', 'value': str(total_leads)},
        {'label': 'VGV em Aberto', 'value': _format_money(vgv_open)},
        {'label': 'VGV Ganho (Fechamento)', 'value': _format_money(vgv_won)},
        {'label': 'Imóveis Captados', 'value': str(total_props)},
        {'label': 'Visitas Realizadas / Total', 'value': f"{completed_visits} / {total_visits}"},
        {'label': 'Tarefas Concluídas / Total', 'value': f"{completed_tasks} / {total_tasks}"},
    ]

    columns = [
        'Indicador / Módulo',
        'Total de Registros',
        'Em Aberto / Ativos',
        'Concluídos / Ganhos',
        'Volume Financeiro (R$)',
        'Observação',
    ]
    col_types = ['text', 'int', 'int', 'int', 'currency', 'text']

    raw_items = [
        (
            'Leads / Funil de Vendas',
            total_leads,
            open_leads,
            won_leads,
            vgv_won,
            f"VGV aberto: {_format_money(vgv_open)} | Conversão: {conv_rate}%",
        ),
        (
            'Imóveis em Estoque',
            total_props,
            avail_props,
            closed_props,
            total_sale,
            f"Exclusivos: {excl_props}",
        ),
        (
            'Contatos / Clientes',
            total_contacts,
            buyers_cnt,
            owners_cnt,
            None,
            f"Consentimento LGPD ativo: {lgpd_ok}",
        ),
        (
            'Visitas & Controle de Chaves',
            total_visits,
            active_visits,
            completed_visits,
            None,
            f"Chaves com corretor: {keys_agent}",
        ),
        (
            'Atividades / Tarefas',
            total_tasks,
            pending_tasks,
            completed_tasks,
            None,
            f"Tarefas em atraso: {overdue_tasks}",
        ),
    ]

    pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
    if pipeline:
        stage_stats = {
            row['stage_id']: row
            for row in leads_qs.values('stage_id').annotate(
                cnt=Count('id'),
                total_val=Sum('budget'),
            )
        }
        for stg in Stage.objects.filter(pipeline=pipeline).order_by('order', 'id'):
            st_row = stage_stats.get(stg.id, {})
            cnt = st_row.get('cnt') or 0
            amt = st_row.get('total_val') or Decimal('0.00')
            open_stg = cnt if stg.stage_type == 'open' else 0
            won_stg = cnt if stg.stage_type == 'won' else 0
            raw_items.append((
                f"Etapa do Funil: {stg.name}",
                cnt,
                open_stg,
                won_stg,
                amt,
                stg.get_stage_type_display(),
            ))

    total_count = len(raw_items)
    mapped_page_obj = None
    truncated = False

    def _map_overview_item(item):
        mod, tot, act, done, money_val, obs = item
        money_str = _format_money(money_val) if money_val is not None else '-'
        return (
            [mod, str(tot), str(act), str(done), money_str, obs],
            [mod, int(tot), int(act), int(done), money_val, obs],
        )

    if page is not None:
        paginator = Paginator(raw_items, page_size)
        raw_page = paginator.get_page(page)
        selected_items = list(raw_page.object_list)
    elif max_rows is not None:
        truncated = total_count > max_rows
        selected_items = raw_items[:max_rows]
    else:
        selected_items = raw_items

    rows = []
    excel_rows = [] if include_excel_rows else None
    for item in selected_items:
        row, excel_row = _map_overview_item(item)
        rows.append(row)
        if include_excel_rows:
            excel_rows.append(excel_row)

    if page is not None:
        mapped_page_obj = _MappedReportPage(raw_page, rows)

    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def _build_leads_dataset(
    leads_qs,
    won_leads_qs,
    filters,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    lead_agg = leads_qs.aggregate(
        total=Count('id'),
        open_cnt=Count('id', filter=Q(status='open')),
        won_cnt=Count('id', filter=Q(status='won')),
        vgv_open=Sum('budget', filter=Q(status='open')),
    )
    total_count = lead_agg['total'] or 0
    open_cnt = lead_agg['open_cnt'] or 0
    won_cnt = lead_agg['won_cnt'] or 0
    vgv_open = lead_agg['vgv_open'] or Decimal('0.00')

    if filters.get('status') in ('open', 'lost'):
        vgv_won = Decimal('0.00')
    else:
        won_agg = won_leads_qs.aggregate(
            vgv_won=Sum(Coalesce('closed_value', 'budget')),
        )
        vgv_won = won_agg['vgv_won'] or Decimal('0.00')

    summary_cards = [
        {'label': 'Total de Leads', 'value': str(total_count)},
        {'label': 'Em Negociação', 'value': str(open_cnt)},
        {'label': 'Ganhos', 'value': str(won_cnt)},
        {'label': 'VGV Pipeline (Aberto)', 'value': _format_money(vgv_open)},
        {'label': 'VGV Ganho (Fechamento)', 'value': _format_money(vgv_won)},
    ]

    columns = [
        'ID',
        'Lead / Oportunidade',
        'Cliente',
        'Telefone',
        'Corretor',
        'Etapa',
        'Status',
        'Finalidade',
        'Tipo Imóvel',
        'Região / Bairro',
        'Orçamento (R$)',
        'Origem',
        'Criado em',
    ]
    col_types = [
        'int', 'text', 'text', 'text', 'text', 'text',
        'text', 'text', 'text', 'text', 'currency', 'text', 'datetime',
    ]

    def _map_lead(lead):
        budget = lead.budget or Decimal('0.00')
        created_str = _format_dt(lead.created_at, with_time=True)
        client_name = lead.client.name if lead.client else '-'
        client_phone = (lead.client.phone or '-') if lead.client else '-'
        stage_name = lead.stage.name if lead.stage else '-'
        location = lead.preferred_location or '-'
        row = [
            str(lead.id),
            lead.title,
            client_name,
            client_phone,
            _user_display(lead.agent),
            stage_name,
            lead.get_status_display(),
            lead.get_transaction_type_display(),
            lead.get_property_type_display(),
            location,
            _format_money(budget),
            lead.get_origin_display(),
            created_str,
        ]
        excel_row = [
            int(lead.id),
            lead.title,
            client_name,
            client_phone,
            _user_display(lead.agent),
            stage_name,
            lead.get_status_display(),
            lead.get_transaction_type_display(),
            lead.get_property_type_display(),
            location,
            budget,
            lead.get_origin_display(),
            _to_excel_dt(lead.created_at, with_time=True),
        ]
        return row, excel_row

    rows, excel_rows, mapped_page_obj, truncated = _materialize_dataset_rows(
        leads_qs.order_by('-created_at', '-id'),
        total_count,
        _map_lead,
        page=page,
        page_size=page_size,
        max_rows=max_rows,
        include_excel_rows=include_excel_rows,
    )
    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def _build_properties_dataset(
    props_qs,
    user,
    *,
    sort='',
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    prop_agg = props_qs.aggregate(
        total=Count('id'),
        avail_cnt=Count('id', filter=Q(status='available')),
        excl_cnt=Count('id', filter=Q(is_exclusive=True)),
        total_sale=Sum('sale_price'),
        total_rent=Sum('rental_price'),
    )
    total_count = prop_agg['total'] or 0
    available_cnt = prop_agg['avail_cnt'] or 0
    exclusive_cnt = prop_agg['excl_cnt'] or 0
    total_sale = prop_agg['total_sale'] or Decimal('0.00')
    total_rent = prop_agg['total_rent'] or Decimal('0.00')

    summary_cards = [
        {'label': 'Total de Imóveis', 'value': str(total_count)},
        {'label': 'Disponíveis', 'value': str(available_cnt)},
        {'label': 'Exclusivos', 'value': str(exclusive_cnt)},
        {'label': 'Valor Total Venda', 'value': _format_money(total_sale)},
        {'label': 'Valor Total Locação', 'value': _format_money(total_rent)},
    ]

    columns = [
        'Código',
        'Título',
        'Tipo',
        'Finalidade',
        'Status',
        'Bairro',
        'Cidade / UF',
        'Venda (R$)',
        'Locação (R$)',
        'Área Priv. (m²)',
        'Quartos',
        'Vagas',
        'Captador',
        'Proprietário',
        'Cadastrado',
    ]
    col_types = [
        'text', 'text', 'text', 'text', 'text', 'text', 'text',
        'currency', 'currency', 'decimal', 'int', 'int', 'text', 'text', 'date',
    ]

    def _map_property(prop):
        sale_val = prop.sale_price or Decimal('0.00')
        rent_val = prop.rental_price or Decimal('0.00')
        area_val = prop.usable_area or Decimal('0.00')
        created_str = _format_dt(prop.created_at, with_time=False)
        city_uf = f"{prop.city}/{prop.state}"

        if prop.owner:
            if prop.can_view_owner(user):
                owner_name = prop.owner.name
            else:
                owner_name = 'Restrito'
        else:
            owner_name = '-'

        row = [
            prop.code,
            prop.title,
            prop.get_property_type_display(),
            prop.get_transaction_type_display(),
            prop.get_status_display(),
            prop.neighborhood,
            city_uf,
            _format_money(sale_val),
            _format_money(rent_val),
            f"{area_val:.2f}".replace('.', ','),
            str(prop.bedrooms),
            str(prop.parking_spaces),
            _user_display(prop.captured_by),
            owner_name,
            created_str,
        ]
        excel_row = [
            prop.code,
            prop.title,
            prop.get_property_type_display(),
            prop.get_transaction_type_display(),
            prop.get_status_display(),
            prop.neighborhood,
            city_uf,
            sale_val,
            rent_val,
            float(area_val),
            int(prop.bedrooms),
            int(prop.parking_spaces),
            _user_display(prop.captured_by),
            owner_name,
            _to_excel_dt(prop.created_at, with_time=False),
        ]
        return row, excel_row

    effective_price_expr = Case(
        When(sale_price__gt=0, then='sale_price'),
        When(rental_price__gt=0, then='rental_price'),
        default=Value(Decimal('0.00')),
        output_field=DecimalField(max_digits=12, decimal_places=2),
    )
    if sort == 'price_desc':
        ordered_qs = props_qs.annotate(_effective_price=effective_price_expr).order_by('-_effective_price', '-id')
    elif sort == 'price_asc':
        ordered_qs = props_qs.annotate(_effective_price=effective_price_expr).order_by('_effective_price', '-id')
    else:
        ordered_qs = props_qs.order_by('-created_at', '-id')

    rows, excel_rows, mapped_page_obj, truncated = _materialize_dataset_rows(
        ordered_qs,
        total_count,
        _map_property,
        page=page,
        page_size=page_size,
        max_rows=max_rows,
        include_excel_rows=include_excel_rows,
    )
    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def _build_contacts_dataset(
    contacts_qs,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    contact_agg = contacts_qs.aggregate(
        total=Count('id', distinct=True),
        buyers_cnt=Count('id', filter=Q(client_type__in=['buyer', 'investor']), distinct=True),
        owners_cnt=Count('id', filter=Q(client_type='owner'), distinct=True),
        lgpd_cnt=Count('id', filter=Q(lgpd_consent=True), distinct=True),
    )
    total_count = contact_agg['total'] or 0
    buyers_cnt = contact_agg['buyers_cnt'] or 0
    owners_cnt = contact_agg['owners_cnt'] or 0
    lgpd_cnt = contact_agg['lgpd_cnt'] or 0

    summary_cards = [
        {'label': 'Total de Contatos', 'value': str(total_count)},
        {'label': 'Compradores / Investidores', 'value': str(buyers_cnt)},
        {'label': 'Proprietários', 'value': str(owners_cnt)},
        {'label': 'Consentimento LGPD', 'value': str(lgpd_cnt)},
    ]

    columns = [
        'ID',
        'Nome',
        'Tipo',
        'Telefone',
        'E-mail',
        'Corretor',
        'Consentimento LGPD',
        'Origem LGPD',
        'Cadastrado',
    ]
    col_types = ['int', 'text', 'text', 'text', 'text', 'text', 'text', 'text', 'date']

    def _map_person(person):
        consent_str = 'Sim' if person.lgpd_consent else 'Não'
        created_str = _format_dt(person.created_at, with_time=False)
        row = [
            str(person.id),
            person.name,
            person.get_client_type_display(),
            person.phone or '-',
            person.email or '-',
            _user_display(person.assigned_agent),
            consent_str,
            person.lgpd_origin or '-',
            created_str,
        ]
        excel_row = [
            int(person.id),
            person.name,
            person.get_client_type_display(),
            person.phone or '-',
            person.email or '-',
            _user_display(person.assigned_agent),
            consent_str,
            person.lgpd_origin or '-',
            _to_excel_dt(person.created_at, with_time=False),
        ]
        return row, excel_row

    rows, excel_rows, mapped_page_obj, truncated = _materialize_dataset_rows(
        contacts_qs.order_by('-created_at', '-id'),
        total_count,
        _map_person,
        page=page,
        page_size=page_size,
        max_rows=max_rows,
        include_excel_rows=include_excel_rows,
    )
    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def _build_visits_dataset(
    visits_qs,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    visit_agg = visits_qs.aggregate(
        total=Count('id'),
        scheduled_cnt=Count('id', filter=Q(status__in=['scheduled', 'confirmed'])),
        completed_cnt=Count('id', filter=Q(status='completed')),
        keys_agent_cnt=Count('id', filter=Q(key_status='with_agent')),
        proposal_cnt=Count('id', filter=Q(will_make_proposal=True)),
    )
    total_count = visit_agg['total'] or 0
    scheduled_cnt = visit_agg['scheduled_cnt'] or 0
    completed_cnt = visit_agg['completed_cnt'] or 0
    keys_agent_cnt = visit_agg['keys_agent_cnt'] or 0
    proposal_cnt = visit_agg['proposal_cnt'] or 0

    summary_cards = [
        {'label': 'Total de Visitas', 'value': str(total_count)},
        {'label': 'Agendadas / Confirmadas', 'value': str(scheduled_cnt)},
        {'label': 'Realizadas', 'value': str(completed_cnt)},
        {'label': 'Chaves com Corretor', 'value': str(keys_agent_cnt)},
        {'label': 'Fará Proposta', 'value': str(proposal_cnt)},
    ]

    columns = [
        'ID',
        'Data / Hora',
        'Imóvel',
        'Bairro',
        'Cliente',
        'Corretor',
        'Status',
        'Status da Chave',
        'Avaliação',
        'Fará Proposta',
    ]
    col_types = ['int', 'datetime', 'text', 'text', 'text', 'text', 'text', 'text', 'text', 'text']

    def _map_visit(visit):
        sched_str = _format_dt(visit.scheduled_date, with_time=True)
        prop_label = f"[{visit.visit_property.code}] {visit.visit_property.title}" if visit.visit_property else '-'
        neigh = visit.visit_property.neighborhood if visit.visit_property else '-'
        client_name = visit.lead.client.name if (visit.lead and visit.lead.client) else '-'
        rating_str = RATING_CLEAN_LABELS.get(visit.client_rating, '-') if visit.client_rating else '-'
        proposal_str = 'Sim' if visit.will_make_proposal else 'Não'

        row = [
            str(visit.id),
            sched_str,
            prop_label,
            neigh,
            client_name,
            _user_display(visit.agent),
            visit.get_status_display(),
            visit.get_key_status_display(),
            rating_str,
            proposal_str,
        ]
        excel_row = [
            int(visit.id),
            _to_excel_dt(visit.scheduled_date, with_time=True),
            prop_label,
            neigh,
            client_name,
            _user_display(visit.agent),
            visit.get_status_display(),
            visit.get_key_status_display(),
            rating_str,
            proposal_str,
        ]
        return row, excel_row

    rows, excel_rows, mapped_page_obj, truncated = _materialize_dataset_rows(
        visits_qs.order_by('-scheduled_date', '-id'),
        total_count,
        _map_visit,
        page=page,
        page_size=page_size,
        max_rows=max_rows,
        include_excel_rows=include_excel_rows,
    )
    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def _build_tasks_dataset(
    tasks_qs,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
):
    now = timezone.now()
    task_agg = tasks_qs.aggregate(
        total=Count('id'),
        pending_cnt=Count('id', filter=Q(is_completed=False)),
        overdue_cnt=Count('id', filter=Q(is_completed=False, due_date__lt=now)),
        completed_cnt=Count('id', filter=Q(is_completed=True)),
    )
    total_count = task_agg['total'] or 0
    pending_cnt = task_agg['pending_cnt'] or 0
    overdue_cnt = task_agg['overdue_cnt'] or 0
    completed_cnt = task_agg['completed_cnt'] or 0

    summary_cards = [
        {'label': 'Total de Tarefas', 'value': str(total_count)},
        {'label': 'Pendentes', 'value': str(pending_cnt)},
        {'label': 'Em Atraso', 'value': str(overdue_cnt)},
        {'label': 'Concluídas', 'value': str(completed_cnt)},
    ]

    columns = [
        'ID',
        'Título',
        'Categoria',
        'Prioridade',
        'Responsável',
        'Lead / Cliente',
        'Imóvel',
        'Prazo',
        'Status',
        'Concluída em',
    ]
    col_types = ['int', 'text', 'text', 'text', 'text', 'text', 'text', 'datetime', 'text', 'datetime']

    def _map_task(task):
        category = TASK_TYPE_CLEAN_LABELS.get(task.task_type, task.get_activity_type_display())
        lead_info = (
            f"{task.lead.title} ({task.lead.client.name})"
            if (task.lead and task.lead.client)
            else (task.lead.title if task.lead else '-')
        )
        prop_info = f"[{task.related_property.code}] {task.related_property.title}" if task.related_property else '-'
        due_str = _format_dt(task.due_date, with_time=True)
        if task.is_completed:
            status_str = 'Concluída'
        elif task.due_date < now:
            status_str = 'Em Atraso'
        else:
            status_str = 'Pendente'
        completed_str = _format_dt(task.completed_at, with_time=True) if task.completed_at else '-'

        row = [
            str(task.id),
            task.title,
            category,
            task.get_priority_display(),
            _user_display(task.assigned_to),
            lead_info,
            prop_info,
            due_str,
            status_str,
            completed_str,
        ]
        excel_row = [
            int(task.id),
            task.title,
            category,
            task.get_priority_display(),
            _user_display(task.assigned_to),
            lead_info,
            prop_info,
            _to_excel_dt(task.due_date, with_time=True),
            status_str,
            _to_excel_dt(task.completed_at, with_time=True),
        ]
        return row, excel_row

    rows, excel_rows, mapped_page_obj, truncated = _materialize_dataset_rows(
        tasks_qs.order_by('is_completed', 'due_date', 'id'),
        total_count,
        _map_task,
        page=page,
        page_size=page_size,
        max_rows=max_rows,
        include_excel_rows=include_excel_rows,
    )
    return summary_cards, columns, col_types, rows, excel_rows, total_count, mapped_page_obj, truncated


def build_report_data(
    user,
    params,
    *,
    page=None,
    page_size=DEFAULT_REPORT_PAGE_SIZE,
    max_rows=None,
    include_excel_rows=True,
) -> dict:
    """
    Monta os dados estruturados do relatório aplicando filtros e isolamento Anti-IDOR.
    """
    params = params or {}
    raw_dataset = str(params.get('dataset') or 'overview').strip()
    dataset = raw_dataset if raw_dataset in DATASET_MAP else 'overview'

    is_mgr = is_user_manager(user)
    parsed_agent_id = _parse_positive_int(params.get('agent_id')) if is_mgr else None

    supported = DATASET_SUPPORTED_FILTERS[dataset]
    valid_statuses = {
        val
        for _, items in DATASET_STATUS_GROUPS[dataset]
        for val, _ in items
    }
    raw_status = str(params.get('status') or '').strip()
    raw_sort = str(params.get('sort') or params.get('price_order') or '').strip()
    sort_val = raw_sort if ('sort' in supported and raw_sort in PROPERTY_SORT_MAP) else ''

    filters = {
        'dataset': dataset,
        'is_manager': is_mgr,
        'date_from': _parse_date(params.get('date_from')) if 'date' in supported else None,
        'date_to': _parse_date(params.get('date_to')) if 'date' in supported else None,
        'agent_id': parsed_agent_id if 'agent' in supported else None,
        'stage_id': _parse_positive_int(params.get('stage_id')) if 'stage' in supported else None,
        'status': raw_status if ('status' in supported and raw_status in valid_statuses) else '',
        'transaction_type': (
            str(params.get('transaction_type') or '').strip()
            if 'transaction_type' in supported
            else ''
        ),
        'property_type': (
            str(params.get('property_type') or '').strip()
            if 'property_type' in supported
            else ''
        ),
        'neighborhood': (
            str(params.get('neighborhood') or '').strip()
            if 'neighborhood' in supported
            else ''
        ),
        'q': str(params.get('q') or '').strip() if 'q' in supported else '',
        'sort': sort_val,
    }

    qsets = _build_filtered_querysets(user, filters)
    filter_summary = _build_filter_summary(user, filters)

    builder_kwargs = {
        'page': page,
        'page_size': page_size,
        'max_rows': max_rows,
        'include_excel_rows': include_excel_rows,
    }

    if dataset == 'leads':
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_leads_dataset(
            qsets['leads'], qsets['won_leads'], filters, **builder_kwargs
        )
    elif dataset == 'properties':
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_properties_dataset(
            qsets['properties'], user, sort=filters['sort'], **builder_kwargs
        )
    elif dataset == 'contacts':
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_contacts_dataset(
            qsets['contacts'], **builder_kwargs
        )
    elif dataset == 'visits':
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_visits_dataset(
            qsets['visits'], **builder_kwargs
        )
    elif dataset == 'tasks':
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_tasks_dataset(
            qsets['tasks'], **builder_kwargs
        )
    else:
        summary_cards, columns, col_types, rows, excel_rows, total_count, page_obj, truncated = _build_overview_dataset(
            qsets, filters, **builder_kwargs
        )

    if truncated:
        filter_summary.append(
            f"Limite de exportação: exibindo {len(rows)} de {total_count} registros"
        )

    return {
        'dataset': dataset,
        'dataset_label': DATASET_MAP[dataset],
        'date_ref_label': DATASET_DATE_REF_LABELS[dataset],
        'summary_cards': summary_cards,
        'columns': columns,
        'col_types': col_types,
        'rows': rows,
        'excel_rows': excel_rows,
        'filter_summary': filter_summary,
        'audit_filters': _build_audit_filters_metadata(filters),
        'total_count': total_count,
        'page_obj': page_obj,
        'truncated': truncated,
        'exported_count': len(rows),
    }


def sanitize_excel_text(value) -> str:
    """Sanitiza caracteres ilegais para XML/OpenPyXL e neutraliza Formula Injection (Excel/DDE)."""
    if value is None:
        return '-'
    text = sanitize_xml_control_chars(str(value))
    if text == '' or text == '-':
        return text
    stripped = text.lstrip()
    if text[0] in ('=', '+', '-', '@', '\t', '\r', '\n') or (
        stripped and stripped[0] in ('=', '+', '@')
    ):
        return "'" + text
    return text


def _sanitize_sheet_title(title: str) -> str:
    safe_title = sanitize_xml_control_chars(title or 'Relatorio')
    cleaned = re.sub(r'[:\\/?*\[\]]', '-', safe_title).strip()
    return (cleaned or 'Relatorio')[:31]


def export_report_xlsx(report_data: dict, generated_by) -> bytes:
    """Gera arquivo Excel (.xlsx) estilizado com openpyxl a partir de build_report_data()."""
    wb = Workbook()
    ws = wb.active
    ws.title = _sanitize_sheet_title(report_data.get('dataset_label', 'Relatório'))
    ws.views.sheetView[0].showGridLines = True

    columns = report_data.get('columns') or []
    col_types = report_data.get('col_types') or ['text'] * len(columns)
    raw_excel_rows = report_data.get('excel_rows')
    if raw_excel_rows is None:
        raw_excel_rows = report_data.get('rows') or []
    excel_truncated_manually = len(raw_excel_rows) > MAX_XLSX_EXPORT_ROWS
    excel_rows = list(raw_excel_rows[:MAX_XLSX_EXPORT_ROWS])

    total_cols = max(4, len(columns))
    last_col_letter = get_column_letter(total_cols)

    now_local = timezone.localtime(timezone.now())
    now_str = now_local.strftime('%d/%m/%Y %H:%M')
    issuer = _user_display(generated_by)
    filter_summary = list(report_data.get('filter_summary') or [])
    if excel_truncated_manually and not report_data.get('truncated'):
        filter_summary.append(
            f"Limite de exportação: exibindo {len(excel_rows)} de {report_data.get('total_count', len(raw_excel_rows))} registros"
        )
    filter_text = ' | '.join(filter_summary)

    navy_fill = PatternFill(fill_type='solid', fgColor=NAVY_HEX)
    zebra_fill = PatternFill(fill_type='solid', fgColor=ZEBRA_HEX)
    white_fill = PatternFill(fill_type='solid', fgColor='FFFFFF')
    card_fill = PatternFill(fill_type='solid', fgColor=CARD_BG_HEX)
    thin_side = Side(border_style='thin', color=BORDER_HEX)
    cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    # Cabeçalho do relatório
    ws.merge_cells(f'A1:{last_col_letter}1')
    ws['A1'].value = sanitize_excel_text(f"ImobiCRM — {report_data.get('dataset_label', 'Relatório')}")
    ws['A1'].data_type = 's'
    ws['A1'].font = Font(name='Calibri', size=14, bold=True, color=NAVY_HEX)
    ws['A1'].alignment = Alignment(horizontal='left', vertical='center')
    ws.row_dimensions[1].height = 26

    ws.merge_cells(f'A2:{last_col_letter}2')
    ws['A2'].value = sanitize_excel_text(
        f"Emissor: {issuer} | Emitido em: {now_str} | Total de registros: {report_data.get('total_count', 0)}"
    )
    ws['A2'].data_type = 's'
    ws['A2'].font = Font(name='Calibri', size=10, color=MUTED_HEX)
    ws['A2'].alignment = Alignment(horizontal='left', vertical='center')
    ws.row_dimensions[2].height = 18

    ws.merge_cells(f'A3:{last_col_letter}3')
    ws['A3'].value = sanitize_excel_text(
        f"Filtros aplicados: {filter_text}" if filter_text else "Filtros aplicados: Nenhum"
    )
    ws['A3'].data_type = 's'
    ws['A3'].font = Font(name='Calibri', size=9, italic=True, color='64748B')
    ws['A3'].alignment = Alignment(horizontal='left', vertical='center', wrap_text=True)
    ws.row_dimensions[3].height = 22

    current_row = 5

    # Cards de KPIs
    summary_cards = report_data.get('summary_cards') or []
    if summary_cards:
        for idx, card in enumerate(summary_cards):
            col_idx = (idx % total_cols) + 1
            row_offset = (idx // total_cols) * 2
            lbl_cell = ws.cell(row=current_row + row_offset, column=col_idx)
            lbl_cell.value = sanitize_excel_text(card.get('label', ''))
            lbl_cell.data_type = 's'
            lbl_cell.font = Font(name='Calibri', size=8, bold=True, color=MUTED_HEX)
            lbl_cell.fill = card_fill
            lbl_cell.border = cell_border
            lbl_cell.alignment = Alignment(horizontal='left', vertical='center')

            val_cell = ws.cell(row=current_row + row_offset + 1, column=col_idx)
            val_cell.value = sanitize_excel_text(card.get('value', ''))
            val_cell.data_type = 's'
            val_cell.font = Font(name='Calibri', size=11, bold=True, color=NAVY_HEX)
            val_cell.fill = white_fill
            val_cell.border = cell_border
            val_cell.alignment = Alignment(horizontal='left', vertical='center')

        card_rows_used = ((len(summary_cards) - 1) // total_cols + 1) * 2
        current_row += card_rows_used + 1

    # Cabeçalho da tabela
    header_row_idx = current_row
    ws.row_dimensions[header_row_idx].height = 24
    for col_idx, col_name in enumerate(columns, start=1):
        hcell = ws.cell(row=header_row_idx, column=col_idx)
        hcell.value = sanitize_excel_text(col_name)
        hcell.data_type = 's'
        hcell.fill = navy_fill
        hcell.font = Font(name='Calibri', size=10, bold=True, color='FFFFFF')
        hcell.border = cell_border
        hcell.alignment = Alignment(horizontal='left', vertical='center', wrap_text=True)

    # Linhas de dados
    for r_idx, row_values in enumerate(excel_rows):
        excel_row_num = header_row_idx + 1 + r_idx
        row_fill = zebra_fill if (r_idx % 2 == 1) else white_fill
        ws.row_dimensions[excel_row_num].height = 20

        for c_idx, raw_val in enumerate(row_values, start=1):
            ctype = col_types[c_idx - 1] if c_idx - 1 < len(col_types) else 'text'
            cell = ws.cell(row=excel_row_num, column=c_idx)
            cell.fill = row_fill
            cell.border = cell_border
            cell.font = Font(name='Calibri', size=10, color='1E293B')

            if ctype == 'currency' and raw_val is not None:
                try:
                    cell.value = float(raw_val)
                    cell.number_format = 'R$ #,##0.00'
                    cell.alignment = Alignment(horizontal='left', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass
            elif ctype == 'int' and raw_val is not None and raw_val != '-':
                try:
                    cell.value = int(raw_val)
                    cell.number_format = '#,##0'
                    cell.alignment = Alignment(horizontal='left', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass
            elif ctype == 'decimal' and raw_val is not None and raw_val != '-':
                try:
                    cell.value = float(raw_val)
                    cell.number_format = '#,##0.00'
                    cell.alignment = Alignment(horizontal='left', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass
            elif ctype in ('date', 'datetime'):
                if raw_val in (None, ''):
                    cell.value = '-'
                    cell.data_type = 's'
                    cell.alignment = Alignment(horizontal='left', vertical='center')
                    continue
                if isinstance(raw_val, (datetime, date)):
                    if isinstance(raw_val, datetime) and timezone.is_aware(raw_val):
                        raw_val = timezone.localtime(raw_val).replace(tzinfo=None)
                    if ctype == 'date' and isinstance(raw_val, datetime):
                        raw_val = raw_val.date()
                    cell.value = raw_val
                    cell.number_format = 'DD/MM/YYYY HH:MM' if ctype == 'datetime' else 'DD/MM/YYYY'
                    cell.alignment = Alignment(horizontal='left', vertical='center')
                    continue

            cell.value = sanitize_excel_text(raw_val)
            cell.data_type = 's'
            cell.alignment = Alignment(horizontal='left', vertical='center', wrap_text=True)

    if not excel_rows and columns:
        empty_row_idx = header_row_idx + 1
        ws.merge_cells(f'A{empty_row_idx}:{get_column_letter(len(columns))}{empty_row_idx}')
        ecell = ws.cell(row=empty_row_idx, column=1)
        ecell.value = 'Nenhum registro encontrado para os filtros selecionados.'
        ecell.data_type = 's'
        ecell.font = Font(name='Calibri', size=10, italic=True, color=MUTED_HEX)
        ecell.alignment = Alignment(horizontal='left', vertical='center')
        ws.row_dimensions[empty_row_idx].height = 24

    if columns:
        ws.freeze_panes = f'A{header_row_idx + 1}'

    # Autoajuste de largura entre 12 e 42 chars
    display_rows = list((report_data.get('rows') or [])[:MAX_XLSX_EXPORT_ROWS])
    for c_idx, col_name in enumerate(columns, start=1):
        max_len = len(str(col_name))
        for r in display_rows:
            if c_idx - 1 < len(r):
                val_len = len(str(r[c_idx - 1] or ''))
                if val_len > max_len:
                    max_len = val_len
        width = max(12, min(42, max_len + 4))
        ws.column_dimensions[get_column_letter(c_idx)].width = width

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def _compute_pdf_col_widths(columns, rows, available_width):
    if not columns:
        return []
    weights = []
    for idx, col_name in enumerate(columns):
        sample_lens = [len(str(col_name))]
        for r in rows[:60]:
            if idx < len(r):
                sample_lens.append(min(36, len(str(r[idx] or ''))))
        avg_or_max = max(6, min(32, max(sample_lens)))
        weights.append(avg_or_max)

    total_weight = sum(weights) or len(columns)
    return [(w / total_weight) * available_width for w in weights]


def _format_pdf_filter_summary(filter_summary) -> str:
    """Formata a linha de filtros do PDF sem Conjunto: e sem sufixo (Minha Carteira)."""
    cleaned = []
    for entry in (filter_summary or []):
        text = str(entry or '').strip()
        if not text:
            continue
        if text.lower().startswith('conjunto:'):
            continue
        if text.lower().startswith('corretor:'):
            text = re.sub(r'\s*\(minha\s+carteira\)', '', text, flags=re.IGNORECASE).strip()
        if text:
            cleaned.append(text)
    if not cleaned:
        return '<b>Filtros aplicados:</b> Todos os registros'
    return f"<b>Filtros aplicados:</b> {xml_escape(' | '.join(cleaned))}"


def export_report_pdf(report_data: dict, generated_by) -> bytes:
    """Gera arquivo PDF corporativo em paisagem (A4) via ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=15 * mm,
        title=f"ImobiCRM - {report_data.get('dataset_label', 'Relatório')}",
    )

    now_local = timezone.localtime(timezone.now())
    now_str = now_local.strftime('%d/%m/%Y %H:%M')
    issuer = _user_display(generated_by)

    navy_color = colors.HexColor(f'#{NAVY_HEX}')
    zebra_color = colors.HexColor(f'#{ZEBRA_HEX}')
    border_color = colors.HexColor(f'#{BORDER_HEX}')
    muted_color = colors.HexColor(f'#{MUTED_HEX}')
    card_bg_color = colors.HexColor(f'#{CARD_BG_HEX}')
    slate_dark = colors.HexColor('#0F172A')

    styles = getSampleStyleSheet()
    banner_title_style = ParagraphStyle(
        'BannerTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.white,
    )
    banner_meta_style = ParagraphStyle(
        'BannerMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor('#E2E8F0'),
        alignment=2,  # RIGHT
    )
    filter_style = ParagraphStyle(
        'FilterSummary',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=muted_color,
        alignment=TA_CENTER,
    )
    card_label_style = ParagraphStyle(
        'CardLabel',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=7,
        leading=9,
        textColor=muted_color,
    )
    card_value_style = ParagraphStyle(
        'CardValue',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9.5,
        leading=12,
        textColor=navy_color,
    )

    columns = report_data.get('columns') or []
    raw_rows = report_data.get('rows') or []
    pdf_truncated = bool(report_data.get('truncated')) or len(raw_rows) > MAX_PDF_EXPORT_ROWS
    rows = list(raw_rows[:MAX_PDF_EXPORT_ROWS])
    col_types = report_data.get('col_types') or ['text'] * len(columns)

    compact = len(columns) > 10
    header_font_size = 7 if compact else 8
    cell_font_size = 6.5 if compact else 7.5

    th_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=header_font_size,
        leading=header_font_size + 2,
        textColor=colors.white,
    )
    td_left_style = ParagraphStyle(
        'TableCellLeft',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=cell_font_size,
        leading=cell_font_size + 2.5,
        textColor=slate_dark,
    )
    td_right_style = ParagraphStyle(
        'TableCellRight',
        parent=td_left_style,
        alignment=2,
    )

    elements = []

    # Cabeçalho corporativo
    banner_data = [[
        Paragraph(f"ImobiCRM — {xml_escape(str(report_data.get('dataset_label', 'Relatório')))}", banner_title_style),
        Paragraph(
            f"Emissor: {xml_escape(issuer)}<br/>Emitido em: {xml_escape(now_str)} | Registros: {report_data.get('total_count', 0)}",
            banner_meta_style,
        ),
    ]]
    banner_table = Table(banner_data, colWidths=[doc.width * 0.58, doc.width * 0.42])
    banner_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), navy_color),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(banner_table)
    elements.append(Spacer(1, 3 * mm))

    # Filtros aplicados
    filter_summary = report_data.get('filter_summary') or []
    filters_html = _format_pdf_filter_summary(filter_summary)
    elements.append(Paragraph(filters_html, filter_style))
    elements.append(Spacer(1, 2.5 * mm))

    if pdf_truncated:
        total_records = report_data.get('total_count', len(raw_rows))
        notice_html = (
            f"<b>Aviso de exportação síncrona:</b> exibindo os primeiros {len(rows)} "
            f"de {total_records} registros (limite máximo de {MAX_PDF_EXPORT_ROWS} registros no PDF)."
        )
        elements.append(Paragraph(notice_html, filter_style))
        elements.append(Spacer(1, 2.5 * mm))

    # Cards de resumo
    summary_cards = report_data.get('summary_cards') or []
    if summary_cards:
        card_cells = []
        for card in summary_cards:
            card_cells.append([
                Paragraph(xml_escape(str(card.get('label', ''))), card_label_style),
                Paragraph(xml_escape(str(card.get('value', ''))), card_value_style),
            ])
        card_col_width = doc.width / len(card_cells)
        card_row = [
            Table(
                [[cell[0]], [cell[1]]],
                colWidths=[card_col_width - 3],
                style=TableStyle([
                    ('BACKGROUND', (0, 0), (-1, -1), card_bg_color),
                    ('BOX', (0, 0), (-1, -1), 0.5, border_color),
                    ('LEFTPADDING', (0, 0), (-1, -1), 6),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 6),
                    ('TOPPADDING', (0, 0), (0, 0), 4),
                    ('BOTTOMPADDING', (0, 1), (0, 1), 5),
                ]),
            )
            for cell in card_cells
        ]
        cards_wrapper = Table([card_row], colWidths=[card_col_width] * len(card_cells))
        cards_wrapper.setStyle(TableStyle([
            ('LEFTPADDING', (0, 0), (-1, -1), 1.5),
            ('RIGHTPADDING', (0, 0), (-1, -1), 1.5),
            ('TOPPADDING', (0, 0), (-1, -1), 0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
        ]))
        elements.append(cards_wrapper)
        elements.append(Spacer(1, 3.5 * mm))

    # Tabela de dados
    if columns:
        table_data = [[Paragraph(xml_escape(str(c)), th_style) for c in columns]]
        for r in rows:
            p_row = []
            for idx, val in enumerate(r):
                ctype = col_types[idx] if idx < len(col_types) else 'text'
                cell_style = td_right_style if ctype in ('currency', 'int', 'decimal') else td_left_style
                text_val = '-' if val is None else str(val)
                p_row.append(Paragraph(xml_escape(text_val), cell_style))
            table_data.append(p_row)

        if not rows:
            empty_row = [Paragraph('Nenhum registro encontrado para os filtros selecionados.', td_left_style)]
            empty_row.extend([Paragraph('', td_left_style) for _ in range(len(columns) - 1)])
            table_data.append(empty_row)

        col_widths = _compute_pdf_col_widths(columns, rows, doc.width)
        data_table = Table(table_data, colWidths=col_widths, repeatRows=1)

        ts = [
            ('BACKGROUND', (0, 0), (-1, 0), navy_color),
            ('GRID', (0, 0), (-1, -1), 0.4, border_color),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 4 if compact else 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 4 if compact else 6),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]
        if rows:
            for r_idx in range(1, len(table_data)):
                bg = zebra_color if (r_idx % 2 == 0) else colors.white
                ts.append(('BACKGROUND', (0, r_idx), (-1, r_idx), bg))
        else:
            ts.append(('SPAN', (0, 1), (-1, 1)))
            ts.append(('ALIGN', (0, 1), (-1, 1), 'CENTER'))

        data_table.setStyle(TableStyle(ts))
        elements.append(data_table)

    def _draw_footer(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setStrokeColor(border_color)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(doc_obj.leftMargin, 11 * mm, doc_obj.pagesize[0] - doc_obj.rightMargin, 11 * mm)

        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.setFillColor(muted_color)
        canvas_obj.drawString(
            doc_obj.leftMargin,
            7.5 * mm,
            f"ImobiCRM — Emitido em {now_str} por {issuer}",
        )
        canvas_obj.drawRightString(
            doc_obj.pagesize[0] - doc_obj.rightMargin,
            7.5 * mm,
            f"Página {canvas_obj.getPageNumber()}",
        )
        canvas_obj.restoreState()

    doc.build(elements, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return buffer.getvalue()
