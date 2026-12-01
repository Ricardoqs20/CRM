import io
import re
from datetime import datetime
from decimal import Decimal
from xml.sax.saxutils import escape as xml_escape

from django.contrib.auth.models import User
from django.db.models import Count, Q, Sum
from django.utils import timezone

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.crypto import mask_document
from core.models import (
    Activity,
    Person,
    Pipeline,
    Property,
    PropertyLead,
    PropertyVisit,
    Stage,
)
from core.security import get_accessible_persons_qs, is_user_manager
from core.utils import format_brl


DATASET_CHOICES = [
    ('overview', 'Visão Geral Consolidada'),
    ('leads', 'Leads / Funil de Vendas'),
    ('properties', 'Imóveis'),
    ('contacts', 'Contatos / Clientes'),
    ('visits', 'Visitas & Controle de Chaves'),
    ('tasks', 'Atividades / Tarefas'),
]

DATASET_MAP = dict(DATASET_CHOICES)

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

    # 1. Leads
    leads_qs = PropertyLead.objects.select_related('client', 'stage', 'pipeline', 'agent')
    if not is_mgr:
        leads_qs = leads_qs.filter(agent=user)
    elif agent_id is not None:
        leads_qs = leads_qs.filter(agent_id=agent_id)
    leads_qs = _apply_date_range(leads_qs, 'created_at', date_from, date_to)
    if stage_id is not None:
        leads_qs = leads_qs.filter(stage_id=stage_id)
    if status in dict(PropertyLead.STATUS_CHOICES):
        leads_qs = leads_qs.filter(status=status)
    if transaction_type:
        if transaction_type in ('sale', 'buy'):
            leads_qs = leads_qs.filter(transaction_type='buy')
        elif transaction_type == 'both':
            leads_qs = leads_qs.filter(transaction_type__in=['buy', 'rent'])
        elif transaction_type in dict(PropertyLead.TRANSACTION_TYPES):
            leads_qs = leads_qs.filter(transaction_type=transaction_type)
    if property_type:
        if property_type in dict(PropertyLead.PROPERTY_TYPES):
            leads_qs = leads_qs.filter(property_type=property_type)
        elif property_type in dict(Property.PROPERTY_TYPES):
            leads_qs = leads_qs.filter(property_type='other')
    if neighborhood:
        leads_qs = leads_qs.filter(
            Q(preferred_location__icontains=neighborhood)
            | Q(interested_properties__neighborhood__icontains=neighborhood)
        ).distinct()
    if q:
        leads_qs = leads_qs.filter(
            Q(title__icontains=q)
            | Q(client__name__icontains=q)
            | Q(client__phone__icontains=q)
            | Q(preferred_location__icontains=q)
            | Q(notes__icontains=q)
        )

    # 2. Imóveis
    props_qs = Property.objects.select_related('captured_by', 'owner')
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
            contacts_qs = contacts_qs.filter(preferences__transaction_type='buy')
        elif transaction_type in ('rent', 'invest'):
            contacts_qs = contacts_qs.filter(preferences__transaction_type=transaction_type)
    if q:
        contacts_qs = contacts_qs.filter(
            Q(name__icontains=q)
            | Q(email__icontains=q)
            | Q(phone__icontains=q)
            | Q(profession__icontains=q)
        )

    # 4. Visitas
    visits_qs = PropertyVisit.objects.select_related(
        'lead', 'lead__client', 'lead__stage', 'visit_property', 'agent'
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
    tasks_qs = Activity.objects.select_related(
        'assigned_to', 'lead', 'lead__client', 'related_property'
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

    if not filters['is_manager']:
        summary.append(f"Corretor: {_user_display(user)} (Minha Carteira)")
    elif filters['agent_id'] is not None:
        agent_obj = User.objects.filter(pk=filters['agent_id']).first()
        agent_name = _user_display(agent_obj) if agent_obj else f"ID #{filters['agent_id']}"
        summary.append(f"Corretor: {agent_name}")
    else:
        summary.append('Corretor: Todos os Corretores')

    if filters['stage_id'] is not None:
        stg = Stage.objects.filter(pk=filters['stage_id']).first()
        if stg:
            summary.append(f"Etapa: {stg.name}")

    if filters['status']:
        status_label = STATUS_FILTER_LABELS.get(filters['status'], filters['status'])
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

    return summary


def _build_overview_dataset(qsets, filters):
    leads_qs = qsets['leads']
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
        vgv_won=Sum('budget', filter=Q(status='won')),
    )
    total_leads = lead_agg['total'] or 0
    open_leads = lead_agg['open_cnt'] or 0
    won_leads = lead_agg['won_cnt'] or 0
    lost_leads = lead_agg['lost_cnt'] or 0
    vgv_open = lead_agg['vgv_open'] or Decimal('0.00')
    vgv_won = lead_agg['vgv_won'] or Decimal('0.00')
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
        {'label': 'VGV Fechado (Ganho)', 'value': _format_money(vgv_won)},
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

    rows = []
    excel_rows = []
    for mod, tot, act, done, money_val, obs in raw_items:
        money_str = _format_money(money_val) if money_val is not None else '-'
        rows.append([mod, str(tot), str(act), str(done), money_str, obs])
        excel_rows.append([mod, int(tot), int(act), int(done), money_val, obs])

    return summary_cards, columns, col_types, rows, excel_rows


def _build_leads_dataset(leads_qs):
    leads = list(leads_qs.order_by('-created_at'))
    total = len(leads)
    open_cnt = sum(1 for l in leads if l.status == 'open')
    won_cnt = sum(1 for l in leads if l.status == 'won')
    vgv_open = sum((l.budget or Decimal('0.00')) for l in leads if l.status == 'open')
    vgv_won = sum((l.budget or Decimal('0.00')) for l in leads if l.status == 'won')

    summary_cards = [
        {'label': 'Total de Leads', 'value': str(total)},
        {'label': 'Em Negociação', 'value': str(open_cnt)},
        {'label': 'Ganhos', 'value': str(won_cnt)},
        {'label': 'VGV Pipeline (Aberto)', 'value': _format_money(vgv_open)},
        {'label': 'VGV Fechado', 'value': _format_money(vgv_won)},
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

    rows = []
    excel_rows = []
    for lead in leads:
        budget = lead.budget or Decimal('0.00')
        created_str = _format_dt(lead.created_at, with_time=True)
        client_name = lead.client.name if lead.client else '-'
        client_phone = (lead.client.phone or '-') if lead.client else '-'
        stage_name = lead.stage.name if lead.stage else '-'
        location = lead.preferred_location or '-'

        rows.append([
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
        ])
        excel_rows.append([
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
            created_str,
        ])

    return summary_cards, columns, col_types, rows, excel_rows


def _build_properties_dataset(props_qs, user):
    props = list(props_qs.order_by('-created_at'))
    total = len(props)
    available_cnt = sum(1 for p in props if p.status == 'available')
    exclusive_cnt = sum(1 for p in props if p.is_exclusive)
    total_sale = sum((p.sale_price or Decimal('0.00')) for p in props)
    total_rent = sum((p.rental_price or Decimal('0.00')) for p in props)

    summary_cards = [
        {'label': 'Total de Imóveis', 'value': str(total)},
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
        'Doc. Proprietário (LGPD)',
        'Cadastrado em',
    ]
    col_types = [
        'text', 'text', 'text', 'text', 'text', 'text', 'text',
        'currency', 'currency', 'decimal', 'int', 'int', 'text', 'text', 'text', 'date',
    ]

    rows = []
    excel_rows = []
    for prop in props:
        sale_val = prop.sale_price or Decimal('0.00')
        rent_val = prop.rental_price or Decimal('0.00')
        area_val = prop.usable_area or Decimal('0.00')
        created_str = _format_dt(prop.created_at, with_time=False)
        city_uf = f"{prop.city}/{prop.state}"

        if prop.owner:
            if prop.can_view_owner(user):
                owner_name = prop.owner.name
                owner_doc = mask_document(prop.owner.document) or mask_document(prop.owner.cpf) or '-'
            else:
                owner_name = 'Restrito'
                owner_doc = 'Restrito'
        else:
            owner_name = '-'
            owner_doc = '-'

        rows.append([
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
            owner_doc,
            created_str,
        ])
        excel_rows.append([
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
            owner_doc,
            created_str,
        ])

    return summary_cards, columns, col_types, rows, excel_rows


def _build_contacts_dataset(contacts_qs):
    persons = list(contacts_qs.order_by('-created_at'))
    total = len(persons)
    buyers_cnt = sum(1 for p in persons if p.client_type in ('buyer', 'investor'))
    owners_cnt = sum(1 for p in persons if p.client_type == 'owner')
    lgpd_cnt = sum(1 for p in persons if p.lgpd_consent)

    summary_cards = [
        {'label': 'Total de Contatos', 'value': str(total)},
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
        'CPF / CNPJ (LGPD)',
        'Corretor',
        'Consentimento LGPD',
        'Origem LGPD',
        'Cadastrado em',
    ]
    col_types = ['int', 'text', 'text', 'text', 'text', 'text', 'text', 'text', 'text', 'date']

    rows = []
    excel_rows = []
    for person in persons:
        masked_doc = mask_document(person.document) or mask_document(person.cpf) or '-'
        consent_str = 'Sim' if person.lgpd_consent else 'Não'
        created_str = _format_dt(person.created_at, with_time=False)
        rows.append([
            str(person.id),
            person.name,
            person.get_client_type_display(),
            person.phone or '-',
            person.email or '-',
            masked_doc,
            _user_display(person.assigned_agent),
            consent_str,
            person.lgpd_origin or '-',
            created_str,
        ])
        excel_rows.append([
            int(person.id),
            person.name,
            person.get_client_type_display(),
            person.phone or '-',
            person.email or '-',
            masked_doc,
            _user_display(person.assigned_agent),
            consent_str,
            person.lgpd_origin or '-',
            created_str,
        ])

    return summary_cards, columns, col_types, rows, excel_rows


def _build_visits_dataset(visits_qs):
    visits = list(visits_qs.order_by('-scheduled_date'))
    total = len(visits)
    scheduled_cnt = sum(1 for v in visits if v.status in ('scheduled', 'confirmed'))
    completed_cnt = sum(1 for v in visits if v.status == 'completed')
    keys_agent_cnt = sum(1 for v in visits if v.key_status == 'with_agent')
    proposal_cnt = sum(1 for v in visits if v.will_make_proposal)

    summary_cards = [
        {'label': 'Total de Visitas', 'value': str(total)},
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

    rows = []
    excel_rows = []
    for visit in visits:
        sched_str = _format_dt(visit.scheduled_date, with_time=True)
        prop_label = f"[{visit.visit_property.code}] {visit.visit_property.title}" if visit.visit_property else '-'
        neigh = visit.visit_property.neighborhood if visit.visit_property else '-'
        client_name = visit.lead.client.name if (visit.lead and visit.lead.client) else '-'
        rating_str = RATING_CLEAN_LABELS.get(visit.client_rating, '-') if visit.client_rating else '-'
        proposal_str = 'Sim' if visit.will_make_proposal else 'Não'

        rows.append([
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
        ])
        excel_rows.append([
            int(visit.id),
            sched_str,
            prop_label,
            neigh,
            client_name,
            _user_display(visit.agent),
            visit.get_status_display(),
            visit.get_key_status_display(),
            rating_str,
            proposal_str,
        ])

    return summary_cards, columns, col_types, rows, excel_rows


def _build_tasks_dataset(tasks_qs):
    tasks = list(tasks_qs.order_by('is_completed', 'due_date'))
    now = timezone.now()
    total = len(tasks)
    pending_cnt = sum(1 for t in tasks if not t.is_completed)
    overdue_cnt = sum(1 for t in tasks if not t.is_completed and t.due_date < now)
    completed_cnt = sum(1 for t in tasks if t.is_completed)

    summary_cards = [
        {'label': 'Total de Tarefas', 'value': str(total)},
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

    rows = []
    excel_rows = []
    for task in tasks:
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

        rows.append([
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
        ])
        excel_rows.append([
            int(task.id),
            task.title,
            category,
            task.get_priority_display(),
            _user_display(task.assigned_to),
            lead_info,
            prop_info,
            due_str,
            status_str,
            completed_str,
        ])

    return summary_cards, columns, col_types, rows, excel_rows


def build_report_data(user, params) -> dict:
    """
    Monta os dados estruturados do relatório aplicando filtros e isolamento Anti-IDOR.
    """
    params = params or {}
    raw_dataset = str(params.get('dataset') or 'overview').strip()
    dataset = raw_dataset if raw_dataset in DATASET_MAP else 'overview'

    is_mgr = is_user_manager(user)
    parsed_agent_id = _parse_positive_int(params.get('agent_id')) if is_mgr else None

    filters = {
        'dataset': dataset,
        'is_manager': is_mgr,
        'date_from': _parse_date(params.get('date_from')),
        'date_to': _parse_date(params.get('date_to')),
        'agent_id': parsed_agent_id,
        'stage_id': _parse_positive_int(params.get('stage_id')),
        'status': str(params.get('status') or '').strip(),
        'transaction_type': str(params.get('transaction_type') or '').strip(),
        'property_type': str(params.get('property_type') or '').strip(),
        'neighborhood': str(params.get('neighborhood') or '').strip(),
        'q': str(params.get('q') or '').strip(),
    }

    qsets = _build_filtered_querysets(user, filters)
    filter_summary = _build_filter_summary(user, filters)

    if dataset == 'leads':
        summary_cards, columns, col_types, rows, excel_rows = _build_leads_dataset(qsets['leads'])
    elif dataset == 'properties':
        summary_cards, columns, col_types, rows, excel_rows = _build_properties_dataset(qsets['properties'], user)
    elif dataset == 'contacts':
        summary_cards, columns, col_types, rows, excel_rows = _build_contacts_dataset(qsets['contacts'])
    elif dataset == 'visits':
        summary_cards, columns, col_types, rows, excel_rows = _build_visits_dataset(qsets['visits'])
    elif dataset == 'tasks':
        summary_cards, columns, col_types, rows, excel_rows = _build_tasks_dataset(qsets['tasks'])
    else:
        summary_cards, columns, col_types, rows, excel_rows = _build_overview_dataset(qsets, filters)

    return {
        'dataset': dataset,
        'dataset_label': DATASET_MAP[dataset],
        'summary_cards': summary_cards,
        'columns': columns,
        'col_types': col_types,
        'rows': rows,
        'excel_rows': excel_rows,
        'filter_summary': filter_summary,
        'total_count': len(rows),
    }


def sanitize_excel_text(value) -> str:
    """Neutraliza Formula Injection (Excel/LibreOffice DDE) em células textuais."""
    if value is None:
        return '-'
    text = str(value)
    if text == '' or text == '-':
        return text
    stripped = text.lstrip()
    if text[0] in ('=', '+', '-', '@', '\t', '\r', '\n') or (
        stripped and stripped[0] in ('=', '+', '@')
    ):
        return "'" + text
    return text


def _sanitize_sheet_title(title: str) -> str:
    cleaned = re.sub(r'[:\\/?*\[\]]', '-', title or 'Relatorio').strip()
    return (cleaned or 'Relatorio')[:31]


def export_report_xlsx(report_data: dict, generated_by) -> bytes:
    """Gera arquivo Excel (.xlsx) estilizado com openpyxl a partir de build_report_data()."""
    wb = Workbook()
    ws = wb.active
    ws.title = _sanitize_sheet_title(report_data.get('dataset_label', 'Relatório'))
    ws.views.sheetView[0].showGridLines = True

    columns = report_data.get('columns') or []
    col_types = report_data.get('col_types') or ['text'] * len(columns)
    excel_rows = report_data.get('excel_rows')
    if excel_rows is None:
        excel_rows = report_data.get('rows') or []

    total_cols = max(4, len(columns))
    last_col_letter = get_column_letter(total_cols)

    now_local = timezone.localtime(timezone.now())
    now_str = now_local.strftime('%d/%m/%Y %H:%M')
    issuer = _user_display(generated_by)
    filter_text = ' | '.join(report_data.get('filter_summary') or [])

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
        ctype = col_types[col_idx - 1] if col_idx - 1 < len(col_types) else 'text'
        horiz = 'right' if ctype in ('currency', 'int', 'decimal') else 'left'
        hcell.alignment = Alignment(horizontal=horiz, vertical='center', wrap_text=True)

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
                    cell.alignment = Alignment(horizontal='right', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass
            elif ctype == 'int' and raw_val is not None and raw_val != '-':
                try:
                    cell.value = int(raw_val)
                    cell.number_format = '#,##0'
                    cell.alignment = Alignment(horizontal='right', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass
            elif ctype == 'decimal' and raw_val is not None and raw_val != '-':
                try:
                    cell.value = float(raw_val)
                    cell.number_format = '#,##0.00'
                    cell.alignment = Alignment(horizontal='right', vertical='center')
                    continue
                except (TypeError, ValueError):
                    pass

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
        ecell.alignment = Alignment(horizontal='center', vertical='center')
        ws.row_dimensions[empty_row_idx].height = 24

    if columns:
        ws.freeze_panes = f'A{header_row_idx + 1}'

    # Autoajuste de largura entre 12 e 42 chars
    display_rows = report_data.get('rows') or []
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
    rows = report_data.get('rows') or []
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
    if filter_summary:
        filters_html = f"<b>Filtros aplicados:</b> {xml_escape(' | '.join(filter_summary))}"
        elements.append(Paragraph(filters_html, filter_style))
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
