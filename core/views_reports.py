from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone

from core.models import Pipeline, Property, Stage
from core.security import is_user_manager, log_security_event
from core.services.report_exporter import (
    DATASET_CHOICES,
    build_report_data,
    export_report_pdf,
    export_report_xlsx,
)


TRANSACTION_TYPE_OPTIONS = [
    ('buy', 'Compra'),
    ('sale', 'Venda'),
    ('rent', 'Locação / Aluguel'),
    ('invest', 'Investimento'),
    ('both', 'Venda e Locação'),
]

PROPERTY_TYPE_OPTIONS = [
    ('apartment', 'Apartamento'),
    ('house', 'Casa / Sobrado'),
    ('penthouse', 'Cobertura'),
    ('land', 'Terreno / Lote'),
    ('commercial', 'Comercial'),
    ('studio', 'Studio / Flat'),
    ('rural', 'Chácara / Fazenda'),
    ('other', 'Outro'),
]

STATUS_OPTION_GROUPS = [
    ('Leads / Funil', [
        ('open', 'Em Negociação'),
        ('won', 'Fechado (Ganho)'),
        ('lost', 'Perdido (Arquivado)'),
    ]),
    ('Imóveis', [
        ('available', 'Disponível'),
        ('under_negotiation', 'Em Negociação (Imóvel)'),
        ('reserved', 'Reservado'),
        ('sold', 'Vendido'),
        ('rented', 'Alugado'),
        ('draft', 'Rascunho'),
        ('inactive', 'Inativo / Arquivado'),
    ]),
    ('Visitas', [
        ('scheduled', 'Agendada'),
        ('confirmed', 'Confirmada com Cliente'),
        ('completed', 'Visita Realizada'),
        ('canceled', 'Cancelada'),
        ('no_show', 'Cliente Não Compareceu'),
    ]),
    ('Tarefas / Atividades', [
        ('pending', 'Pendente'),
        ('overdue', 'Em Atraso'),
        ('completed', 'Concluída'),
    ]),
    ('Contatos (Tipo)', [
        ('buyer', 'Comprador'),
        ('renter', 'Inquilino'),
        ('owner', 'Proprietário'),
        ('investor', 'Investidor'),
        ('partner', 'Parceiro / Outro'),
    ]),
]


@login_required(login_url='crm_login')
def reports_index_view(request):
    """Tela de Relatórios Gerenciais com filtros combináveis, prévia paginada e exportação Excel/PDF."""
    report = build_report_data(request.user, request.GET)
    is_manager = is_user_manager(request.user)

    paginator = Paginator(report['rows'], 25)
    page_obj = paginator.get_page(request.GET.get('page', 1))

    query_params = request.GET.copy()
    query_params.pop('page', None)
    filter_querystring = query_params.urlencode()

    pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
    stages = Stage.objects.filter(pipeline=pipeline).order_by('order', 'id') if pipeline else Stage.objects.none()

    neighborhoods = (
        Property.objects.exclude(neighborhood='')
        .values_list('neighborhood', flat=True)
        .distinct()
        .order_by('neighborhood')
    )

    agents = (
        User.objects.filter(is_active=True).order_by('first_name', 'username')
        if is_manager
        else User.objects.none()
    )

    context = {
        'report': report,
        'dataset': report['dataset'],
        'dataset_label': report['dataset_label'],
        'summary_cards': report['summary_cards'],
        'columns': report['columns'],
        'col_types': report['col_types'],
        'filter_summary': report['filter_summary'],
        'total_count': report['total_count'],
        'page_obj': page_obj,
        'filter_querystring': filter_querystring,
        'is_manager': is_manager,
        'dataset_choices': DATASET_CHOICES,
        'transaction_choices': TRANSACTION_TYPE_OPTIONS,
        'property_type_choices': PROPERTY_TYPE_OPTIONS,
        'status_option_groups': STATUS_OPTION_GROUPS,
        'neighborhoods': neighborhoods,
        'stages': stages,
        'agents': agents,
        'current_dataset': report['dataset'],
        'current_date_from': request.GET.get('date_from', '').strip(),
        'current_date_to': request.GET.get('date_to', '').strip(),
        'current_agent': request.GET.get('agent_id', '').strip() if is_manager else '',
        'current_stage': request.GET.get('stage_id', '').strip(),
        'current_status': request.GET.get('status', '').strip(),
        'current_trans': request.GET.get('transaction_type', '').strip(),
        'current_prop_type': request.GET.get('property_type', '').strip(),
        'current_neighborhood': request.GET.get('neighborhood', '').strip(),
        'q': request.GET.get('q', '').strip(),
    }
    return render(request, 'reports/index.html', context)


@login_required(login_url='crm_login')
def reports_export_excel_view(request):
    """Exporta os dados filtrados do relatório em formato Excel (.xlsx) e registra trilha LGPD."""
    report = build_report_data(request.user, request.GET)
    xlsx_bytes = export_report_xlsx(report, request.user)

    log_security_event(
        action='data_export',
        target=f"Relatório Excel: {report['dataset_label']}",
        details=' | '.join(report['filter_summary']),
        request=request,
    )

    today_str = timezone.localtime(timezone.now()).strftime('%Y%m%d')
    filename = f"relatorio_{report['dataset']}_{today_str}.xlsx"

    response = HttpResponse(
        xlsx_bytes,
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    )
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response


@login_required(login_url='crm_login')
def reports_export_pdf_view(request):
    """Exporta os dados filtrados do relatório em formato PDF paisagem (A4) e registra trilha LGPD."""
    report = build_report_data(request.user, request.GET)
    pdf_bytes = export_report_pdf(report, request.user)

    log_security_event(
        action='data_export',
        target=f"Relatório PDF: {report['dataset_label']}",
        details=' | '.join(report['filter_summary']),
        request=request,
    )

    today_str = timezone.localtime(timezone.now()).strftime('%Y%m%d')
    filename = f"relatorio_{report['dataset']}_{today_str}.pdf"

    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response
