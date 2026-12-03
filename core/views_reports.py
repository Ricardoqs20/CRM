from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone

from core.models import Pipeline, Property, Stage
from core.security import (
    get_organization_users_qs,
    get_visible_properties_for_user,
    is_user_manager,
    log_security_event,
)
from core.services.report_exporter import (
    DATASET_CHOICES,
    DATASET_STATUS_GROUPS,
    DATASET_SUPPORTED_FILTERS,
    DEFAULT_REPORT_PAGE_SIZE,
    MAX_PDF_EXPORT_ROWS,
    MAX_XLSX_EXPORT_ROWS,
    PROPERTY_SORT_OPTIONS,
    build_report_data,
    export_report_pdf,
    export_report_xlsx,
    format_export_audit_details,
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

@login_required(login_url='crm_login')
def reports_index_view(request):
    """Tela de Relatórios Gerenciais com filtros combináveis, prévia paginada e exportação Excel/PDF."""
    report = build_report_data(
        request.user,
        request.GET,
        page=request.GET.get('page', 1),
        page_size=DEFAULT_REPORT_PAGE_SIZE,
        include_excel_rows=False,
    )
    is_manager = is_user_manager(request.user)
    dataset = report['dataset']
    supported = DATASET_SUPPORTED_FILTERS[dataset]
    status_groups = DATASET_STATUS_GROUPS[dataset]
    valid_statuses = {val for _, items in status_groups for val, _ in items}
    raw_status = request.GET.get('status', '').strip()
    valid_sorts = {val for val, _ in PROPERTY_SORT_OPTIONS}
    raw_sort = (request.GET.get('sort') or request.GET.get('price_order') or '').strip()
    current_sort = raw_sort if ('sort' in supported and raw_sort in valid_sorts) else ''

    page_obj = report['page_obj']

    query_params = request.GET.copy()
    query_params.pop('page', None)
    if 'stage' not in supported:
        query_params.pop('stage_id', None)
    if 'status' not in supported or (raw_status and raw_status not in valid_statuses):
        query_params.pop('status', None)
    if 'transaction_type' not in supported:
        query_params.pop('transaction_type', None)
    if 'property_type' not in supported:
        query_params.pop('property_type', None)
    if 'neighborhood' not in supported:
        query_params.pop('neighborhood', None)
    if 'sort' not in supported or not current_sort:
        query_params.pop('sort', None)
        query_params.pop('price_order', None)
    else:
        query_params.pop('price_order', None)
        query_params['sort'] = current_sort
    if not is_manager or 'agent' not in supported:
        query_params.pop('agent_id', None)
    if 'date' not in supported:
        query_params.pop('date_from', None)
        query_params.pop('date_to', None)
    if 'q' not in supported:
        query_params.pop('q', None)
    filter_querystring = query_params.urlencode()

    if 'stage' in supported:
        pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
        stages = Stage.objects.filter(pipeline=pipeline).order_by('order', 'id') if pipeline else Stage.objects.none()
    else:
        stages = Stage.objects.none()

    if 'neighborhood' in supported:
        neighborhoods = (
            get_visible_properties_for_user(request.user)
            .exclude(neighborhood='')
            .values_list('neighborhood', flat=True)
            .distinct()
            .order_by('neighborhood')
        )
    else:
        neighborhoods = []

    agents = (
        get_organization_users_qs(request.user).order_by('first_name', 'username')
        if (is_manager and 'agent' in supported)
        else User.objects.none()
    )

    context = {
        'report': report,
        'dataset': dataset,
        'dataset_label': report['dataset_label'],
        'date_ref_label': report['date_ref_label'],
        'supported_filters': sorted(supported),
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
        'property_sort_options': PROPERTY_SORT_OPTIONS,
        'status_option_groups': status_groups,
        'neighborhoods': neighborhoods,
        'stages': stages,
        'agents': agents,
        'current_dataset': dataset,
        'current_date_from': request.GET.get('date_from', '').strip() if 'date' in supported else '',
        'current_date_to': request.GET.get('date_to', '').strip() if 'date' in supported else '',
        'current_agent': request.GET.get('agent_id', '').strip() if (is_manager and 'agent' in supported) else '',
        'current_stage': request.GET.get('stage_id', '').strip() if 'stage' in supported else '',
        'current_status': raw_status if ('status' in supported and raw_status in valid_statuses) else '',
        'current_trans': request.GET.get('transaction_type', '').strip() if 'transaction_type' in supported else '',
        'current_prop_type': request.GET.get('property_type', '').strip() if 'property_type' in supported else '',
        'current_neighborhood': request.GET.get('neighborhood', '').strip() if 'neighborhood' in supported else '',
        'current_sort': current_sort,
        'q': request.GET.get('q', '').strip() if 'q' in supported else '',
    }
    return render(request, 'reports/index.html', context)


@login_required(login_url='crm_login')
def reports_export_excel_view(request):
    """Exporta os dados filtrados do relatório em formato Excel (.xlsx) e registra trilha LGPD."""
    report = build_report_data(
        request.user,
        request.GET,
        max_rows=MAX_XLSX_EXPORT_ROWS,
        include_excel_rows=True,
    )
    xlsx_bytes = export_report_xlsx(report, request.user)

    log_security_event(
        action='data_export',
        target=f"Relatório Excel: {report['dataset_label']}",
        details=format_export_audit_details(report, export_format='xlsx', actor=request.user),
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
    report = build_report_data(
        request.user,
        request.GET,
        max_rows=MAX_PDF_EXPORT_ROWS,
        include_excel_rows=False,
    )
    pdf_bytes = export_report_pdf(report, request.user)

    log_security_event(
        action='data_export',
        target=f"Relatório PDF: {report['dataset_label']}",
        details=format_export_audit_details(report, export_format='pdf', actor=request.user),
        request=request,
    )

    today_str = timezone.localtime(timezone.now()).strftime('%Y%m%d')
    filename = f"relatorio_{report['dataset']}_{today_str}.pdf"

    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response
