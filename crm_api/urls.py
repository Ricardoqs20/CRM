from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from rest_framework.routers import DefaultRouter
from core.views import (
    PersonViewSet, StageViewSet, PropertyLeadViewSet, PropertyViewSet,
    kanban_view, lead_detail_drawer_view, lead_add_note_view,
    lead_move_stage_view, lead_update_origin_view, lead_quick_create_view, lead_toggle_property_link,
    lead_close_data_view, lead_confirm_sale_view, lead_reopen_sale_view,
    lead_anonymize_lgpd_view,
    property_list_view, property_detail_view,
    property_create_view, property_edit_view, property_quick_create_view,
    property_import_url_view, property_next_code_view,
    visit_schedule_view, visit_schedule_create_view, visit_create_from_lead_view,
    visit_update_status_view, visit_key_action_view,
    visit_whatsapp_confirm_view,
    task_list_view, task_create_view, task_toggle_complete_view,
    dashboard_view, update_monthly_goal_view,
    lead_webhook_ingest_view, portal_property_image_view, portal_xml_feed_view,
    whatsapp_template_list_view, whatsapp_template_save_view,
    whatsapp_template_delete_view, lead_template_message_view,
    contact_list_view, contact_create_view, contact_edit_view, contact_detail_view,
    client_preferences_save_view, contact_anonymize_lgpd_view, contact_export_lgpd_view,
    privacy_policy_view,
    crm_login_view, crm_logout_view, google_login_start, google_login_callback,
    google_calendar_connect_view, google_calendar_callback_view,
    google_calendar_sync_now_view, visit_ical_feed_view, visit_ical_rotate_token_view,
    selector_leads_search_view, selector_properties_search_view,
    healthcheck_view, service_worker_view,
)
from core.views_reports import (
    reports_index_view,
    reports_export_excel_view,
    reports_export_pdf_view,
)
from core.views_agency import (
    account_change_password_view,
    agency_member_add_view,
    agency_member_toggle_status_view,
    agency_member_update_view,
    agency_team_create_view,
    agency_team_panel_view,
    agency_transfer_portfolio_view,
)
from core.views_public import (
    crm_register_view,
    landing_page_view,
    robots_txt_view,
    sitemap_xml_view,
)

router = DefaultRouter()
router.register(r'persons', PersonViewSet)
router.register(r'stages', StageViewSet)
router.register(r'leads', PropertyLeadViewSet)
router.register(r'properties', PropertyViewSet)

urlpatterns = [
    # Landing Page pública, SEO & PWA Service Worker raiz
    path('', landing_page_view, name='landing_page'),
    path('robots.txt', robots_txt_view, name='robots_txt'),
    path('sitemap.xml', sitemap_xml_view, name='sitemap_xml'),
    path('health/', healthcheck_view, name='healthcheck'),
    path('sw.js', service_worker_view, name='service_worker'),

    # Autenticação frontend, Auto-cadastro & Privacidade (LGPD)
    path('login/', crm_login_view, name='crm_login'),
    path('cadastro/', crm_register_view, name='crm_register'),
    path('logout/', crm_logout_view, name='crm_logout'),
    path('login/google/', google_login_start, name='google_login'),
    path('login/google/callback/', google_login_callback, name='google_callback'),
    path('privacidade/', privacy_policy_view, name='privacy_policy'),

    # Dashboard BI & Indicadores
    path('dashboard/', dashboard_view, name='dashboard'),
    path('dashboard/meta/', update_monthly_goal_view, name='update_monthly_goal'),

    # Funil Kanban & Lead 360°
    path('funil/', kanban_view, name='kanban'),
    path('leads/quick/', lead_quick_create_view, name='lead_quick_create'),
    path('leads/<int:pk>/drawer/', lead_detail_drawer_view, name='lead_detail_drawer'),
    path('leads/<int:pk>/add_note/', lead_add_note_view, name='lead_add_note'),
    path('leads/<int:pk>/move_stage/', lead_move_stage_view, name='lead_move_stage'),
    path('leads/<int:pk>/close_data/', lead_close_data_view, name='lead_close_data'),
    path('leads/<int:pk>/confirm_sale/', lead_confirm_sale_view, name='lead_confirm_sale'),
    path('leads/<int:pk>/reopen_sale/', lead_reopen_sale_view, name='lead_reopen_sale'),
    path('leads/<int:pk>/update_origin/', lead_update_origin_view, name='lead_update_origin'),
    path('leads/<int:pk>/anonimizar/', lead_anonymize_lgpd_view, name='lead_anonymize_lgpd'),
    path('leads/<int:lead_id>/toggle_property/<int:property_id>/', lead_toggle_property_link, name='lead_toggle_property_link'),
    path('leads/<int:lead_id>/template/<int:template_id>/', lead_template_message_view, name='lead_template_message'),

    # Módulo de Imóveis & Estoque
    path('properties/', property_list_view, name='property_list'),
    path('properties/new/', property_create_view, name='property_create'),
    path('properties/quick/', property_quick_create_view, name='property_quick_create'),
    path('properties/import-url/', property_import_url_view, name='property_import_url'),
    path('properties/<int:pk>/', property_detail_view, name='property_detail'),
    path('properties/<int:pk>/edit/', property_edit_view, name='property_edit'),

    # Módulo de Visitas & Controle de Chaves
    path('visits/', visit_schedule_view, name='visit_schedule'),
    path('visits/schedule/', visit_schedule_create_view, name='visit_schedule_create'),
    path('visits/create/<int:lead_id>/', visit_create_from_lead_view, name='visit_create_from_lead'),
    path('visits/<int:visit_id>/status/', visit_update_status_view, name='visit_update_status'),
    path('visits/<int:visit_id>/key_action/', visit_key_action_view, name='visit_key_action'),
    path('visits/<int:visit_id>/whatsapp/', visit_whatsapp_confirm_view, name='visit_whatsapp_confirm'),
    path('visits/feed/<uuid:token>.ics', visit_ical_feed_view, name='visit_ical_feed'),
    path('visits/feed/rotate/', visit_ical_rotate_token_view, name='visit_ical_rotate_token'),

    # Integrações de Calendário (Google Calendar & Apple)
    path('integrations/google-calendar/connect/', google_calendar_connect_view, name='google_calendar_connect'),
    path('integrations/google-calendar/callback/', google_calendar_callback_view, name='google_calendar_callback'),
    path('integrations/google-calendar/sync-now/', google_calendar_sync_now_view, name='google_calendar_sync_now'),

    # Módulo de Tarefas & Follow-ups
    path('tasks/', task_list_view, name='task_list'),
    path('tasks/create/', task_create_view, name='task_create'),
    path('tasks/<int:task_id>/toggle/', task_toggle_complete_view, name='task_toggle_complete'),

    # Módulo de Contatos (Frontend) & Direitos do Titular LGPD
    path('contatos/', contact_list_view, name='contact_list'),
    path('contatos/novo/', contact_create_view, name='contact_create'),
    path('contatos/<int:pk>/', contact_detail_view, name='contact_detail'),
    path('contatos/<int:pk>/editar/', contact_edit_view, name='contact_edit'),
    path('contatos/<int:person_id>/preferencias/', client_preferences_save_view, name='client_preferences_save'),
    path('contatos/<int:pk>/anonimizar/', contact_anonymize_lgpd_view, name='contact_anonymize_lgpd'),
    path('contatos/<int:pk>/exportar-lgpd/', contact_export_lgpd_view, name='contact_export_lgpd'),

    # Módulo de Relatórios & Exportações
    path('relatorios/', reports_index_view, name='reports_index'),
    path('relatorios/export/excel/', reports_export_excel_view, name='reports_export_excel'),
    path('relatorios/export/pdf/', reports_export_pdf_view, name='reports_export_pdf'),

    # Módulo de Templates de WhatsApp
    path('templates/', whatsapp_template_list_view, name='whatsapp_template_list'),
    path('templates/save/', whatsapp_template_save_view, name='whatsapp_template_save'),
    path('templates/<int:template_id>/delete/', whatsapp_template_delete_view, name='whatsapp_template_delete'),

    # Gestão da Imobiliária (Owner / Equipe) & Conta
    path('imobiliaria/equipe/', agency_team_panel_view, name='agency_team_panel'),
    path('imobiliaria/equipe/membros/adicionar/', agency_member_add_view, name='agency_member_add'),
    path('imobiliaria/equipe/membros/<int:user_id>/atualizar/', agency_member_update_view, name='agency_member_update'),
    path('imobiliaria/equipe/membros/<int:user_id>/status/', agency_member_toggle_status_view, name='agency_member_toggle_status'),
    path('imobiliaria/equipe/membros/<int:user_id>/transferir-carteira/', agency_transfer_portfolio_view, name='agency_transfer_portfolio'),
    path('imobiliaria/equipe/equipes/criar/', agency_team_create_view, name='agency_team_create'),
    path('conta/alterar-senha/', account_change_password_view, name='account_change_password'),

    # Integrações Externas: Webhooks & Feed XML
    path('api/webhooks/leads/', lead_webhook_ingest_view, name='webhook_lead_ingest'),
    path('api/webhook/leads/', lead_webhook_ingest_view, name='webhook_lead_ingest_singular'),
    path('integrations/feed-portais.xml', portal_xml_feed_view, name='portal_xml_feed'),
    path('integrations/portal-media/<int:image_id>/', portal_property_image_view, name='portal_property_image'),

    # Admin & REST API
    path('admin/', admin.site.urls),
    path('payments/', include('payments.urls')),
    path('api/properties/next-code/', property_next_code_view, name='property_next_code'),
    path('api/', include(router.urls)),
    path('api/selectors/leads/', selector_leads_search_view, name='selector_leads_search'),
    path('api/selectors/properties/', selector_properties_search_view, name='selector_properties_search'),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATICFILES_DIRS[0] if settings.STATICFILES_DIRS else settings.STATIC_ROOT)
