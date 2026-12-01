from django.urls import path
from . import views, views_reports

urlpatterns = [
    path('health/', views.healthcheck_view, name='healthcheck'),
    path('dashboard/meta/', views.update_monthly_goal_view, name='update_monthly_goal'),
    path('properties/import-url/', views.property_import_url_view, name='property_import_url'),
    path('privacidade/', views.privacy_policy_view, name='privacy_policy'),
    path('contatos/<int:person_id>/preferencias/', views.client_preferences_save_view, name='client_preferences_save'),
    path('contatos/<int:pk>/anonimizar/', views.contact_anonymize_lgpd_view, name='contact_anonymize_lgpd'),
    path('contatos/<int:pk>/exportar-lgpd/', views.contact_export_lgpd_view, name='contact_export_lgpd'),
    path('leads/<int:pk>/anonimizar/', views.lead_anonymize_lgpd_view, name='lead_anonymize_lgpd'),
    path('relatorios/', views_reports.reports_index_view, name='reports_index'),
    path('relatorios/export/excel/', views_reports.reports_export_excel_view, name='reports_export_excel'),
    path('relatorios/export/pdf/', views_reports.reports_export_pdf_view, name='reports_export_pdf'),
]
