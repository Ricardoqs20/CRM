import re
from django.contrib import admin, messages
from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.utils.html import format_html
from .models import (
    Team, UserProfile, Person, Company, ClientPreference,
    Property, PropertyImage,
    Pipeline, Stage, PropertyLead,
    Activity, InteractionLog,
    PropertyVisit, WhatsAppTemplate, CalendarIntegration,
    PendingCalendarDeletion, SecurityAuditLog,
)
from .security import (
    anonymize_person_lgpd,
    can_access_lead,
    can_access_person,
    can_access_task,
    can_access_visit,
    can_delete_person,
    can_edit_person,
    can_edit_property,
    can_edit_whatsapp_template,
    get_accessible_persons_qs,
    get_permitted_owners_qs,
    is_user_manager,
    log_security_event,
)


class ManagerOnlyAdminMixin:
    """Restringe acesso no Django Admin exclusivamente a gestores/superusuários."""

    def has_module_permission(self, request):
        return super().has_module_permission(request) and is_user_manager(request.user)

    def has_view_permission(self, request, obj=None):
        return super().has_view_permission(request, obj) and is_user_manager(request.user)

    def has_add_permission(self, request):
        return super().has_add_permission(request) and is_user_manager(request.user)

    def has_change_permission(self, request, obj=None):
        return super().has_change_permission(request, obj) and is_user_manager(request.user)

    def has_delete_permission(self, request, obj=None):
        return super().has_delete_permission(request, obj) and is_user_manager(request.user)


@admin.register(Team)
class TeamAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['name', 'is_active', 'created_at']
    list_filter = ['is_active']
    search_fields = ['name']


@admin.register(UserProfile)
class UserProfileAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['user', 'role', 'team', 'is_approved', 'share_ranking_metrics', 'google_sub', 'creci', 'phone', 'created_at']
    list_filter = ['role', 'team', 'is_approved', 'share_ranking_metrics']
    search_fields = ['user__username', 'user__first_name', 'user__last_name', 'creci', 'phone']


class ClientPreferenceInline(admin.StackedInline):
    model = ClientPreference
    extra = 0
    can_delete = False


def _get_pending_calendar_events_count(person) -> int:
    """Retorna quantidade de eventos pendentes de remoção externa após anonimização LGPD."""
    ext_status = getattr(person, '_lgpd_external_status', None)
    if not ext_status:
        return 0
    pending_items = ext_status.get('pending')
    if ext_status.get('status') == 'pending_external_cleanup' or pending_items:
        if isinstance(pending_items, (list, tuple, set)):
            return len(pending_items) or 1
        if isinstance(pending_items, int) and pending_items > 0:
            return pending_items
        return 1
    return 0


def _notify_anonymization_result(request, total_count: int, pending_persons: int, pending_events: int, subject_label: str):
    if pending_persons:
        messages.warning(
            request,
            f'{total_count} {subject_label} anonimizado(s) localmente conforme a LGPD, '
            f'com pendência de exclusão no Google Calendar para {pending_persons} titular(es) '
            f'({pending_events} evento(s) pendente(s)).',
        )
    else:
        messages.success(request, f'{total_count} {subject_label} anonimizado(s) em conformidade com a LGPD.')


@admin.action(description='Anonimizar Titular (LGPD)')
def admin_anonymize_persons(modeladmin, request, queryset):
    if not is_user_manager(request.user):
        messages.error(request, 'Apenas administradores/gestores podem anonimizar titulares.')
        return
    count = 0
    pending_persons = 0
    pending_events = 0
    for person in queryset:
        anonymize_person_lgpd(person, actor=request.user, request=request)
        count += 1
        pending_count = _get_pending_calendar_events_count(person)
        if pending_count:
            pending_persons += 1
            pending_events += pending_count
    _notify_anonymization_result(request, count, pending_persons, pending_events, 'titular(es)')


@admin.register(Person)
class PersonAdmin(admin.ModelAdmin):
    list_display = ['name', 'phone', 'email', 'masked_doc_col', 'masked_cpf_col', 'client_type', 'lgpd_consent', 'assigned_agent', 'created_at']
    list_filter = ['client_type', 'lgpd_consent', 'assigned_agent', 'created_at']
    search_fields = ['name', 'phone', 'email']
    inlines = [ClientPreferenceInline]
    actions = [admin_anonymize_persons]

    def masked_doc_col(self, obj):
        if not obj:
            return '—'
        return obj.masked_document or '—'
    masked_doc_col.short_description = 'CPF / CNPJ'

    def masked_cpf_col(self, obj):
        if not obj:
            return '—'
        return obj.masked_cpf or '—'
    masked_cpf_col.short_description = 'CPF'

    def _can_reveal_sensitive_doc(self, request) -> bool:
        user = getattr(request, 'user', None)
        if not user or not getattr(user, 'is_authenticated', False):
            return False
        is_authorized = bool(
            user.is_superuser
            or (is_user_manager(user) and user.has_perm('core.change_person'))
        )
        if not is_authorized:
            return False
        return (
            request.GET.get('reveal_document') == '1'
            or request.POST.get('reveal_document') == '1'
        )

    def get_exclude(self, request, obj=None):
        excluded = list(super().get_exclude(request, obj) or [])
        if obj is not None and not self._can_reveal_sensitive_doc(request):
            for field_name in ('document', 'cpf'):
                if field_name not in excluded:
                    excluded.append(field_name)
        return excluded

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj) or [])
        if obj is not None:
            for field_name in ('masked_doc_col', 'masked_cpf_col'):
                if field_name not in readonly:
                    readonly.append(field_name)
        return readonly

    def change_view(self, request, object_id, form_url='', extra_context=None):
        if self._can_reveal_sensitive_doc(request):
            log_security_event(
                action='sensitive_document_reveal',
                target=f'Admin Person #{object_id}',
                details='Visualização/edição de documento integral (CPF/CNPJ) no Django Admin.',
                request=request,
            )
        return super().change_view(request, object_id, form_url=form_url, extra_context=extra_context)

    def get_queryset(self, request):
        if is_user_manager(request.user):
            return super().get_queryset(request)
        return get_accessible_persons_qs(request.user)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_person(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_person(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return is_user_manager(request.user)
        return can_delete_person(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
            actions.pop('admin_anonymize_persons', None)
            actions.pop('admin_anonymize_selected_persons', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user) and db_field.name == 'assigned_agent':
            kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            if not change:
                obj.assigned_agent = request.user
            else:
                original_agent_id = (
                    Person.objects.filter(pk=obj.pk)
                    .values_list('assigned_agent_id', flat=True)
                    .first()
                )
                obj.assigned_agent_id = original_agent_id
        super().save_model(request, obj, form, change)

    def delete_model(self, request, obj):
        if not can_delete_person(request.user, obj):
            raise PermissionDenied('Você não tem permissão para excluir este contato.')
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            if not can_delete_person(request.user, obj):
                raise PermissionDenied('Você não tem permissão para excluir um ou mais contatos selecionados.')
        super().delete_queryset(request, queryset)


@admin.register(Company)
class CompanyAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['trade_name', 'name', 'masked_cnpj_col', 'contact_name', 'phone', 'email']
    search_fields = ['name', 'trade_name', 'contact_name']

    def masked_cnpj_col(self, obj):
        return obj.masked_cnpj or '—'
    masked_cnpj_col.short_description = 'CNPJ'


class PropertyImageInline(admin.TabularInline):
    model = PropertyImage
    extra = 1
    fields = ['image', 'caption', 'is_featured', 'order']


@admin.register(Property)
class PropertyAdmin(admin.ModelAdmin):
    list_display = [
        'code', 'title', 'property_type', 'transaction_type', 'neighborhood',
        'sale_price', 'rental_price', 'status', 'is_exclusive', 'share_with_team', 'captured_by'
    ]
    list_filter = ['property_type', 'transaction_type', 'status', 'is_exclusive', 'share_with_team', 'neighborhood', 'city']
    search_fields = ['code', 'title', 'neighborhood', 'street', 'building_name', 'description']
    inlines = [PropertyImageInline]
    fieldsets = (
        ('Identificação e Tipo', {
            'fields': ('code', 'title', 'description', 'observations', 'property_type', 'transaction_type', 'status')
        }),
        ('Valores Financeiros', {
            'fields': ('sale_price', 'rental_price', 'condo_fee', 'iptu')
        }),
        ('Endereço e Localização', {
            'fields': ('building_name', 'street', 'number', 'complement', 'neighborhood', 'city', 'state', 'cep', 'zip_code')
        }),
        ('Características e Dimensões', {
            'fields': ('usable_area', 'total_area', 'bedrooms', 'suites', 'bathrooms', 'parking_spaces', 'floor')
        }),
        ('Diferenciais', {
            'fields': (
                'sun_position', 'pets_allowed', 'gourmet_balcony', 'pool', 'gym',
                'elevator', 'morning_sun', 'furnished', 'extra_features', 'external_features'
            )
        }),
        ('Controle de Captação e Chaves', {
            'fields': (
                'owner', 'captured_by', 'share_with_team', 'is_exclusive',
                'exclusivity_start', 'exclusivity_end', 'agreed_commission_rate',
                'share_owner_contact', 'key_location'
            )
        }),
    )

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(captured_by=request.user)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_property(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_property(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_property(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user):
            if db_field.name == 'owner':
                kwargs['queryset'] = get_permitted_owners_qs(request.user)
            elif db_field.name == 'captured_by':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            obj.captured_by = request.user
        super().save_model(request, obj, form, change)


class StageInline(admin.TabularInline):
    model = Stage
    extra = 1
    fields = ['name', 'order', 'stage_type', 'color']


@admin.register(Pipeline)
class PipelineAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['name', 'is_default', 'is_active']
    inlines = [StageInline]


@admin.register(Stage)
class StageAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['name', 'pipeline', 'order', 'stage_type', 'color_badge']
    list_filter = ['pipeline', 'stage_type']
    list_editable = ['order']

    def color_badge(self, obj):
        safe_color = obj.color if re.match(r'^#[0-9a-fA-F]{3,8}$', str(obj.color or '')) else '#6366f1'
        return format_html(
            '<span style="background-color: {}; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold;">{}</span>',
            safe_color, obj.color
        )
    color_badge.short_description = 'Cor'


class InteractionLogInline(admin.TabularInline):
    model = InteractionLog
    extra = 0
    readonly_fields = ['created_at']
    fields = ['created_at', 'user', 'action_type', 'content']


@admin.action(description='Anonimizar Titular do Lead (LGPD)')
def admin_anonymize_lead_clients(modeladmin, request, queryset):
    if not is_user_manager(request.user):
        messages.error(request, 'Apenas administradores/gestores podem anonimizar titulares.')
        return
    seen_ids = set()
    pending_persons = 0
    pending_events = 0
    for lead in queryset.select_related('client'):
        if lead.client_id and lead.client_id not in seen_ids:
            anonymize_person_lgpd(lead.client, actor=request.user, request=request)
            seen_ids.add(lead.client_id)
            pending_count = _get_pending_calendar_events_count(lead.client)
            if pending_count:
                pending_persons += 1
                pending_events += pending_count
    _notify_anonymization_result(request, len(seen_ids), pending_persons, pending_events, 'titular(es) vinculado(s)')


@admin.register(PropertyLead)
class PropertyLeadAdmin(admin.ModelAdmin):
    list_display = ['title', 'client', 'pipeline', 'stage', 'agent', 'budget', 'origin', 'status', 'created_at']
    list_filter = ['status', 'pipeline', 'stage', 'origin', 'transaction_type', 'property_type', 'agent']
    search_fields = ['title', 'client__name', 'client__phone', 'preferred_location']
    filter_horizontal = ['interested_properties']
    inlines = [InteractionLogInline]
    actions = [admin_anonymize_lead_clients]

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(agent=request.user)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_lead(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_lead(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_lead(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
            actions.pop('admin_anonymize_lead_clients', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user):
            if db_field.name == 'client':
                kwargs['queryset'] = get_accessible_persons_qs(request.user)
            elif db_field.name == 'agent':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            if obj.client_id and not can_access_person(request.user, obj.client):
                raise PermissionDenied('Você não tem permissão para vincular este contato.')
            obj.agent = request.user
        super().save_model(request, obj, form, change)


@admin.register(Activity)
class ActivityAdmin(admin.ModelAdmin):
    list_display = ['title', 'activity_type', 'priority', 'assigned_to', 'lead', 'due_date', 'is_completed']
    list_filter = ['activity_type', 'priority', 'is_completed', 'assigned_to', 'due_date']
    search_fields = ['title', 'description', 'lead__title', 'lead__client__name']

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(Q(assigned_to=request.user) | Q(lead__agent=request.user)).distinct()

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_task(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_task(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_task(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user):
            if db_field.name == 'lead':
                kwargs['queryset'] = PropertyLead.objects.filter(agent=request.user)
            elif db_field.name == 'assigned_to':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)


@admin.register(PropertyVisit)
class PropertyVisitAdmin(admin.ModelAdmin):
    list_display = ['visit_property', 'lead', 'agent', 'scheduled_date', 'status', 'key_status', 'key_overdue_badge', 'will_make_proposal']
    list_filter = ['status', 'key_status', 'will_make_proposal', 'scheduled_date', 'agent']
    search_fields = ['visit_property__code', 'visit_property__title', 'lead__client__name', 'lead__title']

    def key_overdue_badge(self, obj):
        if obj.is_key_overdue:
            return format_html(
                '<span style="background-color: #ef4444; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold;">🚨 Atraso &gt;4h</span>'
            )
        return format_html('<span style="color: #10b981; font-weight: bold;">✓ OK</span>')
    key_overdue_badge.short_description = 'Status Chave'

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(Q(agent=request.user) | Q(lead__agent=request.user)).distinct()

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_visit(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_visit(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_access_visit(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user):
            if db_field.name == 'lead':
                kwargs['queryset'] = PropertyLead.objects.filter(agent=request.user)
            elif db_field.name == 'agent':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)


@admin.register(WhatsAppTemplate)
class WhatsAppTemplateAdmin(admin.ModelAdmin):
    list_display = ['title', 'category', 'created_by', 'is_global', 'is_active', 'created_at']
    list_filter = ['category', 'is_global', 'is_active']
    search_fields = ['title', 'content']

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(created_by=request.user, is_global=False)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_whatsapp_template(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_whatsapp_template(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return can_edit_whatsapp_template(request.user, obj)

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
        return actions

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if not is_user_manager(request.user) and db_field.name == 'created_by':
            kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)


@admin.action(description='Rotacionar token secreto iCal (revogar link anterior)')
def admin_rotate_ical_tokens(modeladmin, request, queryset):
    items = list(queryset)
    for obj in items:
        if not (is_user_manager(request.user) or obj.user_id == request.user.id):
            raise PermissionDenied('Você não tem permissão para rotacionar o token iCal de outro usuário.')
    for obj in items:
        obj.rotate_ical_token()
    messages.success(request, f'{len(items)} token(s) iCal rotacionado(s) com sucesso.')


@admin.register(CalendarIntegration)
class CalendarIntegrationAdmin(admin.ModelAdmin):
    list_display = ['user', 'google_connected', 'google_calendar_id', 'google_token_expiry', 'updated_at']
    list_filter = ['google_connected']
    exclude = ['google_access_token', 'google_refresh_token']
    readonly_fields = ['ical_token', 'created_at', 'updated_at']
    actions = [admin_rotate_ical_tokens]

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return qs
        return qs.filter(user=request.user)

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj) or [])
        if not (request.user.is_superuser or is_user_manager(request.user)):
            if 'user' not in readonly:
                readonly.append('user')
        return readonly

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'user' and not (request.user.is_superuser or is_user_manager(request.user)):
            kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not (request.user.is_superuser or is_user_manager(request.user)):
            if not change:
                obj.user = request.user
            else:
                original_user_id = (
                    CalendarIntegration.objects.filter(pk=obj.pk)
                    .values_list('user_id', flat=True)
                    .first()
                )
                if original_user_id is not None:
                    obj.user_id = original_user_id
        super().save_model(request, obj, form, change)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is None:
            return True
        return is_user_manager(request.user) or obj.user_id == request.user.id

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return is_user_manager(request.user) or obj.user_id == request.user.id

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return is_user_manager(request.user) or obj.user_id == request.user.id

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not is_user_manager(request.user):
            actions.pop('delete_selected', None)
        return actions


@admin.register(PendingCalendarDeletion)
class PendingCalendarDeletionAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['google_event_id', 'user', 'reason', 'resolved', 'attempts', 'updated_at']
    list_filter = ['resolved', 'reason']
    search_fields = ['google_event_id', 'last_error', 'user__username']


@admin.register(SecurityAuditLog)
class SecurityAuditLogAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['created_at', 'action', 'user', 'target', 'ip_address']
    list_filter = ['action', 'created_at']
    search_fields = ['target', 'details', 'user__username', 'ip_address']
    readonly_fields = ['user', 'action', 'target', 'ip_address', 'details', 'created_at']

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
