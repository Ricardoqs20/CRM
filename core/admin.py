import re
from django import forms
from django.contrib import admin, messages
from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.uploadedfile import UploadedFile
from django.db import transaction
from django.db.models import Q
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.html import format_html
from .models import (
    Organization, Team, UserProfile, Person, Company, ClientPreference,
    Property, PropertyImage,
    Pipeline, Stage, PropertyLead,
    Activity, InteractionLog,
    PropertyVisit, PropertyKeyCustody, PropertyKeyMovement,
    PropertyDeletionBlockedError, delete_or_archive_property,
    WhatsAppTemplate, CalendarIntegration,
    PendingCalendarDeletion, SecurityAuditLog,
)
from .models.properties import (
    track_property_image_writes,
    validate_and_process_property_image,
)
from .services.lead_transitions import (
    LeadTransitionError,
    sync_lead_initial_stage_state,
    transition_lead_stage,
)
from .utils import parse_strict_bool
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
    can_view_property,
    filter_queryset_by_organization,
    get_accessible_persons_qs,
    get_accessible_properties_qs,
    get_organization_users_qs,
    get_permitted_owners_qs,
    get_user_organization_id,
    get_visible_properties_for_user,
    is_same_organization,
    is_user_manager,
    log_security_event,
)


def _is_platform_superuser(user) -> bool:
    """Superusuário global da plataforma (sem Organization vinculada no perfil)."""
    return bool(
        user
        and getattr(user, 'is_authenticated', False)
        and getattr(user, 'is_superuser', False)
        and get_user_organization_id(user) is None
    )


def _exclude_org_for_tenant_users(excluded, request):
    """Oculta o campo organization em formulários do Admin quando o usuário pertence a um tenant."""
    result = list(excluded or [])
    if not _is_platform_superuser(getattr(request, 'user', None)):
        if 'organization' not in result:
            result.append('organization')
    return result


def _scope_admin_fk_choices(db_field, request, kwargs):
    """Restringe escolhas de FKs em formulários Admin para a Organization do usuário."""
    user = getattr(request, 'user', None)
    if _is_platform_superuser(user):
        return
    org_id = get_user_organization_id(user)
    if db_field.name == 'organization':
        kwargs['queryset'] = (
            Organization.objects.filter(pk=org_id)
            if org_id is not None
            else Organization.objects.none()
        )
    elif db_field.name in ('assigned_agent', 'captured_by', 'agent', 'assigned_to', 'created_by', 'user', 'owner') and getattr(db_field.remote_field, 'model', None) is User:
        kwargs['queryset'] = get_organization_users_qs(user)
    elif db_field.name in ('owner', 'client') and getattr(db_field.remote_field, 'model', None) is Person:
        kwargs['queryset'] = filter_queryset_by_organization(Person.objects.all(), user)
    elif db_field.name == 'team':
        kwargs['queryset'] = filter_queryset_by_organization(Team.objects.all(), user)
    elif db_field.name == 'lead':
        kwargs['queryset'] = filter_queryset_by_organization(PropertyLead.objects.all(), user)
    elif db_field.name in ('visit_property', 'related_property'):
        kwargs['queryset'] = filter_queryset_by_organization(Property.objects.all(), user)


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


@admin.register(Organization)
class OrganizationAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = [
        'name', 'account_type', 'cnpj', 'owner',
        'max_active_users', 'active_members_display', 'is_active', 'created_at',
    ]
    list_filter = ['account_type', 'is_active']
    search_fields = ['name', 'cnpj', 'owner__username']

    def active_members_display(self, obj):
        return f"{obj.active_members_count()} / {obj.get_seat_limit()}"
    active_members_display.short_description = 'Membros Ativos / Limite'

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if _is_platform_superuser(request.user):
            return qs
        org_id = get_user_organization_id(request.user)
        if org_id is not None:
            return qs.filter(pk=org_id)
        return qs.none()

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        if obj is not None and not is_same_organization(request.user, obj):
            return False
        return True

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is not None and not is_same_organization(request.user, obj):
            return False
        return True

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        return _is_platform_superuser(request.user)

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'owner' and not _is_platform_superuser(request.user):
            kwargs['queryset'] = get_organization_users_qs(request.user)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)


@admin.register(Team)
class TeamAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['name', 'organization', 'is_active', 'created_at']
    list_filter = ['is_active', 'organization']
    search_fields = ['name']

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        return filter_queryset_by_organization(super().get_queryset(request), request.user)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        _scope_admin_fk_choices(db_field, request, kwargs)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)


@admin.register(UserProfile)
class UserProfileAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = [
        'user', 'organization', 'role', 'team', 'is_approved',
        'share_ranking_metrics', 'google_sub', 'creci', 'phone', 'created_at',
    ]
    list_filter = ['organization', 'role', 'team', 'is_approved', 'must_change_password', 'share_ranking_metrics']
    search_fields = ['user__username', 'user__first_name', 'user__last_name', 'creci', 'phone']

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        return filter_queryset_by_organization(super().get_queryset(request), request.user)

    def has_view_permission(self, request, obj=None):
        if not super().has_view_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        return obj is None or is_same_organization(request.user, obj)

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        _scope_admin_fk_choices(db_field, request, kwargs)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not _is_platform_superuser(request.user):
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)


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
        if not can_access_person(request.user, person):
            raise PermissionDenied('Você não tem permissão para anonimizar titulares de outra organização.')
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
        excluded = _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)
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
            return filter_queryset_by_organization(super().get_queryset(request), request.user)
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
        _scope_admin_fk_choices(db_field, request, kwargs)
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
        if not _is_platform_superuser(request.user) and obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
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


class PropertyImageInlineForm(forms.ModelForm):
    class Meta:
        model = PropertyImage
        fields = ['image', 'caption', 'is_featured', 'order']

    def clean_image(self):
        image = self.cleaned_data.get('image')
        if image and (isinstance(image, UploadedFile) or not getattr(image, '_committed', True)):
            validate_and_process_property_image(image)
            if hasattr(image, 'seek'):
                image.seek(0)
        return image


class PropertyImageInline(admin.TabularInline):
    model = PropertyImage
    form = PropertyImageInlineForm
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
    readonly_fields = ['code']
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
            return filter_queryset_by_organization(qs, request.user)
        return filter_queryset_by_organization(qs, request.user).filter(captured_by=request.user)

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
        _scope_admin_fk_choices(db_field, request, kwargs)
        if not is_user_manager(request.user):
            if db_field.name == 'owner':
                kwargs['queryset'] = get_permitted_owners_qs(request.user)
            elif db_field.name == 'captured_by':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            obj.captured_by = request.user
        if obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)

    def save_related(self, request, form, formsets, change):
        with track_property_image_writes():
            return super().save_related(request, form, formsets, change)

    def changeform_view(self, request, object_id=None, form_url='', extra_context=None):
        with track_property_image_writes():
            return super().changeform_view(
                request,
                object_id=object_id,
                form_url=form_url,
                extra_context=extra_context,
            )

    def get_deleted_objects(self, objs, request):
        deletable_objects, model_count, perms_needed, protected = super().get_deleted_objects(objs, request)
        objs_list = list(objs)
        active_custody_props = [
            obj.code
            for obj in objs_list
            if (
                PropertyKeyCustody.objects.filter(property=obj, status='with_agent').exists()
                or PropertyVisit.objects.filter(visit_property=obj, key_status='with_agent').exists()
            )
        ]
        if active_custody_props:
            if not protected:
                protected = [
                    f'Imóvel {", ".join(active_custody_props)} possui chave em custódia ativa com corretor.'
                ]
        else:
            # Sem custódia ativa, imóveis com histórico serão arquivados/inativados com segurança
            protected = []
        return deletable_objects, model_count, perms_needed, protected

    def delete_model(self, request, obj):
        if not can_edit_property(request.user, obj):
            raise PermissionDenied('Você não tem permissão para excluir este imóvel.')
        try:
            action, locked_prop = delete_or_archive_property(obj)
        except PropertyDeletionBlockedError as exc:
            request._property_admin_delete_result = 'blocked'
            messages.error(request, str(exc))
            return

        if action == 'archived':
            request._property_admin_delete_result = 'archived'
            messages.warning(
                request,
                f'Imóvel {locked_prop.code} possui histórico operacional (visitas/chaves) e foi arquivado/inativado preservando todos os registros.',
            )
        else:
            request._property_admin_delete_result = 'deleted'

    def response_delete(self, request, obj_display, obj_id):
        result = getattr(request, '_property_admin_delete_result', None)
        if result in ('blocked', 'archived'):
            request._property_admin_delete_result = None
            return redirect(reverse('admin:core_property_changelist'))
        return super().response_delete(request, obj_display, obj_id)

    def delete_queryset(self, request, queryset):
        items = list(queryset)
        for obj in items:
            if not can_edit_property(request.user, obj):
                raise PermissionDenied('Você não tem permissão para excluir um ou mais imóveis selecionados.')

        deleted_count = 0
        archived_codes = []
        blocked_messages = []

        for obj in items:
            try:
                action, locked_prop = delete_or_archive_property(obj)
                if action == 'archived':
                    archived_codes.append(locked_prop.code)
                else:
                    deleted_count += 1
            except PropertyDeletionBlockedError as exc:
                blocked_messages.append(str(exc))

        if blocked_messages:
            messages.error(request, ' '.join(blocked_messages))
        if archived_codes:
            messages.warning(
                request,
                f'Imóvel(is) arquivado(s)/inativado(s) para preservar histórico operacional: {", ".join(archived_codes)}.',
            )
        if deleted_count:
            messages.success(request, f'{deleted_count} imóvel(is) sem histórico operacional excluído(s) fisicamente.')

        request._property_admin_suppress_default_delete_msg = True

    def message_user(self, request, message, level=messages.INFO, extra_tags='', fail_silently=False):
        if getattr(request, '_property_admin_suppress_default_delete_msg', False):
            request._property_admin_suppress_default_delete_msg = False
            return
        super().message_user(request, message, level=level, extra_tags=extra_tags, fail_silently=fail_silently)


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
        if not can_access_lead(request.user, lead):
            raise PermissionDenied('Você não tem permissão para anonimizar leads de outra organização.')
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

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return filter_queryset_by_organization(qs, request.user)
        return filter_queryset_by_organization(qs, request.user).filter(agent=request.user)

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
        _scope_admin_fk_choices(db_field, request, kwargs)
        if not is_user_manager(request.user):
            if db_field.name == 'client':
                kwargs['queryset'] = get_accessible_persons_qs(request.user)
            elif db_field.name == 'agent':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def formfield_for_manytomany(self, db_field, request, **kwargs):
        if db_field.name == 'interested_properties':
            if not is_user_manager(request.user):
                kwargs['queryset'] = get_visible_properties_for_user(request.user)
            elif not _is_platform_superuser(request.user):
                kwargs['queryset'] = filter_queryset_by_organization(Property.objects.all(), request.user)
        return super().formfield_for_manytomany(db_field, request, **kwargs)

    def get_form(self, request, obj=None, change=False, **kwargs):
        base_form = super().get_form(request, obj=obj, change=change, **kwargs)
        is_manager = is_user_manager(request.user)
        visible_qs = None if is_manager else get_visible_properties_for_user(request.user)
        current_user = request.user

        class PropertyLeadAdminForm(base_form):
            def __init__(self, *args, **form_kwargs):
                super().__init__(*args, **form_kwargs)
                self._hidden_existing_property_ids = []
                if not is_manager and 'interested_properties' in self.fields:
                    self.fields['interested_properties'].queryset = visible_qs
                    if self.instance and self.instance.pk:
                        visible_ids = set(visible_qs.values_list('id', flat=True))
                        all_existing_ids = list(
                            self.instance.interested_properties.values_list('id', flat=True)
                        )
                        self._hidden_existing_property_ids = [
                            pid for pid in all_existing_ids if pid not in visible_ids
                        ]
                        visible_existing = [
                            pid for pid in all_existing_ids if pid in visible_ids
                        ]
                        if not self.is_bound:
                            self.initial['interested_properties'] = visible_existing
                            self.fields['interested_properties'].initial = visible_existing

            def clean_interested_properties(self):
                selected = self.cleaned_data.get('interested_properties')
                if is_manager:
                    return selected

                raw_ids = []
                if self.is_bound:
                    field_name = self.add_prefix('interested_properties')
                    raw_ids = self.data.getlist(field_name) if hasattr(self.data, 'getlist') else list(self.data.get(field_name) or [])

                selected_list = list(selected) if selected is not None else []
                for prop in selected_list:
                    if not can_view_property(current_user, prop):
                        raise forms.ValidationError(
                            'Você não tem permissão para vincular um ou mais imóveis selecionados.'
                        )
                for raw_id in raw_ids:
                    if str(raw_id).isdigit():
                        prop_obj = Property.objects.filter(pk=int(raw_id)).first()
                        if prop_obj is None or not can_view_property(current_user, prop_obj):
                            raise forms.ValidationError(
                                'Você não tem permissão para vincular um ou mais imóveis selecionados.'
                            )
                return selected

            def clean(self):
                cleaned_data = super().clean()
                pipeline = cleaned_data.get('pipeline')
                if pipeline is None and self.instance and self.instance.pipeline_id:
                    pipeline = self.instance.pipeline

                stage = cleaned_data.get('stage')
                if stage is None and self.instance and self.instance.stage_id:
                    stage = self.instance.stage

                status = cleaned_data.get('status')
                if not status and self.instance and self.instance.pk:
                    status = self.instance.status

                if 'lost_reason' in cleaned_data:
                    lost_reason = cleaned_data.get('lost_reason')
                elif self.instance and self.instance.pk:
                    lost_reason = self.instance.lost_reason
                else:
                    lost_reason = ''

                if pipeline and stage and stage.pipeline_id != pipeline.id:
                    self.add_error('stage', 'A etapa selecionada não pertence ao funil escolhido.')

                if stage and status and stage.stage_type != status:
                    self.add_error(
                        'status',
                        'O status do lead é incompatível com o tipo da etapa selecionada.',
                    )

                if ((stage and stage.stage_type == 'lost') or status == 'lost') and not str(lost_reason or '').strip():
                    self.add_error(
                        'lost_reason',
                        'Informe o motivo da perda para leads em etapa perdida.',
                    )

                return cleaned_data

        return PropertyLeadAdminForm

    def save_model(self, request, obj, form, change):
        is_manager = is_user_manager(request.user)
        if not _is_platform_superuser(request.user) and obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        if not is_manager:
            if obj.client_id and not can_access_person(request.user, obj.client):
                raise PermissionDenied('Você não tem permissão para vincular este contato.')
            obj.agent = request.user

        if obj.pipeline_id and obj.stage_id and obj.stage.pipeline_id != obj.pipeline_id:
            raise ValidationError('A etapa selecionada não pertence ao funil escolhido.')
        if obj.stage_id and obj.status != obj.stage.stage_type:
            raise ValidationError('O status do lead é incompatível com o tipo da etapa selecionada.')
        if ((obj.stage_id and obj.stage.stage_type == 'lost') or obj.status == 'lost') and not str(obj.lost_reason or '').strip():
            raise ValidationError('Informe o motivo da perda para leads em etapa perdida.')

        if not change:
            with transaction.atomic():
                super().save_model(request, obj, form, change)
                try:
                    sync_lead_initial_stage_state(obj, user=request.user)
                except LeadTransitionError as exc:
                    raise ValidationError(str(exc)) from exc
            return

        prev = PropertyLead.objects.select_related('stage').get(pk=obj.pk)
        needs_transition = (
            prev.stage_id != obj.stage_id
            or prev.status != obj.status
            or (
                obj.stage_id
                and obj.stage.stage_type == 'lost'
                and str(prev.lost_reason or '').strip() != str(obj.lost_reason or '').strip()
            )
        )
        if not needs_transition:
            super().save_model(request, obj, form, change)
            return

        target_stage = obj.stage
        target_lost_reason = str(obj.lost_reason or '').strip()
        target_closed_value = obj.closed_value
        target_commission_rate = obj.commission_rate

        with transaction.atomic():
            obj.stage_id = prev.stage_id
            obj.status = prev.status
            obj.closed_at = prev.closed_at
            obj.lost_reason = prev.lost_reason
            super().save_model(request, obj, form, change)

            try:
                locked_lead, _, _ = transition_lead_stage(
                    obj,
                    target_stage,
                    user=request.user,
                    lost_reason=target_lost_reason,
                    closed_value=target_closed_value,
                    commission_rate=target_commission_rate,
                    record_log=True,
                    allow_reopen=True,
                    check_permission=not is_manager,
                )
            except LeadTransitionError as exc:
                if exc.status_code == 403:
                    raise PermissionDenied(str(exc)) from exc
                raise ValidationError(str(exc)) from exc

            for field_name in (
                'stage_id',
                'status',
                'closed_at',
                'lost_reason',
                'closed_value',
                'commission_rate',
                'last_contact_at',
                'updated_at',
            ):
                setattr(obj, field_name, getattr(locked_lead, field_name))

    def save_related(self, request, form, formsets, change):
        super().save_related(request, form, formsets, change)
        if not is_user_manager(request.user):
            hidden_ids = getattr(form, '_hidden_existing_property_ids', None) or []
            if hidden_ids and form.instance and form.instance.pk:
                form.instance.interested_properties.add(*hidden_ids)


@admin.register(Activity)
class ActivityAdmin(admin.ModelAdmin):
    list_display = ['title', 'activity_type', 'priority', 'assigned_to', 'lead', 'due_date', 'is_completed']
    list_filter = ['activity_type', 'priority', 'is_completed', 'assigned_to', 'due_date']
    search_fields = ['title', 'description', 'lead__title', 'lead__client__name']

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return filter_queryset_by_organization(qs, request.user)
        return filter_queryset_by_organization(qs, request.user).filter(
            Q(assigned_to=request.user) | Q(lead__agent=request.user)
        ).distinct()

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
        _scope_admin_fk_choices(db_field, request, kwargs)
        if not is_user_manager(request.user):
            if db_field.name == 'lead':
                kwargs['queryset'] = PropertyLead.objects.filter(agent=request.user)
            elif db_field.name == 'assigned_to':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not _is_platform_superuser(request.user) and obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)


@admin.register(PropertyVisit)
class PropertyVisitAdmin(admin.ModelAdmin):
    list_display = ['visit_property', 'lead', 'agent', 'scheduled_date', 'status', 'key_status', 'key_overdue_badge', 'will_make_proposal']
    list_filter = ['status', 'key_status', 'will_make_proposal', 'scheduled_date', 'agent']
    search_fields = ['visit_property__code', 'visit_property__title', 'lead__client__name', 'lead__title']
    CUSTODY_MANAGED_KEY_STATUSES = ('with_agent', 'returned')

    def key_overdue_badge(self, obj):
        if obj.is_key_overdue:
            return format_html(
                '<span style="background-color: #ef4444; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold;">🚨 Atraso &gt;4h</span>'
            )
        return format_html('<span style="color: #10b981; font-weight: bold;">✓ OK</span>')
    key_overdue_badge.short_description = 'Status Chave'

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if is_user_manager(request.user):
            return filter_queryset_by_organization(qs, request.user)
        return filter_queryset_by_organization(qs, request.user).filter(
            Q(agent=request.user) | Q(lead__agent=request.user)
        ).distinct()

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj) or [])
        for field_name in ('key_withdrawn_at', 'key_returned_at'):
            if field_name not in readonly:
                readonly.append(field_name)
        if obj is not None and 'key_status' not in readonly:
            readonly.append('key_status')
        return readonly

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
        _scope_admin_fk_choices(db_field, request, kwargs)
        if not is_user_manager(request.user):
            if db_field.name == 'lead':
                kwargs['queryset'] = PropertyLead.objects.filter(agent=request.user)
            elif db_field.name == 'agent':
                kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
            elif db_field.name == 'visit_property':
                kwargs['queryset'] = get_visible_properties_for_user(request.user)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def get_form(self, request, obj=None, change=False, **kwargs):
        base_form = super().get_form(request, obj=obj, change=change, **kwargs)
        is_manager = is_user_manager(request.user)
        current_user = request.user
        custody_statuses = self.CUSTODY_MANAGED_KEY_STATUSES

        class PropertyVisitAdminForm(base_form):
            def __init__(self, *args, **form_kwargs):
                super().__init__(*args, **form_kwargs)
                if not (self.instance and self.instance.pk) and 'key_status' in self.fields:
                    self.fields['key_status'].choices = [
                        (val, label)
                        for val, label in self.fields['key_status'].choices
                        if val not in custody_statuses
                    ]

            def clean(self):
                cleaned_data = super().clean()
                custody_msg = (
                    'Movimentações de retirada e devolução de chaves devem ser feitas '
                    'exclusivamente pelo fluxo oficial de custódia.'
                )
                is_existing = bool(self.instance and self.instance.pk)

                if self.is_bound:
                    ks_field_name = self.add_prefix('key_status')
                    if ks_field_name in self.data:
                        raw_ks = str(self.data.get(ks_field_name) or '').strip()
                        if is_existing and raw_ks != (self.instance.key_status or ''):
                            self.add_error('key_status' if 'key_status' in self.fields else None, custody_msg)
                        elif not is_existing and raw_ks in custody_statuses:
                            self.add_error('key_status' if 'key_status' in self.fields else None, custody_msg)

                    for ts_field in ('key_withdrawn_at', 'key_returned_at'):
                        ts_key = self.add_prefix(ts_field)
                        if ts_key in self.data and (is_existing or str(self.data.get(ts_key) or '').strip()):
                            self.add_error(None, custody_msg)

                if not is_existing and cleaned_data.get('key_status') in custody_statuses:
                    self.add_error('key_status' if 'key_status' in self.fields else None, custody_msg)

                if not is_manager:
                    visit_prop = cleaned_data.get('visit_property')
                    if visit_prop is not None and not can_view_property(current_user, visit_prop):
                        self.add_error(
                            'visit_property',
                            'Você não tem permissão para vincular este imóvel à visita.',
                        )
                return cleaned_data

        return PropertyVisitAdminForm

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            if obj.visit_property_id and not can_view_property(request.user, obj.visit_property):
                raise PermissionDenied('Você não tem permissão para vincular este imóvel à visita.')
            if obj.agent_id is None:
                obj.agent = request.user

        custody_msg = (
            'Movimentações de retirada e devolução de chaves devem ser feitas '
            'exclusivamente pelo fluxo oficial de custódia.'
        )
        if not change:
            if (
                obj.key_status in self.CUSTODY_MANAGED_KEY_STATUSES
                or obj.key_withdrawn_at is not None
                or obj.key_returned_at is not None
            ):
                raise ValidationError(custody_msg)
        else:
            orig = (
                PropertyVisit.objects.filter(pk=obj.pk)
                .values_list('key_status', 'key_withdrawn_at', 'key_returned_at')
                .first()
            )
            if orig is not None:
                orig_ks, orig_w, orig_r = orig
                if (
                    obj.key_status != orig_ks
                    or obj.key_withdrawn_at != orig_w
                    or obj.key_returned_at != orig_r
                ):
                    raise ValidationError(custody_msg)

        if not _is_platform_superuser(request.user) and obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)


@admin.register(WhatsAppTemplate)
class WhatsAppTemplateAdmin(admin.ModelAdmin):
    list_display = ['title', 'organization', 'category', 'created_by', 'is_global', 'is_active', 'created_at']
    list_filter = ['organization', 'category', 'is_global', 'is_active']
    search_fields = ['title', 'content']

    def get_exclude(self, request, obj=None):
        return _exclude_org_for_tenant_users(super().get_exclude(request, obj), request)

    def get_queryset(self, request):
        qs = filter_queryset_by_organization(super().get_queryset(request), request.user)
        if is_user_manager(request.user):
            return qs
        return qs.filter(created_by=request.user, is_global=False)

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj) or [])
        if not is_user_manager(request.user):
            for field_name in ('is_global', 'created_by'):
                if field_name not in readonly:
                    readonly.append(field_name)
        return readonly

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
        _scope_admin_fk_choices(db_field, request, kwargs)
        if not is_user_manager(request.user) and db_field.name == 'created_by':
            kwargs['queryset'] = User.objects.filter(pk=request.user.pk)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def get_form(self, request, obj=None, change=False, **kwargs):
        base_form = super().get_form(request, obj=obj, change=change, **kwargs)
        if is_user_manager(request.user):
            return base_form

        class NonManagerWhatsAppTemplateAdminForm(base_form):
            def clean(self):
                cleaned_data = super().clean()
                requested_global = bool(cleaned_data.get('is_global'))
                if self.is_bound:
                    prefix_name = self.add_prefix('is_global')
                    if prefix_name in self.data:
                        requested_global = requested_global or parse_strict_bool(
                            self.data.get(prefix_name),
                            default=False,
                        )
                if requested_global:
                    self.add_error(
                        'is_global' if 'is_global' in self.fields else None,
                        'Apenas gestores podem publicar ou editar modelos globais da imobiliária.',
                    )
                return cleaned_data

        return NonManagerWhatsAppTemplateAdminForm

    def save_model(self, request, obj, form, change):
        if not is_user_manager(request.user):
            if obj.is_global:
                raise PermissionDenied('Apenas gestores podem publicar ou editar modelos globais da imobiliária.')
            if not change:
                obj.created_by = request.user
            else:
                orig = (
                    WhatsAppTemplate.objects.filter(pk=obj.pk)
                    .values_list('created_by_id', 'is_global')
                    .first()
                )
                if orig is not None:
                    orig_creator_id, orig_is_global = orig
                    if orig_is_global:
                        raise PermissionDenied('Apenas gestores podem editar modelos globais da imobiliária.')
                    if orig_creator_id is not None:
                        obj.created_by_id = orig_creator_id
        if not _is_platform_superuser(request.user) and obj.organization_id is None:
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                obj.organization_id = org_id
        super().save_model(request, obj, form, change)


@admin.action(description='Rotacionar token secreto iCal (revogar link anterior)')
def admin_rotate_ical_tokens(modeladmin, request, queryset):
    items = list(queryset)
    for obj in items:
        if not is_same_organization(request.user, obj.user):
            raise PermissionDenied('Você não tem permissão para rotacionar o token iCal de outra organização.')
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
            if _is_platform_superuser(request.user):
                return qs
            org_id = get_user_organization_id(request.user)
            if org_id is not None:
                return qs.filter(user__profile__organization_id=org_id).distinct()
            return qs.none()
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
        return (is_user_manager(request.user) and is_same_organization(request.user, obj.user)) or obj.user_id == request.user.id

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        if obj is None:
            return True
        return (is_user_manager(request.user) and is_same_organization(request.user, obj.user)) or obj.user_id == request.user.id

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        if obj is None:
            return True
        return (is_user_manager(request.user) and is_same_organization(request.user, obj.user)) or obj.user_id == request.user.id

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

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if _is_platform_superuser(request.user):
            return qs
        org_id = get_user_organization_id(request.user)
        if org_id is not None:
            return qs.filter(user__profile__organization_id=org_id).distinct()
        return qs.none()


@admin.register(SecurityAuditLog)
class SecurityAuditLogAdmin(ManagerOnlyAdminMixin, admin.ModelAdmin):
    list_display = ['created_at', 'action', 'user', 'target', 'ip_address']
    list_filter = ['action', 'created_at']
    search_fields = ['target', 'details', 'user__username', 'ip_address']
    readonly_fields = ['user', 'action', 'target', 'ip_address', 'details', 'created_at']

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if _is_platform_superuser(request.user):
            return qs
        org_id = get_user_organization_id(request.user)
        if org_id is not None:
            return qs.filter(user__profile__organization_id=org_id).distinct()
        return qs.none()

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
