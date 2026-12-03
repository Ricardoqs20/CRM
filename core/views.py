import hashlib
import hmac
import json
import re
import secrets
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.paginator import Paginator
from django.db import IntegrityError, connection, transaction
from django.db.models import Avg, Case, Count, Prefetch, Q, Sum, When
from django.db.models.deletion import ProtectedError
from django.http import (
    FileResponse,
    Http404,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseNotAllowed,
    JsonResponse,
)
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import APIException, NotFound, PermissionDenied, ValidationError as DRFValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.response import Response

from .crypto import (
    compute_blind_index,
    is_valid_cnpj_alphanumeric,
    is_valid_cpf_format,
    normalize_document_chars,
)

from .models import (
    Activity,
    CalendarIntegration,
    ClientPreference,
    InteractionLog,
    KeyCustodyConflictError,
    Person,
    Pipeline,
    Property,
    PropertyCodeSequence,
    PropertyDeletionBlockedError,
    PropertyImage,
    PropertyKeyCustody,
    PropertyLead,
    PropertyVisit,
    Stage,
    UserProfile,
    WebhookDelivery,
    WhatsAppTemplate,
    delete_or_archive_property,
    return_property_key,
    withdraw_property_key,
)
from .models.properties import _safe_delete_storage_file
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
    can_view_property_commission,
    can_view_whatsapp_template,
    can_withdraw_property_key,
    filter_queryset_by_organization,
    find_person_by_phone,
    get_accessible_leads_qs,
    get_accessible_persons_qs,
    get_accessible_properties_qs,
    get_accessible_tasks_qs,
    get_accessible_visits_qs,
    get_accessible_whatsapp_templates_qs,
    get_organization_users_qs,
    get_permitted_owners_qs,
    get_ranking_visible_users_qs,
    get_safe_redirect_url,
    get_user_organization,
    get_user_organization_id,
    get_user_team_id,
    get_visible_properties_for_user,
    IsApprovedUser,
    is_same_organization,
    is_user_approved,
    is_user_manager,
    log_security_event,
    rate_limit,
    safe_json_dumps,
)
from .serializers import (
    ActivitySerializer,
    PersonSerializer,
    PropertyLeadSerializer,
    PropertySerializer,
    PropertyVisitSerializer,
    StageSerializer,
)
from .services.lead_router import assign_lead_smart
from .services.lead_transitions import (
    WON_LEAD_Q,
    LeadTransitionError,
    _resolve_property_default_price,
    advance_lead_to_visit_stage_if_open,
    confirm_lead_sale,
    reopen_closed_lead,
    sync_lead_initial_stage_state,
    transition_lead_stage,
)
from .services.match_engine import (
    get_matching_leads_for_property,
    get_matching_properties_for_lead,
)
from .utils import (
    format_brl,
    format_cep,
    normalize_phone,
    order_choices_other_last,
    parse_brl_decimal,
    parse_split_datetime,
    parse_strict_bool,
    sanitize_xml_control_chars,
)


# ==========================================
# REST API VIEWSETS (DRF) — COM ISOLAMENTO ANTI-IDOR
# ==========================================

class PersonViewSet(viewsets.ModelViewSet):
    queryset = Person.objects.all()
    serializer_class = PersonSerializer
    permission_classes = [permissions.IsAuthenticated, IsApprovedUser]

    def get_queryset(self):
        return get_accessible_persons_qs(self.request.user).select_related('assigned_agent', 'preferences')

    def perform_create(self, serializer):
        serializer.validated_data.pop('lgpd_consent_at', None)
        serializer.validated_data.pop('lgpd_revoked_at', None)
        extra = {
            'lgpd_revoked_at': None,
        }
        user_org_id = get_user_organization_id(self.request.user)
        if user_org_id is not None:
            extra['organization_id'] = user_org_id
        if not is_user_manager(self.request.user):
            extra['assigned_agent'] = self.request.user
        lgpd_consent = bool(serializer.validated_data.get('lgpd_consent', False))
        extra['lgpd_consent'] = lgpd_consent
        if lgpd_consent:
            extra['lgpd_consent_at'] = timezone.now()
            extra['lgpd_origin'] = serializer.validated_data.get('lgpd_origin') or 'api_drf'
            extra['lgpd_legal_basis'] = serializer.validated_data.get('lgpd_legal_basis') or 'consent'
        else:
            extra['lgpd_consent_at'] = None
        serializer.save(**extra)

    def perform_update(self, serializer):
        with transaction.atomic():
            try:
                locked_person = Person.objects.select_for_update(of=('self',)).get(pk=serializer.instance.pk)
            except Person.DoesNotExist as exc:
                raise NotFound('Contato não encontrado.') from exc

            if not can_edit_person(self.request.user, locked_person):
                raise PermissionDenied('Você só pode editar contatos sob sua titularidade.')

            validated = dict(serializer.validated_data)
            validated.pop('lgpd_consent_at', None)
            validated.pop('lgpd_revoked_at', None)
            if not is_user_manager(self.request.user):
                validated.pop('assigned_agent', None)

            prev_consent = locked_person.lgpd_consent
            was_revoked = locked_person.lgpd_revoked_at is not None
            regranted_after_revocation = False

            if 'lgpd_consent' in validated:
                new_consent = bool(validated['lgpd_consent'])
                if prev_consent and not new_consent:
                    validated['lgpd_revoked_at'] = timezone.now()
                elif not prev_consent and new_consent:
                    validated['lgpd_revoked_at'] = None
                    validated['lgpd_consent_at'] = timezone.now()
                    regranted_after_revocation = was_revoked

            update_fields = []
            for field_name, field_value in validated.items():
                setattr(locked_person, field_name, field_value)
                update_fields.append(field_name)

            if update_fields:
                if 'updated_at' not in update_fields:
                    update_fields.append('updated_at')
                locked_person.save(update_fields=update_fields)

            serializer.instance = locked_person

        if regranted_after_revocation:
            log_security_event(
                action='lgpd_consent_regranted',
                target=f'Person #{locked_person.pk}',
                details='Titular concedeu novamente o consentimento LGPD após revogação anterior via API.',
                request=self.request,
            )

    def perform_destroy(self, instance):
        with transaction.atomic():
            try:
                locked_person = Person.objects.select_for_update(of=('self',)).get(pk=instance.pk)
            except Person.DoesNotExist as exc:
                raise NotFound('Contato não encontrado.') from exc

            if not can_delete_person(self.request.user, locked_person):
                has_other_agent_deals = (
                    PropertyLead.objects.filter(client=locked_person).exclude(agent=self.request.user).exists()
                    or Property.objects.filter(owner=locked_person).exclude(captured_by=self.request.user).exists()
                )
                if (not is_user_manager(self.request.user) and locked_person.assigned_agent_id != self.request.user.id) or has_other_agent_deals:
                    raise PermissionDenied(
                        'Não é possível excluir este contato pois há negócios ou imóveis vinculados a outros corretores.'
                    )
                raise DRFValidationError({
                    'detail': 'Não é possível excluir um contato com leads vinculados. Utilize a anonimização LGPD ou remova os leads primeiro.'
                })
            locked_person.delete()

    def destroy(self, request, *args, **kwargs):
        try:
            return super().destroy(request, *args, **kwargs)
        except ProtectedError:
            return Response(
                {'detail': 'Não é possível excluir este contato pois existem registros vinculados a ele.'},
                status=status.HTTP_409_CONFLICT,
            )


class StageViewSet(viewsets.ModelViewSet):
    queryset = Stage.objects.all()
    serializer_class = StageSerializer
    permission_classes = [permissions.IsAuthenticated, IsApprovedUser]

    def check_permissions(self, request):
        super().check_permissions(request)
        if request.method not in permissions.SAFE_METHODS and not is_user_manager(request.user):
            raise PermissionDenied('Apenas gestores podem alterar etapas do funil.')

    def destroy(self, request, *args, **kwargs):
        try:
            return super().destroy(request, *args, **kwargs)
        except ProtectedError:
            return Response(
                {'detail': 'Não é possível excluir esta etapa pois existem leads vinculados a ela.'},
                status=status.HTTP_409_CONFLICT,
            )


class StandardLeadPagination(PageNumberPagination):
    page_size = 25
    page_size_query_param = 'page_size'
    max_page_size = 100


class PropertyLeadViewSet(viewsets.ModelViewSet):
    queryset = PropertyLead.objects.all()
    serializer_class = PropertyLeadSerializer
    permission_classes = [permissions.IsAuthenticated, IsApprovedUser]
    pagination_class = StandardLeadPagination

    def get_serializer_context(self):
        context = super().get_serializer_context()
        context['visible_properties_prefetched'] = True
        return context

    def get_queryset(self):
        user = self.request.user
        qs = get_accessible_leads_qs(user)
        if self.action == 'list':
            raw_show_closed = (self.request.GET.get('show_closed') or '').strip().lower()
            if raw_show_closed not in ('1', 'true', 'yes', 'on'):
                qs = qs.exclude(WON_LEAD_Q)

        visible_props_qs = (
            get_visible_properties_for_user(user)
            .select_related('owner', 'captured_by')
            .prefetch_related('images')
        )
        return (
            qs.select_related('client', 'pipeline', 'stage', 'agent', 'closed_property')
            .prefetch_related(Prefetch('interested_properties', queryset=visible_props_qs))
            .order_by('-created_at', '-id')
        )

    def perform_create(self, serializer):
        save_kwargs = {}
        user_org_id = get_user_organization_id(self.request.user)
        if user_org_id is not None:
            save_kwargs['organization_id'] = user_org_id
        client = serializer.validated_data.get('client')
        if client is not None and not can_access_person(self.request.user, client):
            raise PermissionDenied('Você não tem permissão para vincular este contato.')
        requested_agent = serializer.validated_data.get('agent')
        if requested_agent is not None and not is_same_organization(self.request.user, requested_agent):
            raise PermissionDenied('Não é permitido atribuir lead para corretor de outra organização.')
        if not is_user_manager(self.request.user):
            save_kwargs['agent'] = self.request.user
        with transaction.atomic():
            lead = serializer.save(**save_kwargs)
            try:
                sync_lead_initial_stage_state(lead, user=self.request.user)
            except LeadTransitionError as exc:
                raise DRFValidationError({'stage': str(exc)})

    def perform_update(self, serializer):
        with transaction.atomic():
            try:
                locked_lead = (
                    PropertyLead.objects.select_for_update(of=('self',))
                    .select_related('stage', 'pipeline')
                    .get(pk=serializer.instance.pk)
                )
            except PropertyLead.DoesNotExist as exc:
                raise NotFound('Lead não encontrado.') from exc
            if not can_access_lead(self.request.user, locked_lead):
                raise PermissionDenied('Este lead não pertence mais à sua organização/carteira.')
            old_stage_id = locked_lead.stage_id
            validated = dict(serializer.validated_data)

            client = validated.get('client')
            if client is not None and not can_access_person(self.request.user, client):
                raise PermissionDenied('Você não tem permissão para vincular este contato.')
            if 'agent' in validated and validated['agent'] is not None:
                if not is_same_organization(self.request.user, validated['agent']):
                    raise PermissionDenied('Não é permitido transferir lead para corretor de outra organização.')

            if not is_user_manager(self.request.user):
                if locked_lead.agent_id != self.request.user.id:
                    raise PermissionDenied('Este lead não pertence mais à sua carteira.')
                if 'agent' in validated:
                    requested_agent = validated['agent']
                    if requested_agent is None or requested_agent.id != self.request.user.id:
                        raise PermissionDenied('Apenas gestores podem reatribuir o corretor responsável pelo lead.')
                    validated.pop('agent', None)

            requested_stage = validated.pop('stage', None)
            requested_status = validated.pop('status', None)

            if (
                requested_stage is not None
                and requested_status is not None
                and requested_stage.stage_type != requested_status
            ):
                raise DRFValidationError({'status': 'O status informado diverge do tipo da etapa de destino.'})

            if requested_stage is None and requested_status is not None and requested_status != locked_lead.status:
                target_pipeline = validated.get('pipeline')
                pipeline_id = target_pipeline.id if target_pipeline is not None else locked_lead.pipeline_id
                target_stage = (
                    Stage.objects.filter(pipeline_id=pipeline_id, stage_type=requested_status)
                    .order_by('order')
                    .first()
                )
                if target_stage is None:
                    raise DRFValidationError({'status': 'Nenhuma etapa compatível encontrada neste funil.'})
            else:
                target_stage = requested_stage

            has_transition_fields = (
                requested_status is not None
                or 'closed_value' in validated
                or 'commission_rate' in validated
                or 'lost_reason' in validated
            )
            lost_reason = (
                (validated.get('lost_reason') or '')
                if 'lost_reason' in validated
                else (locked_lead.lost_reason or '')
            )
            closed_value = validated.get('closed_value', locked_lead.closed_value)
            commission_rate = validated.get('commission_rate', locked_lead.commission_rate)

            m2m_field_names = {f.name for f in PropertyLead._meta.many_to_many}
            m2m_updates = {}
            concrete_update_fields = []
            for field_name, field_value in validated.items():
                if field_name in m2m_field_names:
                    m2m_updates[field_name] = field_value
                else:
                    setattr(locked_lead, field_name, field_value)
                    concrete_update_fields.append(field_name)

            if concrete_update_fields:
                if 'updated_at' not in concrete_update_fields:
                    concrete_update_fields.append('updated_at')
                locked_lead.save(update_fields=concrete_update_fields)

            for m2m_name, m2m_values in m2m_updates.items():
                getattr(locked_lead, m2m_name).set(m2m_values)

            serializer.instance = locked_lead

            transition_stage = None
            record_transition_log = True
            if target_stage is not None and (target_stage.id != old_stage_id or has_transition_fields):
                transition_stage = target_stage
                record_transition_log = True
            elif (
                target_stage is None
                and has_transition_fields
                and locked_lead.stage is not None
                and locked_lead.stage.stage_type in ('won', 'lost')
            ):
                transition_stage = locked_lead.stage
                record_transition_log = False

            if transition_stage is not None:
                try:
                    lead, _old_id, _old_name = transition_lead_stage(
                        locked_lead,
                        transition_stage,
                        user=self.request.user,
                        lost_reason=lost_reason,
                        closed_value=closed_value,
                        commission_rate=commission_rate,
                        record_log=record_transition_log,
                        allow_reopen=True,
                    )
                    serializer.instance = lead
                except LeadTransitionError as exc:
                    if exc.status_code == 403:
                        raise PermissionDenied(str(exc)) from exc
                    if exc.status_code == 404:
                        raise NotFound(str(exc)) from exc
                    raise DRFValidationError({'stage': str(exc)}) from exc

    def perform_destroy(self, instance):
        with transaction.atomic():
            try:
                locked_lead = PropertyLead.objects.select_for_update(of=('self',)).get(pk=instance.pk)
            except PropertyLead.DoesNotExist as exc:
                raise NotFound('Lead não encontrado.') from exc
            if not can_access_lead(self.request.user, locked_lead):
                raise PermissionDenied('Este lead não pertence mais à sua carteira.')
            locked_lead.delete()

    @action(detail=True, methods=['patch', 'post'])
    def move_stage(self, request, pk=None):
        lead = self.get_object()
        stage_id = request.data.get('stage_id')
        lost_reason = (request.data.get('lost_reason') or '').strip()
        lost_notes = (request.data.get('lost_reason_notes') or request.data.get('lost_reason_other') or '').strip()

        raw_closed = request.data.get('closed_value')
        raw_comm = request.data.get('commission_rate')
        try:
            closed_value = parse_brl_decimal(raw_closed) if raw_closed not in (None, '') else None
            commission_rate = parse_brl_decimal(raw_comm) if raw_comm not in (None, '') else None
        except ValueError:
            return Response(
                {'error': 'Valor fechado ou taxa de comissão inválidos.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            stage = Stage.objects.get(id=int(stage_id))
        except (TypeError, ValueError):
            return Response({'error': 'Estágio inválido'}, status=status.HTTP_400_BAD_REQUEST)
        except Stage.DoesNotExist:
            return Response({'error': 'Estágio não encontrado'}, status=status.HTTP_404_NOT_FOUND)

        try:
            lead, _old_id, _old_name = transition_lead_stage(
                lead,
                stage,
                user=request.user,
                lost_reason=lost_reason,
                lost_notes=lost_notes,
                closed_value=closed_value,
                commission_rate=commission_rate,
                record_log=True,
                allow_reopen=True,
                allow_won_transition=False,
            )
        except LeadTransitionError as exc:
            return Response({'error': str(exc)}, status=exc.status_code)

        return Response({
            'success': True,
            'status': f'Movido para {stage.name}',
            'lead_id': lead.id,
            'stage_id': stage.id,
            'stage_name': stage.name,
            'stage_type': stage.stage_type,
            'lead_status': lead.status,
            'lost_reason': lead.lost_reason,
        })


class StandardPropertyPagination(PageNumberPagination):
    page_size = 25
    page_size_query_param = 'page_size'
    max_page_size = 100


class ConflictAPIException(APIException):
    status_code = 409
    default_code = 'conflict'


class PropertyViewSet(viewsets.ModelViewSet):
    queryset = Property.objects.select_related(
        'captured_by', 'captured_by__profile', 'captured_by__profile__team', 'owner'
    ).prefetch_related('images').order_by('-created_at')
    serializer_class = PropertySerializer
    permission_classes = [permissions.IsAuthenticated, IsApprovedUser]
    pagination_class = StandardPropertyPagination

    def get_queryset(self):
        user = self.request.user
        raw_scope = (self.request.GET.get('scope') or '').strip().lower()
        if is_user_manager(user):
            scope = raw_scope if raw_scope in ('mine', 'team', 'mine_and_team', 'all') else 'all'
        elif self.action == 'list':
            if raw_scope == 'team':
                scope = 'team'
            elif raw_scope in ('mine_and_team', 'all'):
                scope = 'mine_and_team'
            else:
                scope = 'mine'
        else:
            scope = 'mine_and_team'
        return (
            get_accessible_properties_qs(user, scope=scope)
            .select_related('captured_by', 'captured_by__profile', 'captured_by__profile__team', 'owner')
            .prefetch_related('images')
            .order_by('-created_at')
        )

    def perform_create(self, serializer):
        save_kwargs = {}
        user_org_id = get_user_organization_id(self.request.user)
        if user_org_id is not None:
            save_kwargs['organization_id'] = user_org_id
        if not is_user_manager(self.request.user):
            save_kwargs['captured_by'] = self.request.user

        prop_type = serializer.validated_data.get('property_type', 'apartment')
        prefix = Property.get_prefix_for_type(prop_type)
        max_attempts = 12
        for attempt in range(max_attempts):
            candidate = (
                PropertyCodeSequence.allocate_next_code(user_org_id, prefix)
                if attempt < max_attempts - 2
                else _generate_unique_property_code(prefix, organization_id=user_org_id)
            )
            try:
                with transaction.atomic():
                    serializer.save(code=candidate, **save_kwargs)
                return
            except IntegrityError:
                continue
        raise ConflictAPIException({'code': 'Conflito concorrente ao gerar código automático de imóvel.'})

    def perform_update(self, serializer):
        with transaction.atomic():
            try:
                locked_prop = (
                    Property.objects.select_for_update(of=('self',))
                    .get(pk=serializer.instance.pk)
                )
            except Property.DoesNotExist as exc:
                raise NotFound('Imóvel não encontrado.') from exc
            if not can_edit_property(self.request.user, locked_prop):
                raise PermissionDenied('Você só pode editar imóveis captados por sua carteira.')
            serializer.instance = locked_prop
            try:
                with transaction.atomic():
                    if not is_user_manager(self.request.user):
                        serializer.save(captured_by=locked_prop.captured_by)
                    else:
                        serializer.save()
            except IntegrityError as exc:
                raise ConflictAPIException({'code': 'Já existe outro imóvel cadastrado com este código.'}) from exc

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        result = self.perform_destroy(instance)
        if isinstance(result, tuple) and len(result) == 2 and result[0] == 'archived':
            prop_obj = result[1]
            return Response(
                {
                    'detail': (
                        f'Imóvel {prop_obj.code} possui histórico operacional (visitas ou movimentações de chave) '
                        'e foi arquivado/inativado com preservação integral do histórico.'
                    ),
                    'archived': True,
                    'status': prop_obj.status,
                },
                status=status.HTTP_200_OK,
            )
        return Response(status=status.HTTP_204_NO_CONTENT)

    def perform_destroy(self, instance):
        with transaction.atomic():
            try:
                locked_prop = Property.objects.select_for_update(of=('self',)).get(pk=instance.pk)
            except Property.DoesNotExist as exc:
                raise NotFound('Imóvel não encontrado.') from exc
            if not can_edit_property(self.request.user, locked_prop):
                raise PermissionDenied('Você só pode excluir imóveis captados por sua carteira.')
            try:
                return delete_or_archive_property(locked_prop)
            except PropertyDeletionBlockedError as exc:
                raise ConflictAPIException({'detail': str(exc)}) from exc


def _parse_non_negative_int(raw_value, default: int = 0) -> int:
    """Converte string inteira não-negativa preservando '0' explícito."""
    if raw_value is None:
        return default
    raw_str = str(raw_value).strip()
    if raw_str == '':
        return default
    try:
        val = int(raw_str)
    except (TypeError, ValueError):
        return default
    return max(0, val)


def _parse_strict_non_negative_int(raw_value, field_label: str, *, default: int = 0) -> int:
    """Converte inteiro >= 0 de forma estrita, levantando ValueError para entradas inválidas ou negativas."""
    if raw_value is None:
        return default
    if isinstance(raw_value, bool):
        raise ValueError(f'{field_label} deve ser um número inteiro válido.')
    raw_str = str(raw_value).strip()
    if raw_str == '':
        return default
    try:
        val = int(raw_str)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'{field_label} deve ser um número inteiro válido.') from exc
    if val < 0:
        raise ValueError(f'{field_label} não pode ser negativo.')
    return val


def _parse_optional_positive_int(raw_value, field_label: str = 'ID') -> int | None:
    """Converte parâmetro opcional em inteiro positivo (> 0) ou None, levantando ValueError se inválido."""
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        raise ValueError(f'{field_label} inválido.')
    s = str(raw_value).strip()
    if s == '':
        return None
    if not (s.isascii() and s.isdigit()) or int(s) <= 0:
        raise ValueError(f'{field_label} deve ser um número inteiro positivo.')
    return int(s)


def _generate_unique_property_code(prefix: str, organization_id: int | None = None) -> str:
    """Gera código de fallback único escopado à Organização sem poluir a sequência numérica do prefixo."""
    clean_prefix = PropertyCodeSequence.normalize_prefix(prefix)
    for _ in range(10):
        candidate = f"{clean_prefix}-R{secrets.token_hex(3).upper()}"
        qs = Property.objects.filter(code__iexact=candidate)
        if organization_id is not None:
            qs = qs.filter(organization_id=organization_id)
        if not qs.exists():
            return candidate
    return f"{clean_prefix}-R{uuid.uuid4().hex[:8].upper()}"


def _parse_property_form(request, owners_qs, valid_statuses, *, current_prop=None):
    """Valida e normaliza campos do formulário completo de imóvel, retornando (cleaned, form_values, errors)."""
    post = request.POST
    errors = []
    error_tabs: list[str] = []

    def _add_error(message: str, tab: str = 'basic'):
        errors.append(message)
        if tab not in error_tabs:
            error_tabs.append(tab)

    title = (post.get('title') or '').strip()
    neighborhood = (post.get('neighborhood') or '').strip()

    default_prop_type = current_prop.property_type if current_prop else 'apartment'
    default_tx_type = current_prop.transaction_type if current_prop else 'sale'
    default_status = current_prop.status if current_prop else 'available'

    property_type = (post.get('property_type') or default_prop_type).strip()
    transaction_type = (post.get('transaction_type') or default_tx_type).strip()
    status_val = (post.get('status') or default_status).strip()

    valid_prop_types = dict(Property.PROPERTY_TYPES)
    valid_tx_types = dict(Property.TRANSACTION_TYPES)

    raw_prefix = (post.get('code_prefix') or '').strip().upper()
    if not raw_prefix:
        raw_prefix = Property.get_prefix_for_type(property_type)
    code_prefix = ''.join(ch for ch in raw_prefix if ch.isascii() and ch.isalpha())[:4] or 'AP'

    if not title:
        _add_error('O título do anúncio é obrigatório.', 'basic')
    if not neighborhood:
        _add_error('O bairro do imóvel é obrigatório.', 'location')
    if property_type not in valid_prop_types:
        _add_error('Tipo de imóvel inválido.', 'basic')
    if transaction_type not in valid_tx_types:
        _add_error('Finalidade do imóvel inválida.', 'basic')
    if status_val not in valid_statuses:
        _add_error('Status do imóvel inválido.', 'basic')

    raw_cep = (post.get('cep') if 'cep' in post else post.get('zip_code')) or ''
    raw_cep_str = str(raw_cep).strip()
    cep_digits = re.sub(r'\D', '', raw_cep_str)
    if raw_cep_str and len(cep_digits) != 8:
        _add_error('CEP inválido. Informe 8 dígitos (ex.: 65075-441).', 'location')
        cep_val = raw_cep_str[:9]
    else:
        cep_val = format_cep(raw_cep_str) if cep_digits else ''

    state_val = (post.get('state') or (current_prop.state if current_prop else 'MA')).strip().upper()[:2] or 'MA'
    complement_val = (post.get('complement') or '').strip()
    floor_val = (post.get('floor') or '').strip()
    observations_val = post.get('observations', '')

    def _parse_money(field_name, label, default_val=Decimal('0.00')):
        try:
            return parse_brl_decimal(post.get(field_name), default=default_val)
        except ValueError:
            _add_error(f'{label} inválido.', 'commercial')
            return default_val

    sale_price = _parse_money('sale_price', 'Valor de venda')
    rental_price = _parse_money('rental_price', 'Valor de locação')
    condo_fee = _parse_money('condo_fee', 'Valor de condomínio')
    iptu = _parse_money('iptu', 'Valor de IPTU')

    raw_area = (post.get('usable_area') or '').strip()
    if raw_area != '':
        try:
            usable_area = parse_brl_decimal(raw_area, default=Decimal('0.00'))
        except ValueError:
            _add_error('Área privativa inválida.', 'features')
            usable_area = Decimal('0.00')
    else:
        usable_area = Decimal('0.00')

    raw_total_area = (post.get('total_area') or '').strip()
    if raw_total_area != '':
        try:
            total_area = parse_brl_decimal(raw_total_area, default=Decimal('0.00'))
        except ValueError:
            _add_error('Área total inválida.', 'features')
            total_area = Decimal('0.00')
    else:
        total_area = Decimal('0.00')

    default_comm = current_prop.agreed_commission_rate if current_prop else Decimal('5.00')
    raw_comm = (post.get('agreed_commission_rate') or '').strip()
    if raw_comm != '':
        try:
            agreed_commission = parse_brl_decimal(raw_comm, default=default_comm)
            if agreed_commission < Decimal('0.00') or agreed_commission > Decimal('100.00'):
                _add_error('A comissão acordada deve estar entre 0% e 100%.', 'commercial')
        except ValueError:
            _add_error('Taxa de comissão acordada inválida.', 'commercial')
            agreed_commission = default_comm
    else:
        agreed_commission = default_comm

    def _parse_int_field(field_name, label, default_val):
        try:
            return _parse_strict_non_negative_int(post.get(field_name), label, default=default_val)
        except ValueError as exc:
            _add_error(str(exc), 'features')
            return default_val

    bedrooms = _parse_int_field('bedrooms', 'Quartos', current_prop.bedrooms if current_prop else 0)
    suites = _parse_int_field('suites', 'Suítes', current_prop.suites if current_prop else 0)
    bathrooms = _parse_int_field('bathrooms', 'Banheiros', current_prop.bathrooms if current_prop else 1)
    parking_spaces = _parse_int_field('parking_spaces', 'Vagas', current_prop.parking_spaces if current_prop else 0)

    sun_val = (post.get('sun_position') or '').strip()
    if sun_val not in dict(Property.SUN_POSITION_CHOICES):
        sun_val = ''
    if sun_val == '' and 'morning_sun' in post:
        sun_val = 'morning_sun'
    morning_sun_val = (sun_val == 'morning_sun')

    valid_diff_keys = dict(Property.DIFFERENTIAL_CHOICES)
    diff_label_to_key = {label.strip().lower(): key for key, label in Property.DIFFERENTIAL_CHOICES}
    extra_features: list[str] = []
    seen_extra: set[str] = set()
    for item in post.getlist('extra_features'):
        candidate = str(item or '').strip()
        key = candidate if candidate in valid_diff_keys else diff_label_to_key.get(candidate.lower(), '')
        if key and key not in seen_extra:
            seen_extra.add(key)
            extra_features.append(key)

    for legacy_key in ('pets_allowed', 'elevator', 'furnished'):
        if legacy_key in post and legacy_key not in seen_extra:
            seen_extra.add(legacy_key)
            extra_features.append(legacy_key)

    pets_allowed = ('pets_allowed' in seen_extra) or ('pets_allowed' in post)
    elevator = ('elevator' in seen_extra) or ('elevator' in post)
    furnished = ('furnished' in seen_extra) or ('furnished' in post)

    valid_ext_keys = dict(Property.EXTERNAL_FEATURE_CHOICES)
    ext_label_to_key = {label.strip().lower(): key for key, label in Property.EXTERNAL_FEATURE_CHOICES}
    external_features: list[str] = []
    seen_ext: set[str] = set()
    for item in post.getlist('external_features'):
        candidate = str(item or '').strip()
        key = candidate if candidate in valid_ext_keys else ext_label_to_key.get(candidate.lower(), '')
        if key and key not in seen_ext:
            seen_ext.add(key)
            external_features.append(key)

    legacy_ext_map = {
        'pool': 'piscina',
        'gym': 'academia',
        'gourmet_balcony': 'varanda_gourmet',
    }
    for legacy_field, ext_key in legacy_ext_map.items():
        if legacy_field in post and ext_key not in seen_ext:
            seen_ext.add(ext_key)
            external_features.append(ext_key)

    pool = ('piscina' in seen_ext) or ('pool' in post)
    gym = ('academia' in seen_ext) or ('gym' in post)
    gourmet_balcony = ('varanda_gourmet' in seen_ext) or ('gourmet_balcony' in post)

    owner_raw = (post.get('owner') or '').strip()
    owner = None
    owner_id_int = None
    if owner_raw:
        if owner_raw.isdigit():
            owner = owners_qs.filter(pk=int(owner_raw)).first()
            if owner is not None:
                owner_id_int = owner.id
            elif current_prop is not None and str(current_prop.owner_id or '') == owner_raw:
                owner = current_prop.owner
                owner_id_int = current_prop.owner_id
        else:
            _add_error('Proprietário selecionado é inválido.', 'commercial')

    share_with_team = 'share_with_team' in post
    active_tab = error_tabs[0] if error_tabs else ((post.get('active_tab') or 'basic').strip() or 'basic')

    cleaned = {
        'title': title,
        'description': post.get('description', ''),
        'observations': observations_val,
        'property_type': property_type,
        'transaction_type': transaction_type,
        'sale_price': sale_price,
        'rental_price': rental_price,
        'condo_fee': condo_fee,
        'iptu': iptu,
        'building_name': (post.get('building_name') or '').strip(),
        'neighborhood': neighborhood,
        'street': (post.get('street') or '').strip(),
        'number': (post.get('number') or '').strip(),
        'complement': complement_val,
        'city': (post.get('city') or (current_prop.city if current_prop else 'São Luís')).strip() or 'São Luís',
        'state': state_val,
        'cep': cep_val,
        'zip_code': cep_val,
        'usable_area': usable_area,
        'total_area': total_area,
        'bedrooms': bedrooms,
        'suites': suites,
        'bathrooms': bathrooms,
        'parking_spaces': parking_spaces,
        'floor': floor_val,
        'key_location': (post.get('key_location') or (current_prop.key_location if current_prop else 'Portaria')).strip() or 'Portaria',
        'agreed_commission_rate': agreed_commission,
        'status': status_val,
        'owner': owner,
        'is_exclusive': 'is_exclusive' in post,
        'share_owner_contact': 'share_owner_contact' in post,
        'share_with_team': share_with_team,
        'morning_sun': morning_sun_val,
        'sun_position': sun_val,
        'gourmet_balcony': gourmet_balcony,
        'pets_allowed': pets_allowed,
        'pool': pool,
        'gym': gym,
        'elevator': elevator,
        'furnished': furnished,
        'extra_features': extra_features,
        'external_features': external_features,
    }

    form_values = {
        'code_prefix': code_prefix,
        'title': post.get('title', ''),
        'description': post.get('description', ''),
        'observations': observations_val,
        'property_type': post.get('property_type', default_prop_type),
        'transaction_type': post.get('transaction_type', default_tx_type),
        'sale_price': post.get('sale_price', ''),
        'rental_price': post.get('rental_price', ''),
        'condo_fee': post.get('condo_fee', ''),
        'iptu': post.get('iptu', ''),
        'building_name': post.get('building_name', ''),
        'neighborhood': post.get('neighborhood', ''),
        'street': post.get('street', ''),
        'number': post.get('number', ''),
        'complement': post.get('complement', current_prop.complement or '' if current_prop else ''),
        'city': post.get('city', current_prop.city if current_prop else 'São Luís'),
        'state': state_val,
        'cep': raw_cep_str,
        'usable_area': post.get('usable_area', str(current_prop.usable_area) if current_prop else '0.00'),
        'total_area': post.get('total_area', str(current_prop.total_area) if current_prop else '0.00'),
        'bedrooms': post.get('bedrooms', str(current_prop.bedrooms) if current_prop else '3'),
        'suites': post.get('suites', str(current_prop.suites) if current_prop else '1'),
        'bathrooms': post.get('bathrooms', str(current_prop.bathrooms) if current_prop else '2'),
        'parking_spaces': post.get('parking_spaces', str(current_prop.parking_spaces) if current_prop else '2'),
        'floor': post.get('floor', current_prop.floor or '' if current_prop else ''),
        'key_location': post.get('key_location', current_prop.key_location if current_prop else 'Portaria'),
        'agreed_commission_rate': post.get('agreed_commission_rate', str(current_prop.agreed_commission_rate) if current_prop else '5.00'),
        'status': post.get('status', default_status),
        'owner': owner_raw,
        'owner_id': owner_id_int,
        'is_exclusive': 'is_exclusive' in post,
        'share_owner_contact': 'share_owner_contact' in post,
        'share_with_team': share_with_team,
        'morning_sun': morning_sun_val,
        'sun_position': sun_val,
        'gourmet_balcony': gourmet_balcony,
        'pets_allowed': pets_allowed,
        'pool': pool,
        'gym': gym,
        'elevator': elevator,
        'furnished': furnished,
        'extra_features': extra_features,
        'external_features': external_features,
        'error_tabs': error_tabs,
        'active_tab': active_tab,
    }

    return cleaned, form_values, errors


def _build_property_form_context(
    owners_qs,
    *,
    prop=None,
    form_errors=None,
    form_values=None,
    active_tab=None,
    error_tabs=None,
    organization_id=None,
):
    """Monta o contexto completo para o formulário de criação/edição de imóveis."""
    if form_values is not None:
        selected_type = form_values.get('property_type') or (prop.property_type if prop else 'apartment')
        raw_prefix = str(form_values.get('code_prefix') or '').strip().upper()
        selected_prefix = ''.join(ch for ch in raw_prefix if ch.isascii() and ch.isalpha())[:4]
        if not selected_prefix:
            selected_prefix = Property.get_prefix_for_type(selected_type)

        extra_src = list(form_values.get('extra_features') or [])
        if form_values.get('pets_allowed') and 'pets_allowed' not in extra_src:
            extra_src.append('pets_allowed')
        if form_values.get('elevator') and 'elevator' not in extra_src:
            extra_src.append('elevator')
        if form_values.get('furnished') and 'furnished' not in extra_src:
            extra_src.append('furnished')

        ext_src = list(form_values.get('external_features') or [])
        if form_values.get('pool') and 'piscina' not in ext_src:
            ext_src.append('piscina')
        if form_values.get('gym') and 'academia' not in ext_src:
            ext_src.append('academia')
        if form_values.get('gourmet_balcony') and 'varanda_gourmet' not in ext_src:
            ext_src.append('varanda_gourmet')

        selected_sun_position = str(form_values.get('sun_position') or '').strip()
        if not selected_sun_position and form_values.get('morning_sun'):
            selected_sun_position = 'morning_sun'
    elif prop is not None:
        selected_type = prop.property_type or 'apartment'
        match = re.match(r'^([A-Za-z]{1,4})', str(prop.code or '').strip())
        selected_prefix = match.group(1).upper() if match else Property.get_prefix_for_type(selected_type)

        extra_src = list(prop.extra_features or [])
        if prop.pets_allowed and 'pets_allowed' not in extra_src:
            extra_src.append('pets_allowed')
        if prop.elevator and 'elevator' not in extra_src:
            extra_src.append('elevator')
        if prop.furnished and 'furnished' not in extra_src:
            extra_src.append('furnished')

        ext_src = list(prop.external_features or [])
        if prop.pool and 'piscina' not in ext_src:
            ext_src.append('piscina')
        if prop.gym and 'academia' not in ext_src:
            ext_src.append('academia')
        if prop.gourmet_balcony and 'varanda_gourmet' not in ext_src:
            ext_src.append('varanda_gourmet')

        selected_sun_position = prop.sun_position or ('morning_sun' if prop.morning_sun else '')
    else:
        selected_type = 'apartment'
        selected_prefix = Property.get_prefix_for_type(selected_type)
        extra_src = []
        ext_src = []
        selected_sun_position = ''

    selected_extra_features = list(dict.fromkeys(str(item).strip() for item in extra_src if str(item or '').strip()))
    selected_external_features = list(dict.fromkeys(str(item).strip() for item in ext_src if str(item or '').strip()))
    suggested_code = (
        Property.get_next_code_for_prefix(selected_prefix, organization=organization_id)
        if prop is None
        else ''
    )

    resolved_error_tabs = (
        list(error_tabs)
        if error_tabs is not None
        else list((form_values or {}).get('error_tabs') or [])
    )
    resolved_active_tab = active_tab or (form_values or {}).get('active_tab') or 'basic'
    if form_values is not None and (active_tab is not None or error_tabs is not None):
        form_values = dict(form_values)
        form_values['active_tab'] = resolved_active_tab
        form_values['error_tabs'] = resolved_error_tabs

    context = {
        'property': prop,
        'owners': owners_qs,
        'status_choices': Property.STATUS_CHOICES,
        'property_type_choices': order_choices_other_last(Property.PROPERTY_TYPES),
        'transaction_type_choices': Property.TRANSACTION_TYPES,
        'code_prefix_choices': Property.PROPERTY_CODE_PREFIXES,
        'type_to_prefix_map': Property.PROPERTY_TYPE_TO_PREFIX,
        'sun_position_choices': Property.SUN_POSITION_CHOICES,
        'differential_choices': Property.DIFFERENTIAL_CHOICES,
        'external_feature_choices': Property.EXTERNAL_FEATURE_CHOICES,
        'selected_prefix': selected_prefix,
        'suggested_code': suggested_code,
        'selected_extra_features': selected_extra_features,
        'selected_external_features': selected_external_features,
        'selected_sun_position': selected_sun_position,
        'active_tab': resolved_active_tab,
        'error_tabs': resolved_error_tabs,
    }
    if form_errors is not None:
        context['form_errors'] = form_errors
    if form_values is not None:
        context['form_values'] = form_values
    return context


def _resolve_origin_choice(raw_value, default='manual'):
    """Normaliza valores de origem aceitando choices de PropertyLead e aliases legados."""
    val = str(raw_value or '').strip()
    if not val:
        return default
    if val == 'cadastro_manual':
        return 'manual'
    valid_keys = dict(PropertyLead.ORIGIN_CHOICES)
    if val in valid_keys:
        return val
    return default


def _get_origin_label(raw_value):
    """Retorna o rótulo amigável para códigos de origem de lead/contato."""
    val = str(raw_value or '').strip()
    if not val:
        return ''
    if val == 'cadastro_manual':
        val = 'manual'
    return dict(PropertyLead.ORIGIN_CHOICES).get(val, raw_value)


def _parse_optional_date(raw_value):
    """Converte string YYYY-MM-DD opcional em datetime.date ou None."""
    val = str(raw_value or '').strip()
    if not val:
        return None
    try:
        return datetime.strptime(val, '%Y-%m-%d').date()
    except ValueError:
        return None


def _normalize_cpf_cnpj(raw_value: str | None) -> tuple[str | None, str | None]:
    """Valida e normaliza CPF (11 dígitos) ou CNPJ válido (14 caracteres, numérico ou alfanumérico)."""
    if not (raw_value or '').strip():
        return None, None
    clean = normalize_document_chars(raw_value)
    if is_valid_cpf_format(clean):
        formatted = f"{clean[:3]}.{clean[3:6]}.{clean[6:9]}-{clean[9:]}"
        return formatted, None
    if is_valid_cnpj_alphanumeric(clean):
        formatted = f"{clean[:2]}.{clean[2:5]}.{clean[5:8]}/{clean[8:12]}-{clean[12:]}"
        return formatted, None
    return None, 'Informe um CPF (11 dígitos) ou CNPJ válido (14 caracteres).'


def _sync_document_and_cpf(normalized_doc: str | None) -> tuple[str | None, str | None]:
    """Retorna (document, cpf) sincronizados apenas para CPF (11 dígitos); CNPJ mantém cpf=None."""
    if not normalized_doc:
        return None, None
    clean = normalize_document_chars(normalized_doc)
    return normalized_doc, (normalized_doc if is_valid_cpf_format(clean) else None)


# ==========================================
# VIEWS DO FUNIL KANBAN & VISÃO 360° DO LEAD
# ==========================================

KANBAN_STAGE_PAGE_SIZE = 25
KANBAN_MAX_STAGE_PAGE_SIZE = 100


@login_required(login_url='crm_login')
@rate_limit('search_kanban', 30, 60, scope='user_or_ip')
def kanban_view(request):
    """View do Funil Kanban com Filtros Reativos HTMX e Paginação por Coluna"""
    user_is_mgr = is_user_manager(request.user)
    pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()

    q = request.GET.get('q', '').strip()
    raw_agent_id = request.GET.get('agent_id', '').strip()
    try:
        agent_pk = _parse_optional_positive_int(raw_agent_id, 'Corretor')
        page = _parse_optional_positive_int(request.GET.get('page'), 'Página') or 1
        raw_per_stage = _parse_optional_positive_int(request.GET.get('per_stage'), 'Limite por etapa')
        target_stage_id = _parse_optional_positive_int(request.GET.get('stage_id'), 'Etapa')
    except ValueError:
        return HttpResponseBadRequest('Parâmetro de paginação ou ID inválido.')

    per_stage = (
        min(raw_per_stage, KANBAN_MAX_STAGE_PAGE_SIZE)
        if raw_per_stage is not None
        else KANBAN_STAGE_PAGE_SIZE
    )
    offset = (page - 1) * per_stage
    agent_id = str(agent_pk) if agent_pk is not None else ''
    transaction_type = request.GET.get('transaction_type', '').strip()
    show_closed = (request.GET.get('show_closed') or '').strip().lower() in ('1', 'true', 'yes', 'on')

    leads_scope_qs = get_accessible_leads_qs(request.user)
    active_leads_qs = leads_scope_qs.exclude(WON_LEAD_Q)
    lead_filter = Q()
    if q:
        lead_filter &= (Q(title__icontains=q) | Q(client__name__icontains=q) | Q(client__phone__icontains=q))
    if transaction_type:
        lead_filter &= Q(transaction_type=transaction_type)

    if user_is_mgr and agent_pk is not None:
        lead_filter &= Q(agent_id=agent_pk)

    if target_stage_id is not None and request.headers.get('HX-Request'):
        target_stage = (
            Stage.objects.filter(pipeline=pipeline, pk=target_stage_id)
            .exclude(stage_type='won')
            .first()
            if pipeline
            else None
        )
        if target_stage is None:
            return HttpResponseBadRequest('Etapa inválida para este funil.')

        agg = active_leads_qs.filter(lead_filter, stage_id=target_stage.id).aggregate(
            total_count=Count('id'),
            total_budget=Sum('budget'),
        )
        total_count = int(agg.get('total_count') or 0)
        total_budget = agg.get('total_budget') or Decimal('0.00')
        if total_count > 0 and offset < total_count:
            page_leads = list(
                active_leads_qs.filter(lead_filter, stage_id=target_stage.id)
                .select_related('client', 'agent', 'stage')
                .order_by('-created_at', '-id')[offset:offset + per_stage]
            )
        else:
            page_leads = []

        target_stage.filtered_leads = page_leads
        target_stage.filtered_count = total_count
        target_stage.filtered_total_budget = total_budget
        target_stage.has_more_leads = (offset + len(page_leads)) < total_count
        target_stage.next_page = (page + 1) if target_stage.has_more_leads else None
        target_stage.remaining_count = max(0, total_count - (offset + len(page_leads)))

        won_stage_id_ctx = (
            Stage.objects.filter(pipeline=pipeline, stage_type='won')
            .order_by('order', 'id')
            .values_list('id', flat=True)
            .first()
        )
        return render(
            request,
            'kanban/partials/stage_cards.html',
            {
                'stage': target_stage,
                'won_stage_id': won_stage_id_ctx,
                'q': q,
                'current_agent': agent_id,
                'current_trans': transaction_type,
                'kanban_per_stage': per_stage,
                'kanban_page': page,
            },
        )

    all_pipeline_stages = list(Stage.objects.filter(pipeline=pipeline).order_by('order', 'id')) if pipeline else []
    won_stage_obj = next((stg for stg in all_pipeline_stages if stg.stage_type == 'won'), None)
    won_stage_id = won_stage_obj.id if won_stage_obj is not None else None
    stages = [stg for stg in all_pipeline_stages if stg.stage_type != 'won']
    closed_sales_count = leads_scope_qs.filter(WON_LEAD_Q).count()
    closed_leads = []

    if show_closed:
        closed_leads = list(
            leads_scope_qs.filter(lead_filter)
            .filter(WON_LEAD_Q)
            .select_related('client', 'agent', 'closed_property', 'stage')
            .order_by('-closed_at', '-updated_at', '-id')[:100]
        )
    else:
        stage_totals_map = {}
        if stages:
            stage_ids = [stg.id for stg in stages]
            totals_rows = (
                active_leads_qs.filter(lead_filter, stage_id__in=stage_ids)
                .values('stage_id')
                .annotate(total_count=Count('id'), total_budget=Sum('budget'))
            )
            stage_totals_map = {
                row['stage_id']: (
                    int(row['total_count'] or 0),
                    row['total_budget'] or Decimal('0.00'),
                )
                for row in totals_rows
            }

        for stg in stages:
            total_count, total_budget = stage_totals_map.get(stg.id, (0, Decimal('0.00')))
            if total_count > 0 and offset < total_count:
                page_leads = list(
                    active_leads_qs.filter(lead_filter, stage_id=stg.id)
                    .select_related('client', 'agent', 'stage')
                    .order_by('-created_at', '-id')[offset:offset + per_stage]
                )
            else:
                page_leads = []

            stg.filtered_leads = page_leads
            stg.filtered_count = total_count
            stg.filtered_total_budget = total_budget
            stg.has_more_leads = (offset + len(page_leads)) < total_count
            stg.next_page = (page + 1) if stg.has_more_leads else None
            stg.remaining_count = max(0, total_count - (offset + len(page_leads)))

    agents = get_organization_users_qs(request.user).order_by('first_name', 'username')

    context = {
        'pipeline': pipeline,
        'stages': stages,
        'won_stage_id': won_stage_id,
        'show_closed': show_closed,
        'closed_leads': closed_leads,
        'closed_sales_count': closed_sales_count,
        'agents': agents,
        'q': q,
        'current_agent': agent_id,
        'current_trans': transaction_type,
        'kanban_per_stage': per_stage,
        'kanban_page': page,
        'is_manager': user_is_mgr,
        'origin_choices': order_choices_other_last(PropertyLead.ORIGIN_CHOICES),
        'property_type_choices': order_choices_other_last(PropertyLead.PROPERTY_TYPES),
    }

    if request.headers.get('HX-Request'):
        return render(request, 'kanban/partials/board.html', context)

    return render(request, 'kanban/kanban.html', context)


@login_required(login_url='crm_login')
def lead_detail_drawer_view(request, pk):
    """Carrega o conteúdo da gaveta lateral da Visão 360° do Lead com Match de Imóveis, Visitas e Tarefas"""
    lead = get_object_or_404(
        PropertyLead.objects.select_related('client', 'client__preferences', 'stage', 'agent', 'pipeline', 'closed_property')
                            .prefetch_related(
                                'interested_properties',
                                'interactions__user',
                                'visits__visit_property',
                                'visits__agent',
                                'activities__assigned_to',
                                'activities__related_property'
                            ),
        pk=pk
    )

    user_is_mgr = is_user_manager(request.user)
    if not can_access_lead(request.user, lead):
        log_security_event(
            action='unauthorized_access',
            target=f'PropertyLead #{pk}',
            details='Tentativa bloqueada de visualização de lead de outra carteira.',
            request=request,
        )
        raise Http404("Você não tem permissão para visualizar este lead.")

    all_stages = list(Stage.objects.filter(pipeline=lead.pipeline).order_by('order', 'id'))
    visible_properties_qs = get_visible_properties_for_user(request.user)
    matching_properties = get_matching_properties_for_lead(lead, user=request.user)
    all_properties = visible_properties_qs.filter(status__in=['available', 'draft', 'reserved']).order_by('code')
    linked_properties = list(lead.interested_properties.filter(pk__in=visible_properties_qs.values('pk')))

    tpl_qs = get_accessible_whatsapp_templates_qs(request.user).filter(is_active=True)
    active_templates = tpl_qs.order_by('category', 'title')
    won_stage_obj = next((stg for stg in all_stages if stg.stage_type == 'won'), None)
    stages = [stg for stg in all_stages if stg.stage_type != 'won']

    return render(request, 'kanban/partials/lead_drawer.html', {
        'lead': lead,
        'stages': stages,
        'won_stage_id': won_stage_obj.id if won_stage_obj else None,
        'matching_properties': matching_properties,
        'all_properties': all_properties,
        'linked_properties': linked_properties,
        'active_templates': active_templates,
        'is_manager': user_is_mgr,
        'origin_choices': PropertyLead.ORIGIN_CHOICES,
    })


@login_required(login_url='crm_login')
@require_POST
def lead_toggle_property_link(request, lead_id, property_id):
    """Vincula ou desvincula um imóvel do lead a partir da seção de Match com estado explícito."""
    lead = get_object_or_404(PropertyLead, pk=lead_id)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    prop = get_object_or_404(Property, pk=property_id)
    if not get_visible_properties_for_user(request.user).filter(pk=prop.pk).exists():
        log_security_event(
            action='unauthorized_access',
            target=f'Property #{property_id}',
            details='Tentativa bloqueada de vincular imóvel fora da carteira/equipe visível ao lead.',
            request=request,
        )
        raise Http404("Imóvel não encontrado na sua carteira.")

    desired_action = (request.POST.get('action') or '').strip().lower()
    is_currently_linked = lead.interested_properties.filter(pk=prop.pk).exists()

    if desired_action == 'link':
        target_linked = True
    elif desired_action == 'unlink':
        target_linked = False
    elif 'linked' in request.POST:
        target_linked = parse_strict_bool(request.POST.get('linked'), default=not is_currently_linked)
    else:
        target_linked = not is_currently_linked

    if target_linked and not is_currently_linked:
        lead.interested_properties.add(prop)
        InteractionLog.objects.create(
            lead=lead,
            user=request.user,
            action_type='note',
            content=f"Imóvel [{prop.code}] ({prop.title}) vinculado com sucesso ao perfil de interesse do cliente."
        )
    elif not target_linked and is_currently_linked:
        lead.interested_properties.remove(prop)
        InteractionLog.objects.create(
            lead=lead,
            user=request.user,
            action_type='note',
            content=f"Imóvel [{prop.code}] desvinculado das opções de interesse."
        )

    visible_properties_qs = get_visible_properties_for_user(request.user)
    matching_properties = get_matching_properties_for_lead(lead, user=request.user)
    linked_properties = list(lead.interested_properties.filter(pk__in=visible_properties_qs.values('pk')))
    matches_html = render_to_string(
        'kanban/partials/lead_matches.html',
        {'lead': lead, 'matching_properties': matching_properties},
        request=request,
    )
    linked_html = render_to_string(
        'kanban/partials/lead_linked_properties.html',
        {'lead': lead, 'linked_properties': linked_properties, 'oob': True},
        request=request,
    )
    return HttpResponse(matches_html + '\n' + linked_html)


@login_required(login_url='crm_login')
def lead_add_note_view(request, pk):
    """Adiciona uma nova anotação/interação na timeline do lead e atualiza a última interação"""
    lead = get_object_or_404(PropertyLead, pk=pk)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    if request.method == 'POST':
        action_type = request.POST.get('action_type', 'note')
        content = request.POST.get('content', '').strip()

        if content:
            InteractionLog.objects.create(
                lead=lead,
                user=request.user,
                action_type=action_type,
                content=content
            )
            lead.last_contact_at = timezone.now()
            lead.save()

    return render(request, 'kanban/partials/timeline.html', {'lead': lead})


@login_required(login_url='crm_login')
def lead_move_stage_view(request, pk):
    """Move o lead entre os estágios do funil, salvando motivo de perda ou sucesso"""
    lead = get_object_or_404(PropertyLead, pk=pk)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    if request.method not in ('POST', 'PATCH'):
        return JsonResponse({'success': False, 'error': 'Método inválido'}, status=405)

    content_type = (request.content_type or '').lower()
    raw_body = request.body.decode('utf-8', errors='ignore').strip() if request.body else ''
    if 'application/json' in content_type or raw_body.startswith('{'):
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            return JsonResponse({'success': False, 'error': 'Payload JSON inválido.'}, status=400)
    else:
        data = request.POST

    stage_id = data.get('stage_id')
    if stage_id in (None, ''):
        return JsonResponse({'success': False, 'error': 'Estágio de destino não informado.'}, status=400)

    try:
        new_stage = Stage.objects.get(id=int(stage_id))
    except (TypeError, ValueError):
        return JsonResponse({'success': False, 'error': 'ID de estágio inválido.'}, status=400)
    except Stage.DoesNotExist:
        return JsonResponse({'success': False, 'error': 'Estágio não encontrado.'}, status=404)

    lost_reason = str(data.get('lost_reason') or '').strip()
    lost_notes = str(data.get('lost_reason_notes') or data.get('lost_reason_other') or '').strip()
    raw_closed = data.get('closed_value')
    raw_comm = data.get('commission_rate')
    try:
        closed_value = parse_brl_decimal(raw_closed) if raw_closed not in (None, '') else None
        commission_rate = parse_brl_decimal(raw_comm) if raw_comm not in (None, '') else None
    except ValueError:
        return JsonResponse(
            {'success': False, 'error': 'Valor fechado ou taxa de comissão inválidos.'},
            status=400,
        )

    try:
        lead, old_stage_id, _old_stage_name = transition_lead_stage(
            lead,
            new_stage,
            user=request.user,
            lost_reason=lost_reason,
            lost_notes=lost_notes,
            closed_value=closed_value,
            commission_rate=commission_rate,
            record_log=True,
            allow_reopen=True,
            allow_won_transition=False,
        )
    except LeadTransitionError as exc:
        return JsonResponse({'success': False, 'error': str(exc)}, status=exc.status_code)

    pipeline_ref = new_stage.pipeline or lead.pipeline
    scope_qs = get_accessible_leads_qs(request.user).exclude(WON_LEAD_Q).filter(pipeline=pipeline_ref)

    stage_aggs = {
        row['stage_id']: row
        for row in scope_qs.values('stage_id').annotate(count=Count('id'), total_budget=Sum('budget'))
    }
    columns = {}
    for stg_id in Stage.objects.filter(pipeline=pipeline_ref).values_list('id', flat=True):
        agg = stage_aggs.get(stg_id, {})
        total_val = agg.get('total_budget') or Decimal('0.00')
        columns[str(stg_id)] = {
            'count': agg.get('count', 0) or 0,
            'total_budget': float(total_val),
            'total_budget_brl': format_brl(total_val),
        }

    return JsonResponse({
        'success': True,
        'lead_id': lead.id,
        'old_stage_id': old_stage_id,
        'stage_id': new_stage.id,
        'stage_name': new_stage.name,
        'stage_type': new_stage.stage_type,
        'status': lead.status,
        'lost_reason': lead.lost_reason,
        'columns': columns,
        'close_drawer': True,
    })


@login_required(login_url='crm_login')
def lead_close_data_view(request, pk):
    """Retorna dados iniciais (imóveis disponíveis na Organização, valor sugerido, comissão e data) para o modal Confirmar Venda."""
    lead = get_object_or_404(
        PropertyLead.objects.select_related('client', 'pipeline', 'stage'),
        pk=pk,
    )
    if not can_access_lead(request.user, lead):
        log_security_event(
            action='unauthorized_access',
            target=f'PropertyLead #{pk}',
            details='Tentativa bloqueada de leitura dos dados de fechamento de lead fora da carteira.',
            request=request,
        )
        raise Http404('Lead não encontrado na sua carteira.')

    visible_props_qs = (
        get_visible_properties_for_user(request.user)
        .filter(status__in=['available', 'draft', 'reserved'])
        .order_by('code')
    )
    linked_ids = set(
        lead.interested_properties.filter(pk__in=visible_props_qs.values('pk')).values_list('id', flat=True)
    )
    all_available = list(visible_props_qs)
    ordered_props = [p for p in all_available if p.id in linked_ids] + [
        p for p in all_available if p.id not in linked_ids
    ]

    properties_payload = []
    for p in ordered_props:
        price_dec = _resolve_property_default_price(p, lead.transaction_type)
        comm_str = (
            str(p.agreed_commission_rate)
            if (p.agreed_commission_rate is not None and can_view_property_commission(request.user, p))
            else ''
        )
        properties_payload.append({
            'id': p.id,
            'code': p.code,
            'title': p.title,
            'neighborhood': p.neighborhood,
            'price': float(price_dec),
            'price_brl': format_brl(price_dec) if price_dec > 0 else '',
            'commission_rate': comm_str,
            'is_linked': p.id in linked_ids,
        })

    default_prop = next((item for item in properties_payload if item['is_linked']), None)
    if default_prop and default_prop['price'] > 0:
        default_value_dec = Decimal(str(default_prop['price']))
    else:
        default_value_dec = lead.budget or Decimal('0.00')

    default_comm = ''
    if lead.commission_rate is not None:
        default_comm = str(lead.commission_rate)
    elif default_prop and default_prop['commission_rate']:
        default_comm = default_prop['commission_rate']

    won_stage_id = (
        Stage.objects.filter(pipeline_id=lead.pipeline_id, stage_type='won')
        .order_by('order', 'id')
        .values_list('id', flat=True)
        .first()
    )

    return JsonResponse({
        'lead_id': lead.id,
        'lead_title': lead.title,
        'client_name': lead.client.name if lead.client_id else '',
        'transaction_type': lead.transaction_type,
        'status': lead.status,
        'stage_name': lead.stage.name if lead.stage_id else '',
        'can_confirm_sale': lead.can_confirm_sale,
        'won_stage_id': won_stage_id,
        'default_property_id': default_prop['id'] if default_prop else '',
        'default_closed_value': float(default_value_dec),
        'default_closed_value_brl': format_brl(default_value_dec) if default_value_dec > 0 else '',
        'default_commission_rate': default_comm,
        'default_closed_date': timezone.localdate().isoformat(),
        'properties': properties_payload,
    })


@login_required(login_url='crm_login')
@require_POST
def lead_confirm_sale_view(request, pk):
    """Confirma venda fechada de forma atômica, atualiza imóvel/Dashboard e remove comprador do funil ativo."""
    lead = get_object_or_404(
        PropertyLead.objects.select_related('pipeline', 'stage', 'client'),
        pk=pk,
    )

    content_type = (request.content_type or '').lower()
    raw_body = request.body.decode('utf-8', errors='ignore').strip() if request.body else ''
    if 'application/json' in content_type or raw_body.startswith('{'):
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            return JsonResponse({'success': False, 'error': 'Payload JSON inválido.'}, status=400)
    else:
        data = request.POST

    raw_prop_id = data.get('property_id')
    raw_closed_value = data.get('closed_value')
    raw_comm = data.get('commission_rate')
    raw_closed_date = data.get('closed_date') or data.get('closed_at')
    closing_notes = str(data.get('closing_notes') or '').strip()
    raw_stage_id = data.get('stage_id')

    try:
        closed_value = (
            parse_brl_decimal(raw_closed_value, strict=True)
            if raw_closed_value not in (None, '')
            else None
        )
        commission_rate = (
            parse_brl_decimal(raw_comm, strict=True)
            if raw_comm not in (None, '')
            else None
        )
    except ValueError:
        return JsonResponse(
            {'success': False, 'error': 'Valor final da venda ou taxa de comissão inválidos.'},
            status=400,
        )

    target_stage = None
    if raw_stage_id not in (None, ''):
        try:
            target_stage = Stage.objects.get(pk=int(raw_stage_id))
        except (TypeError, ValueError, Stage.DoesNotExist):
            return JsonResponse({'success': False, 'error': 'Etapa de destino inválida.'}, status=400)

    try:
        updated_lead = confirm_lead_sale(
            lead,
            user=request.user,
            property_id=raw_prop_id,
            closed_value=closed_value,
            closed_at=raw_closed_date,
            commission_rate=commission_rate,
            closing_notes=closing_notes,
            target_stage=target_stage,
            request=request,
        )
    except LeadTransitionError as exc:
        return JsonResponse({'success': False, 'error': str(exc)}, status=exc.status_code)

    pipeline_ref = updated_lead.pipeline
    scope_qs = get_accessible_leads_qs(request.user)
    active_qs = scope_qs.exclude(WON_LEAD_Q).filter(pipeline=pipeline_ref)
    stage_aggs = {
        row['stage_id']: row
        for row in active_qs.values('stage_id').annotate(count=Count('id'), total_budget=Sum('budget'))
    }
    columns = {}
    for stg_id in Stage.objects.filter(pipeline=pipeline_ref).values_list('id', flat=True):
        agg = stage_aggs.get(stg_id, {})
        total_val = agg.get('total_budget') or Decimal('0.00')
        columns[str(stg_id)] = {
            'count': agg.get('count', 0) or 0,
            'total_budget': float(total_val),
            'total_budget_brl': format_brl(total_val),
        }

    closed_sales_count = scope_qs.filter(WON_LEAD_Q).count()
    return JsonResponse({
        'success': True,
        'lead_id': updated_lead.id,
        'status': updated_lead.status,
        'stage_id': updated_lead.stage_id,
        'closed_value': str(updated_lead.closed_value),
        'closed_property_id': updated_lead.closed_property_id,
        'closed_sales_count': closed_sales_count,
        'columns': columns,
        'close_drawer': True,
    })


@login_required(login_url='crm_login')
@require_POST
def lead_reopen_sale_view(request, pk):
    """Estorna/reabre uma venda fechada (restrito a owner/manager da mesma Organization)."""
    lead = get_object_or_404(
        PropertyLead.objects.select_related('pipeline', 'stage', 'closed_property'),
        pk=pk,
    )

    content_type = (request.content_type or '').lower()
    raw_body = request.body.decode('utf-8', errors='ignore').strip() if request.body else ''
    if 'application/json' in content_type or raw_body.startswith('{'):
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            return JsonResponse({'success': False, 'error': 'Payload JSON inválido.'}, status=400)
    else:
        data = request.POST

    reason = str(data.get('reason') or '').strip()
    wants_json = (
        'application/json' in (request.headers.get('Accept') or '').lower()
        or 'application/json' in content_type
        or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    )

    try:
        reopened = reopen_closed_lead(lead, user=request.user, reason=reason, request=request)
    except LeadTransitionError as exc:
        if wants_json:
            return JsonResponse({'success': False, 'error': str(exc)}, status=exc.status_code)
        if exc.status_code == 403:
            return HttpResponseForbidden(str(exc))
        messages.error(request, str(exc))
        return redirect(f"{reverse('kanban')}?show_closed=1")

    if wants_json:
        return JsonResponse({
            'success': True,
            'lead_id': reopened.id,
            'status': reopened.status,
            'stage_id': reopened.stage_id,
            'stage_name': reopened.stage.name,
        })

    messages.success(request, f'Venda de "{reopened.client.name}" estornada e reaberta para {reopened.stage.name}.')
    return redirect(f"{reverse('kanban')}?show_closed=1")


@login_required(login_url='crm_login')
def lead_update_origin_view(request, pk):
    """Atualiza a origem de um lead existente a partir da gaveta 360°."""
    lead = get_object_or_404(PropertyLead, pk=pk)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    if request.method not in ('POST', 'PATCH'):
        return JsonResponse({'success': False, 'error': 'Método inválido.'}, status=405)

    content_type = (request.content_type or '').lower()
    raw_body = request.body.decode('utf-8', errors='ignore').strip() if request.body else ''
    if 'application/json' in content_type or raw_body.startswith('{'):
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            return JsonResponse({'success': False, 'error': 'Payload JSON inválido.'}, status=400)
    else:
        data = request.POST

    raw_origin = str(data.get('origin') or '').strip()
    valid_origins = dict(PropertyLead.ORIGIN_CHOICES)
    if raw_origin == 'cadastro_manual':
        raw_origin = 'manual'
    if raw_origin not in valid_origins:
        return JsonResponse({'success': False, 'error': 'Origem inválida.'}, status=400)

    old_label = lead.get_origin_display()
    lead.origin = raw_origin
    lead.last_contact_at = timezone.now()
    lead.save()

    InteractionLog.objects.create(
        lead=lead,
        user=request.user,
        action_type='note',
        content=f"Origem do lead atualizada de '{old_label}' para '{lead.get_origin_display()}'.",
    )

    return JsonResponse({
        'success': True,
        'lead_id': lead.id,
        'origin': lead.origin,
        'origin_display': lead.get_origin_display(),
    })


@login_required(login_url='crm_login')
def lead_quick_create_view(request):
    """Cadastro Rápido de Novo Lead no Funil (Etapa Inicial)"""
    if request.method == 'POST':
        title = (request.POST.get('title') or '').strip()
        client_name = (request.POST.get('client_name') or '').strip()
        client_phone = request.POST.get('client_phone')
        transaction_type = (request.POST.get('transaction_type') or 'buy').strip()
        property_type = (request.POST.get('property_type') or 'apartment').strip()

        if not title:
            messages.error(request, 'Informe o título do negócio para cadastrar o lead.')
            return redirect('kanban')
        if not client_name:
            messages.error(request, 'Informe o nome do cliente para cadastrar o lead.')
            return redirect('kanban')
        if transaction_type not in dict(PropertyLead.TRANSACTION_TYPES):
            messages.error(request, 'Finalidade de negócio inválida.')
            return redirect('kanban')
        if property_type not in dict(PropertyLead.PROPERTY_TYPES):
            messages.error(request, 'Tipo de imóvel inválido.')
            return redirect('kanban')

        try:
            budget = parse_brl_decimal(request.POST.get('budget'), default=Decimal('0.00'))
        except ValueError:
            messages.error(request, 'Valor de orçamento inválido.')
            return redirect('kanban')

        origin = _resolve_origin_choice(request.POST.get('origin'), default='manual')
        normalized_phone = normalize_phone(client_phone)

        with transaction.atomic():
            pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
            first_stage = Stage.objects.filter(pipeline=pipeline).order_by('order').first() if pipeline else None
            if not pipeline or not first_stage:
                messages.error(request, 'Pipeline ou etapa inicial não configurados.')
                return redirect('kanban')

            user_org_id = get_user_organization_id(request.user)
            client = find_person_by_phone(client_phone, queryset=get_accessible_persons_qs(request.user))
            if client is None:
                client = Person.objects.create(
                    phone=normalized_phone or f"sem-fone-{uuid.uuid4().hex[:8]}",
                    name=client_name,
                    client_type='buyer' if transaction_type == 'buy' else 'renter',
                    organization_id=user_org_id,
                    assigned_agent=request.user,
                    lgpd_consent=False,
                    lgpd_consent_at=None,
                    lgpd_origin=origin,
                )

            lead = PropertyLead.objects.create(
                title=title,
                organization_id=user_org_id,
                client=client,
                pipeline=pipeline,
                stage=first_stage,
                transaction_type=transaction_type,
                property_type=property_type,
                budget=budget,
                origin=origin,
                agent=request.user,
                last_contact_at=timezone.now()
            )

            InteractionLog.objects.create(
                lead=lead,
                user=request.user,
                action_type='note',
                content=f"Lead cadastrado no sistema via {lead.get_origin_display()}."
            )

        messages.success(request, f'Lead "{lead.title}" adicionado com sucesso ao funil!')
        return redirect('kanban')

    return redirect('kanban')


@login_required(login_url='crm_login')
def lead_anonymize_lgpd_view(request, pk):
    """Anonimiza os dados pessoais do titular vinculado ao Lead (restrito a administradores/gestores)."""
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    if not is_user_manager(request.user):
        log_security_event(
            action='unauthorized_access',
            target=f'LGPD Anonymize Lead #{pk}',
            details='Usuário não-administrador tentou executar anonimização LGPD.',
            request=request,
        )
        return HttpResponseForbidden('Acesso restrito a administradores/gestores.')

    lead = get_object_or_404(PropertyLead.objects.select_related('client'), pk=pk)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua organização/carteira.")
    anonymize_person_lgpd(lead.client, actor=request.user, request=request)
    ext_status = getattr(lead.client, '_lgpd_external_status', None)
    if ext_status and (ext_status.get('status') == 'pending_external_cleanup' or ext_status.get('pending')):
        messages.warning(
            request,
            f'Os dados locais do titular vinculado ao negócio #{lead.id} foram anonimizados conforme a LGPD, '
            'porém há eventos pendentes de remoção no Google Calendar.',
        )
    else:
        messages.success(request, f'Titular vinculado ao negócio #{lead.id} anonimizado conforme a LGPD.')
    return redirect('kanban')


# ==========================================
# VIEWS DO ESTOQUE DE IMÓVEIS
# ==========================================

@login_required(login_url='crm_login')
def property_next_code_view(request):
    """Retorna a prévia do próximo código sequencial da Organização para o prefixo ou tipo informado."""
    raw_prefix = (request.GET.get('prefix') or '').strip().upper()
    if not raw_prefix:
        raw_prefix = Property.get_prefix_for_type(request.GET.get('property_type', 'apartment'))
    clean_prefix = PropertyCodeSequence.normalize_prefix(raw_prefix)
    user_org_id = get_user_organization_id(request.user)
    return JsonResponse({
        'prefix': clean_prefix,
        'code': Property.get_next_code_for_prefix(clean_prefix, organization=user_org_id),
    })


@login_required(login_url='crm_login')
@rate_limit('search_properties', 30, 60, scope='user_or_ip')
def property_list_view(request):
    """Listagem do Estoque de Imóveis com Filtros Dinâmicos HTMX"""
    is_manager = is_user_manager(request.user)
    raw_scope = (request.GET.get('scope') or '').strip().lower()
    if raw_scope in ('mine', 'team', 'mine_and_team', 'all'):
        scope = raw_scope
    elif request.GET.get('my_captures') == 'true':
        scope = 'mine'
    else:
        scope = 'mine'

    if not is_manager and scope == 'all':
        scope = 'mine_and_team'

    queryset = (
        get_accessible_properties_qs(request.user, scope=scope)
        .select_related('captured_by', 'captured_by__profile', 'captured_by__profile__team', 'owner')
        .prefetch_related('images')
    )

    q = request.GET.get('q', '').strip()
    if q:
        queryset = queryset.filter(
            Q(code__icontains=q) |
            Q(title__icontains=q) |
            Q(building_name__icontains=q) |
            Q(neighborhood__icontains=q) |
            Q(street__icontains=q)
        )

    neighborhood = request.GET.get('neighborhood', '')
    if neighborhood:
        queryset = queryset.filter(neighborhood__iexact=neighborhood)

    property_type = request.GET.get('property_type', '')
    if property_type:
        queryset = queryset.filter(property_type=property_type)

    transaction_type = request.GET.get('transaction_type', '')
    if transaction_type:
        queryset = queryset.filter(Q(transaction_type=transaction_type) | Q(transaction_type='both'))

    status_filter = request.GET.get('status', '')
    if status_filter:
        queryset = queryset.filter(status=status_filter)

    is_exclusive = request.GET.get('is_exclusive', '')
    if is_exclusive == 'true':
        queryset = queryset.filter(is_exclusive=True)

    raw_view_mode = (request.GET.get('view_mode') or 'grid').strip().lower()
    view_mode = raw_view_mode if raw_view_mode in ('grid', 'table') else 'grid'

    paginator = Paginator(queryset.order_by('-id'), 12)
    page_obj = paginator.get_page(request.GET.get('page', 1))

    neighborhoods = (
        get_accessible_properties_qs(request.user, scope='all' if is_manager else 'mine_and_team')
        .values_list('neighborhood', flat=True)
        .distinct()
        .order_by('neighborhood')
    )

    context = {
        'properties': page_obj,
        'page_obj': page_obj,
        'neighborhoods': neighborhoods,
        'view_mode': view_mode,
        'property_list_config': {'viewMode': view_mode},
        'q': q,
        'current_neighborhood': neighborhood,
        'current_type': property_type,
        'current_trans': transaction_type,
        'current_status': status_filter,
        'current_exclusive': is_exclusive,
        'current_scope': scope,
        'current_my_captures': 'true' if scope == 'mine' else request.GET.get('my_captures', ''),
        'has_team': bool(get_user_team_id(request.user)),
        'is_manager': is_manager,
        'property_type_choices': order_choices_other_last(Property.PROPERTY_TYPES),
    }

    if request.headers.get('HX-Request'):
        return render(request, 'properties/partials/property_items.html', context)

    return render(request, 'properties/list.html', context)


@login_required(login_url='crm_login')
def property_detail_view(request, pk):
    """Ficha Completa do Imóvel com Match de Leads Interessados e Proteção de Privacidade"""
    property_obj = get_object_or_404(
        Property.objects.select_related('captured_by', 'captured_by__profile', 'owner').prefetch_related('images'),
        pk=pk,
    )
    if not can_view_property(request.user, property_obj):
        raise Http404('Imóvel não encontrado.')

    can_view_owner = property_obj.can_view_owner(request.user)
    matching_leads = get_matching_leads_for_property(property_obj, user=request.user)

    return render(request, 'properties/detail.html', {
        'property': property_obj,
        'can_view_owner': can_view_owner,
        'can_view_commission': can_view_property_commission(request.user, property_obj),
        'can_edit_property': can_edit_property(request.user, property_obj),
        'matching_leads': matching_leads,
        'differential_labels': property_obj.get_differential_labels(),
        'external_feature_labels': property_obj.get_external_feature_labels(),
    })


def _get_permitted_owners_qs(user, current_owner_id=None):
    return get_permitted_owners_qs(user, current_owner_id=current_owner_id)


@login_required(login_url='crm_login')
def property_create_view(request):
    """Cadastro Completo de Imóvel (código gerado 100% automaticamente por Organização)"""
    owners_qs = _get_permitted_owners_qs(request.user)
    valid_statuses = dict(Property.STATUS_CHOICES)
    user_org_id = get_user_organization_id(request.user)

    if request.method == 'POST':
        cleaned, form_values, errors = _parse_property_form(
            request, owners_qs, valid_statuses, current_prop=None
        )
        if errors:
            for err in errors:
                messages.error(request, err)
            return render(
                request,
                'properties/form.html',
                _build_property_form_context(
                    owners_qs,
                    prop=None,
                    form_errors=errors,
                    form_values=form_values,
                    organization_id=user_org_id,
                ),
                status=400,
            )

        raw_prefix = (request.POST.get('code_prefix') or '').strip().upper()
        code_prefix = (
            PropertyCodeSequence.normalize_prefix(raw_prefix)
            if raw_prefix
            else Property.get_prefix_for_type(cleaned['property_type'])
        )
        images = request.FILES.getlist('images')
        saved_files_in_tx: list[tuple[object, str]] = []

        try:
            with transaction.atomic():
                prop = None
                max_attempts = 12
                for attempt in range(max_attempts):
                    candidate_code = (
                        PropertyCodeSequence.allocate_next_code(user_org_id, code_prefix)
                        if attempt < max_attempts - 2
                        else _generate_unique_property_code(code_prefix, organization_id=user_org_id)
                    )
                    try:
                        with transaction.atomic():
                            prop = Property.objects.create(
                                **cleaned,
                                code=candidate_code,
                                organization_id=user_org_id,
                                captured_by=request.user,
                            )
                        break
                    except IntegrityError:
                        if attempt == max_attempts - 1:
                            raise

                for idx, img_file in enumerate(images):
                    pimg = PropertyImage.objects.create(
                        property=prop,
                        image=img_file,
                        is_featured=(idx == 0),
                    )
                    if pimg.image:
                        saved_files_in_tx.append((pimg.image.storage, pimg.image.name))
        except (DjangoValidationError, IntegrityError) as exc:
            for st, fname in saved_files_in_tx:
                _safe_delete_storage_file(st, fname)
            err_msg = '; '.join(exc.messages) if hasattr(exc, 'messages') else str(exc)
            messages.error(request, err_msg)
            is_img_error = isinstance(exc, DjangoValidationError)
            return render(
                request,
                'properties/form.html',
                _build_property_form_context(
                    owners_qs,
                    prop=None,
                    form_errors=[err_msg],
                    form_values=form_values,
                    active_tab='media' if is_img_error else 'basic',
                    error_tabs=['media'] if is_img_error else ['basic'],
                    organization_id=user_org_id,
                ),
                status=400,
            )
        except Exception:
            for st, fname in saved_files_in_tx:
                _safe_delete_storage_file(st, fname)
            raise

        messages.success(request, f'Imóvel {prop.code} cadastrado com sucesso!')
        return redirect('property_detail', pk=prop.id)

    return render(
        request,
        'properties/form.html',
        _build_property_form_context(owners_qs, prop=None, organization_id=user_org_id),
    )


@login_required(login_url='crm_login')
@rate_limit('property_import_url', 30, 60, methods=('POST',), scope='user_or_ip')
def property_import_url_view(request):
    """Importador assistido multi-portal (OLX, VivaReal, ZAP, Imovelweb e demais anúncios)."""
    if request.method != 'POST':
        return JsonResponse({'success': False, 'error': 'Método não permitido. Utilize POST.'}, status=405)

    target_url = ''
    if request.content_type == 'application/json' and request.body:
        try:
            body = json.loads(request.body.decode('utf-8'))
            target_url = str(body.get('url') or '').strip()
        except Exception:
            target_url = ''
    if not target_url:
        target_url = str(request.POST.get('url') or '').strip()

    from .services.portal_importer import SSRFBlockedError, fetch_and_extract_property

    try:
        result = fetch_and_extract_property(target_url)
    except SSRFBlockedError as exc:
        return JsonResponse({'success': False, 'error': str(exc)}, status=400)
    except RuntimeError as exc:
        return JsonResponse({'success': False, 'error': str(exc)}, status=422)

    found = result.get('found_fields') or []
    missing = result.get('missing_fields') or []
    domain = result.get('source_domain') or 'portal externo'

    if found:
        msg = f"Dados importados de {domain}: {', '.join(found)}."
        if missing:
            msg += f" Confira/preencha manualmente: {', '.join(missing)}."
    else:
        msg = (
            f"O link de {domain} não expôs metadados estruturados automaticamente. "
            "Preencha os campos do imóvel manualmente abaixo."
        )

    return JsonResponse({
        'success': True,
        'source_domain': domain,
        'data': result['data'],
        'found_fields': found,
        'missing_fields': missing,
        'message': msg,
    })


@login_required(login_url='crm_login')
def property_edit_view(request, pk):
    """Edição Completa de Imóvel (restrita ao captador ou gestor/admin)"""
    prop = get_object_or_404(Property, pk=pk)
    if not can_edit_property(request.user, prop):
        log_security_event(
            action='unauthorized_access',
            target=f'Property #{pk}',
            details='Tentativa bloqueada de edição de imóvel pertencente a outro captador.',
            request=request,
        )
        return HttpResponseForbidden('Você não tem permissão para editar este imóvel.')

    owners_qs = _get_permitted_owners_qs(request.user, current_owner_id=prop.owner_id)
    valid_statuses = dict(Property.STATUS_CHOICES)

    if request.method == 'POST':
        cleaned, form_values, errors = _parse_property_form(
            request, owners_qs, valid_statuses, current_prop=prop
        )
        if errors:
            for err in errors:
                messages.error(request, err)
            return render(
                request,
                'properties/form.html',
                _build_property_form_context(
                    owners_qs,
                    prop=prop,
                    form_errors=errors,
                    form_values=form_values,
                ),
                status=400,
            )

        delete_images_ids = [img_id for img_id in request.POST.getlist('delete_images') if str(img_id).isdigit()]
        featured_image_id = request.POST.get('featured_image')
        new_images = request.FILES.getlist('images')
        saved_files_in_tx: list[tuple[object, str]] = []

        try:
            with transaction.atomic():
                try:
                    locked_prop = Property.objects.select_for_update(of=('self',)).get(pk=prop.pk)
                except Property.DoesNotExist as exc:
                    raise Http404('Imóvel não encontrado.') from exc

                if not can_edit_property(request.user, locked_prop):
                    log_security_event(
                        action='unauthorized_access',
                        target=f'Property #{pk}',
                        details='Tentativa bloqueada de edição concorrente após transferência de carteira do imóvel.',
                        request=request,
                    )
                    return HttpResponseForbidden('Você não tem permissão para editar este imóvel.')

                update_fields = []
                for field_name, field_val in cleaned.items():
                    if field_name in ('captured_by', 'code'):
                        continue
                    setattr(locked_prop, field_name, field_val)
                    update_fields.append(field_name)

                if update_fields:
                    if 'updated_at' not in update_fields:
                        update_fields.append('updated_at')
                    locked_prop.save(update_fields=update_fields)

                if delete_images_ids:
                    locked_prop.images.filter(id__in=delete_images_ids).delete()

                if featured_image_id and str(featured_image_id).isdigit():
                    locked_prop.images.all().update(is_featured=False)
                    locked_prop.images.filter(id=int(featured_image_id)).update(is_featured=True)

                has_featured = locked_prop.images.filter(is_featured=True).exists()
                for idx, img_file in enumerate(new_images):
                    is_feat = False
                    if not has_featured and idx == 0:
                        is_feat = True
                        has_featured = True
                    pimg = PropertyImage.objects.create(
                        property=locked_prop,
                        image=img_file,
                        is_featured=is_feat,
                    )
                    if pimg.image:
                        saved_files_in_tx.append((pimg.image.storage, pimg.image.name))

                if not locked_prop.images.filter(is_featured=True).exists() and locked_prop.images.exists():
                    first_img = locked_prop.images.first()
                    first_img.is_featured = True
                    first_img.save(update_fields=['is_featured'])
                prop = locked_prop
        except (DjangoValidationError, IntegrityError) as exc:
            for st, fname in saved_files_in_tx:
                _safe_delete_storage_file(st, fname)
            prop.refresh_from_db()
            err_msg = '; '.join(exc.messages) if hasattr(exc, 'messages') else str(exc)
            messages.error(request, err_msg)
            is_img_error = isinstance(exc, DjangoValidationError)
            return render(
                request,
                'properties/form.html',
                _build_property_form_context(
                    owners_qs,
                    prop=prop,
                    form_errors=[err_msg],
                    form_values=form_values,
                    active_tab='media' if is_img_error else 'basic',
                    error_tabs=['media'] if is_img_error else ['basic'],
                ),
                status=400,
            )
        except Exception:
            for st, fname in saved_files_in_tx:
                _safe_delete_storage_file(st, fname)
            raise

        messages.success(request, f'Imóvel {prop.code} atualizado com sucesso!')
        return redirect('property_detail', pk=prop.id)

    return render(
        request,
        'properties/form.html',
        _build_property_form_context(owners_qs, prop=prop),
    )


@login_required(login_url='crm_login')
def property_quick_create_view(request):
    """Captação Rápida de Imóvel (30 segundos) - Salva como Rascunho"""
    if request.method == 'POST':
        title = (request.POST.get('title') or '').strip()
        transaction_type = (request.POST.get('transaction_type') or 'sale').strip()
        property_type = (request.POST.get('property_type') or 'apartment').strip()
        neighborhood = (request.POST.get('neighborhood') or '').strip()
        owner_name = (request.POST.get('owner_name') or '').strip()
        owner_phone = (request.POST.get('owner_phone') or '').strip()

        if not title:
            messages.error(request, 'Informe o título do imóvel para a captação rápida.')
            return redirect('property_list')
        if transaction_type not in dict(Property.TRANSACTION_TYPES):
            messages.error(request, 'Finalidade do imóvel inválida.')
            return redirect('property_list')
        if property_type not in dict(Property.PROPERTY_TYPES):
            messages.error(request, 'Tipo de imóvel inválido.')
            return redirect('property_list')

        try:
            price = parse_brl_decimal(request.POST.get('price'), default=Decimal('0.00'))
            bedrooms = _parse_strict_non_negative_int(request.POST.get('bedrooms'), 'Quartos', default=3)
            parking_spaces = _parse_strict_non_negative_int(request.POST.get('parking_spaces'), 'Vagas', default=2)
        except ValueError as exc:
            messages.error(request, str(exc))
            return redirect('property_list')

        user_org_id = get_user_organization_id(request.user)
        with transaction.atomic():
            owner = None
            if owner_name or owner_phone:
                normalized_owner_phone = normalize_phone(owner_phone)
                owner = find_person_by_phone(owner_phone, queryset=get_permitted_owners_qs(request.user))
                if owner is None:
                    owner = Person.objects.create(
                        phone=normalized_owner_phone or f"sem-fone-{uuid.uuid4().hex[:8]}",
                        name=owner_name or 'Proprietário a Identificar',
                        client_type='owner',
                        organization_id=user_org_id,
                        assigned_agent=request.user,
                        lgpd_consent=False,
                        lgpd_consent_at=None,
                        lgpd_origin='captacao_rapida',
                    )

            prefix = Property.get_prefix_for_type(property_type)
            sale_val = price if transaction_type in ['sale', 'both'] else Decimal('0.00')
            rent_val = price if transaction_type == 'rent' else Decimal('0.00')

            prop = None
            for _ in range(10):
                auto_code = PropertyCodeSequence.allocate_next_code(user_org_id, prefix)
                try:
                    with transaction.atomic():
                        prop = Property.objects.create(
                            code=auto_code,
                            title=title,
                            property_type=property_type,
                            transaction_type=transaction_type,
                            sale_price=sale_val,
                            rental_price=rent_val,
                            neighborhood=neighborhood,
                            bedrooms=bedrooms,
                            parking_spaces=parking_spaces,
                            owner=owner,
                            status='draft',
                            organization_id=user_org_id,
                            captured_by=request.user,
                        )
                    break
                except IntegrityError:
                    continue

            if prop is None:
                transaction.set_rollback(True)
                messages.error(request, 'Não foi possível gerar um código único para o imóvel. Tente novamente.')
                return redirect('property_list')

        messages.success(request, f'⚡ Captação rápida salva como Rascunho ({prop.code})! Complete a ficha quando desejar.')
        return redirect('property_detail', pk=prop.id)

    return redirect('property_list')


# ==========================================
# FASE 5: GESTÃO DE VISITAS & CONTROLE DE CHAVES
# ==========================================

@login_required(login_url='crm_login')
def visit_schedule_view(request):
    """Tela de Calendário Visual Semanal de Visitas com KPIs e Controle de Chaves"""
    user_is_mgr = is_user_manager(request.user)
    try:
        week_offset = int(request.GET.get('week_offset', 0))
    except (TypeError, ValueError):
        week_offset = 0
    raw_selected_agent = request.GET.get('agent', '')
    try:
        selected_agent_pk = _parse_optional_positive_int(raw_selected_agent, 'Corretor')
    except ValueError:
        return HttpResponseBadRequest('Parâmetro de ID inválido.')
    selected_agent = str(selected_agent_pk) if selected_agent_pk is not None else ''

    today = timezone.localdate()
    start_of_current_week = today - timedelta(days=today.weekday())
    week_start = start_of_current_week + timedelta(weeks=week_offset)
    week_end = week_start + timedelta(days=6)

    week_start_dt = timezone.make_aware(datetime.combine(week_start, datetime.min.time()))
    week_end_dt = timezone.make_aware(datetime.combine(week_end, datetime.max.time()))
    visits_qs = get_accessible_visits_qs(request.user).filter(
        scheduled_date__gte=week_start_dt,
        scheduled_date__lte=week_end_dt,
    ).select_related('lead', 'lead__client', 'visit_property', 'agent').order_by('scheduled_date')

    if user_is_mgr and selected_agent_pk is not None:
        visits_qs = visits_qs.filter(agent_id=selected_agent_pk)

    weekday_names = ['Segunda-feira', 'Terça-feira', 'Quarta-feira', 'Quinta-feira', 'Sexta-feira', 'Sábado', 'Domingo']
    week_days = [week_start + timedelta(days=i) for i in range(7)]

    birthday_q = Q()
    for d in week_days:
        birthday_q |= Q(birth_date__month=d.month, birth_date__day=d.day)

    birthdays_qs = get_accessible_persons_qs(request.user).filter(birth_date__isnull=False).exclude(
        lgpd_origin='anonimizado_lgpd'
    ).filter(birthday_q)
    if user_is_mgr and selected_agent_pk is not None:
        birthdays_qs = birthdays_qs.filter(
            Q(assigned_agent_id=selected_agent_pk)
            | Q(leads__agent_id=selected_agent_pk)
            | Q(owned_properties__captured_by_id=selected_agent_pk)
        ).distinct()

    birthdays_by_md = {}
    for person in birthdays_qs.order_by('name'):
        key = (person.birth_date.month, person.birth_date.day)
        birthdays_by_md.setdefault(key, []).append(person)

    days_data = []
    for i, current_day in enumerate(week_days):
        day_visits = [v for v in visits_qs if timezone.localtime(v.scheduled_date).date() == current_day]
        days_data.append({
            'date': current_day,
            'weekday_name': weekday_names[i],
            'is_today': current_day == today,
            'visits': day_visits,
            'birthdays': birthdays_by_md.get((current_day.month, current_day.day), []),
        })

    total_visits_week = visits_qs.count()
    total_birthdays_week = sum(len(d['birthdays']) for d in days_data)
    confirmed_visits_count = visits_qs.filter(status='confirmed').count()

    keys_qs = get_accessible_visits_qs(request.user).filter(key_status='with_agent').select_related('visit_property', 'agent', 'lead__client')
    if not user_is_mgr:
        keys_qs = keys_qs.filter(agent=request.user)

    keys_with_agent_count = keys_qs.count()
    overdue_keys = [v for v in keys_qs if v.is_key_overdue]
    overdue_keys_count = len(overdue_keys)

    agents = get_organization_users_qs(request.user).order_by('first_name', 'username')
    leads_qs = get_accessible_leads_qs(request.user).filter(status='open').select_related('client')
    active_leads = leads_qs.order_by('-created_at')
    available_properties = get_visible_properties_for_user(request.user).filter(
        status__in=['available', 'reserved']
    ).order_by('code')

    context = {
        'week_offset': week_offset,
        'prev_week_offset': week_offset - 1,
        'next_week_offset': week_offset + 1,
        'week_start': week_start,
        'week_end': week_end,
        'days_data': days_data,
        'total_visits_week': total_visits_week,
        'total_birthdays_week': total_birthdays_week,
        'confirmed_visits_count': confirmed_visits_count,
        'keys_with_agent_count': keys_with_agent_count,
        'overdue_keys': overdue_keys,
        'overdue_keys_count': overdue_keys_count,
        'agents': agents,
        'selected_agent': selected_agent,
        'active_leads': active_leads,
        'available_properties': available_properties,
    }

    cal_integration, _ = CalendarIntegration.objects.get_or_create(user=request.user)
    context['calendar_integration'] = cal_integration
    context['ical_feed_url'] = request.build_absolute_uri(
        reverse('visit_ical_feed', kwargs={'token': cal_integration.ical_token})
    )
    context['webcal_feed_url'] = context['ical_feed_url'].replace('http://', 'webcal://').replace('https://', 'webcal://')

    return render(request, 'visits/calendar.html', context)


@login_required(login_url='crm_login')
def visit_schedule_create_view(request):
    """Criação de Visita a partir do Modal do Calendário"""
    if request.method == 'POST':
        try:
            lead_id = _parse_optional_positive_int(request.POST.get('lead_id'), 'Lead')
            property_id = _parse_optional_positive_int(request.POST.get('property_id'), 'Imóvel')
            agent_id = _parse_optional_positive_int(request.POST.get('agent_id'), 'Corretor')
        except ValueError:
            return HttpResponseBadRequest('Parâmetro de ID inválido.')
        if lead_id is None or property_id is None:
            return HttpResponseBadRequest('Parâmetro de ID inválido.')

        meeting_point = request.POST.get('meeting_point', 'No próprio imóvel')
        raw_key_status = (request.POST.get('key_status') or 'concierge').strip()
        key_status = raw_key_status if raw_key_status in dict(PropertyVisit.KEY_STATUS_CHOICES) else 'concierge'

        lead = get_object_or_404(PropertyLead, pk=lead_id)
        if not can_access_lead(request.user, lead):
            raise Http404("Lead não encontrado na sua carteira.")

        prop = get_object_or_404(Property, pk=property_id)
        if not can_view_property(request.user, prop):
            log_security_event(
                action='unauthorized_access',
                target=f'Property #{prop.id}',
                details='Tentativa bloqueada de agendar visita em imóvel fora da carteira/equipe visível.',
                request=request,
            )
            return HttpResponseForbidden('Você não tem permissão para agendar visita neste imóvel.')

        if is_user_manager(request.user) and agent_id:
            agent = get_organization_users_qs(request.user).filter(pk=agent_id).first() or request.user
        else:
            agent = request.user

        if key_status == 'with_agent' and (
            not can_withdraw_property_key(request.user, prop)
            or not can_withdraw_property_key(agent, prop)
        ):
            log_security_event(
                action='unauthorized_access',
                target=f'Property #{prop.id}',
                details='Tentativa bloqueada de retirar chave de imóvel sem autorização de carteira/equipe.',
                request=request,
            )
            return HttpResponseForbidden('Você não tem permissão para movimentar a chave deste imóvel.')

        try:
            scheduled_date = parse_split_datetime(request.POST, 'scheduled_date', required=True)
        except ValueError as exc:
            messages.error(request, str(exc))
            return redirect('visit_schedule')

        try:
            with transaction.atomic():
                custody = None
                movement = None
                now = None
                if key_status == 'with_agent':
                    now = timezone.now()
                    custody, movement = withdraw_property_key(
                        prop,
                        holder=agent,
                        actor=request.user,
                        visit=None,
                        withdrawn_at=now,
                        sync_visit=False,
                    )

                visit = PropertyVisit.objects.create(
                    lead=lead,
                    visit_property=prop,
                    agent=agent,
                    scheduled_date=scheduled_date,
                    status='scheduled',
                    meeting_point=meeting_point,
                    key_status=key_status,
                    key_withdrawn_at=now if key_status == 'with_agent' else None,
                )

                if key_status == 'with_agent' and custody is not None and movement is not None:
                    custody.current_visit = visit
                    custody.save(update_fields=['current_visit', 'updated_at'])
                    movement.visit = visit
                    movement.save(update_fields=['visit'])

                if prop not in lead.interested_properties.all():
                    lead.interested_properties.add(prop)

                moved = advance_lead_to_visit_stage_if_open(lead, user=request.user)
                if not moved:
                    lead.last_contact_at = timezone.now()
                    lead.save(update_fields=['last_contact_at', 'updated_at'])

                local_dt_str = timezone.localtime(scheduled_date).strftime('%d/%m/%Y às %H:%M')
                InteractionLog.objects.create(
                    lead=lead,
                    user=request.user,
                    action_type='visit_scheduled',
                    content=f"Visita agendada para {local_dt_str} no imóvel [{prop.code}] ({prop.title})."
                )
        except KeyCustodyConflictError as exc:
            messages.error(request, str(exc))
            return redirect('visit_schedule')

        messages.success(request, f'Visita ao imóvel {prop.code} agendada com sucesso!')
        return redirect('visit_schedule')

    return redirect('visit_schedule')


@login_required(login_url='crm_login')
def visit_create_from_lead_view(request, lead_id):
    """Criação de Visita a partir do Drawer do Lead com Redirecionamento Direto ao WhatsApp"""
    lead = get_object_or_404(PropertyLead, pk=lead_id)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    if request.method == 'POST':
        try:
            property_id = _parse_optional_positive_int(request.POST.get('property_id'), 'Imóvel')
        except ValueError:
            return HttpResponseBadRequest('Parâmetro de ID inválido.')
        if property_id is None:
            return HttpResponseBadRequest('Parâmetro de ID inválido.')
        meeting_point = request.POST.get('meeting_point', 'No próprio imóvel')

        prop = get_object_or_404(Property, pk=property_id)
        if not can_view_property(request.user, prop):
            log_security_event(
                action='unauthorized_access',
                target=f'Property #{prop.id}',
                details='Tentativa bloqueada de agendar visita pela gaveta em imóvel fora da carteira/equipe visível.',
                request=request,
            )
            return HttpResponseForbidden('Você não tem permissão para agendar visita neste imóvel.')

        try:
            scheduled_date = parse_split_datetime(request.POST, 'scheduled_date', required=True)
        except ValueError as exc:
            messages.error(request, str(exc))
            return redirect('kanban')

        with transaction.atomic():
            visit = PropertyVisit.objects.create(
                lead=lead,
                visit_property=prop,
                agent=lead.agent or request.user,
                scheduled_date=scheduled_date,
                status='scheduled',
                meeting_point=meeting_point,
                key_status='concierge'
            )

            if prop not in lead.interested_properties.all():
                lead.interested_properties.add(prop)

            moved = advance_lead_to_visit_stage_if_open(lead, user=request.user)
            if not moved:
                lead.last_contact_at = timezone.now()
                lead.save(update_fields=['last_contact_at', 'updated_at'])

            local_dt_str = timezone.localtime(scheduled_date).strftime('%d/%m/%Y às %H:%M')
            InteractionLog.objects.create(
                lead=lead,
                user=request.user,
                action_type='visit_scheduled',
                content=f"Visita marcada para {local_dt_str} no imóvel [{prop.code}] {prop.neighborhood}."
            )

        messages.success(request, f'Visita ao imóvel {prop.code} agendada com sucesso!')

        if visit.whatsapp_confirmation_url and visit.whatsapp_confirmation_url != '#':
            return redirect(visit.whatsapp_confirmation_url)

        return redirect('kanban')

    return redirect('kanban')


@login_required(login_url='crm_login')
@require_POST
def visit_update_status_view(request, visit_id):
    """Atualiza o ciclo de vida da visita (confirmar, concluir com feedback, cancelar ou no_show)."""
    safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('visit_schedule'))
    wants_json = 'application/json' in request.headers.get('Accept', '')

    action = (request.POST.get('action') or request.POST.get('status') or '').strip().lower()
    action_map = {
        'confirm': 'confirmed',
        'confirmed': 'confirmed',
        'complete': 'completed',
        'completed': 'completed',
        'cancel': 'canceled',
        'canceled': 'canceled',
        'no_show': 'no_show',
    }
    target_status = action_map.get(action)
    if not target_status:
        err_msg = 'Ação de status da visita inválida.'
        if wants_json:
            return JsonResponse({'error': err_msg}, status=400)
        messages.error(request, err_msg)
        return redirect(safe_ref)

    with transaction.atomic():
        visit = (
            PropertyVisit.objects.select_for_update(of=('self',))
            .select_related('lead', 'visit_property', 'agent')
            .filter(pk=visit_id)
            .first()
        )
        if visit is None or not can_access_visit(request.user, visit):
            raise Http404("Visita não encontrada na sua carteira.")

        if visit.status in ('completed', 'canceled', 'no_show'):
            err_msg = (
                f'Esta visita já está com status "{visit.get_status_display()}" '
                'e não pode ser alterada novamente.'
            )
            if wants_json:
                return JsonResponse({'error': err_msg}, status=400)
            messages.error(request, err_msg)
            return redirect(safe_ref)

        update_fields = ['status', 'updated_at']
        visit.status = target_status

        if target_status == 'completed':
            raw_rating = (request.POST.get('client_rating') or '').strip()
            if raw_rating:
                try:
                    rating_val = int(raw_rating)
                    if 1 <= rating_val <= 5:
                        visit.client_rating = rating_val
                        update_fields.append('client_rating')
                except (TypeError, ValueError):
                    pass

            for text_field in ('feedback_notes', 'proposal_details', 'rejection_reason'):
                if text_field in request.POST:
                    text_val = (request.POST.get(text_field) or '').strip()
                    if text_val:
                        setattr(visit, text_field, text_val)
                        update_fields.append(text_field)

            if 'will_make_proposal' in request.POST:
                visit.will_make_proposal = parse_strict_bool(request.POST.get('will_make_proposal'), default=False)
                update_fields.append('will_make_proposal')

        visit.save(update_fields=update_fields)

        if target_status == 'completed':
            log_action_type = 'visit_completed'
            log_parts = [f"Visita ao imóvel [{visit.visit_property.code}] marcada como REALIZADA."]
            if visit.client_rating:
                log_parts.append(f"Avaliação: {visit.client_rating}/5.")
            if visit.feedback_notes:
                log_parts.append(f"Feedback: {visit.feedback_notes}")
            log_content = ' '.join(log_parts)
            success_msg = f'Visita ao imóvel {visit.visit_property.code} concluída com sucesso!'
        else:
            log_action_type = 'status_change'
            status_label = dict(PropertyVisit.STATUS_CHOICES).get(target_status, target_status)
            log_content = f"Status da visita ao imóvel [{visit.visit_property.code}] alterado para: {status_label}."
            success_msg = f'Status da visita atualizado para "{status_label}".'

        InteractionLog.objects.create(
            lead=visit.lead,
            user=request.user,
            action_type=log_action_type,
            content=log_content,
        )

    messages.success(request, success_msg)
    return redirect(safe_ref)


@login_required(login_url='crm_login')
@require_POST
def visit_key_action_view(request, visit_id):
    """Registra a retirada ou devolução de chaves com timestamp auditável e custódia transacional"""
    visit = get_object_or_404(PropertyVisit.objects.select_related('lead', 'visit_property', 'agent'), pk=visit_id)
    if not can_access_visit(request.user, visit):
        raise Http404("Visita não encontrada na sua carteira.")

    safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('visit_schedule'))
    action_type = request.POST.get('action_type')
    notes = (request.POST.get('notes') or '').strip()

    if action_type == 'withdraw':
        holder = visit.agent or request.user
        if not can_withdraw_property_key(request.user, visit.visit_property) or not can_withdraw_property_key(holder, visit.visit_property):
            log_security_event(
                action='unauthorized_access',
                target=f'Property #{visit.visit_property_id}',
                details='Tentativa bloqueada de retirar chave em imóvel fora da carteira/equipe autorizada.',
                request=request,
            )
            err_msg = 'Você não tem permissão para movimentar a chave deste imóvel.'
            if 'application/json' in request.headers.get('Accept', ''):
                return JsonResponse({'error': err_msg}, status=403)
            return HttpResponseForbidden(err_msg)
    elif action_type == 'return':
        if not can_view_property(request.user, visit.visit_property):
            has_own_custody = PropertyKeyCustody.objects.filter(
                property=visit.visit_property,
                status='with_agent',
                current_holder=request.user,
            ).exists()
            if not has_own_custody:
                log_security_event(
                    action='unauthorized_access',
                    target=f'Property #{visit.visit_property_id}',
                    details='Tentativa bloqueada de devolver chave em imóvel fora da carteira/equipe autorizada.',
                    request=request,
                )
                err_msg = 'Você não tem permissão para movimentar a chave deste imóvel.'
                if 'application/json' in request.headers.get('Accept', ''):
                    return JsonResponse({'error': err_msg}, status=403)
                return HttpResponseForbidden(err_msg)

    try:
        with transaction.atomic():
            if action_type == 'withdraw':
                holder = visit.agent or request.user
                custody, _ = withdraw_property_key(
                    visit.visit_property,
                    holder=holder,
                    actor=request.user,
                    visit=visit,
                    notes=notes,
                    sync_visit=True,
                )
                agent_display = (holder.get_full_name() or holder.username) if holder else 'responsável'
                InteractionLog.objects.create(
                    lead=visit.lead,
                    user=request.user,
                    action_type='key_action',
                    content=f"🔑 Chave do imóvel [{visit.visit_property.code}] RETIRADA pelo corretor {agent_display} às {timezone.localtime(custody.withdrawn_at).strftime('%H:%M')}."
                )
                messages.warning(request, f'Chave do imóvel {visit.visit_property.code} retirada! Lembre-se do prazo de devolução de até 4h.')

            elif action_type == 'return':
                custody, _ = return_property_key(
                    visit.visit_property,
                    actor=request.user,
                    visit=visit,
                    notes=notes,
                    allow_manager_override=is_user_manager(request.user),
                    sync_visit=True,
                )
                InteractionLog.objects.create(
                    lead=visit.lead,
                    user=request.user,
                    action_type='key_action',
                    content=f"✅ Chave do imóvel [{visit.visit_property.code}] DEVOLVIDA na imobiliária às {timezone.localtime(custody.returned_at).strftime('%H:%M')}."
                )
                messages.success(request, f'Chave do imóvel {visit.visit_property.code} devolvida com sucesso!')
    except KeyCustodyConflictError as exc:
        if 'application/json' in request.headers.get('Accept', ''):
            return JsonResponse({'error': str(exc)}, status=409)
        messages.error(request, str(exc))
        return redirect(safe_ref)

    return redirect(safe_ref)


@login_required(login_url='crm_login')
def visit_whatsapp_confirm_view(request, visit_id):
    """Redireciona para o link gerado do WhatsApp com mensagem de confirmação"""
    visit = get_object_or_404(PropertyVisit.objects.select_related('lead', 'visit_property'), pk=visit_id)
    if not can_access_visit(request.user, visit):
        raise Http404("Visita não encontrada na sua carteira.")

    if visit.whatsapp_confirmation_url and visit.whatsapp_confirmation_url != '#':
        return redirect(visit.whatsapp_confirmation_url)
    messages.error(request, 'Telefone do cliente inválido para WhatsApp.')
    return redirect('visit_schedule')


# ==========================================
# FASE 5: TAREFAS & FOLLOW-UPS DO DIA
# ==========================================

def _build_tasks_board_context(request, selected_category='', selected_agent=''):
    """Monta o contexto do quadro de tarefas com isolamento por carteira e contadores."""
    user_is_mgr = is_user_manager(request.user)

    now = timezone.localtime()
    today = now.date()
    start_of_today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    end_of_today = now.replace(hour=23, minute=59, second=59, microsecond=999999)
    seven_days_later = end_of_today + timedelta(days=7)

    base_qs = get_accessible_tasks_qs(request.user).select_related('lead', 'lead__client', 'related_property', 'assigned_to')

    if not user_is_mgr:
        base_qs = base_qs.filter(assigned_to=request.user)
    elif selected_agent and str(selected_agent).isdigit():
        base_qs = base_qs.filter(assigned_to_id=int(selected_agent))

    if selected_category:
        base_qs = base_qs.filter(task_type=selected_category)

    overdue_tasks = list(base_qs.filter(is_completed=False, due_date__lt=now).order_by('due_date'))
    today_tasks = list(base_qs.filter(is_completed=False, due_date__gte=now, due_date__lte=end_of_today).order_by('due_date'))
    upcoming_tasks = list(base_qs.filter(is_completed=False, due_date__gt=end_of_today, due_date__lte=seven_days_later).order_by('due_date'))
    completed_tasks = list(base_qs.filter(is_completed=True).order_by('-completed_at')[:20])

    today_tasks_count = len(today_tasks)
    overdue_tasks_count = len(overdue_tasks)
    upcoming_tasks_count = len(upcoming_tasks)
    completed_today_count = base_qs.filter(
        is_completed=True,
        completed_at__gte=start_of_today,
        completed_at__lte=end_of_today,
    ).count()

    return {
        'overdue_tasks': overdue_tasks,
        'today_tasks': today_tasks,
        'upcoming_tasks': upcoming_tasks,
        'completed_tasks': completed_tasks,
        'today': today,
        'today_tasks_count': today_tasks_count,
        'overdue_tasks_count': overdue_tasks_count,
        'upcoming_tasks_count': upcoming_tasks_count,
        'completed_today_count': completed_today_count,
        'selected_agent': selected_agent,
        'selected_category': selected_category,
    }


@login_required(login_url='crm_login')
def task_list_view(request):
    """Tela 'Minhas Tarefas & Follow-ups do Dia' com separação por Atrasadas, Hoje e Próximos 7 Dias"""
    user_is_mgr = is_user_manager(request.user)
    selected_category = (request.GET.get('category') or '').strip()
    selected_agent = (request.GET.get('agent') or '').strip()

    context = _build_tasks_board_context(
        request,
        selected_category=selected_category,
        selected_agent=selected_agent,
    )

    agents = get_organization_users_qs(request.user).order_by('first_name', 'username')
    leads_qs = get_accessible_leads_qs(request.user).filter(status='open').select_related('client')
    active_leads = leads_qs.order_by('-created_at')
    available_properties = get_visible_properties_for_user(request.user).filter(
        status__in=['available', 'reserved']
    ).order_by('code')

    context.update({
        'agents': agents,
        'active_leads': active_leads,
        'available_properties': available_properties,
    })

    return render(request, 'tasks/list.html', context)


@login_required(login_url='crm_login')
def task_create_view(request):
    """Criação de Tarefa / Follow-up (do modal ou do drawer do lead)"""
    if request.method == 'POST':
        try:
            assigned_to_id = _parse_optional_positive_int(request.POST.get('assigned_to'), 'Responsável')
            lead_id = _parse_optional_positive_int(request.POST.get('lead_id'), 'Lead')
            property_id = _parse_optional_positive_int(request.POST.get('property_id'), 'Imóvel')
        except ValueError:
            return HttpResponseBadRequest('Parâmetro de ID inválido.')

        def _invalid_task_input(message: str):
            accept_hdr = request.headers.get('Accept', '')
            if 'application/json' in accept_hdr:
                return JsonResponse({'error': message}, status=400)
            if request.headers.get('HX-Request') or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return HttpResponseBadRequest(message)
            messages.error(request, message)
            redirect_to = request.POST.get('redirect_to')
            if redirect_to == 'drawer' and lead_id:
                return redirect('kanban')
            safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('task_list'))
            return redirect(safe_ref)

        title = (request.POST.get('title') or '').strip()
        if not title:
            return _invalid_task_input('O título da tarefa é obrigatório.')
        if len(title) > 255:
            return _invalid_task_input('O título da tarefa deve ter no máximo 255 caracteres.')

        if 'task_type' in request.POST:
            task_type = (request.POST.get('task_type') or '').strip()
        elif 'category' in request.POST:
            task_type = (request.POST.get('category') or '').strip()
        else:
            task_type = 'general'

        valid_task_types = dict(Activity.TASK_TYPES)
        if task_type not in valid_task_types:
            return _invalid_task_input('Categoria de tarefa inválida.')

        priority = (request.POST.get('priority') or 'medium').strip() if 'priority' in request.POST else 'medium'
        valid_priorities = dict(Activity.PRIORITY_CHOICES)
        if priority not in valid_priorities:
            return _invalid_task_input('Prioridade de tarefa inválida.')

        description = request.POST.get('description', '')

        try:
            due_date = parse_split_datetime(request.POST, 'due_date', required=True)
        except ValueError as exc:
            return _invalid_task_input(str(exc))

        if is_user_manager(request.user) and assigned_to_id:
            assigned_to = get_organization_users_qs(request.user).filter(pk=assigned_to_id).first() or request.user
        else:
            assigned_to = request.user

        lead = None
        if lead_id:
            lead = get_object_or_404(PropertyLead, pk=lead_id)
            if not can_access_lead(request.user, lead):
                raise Http404("Lead não encontrado na sua carteira.")

        related_property = None
        if property_id:
            related_property = Property.objects.filter(pk=property_id).first()
            if related_property is None:
                return HttpResponseBadRequest('Imóvel informado não foi encontrado.')
            if not can_view_property(request.user, related_property):
                log_security_event(
                    action='unauthorized_access',
                    target=f'Property #{property_id}',
                    details='Tentativa bloqueada de vincular tarefa a imóvel fora da carteira/equipe visível.',
                    request=request,
                )
                return HttpResponseForbidden('Você não tem permissão para vincular tarefa a este imóvel.')

        task = Activity.objects.create(
            title=title,
            task_type=task_type,
            priority=priority,
            due_date=due_date,
            assigned_to=assigned_to,
            lead=lead,
            related_property=related_property,
            description=description
        )

        if lead:
            local_due_str = timezone.localtime(due_date).strftime('%d/%m/%Y às %H:%M')
            InteractionLog.objects.create(
                lead=lead,
                user=request.user,
                action_type='task_created',
                content=f"⏰ Tarefa criada: '{task.title}' para {local_due_str} (Prioridade: {task.get_priority_display()})."
            )

        messages.success(request, f'Tarefa "{task.title}" criada com sucesso!')

        redirect_to = request.POST.get('redirect_to')
        if redirect_to == 'drawer' and lead:
            return redirect('kanban')

        safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('task_list'))
        return redirect(safe_ref)

    return redirect('task_list')


@login_required(login_url='crm_login')
@require_POST
def task_toggle_complete_view(request, task_id):
    """Alterna ou aplica estado explícito de conclusão de uma tarefa via HTMX"""
    task = get_object_or_404(Activity.objects.select_related('lead', 'lead__client', 'related_property', 'assigned_to'), pk=task_id)
    if not can_access_task(request.user, task):
        raise Http404("Tarefa não encontrada na sua carteira.")

    raw_completed = request.POST.get('completed')
    if raw_completed in (None, ''):
        raw_completed = request.POST.get('is_completed')

    if raw_completed not in (None, ''):
        target_state = parse_strict_bool(raw_completed, default=not task.is_completed)
    else:
        target_state = not task.is_completed

    changed = (task.is_completed != target_state)
    if changed:
        task.is_completed = target_state
        if task.is_completed:
            task.completed_at = timezone.now()
            if task.lead:
                InteractionLog.objects.create(
                    lead=task.lead,
                    user=request.user,
                    action_type='note',
                    content=f"✅ Tarefa concluída: '{task.title}'."
                )
        else:
            task.completed_at = None
        task.save()

    selected_category = (request.POST.get('category') or request.GET.get('category') or '').strip()
    selected_agent = (request.POST.get('agent') or request.GET.get('agent') or '').strip()
    context = _build_tasks_board_context(
        request,
        selected_category=selected_category,
        selected_agent=selected_agent,
    )
    context['task'] = task

    return render(request, 'tasks/partials/task_toggle_response.html', context)


# ==========================================
# FASE 6: PAINEL DE INDICADORES & DASHBOARD BI
# ==========================================

@login_required(login_url='crm_login')
@rate_limit('heavy_dashboard', 30, 60, scope='user_or_ip')
def dashboard_view(request):
    """
    Painel de Inteligência e Indicadores Executivos (BI Imobiliário)
    Visão Condicional:
    - Gestor/Admin: Métricas consolidadas de toda a imobiliária + Ranking de corretores + Filtro por corretor.
    - Corretor: Filtro automático no backend (vê apenas sua própria produção e meta individual).
    """
    user = request.user
    is_manager = is_user_manager(user)

    raw_selected_agent_id = request.GET.get('agent', '').strip()
    try:
        selected_agent_pk = _parse_optional_positive_int(raw_selected_agent_id, 'Corretor')
    except ValueError:
        return HttpResponseBadRequest('Parâmetro de ID inválido.')
    selected_agent_id = str(selected_agent_pk) if selected_agent_pk is not None else ''
    trans_type_filter = request.GET.get('trans_type', 'all').strip()

    leads_scope_qs = get_accessible_leads_qs(user)
    if is_manager:
        if selected_agent_pk is not None:
            leads_base_qs = leads_scope_qs.filter(agent_id=selected_agent_pk)
            target_agent = get_organization_users_qs(user).filter(id=selected_agent_pk).first()
        else:
            leads_base_qs = leads_scope_qs
            target_agent = None
    else:
        leads_base_qs = leads_scope_qs
        target_agent = user

    if trans_type_filter in ['buy', 'rent']:
        leads_filtered_qs = leads_base_qs.filter(transaction_type=trans_type_filter)
    else:
        leads_filtered_qs = leads_base_qs

    now = timezone.localtime()
    start_of_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start_of_month.month == 12:
        end_of_month = start_of_month.replace(year=start_of_month.year + 1, month=1)
    else:
        end_of_month = start_of_month.replace(month=start_of_month.month + 1)

    won_month_q = Q(status='won') & (
        Q(closed_at__gte=start_of_month, closed_at__lt=end_of_month)
        | Q(closed_at__isnull=True, created_at__gte=start_of_month, created_at__lt=end_of_month)
    )
    won_realized_month_q = won_month_q & Q(closed_value__isnull=False)

    base_kpis = leads_base_qs.aggregate(
        vgv_vendas_mes=Sum('closed_value', filter=won_realized_month_q & Q(transaction_type='buy')),
        vgv_locacao_mes=Sum('closed_value', filter=won_realized_month_q & Q(transaction_type='rent')),
    )
    vgv_vendas_mes = base_kpis['vgv_vendas_mes'] or Decimal('0.00')
    vgv_locacao_mes = base_kpis['vgv_locacao_mes'] or Decimal('0.00')

    filtered_kpis = leads_filtered_qs.aggregate(
        vgv_pipeline=Sum('budget', filter=Q(status='open')),
        vgv_realizado_mes=Sum('closed_value', filter=won_realized_month_q),
        vgv_estimado_ganhos_mes=Sum('budget', filter=won_month_q & Q(closed_value__isnull=True)),
        ticket_medio=Avg('closed_value', filter=Q(status='won', closed_value__isnull=False)),
        total_leads_count=Count('id'),
        total_won=Count('id', filter=Q(status='won')),
        total_lost=Count('id', filter=Q(status='lost')),
    )
    vgv_pipeline = filtered_kpis['vgv_pipeline'] or Decimal('0.00')
    vgv_realizado_mes = filtered_kpis['vgv_realizado_mes'] or Decimal('0.00')
    vgv_estimado_ganhos_mes = filtered_kpis['vgv_estimado_ganhos_mes'] or Decimal('0.00')
    vgv_fechado_mes = vgv_realizado_mes
    ticket_medio = filtered_kpis['ticket_medio'] or Decimal('0.00')
    total_leads_count = filtered_kpis['total_leads_count'] or 0
    total_won = filtered_kpis['total_won'] or 0
    total_lost = filtered_kpis['total_lost'] or 0

    comissao_prevista = Decimal('0.00')
    comissao_prevista_available_count = 0
    comissao_prevista_unavailable_count = 0
    for open_lead in leads_filtered_qs.filter(status='open').prefetch_related('interested_properties'):
        rate = open_lead.get_estimated_commission_rate_for_user(user)
        if rate is not None:
            comissao_prevista_available_count += 1
            if rate > 0:
                budget_val = open_lead.budget or Decimal('0.00')
                comissao_prevista += (budget_val * rate / Decimal('100')).quantize(Decimal('0.01'))
        elif any(p.agreed_commission_rate is not None for p in open_lead.interested_properties.all()):
            comissao_prevista_unavailable_count += 1

    comissao_prevista_unavailable = (
        comissao_prevista_unavailable_count > 0
        and comissao_prevista_available_count == 0
    )
    comissao_prevista_partial = (
        comissao_prevista_unavailable_count > 0
        and comissao_prevista_available_count > 0
    )

    comissao_realizada = Decimal('0.00')
    comissao_estimada_ganhos = Decimal('0.00')
    for won_lead in leads_filtered_qs.filter(won_month_q).prefetch_related('interested_properties'):
        if won_lead.closed_value is not None and won_lead.commission_rate is not None:
            comissao_realizada += won_lead.realized_commission_value
        else:
            est_val = won_lead.get_estimated_commission_value_for_user(user)
            if est_val is not None:
                comissao_estimada_ganhos += est_val

    if target_agent and hasattr(target_agent, 'profile') and target_agent.profile.monthly_goal is not None:
        meta_mensal = target_agent.profile.monthly_goal
    elif is_manager and not selected_agent_id:
        total_meta_agents = UserProfile.objects.filter(
            user__in=get_organization_users_qs(user)
        ).aggregate(Sum('monthly_goal'))['monthly_goal__sum']
        meta_mensal = total_meta_agents or Decimal('0.00')
    else:
        meta_mensal = Decimal('0.00')

    meta_progress_percent = min(100.0, float(round((vgv_fechado_mes / meta_mensal) * 100, 1))) if meta_mensal > 0 else 0.0

    won_dates = leads_filtered_qs.filter(status='won').values_list('created_at', 'closed_at')
    cycle_days_list = [max(1, ((closed_at or now) - created_at).days) for created_at, closed_at in won_dates]
    tempo_medio_ciclo = round(sum(cycle_days_list) / len(cycle_days_list), 1) if cycle_days_list else 0

    pipeline_default = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
    stages = list(Stage.objects.filter(pipeline=pipeline_default).order_by('order')) if pipeline_default else []

    stage_stats = {
        row['stage_id']: row
        for row in leads_filtered_qs.values('stage_id').annotate(cnt=Count('id'), total=Sum('budget'))
    }
    funnel_data = []
    for stg in stages:
        row = stage_stats.get(stg.id, {})
        count_in_stage = row.get('cnt', 0) or 0
        amount_in_stage = row.get('total') or Decimal('0.00')
        percent = round((count_in_stage / total_leads_count) * 100, 1) if total_leads_count > 0 else 0
        funnel_data.append({
            'stage': stg,
            'count': count_in_stage,
            'amount': amount_in_stage,
            'percent': percent,
        })

    total_concluded = total_won + total_lost
    taxa_conversao_geral = round((total_won / total_concluded) * 100, 1) if total_concluded > 0 else (
        round((total_won / total_leads_count) * 100, 1) if total_leads_count > 0 else 0.0
    )

    origin_choices = dict(PropertyLead.ORIGIN_CHOICES)
    origin_counts = leads_filtered_qs.values('origin').annotate(total=Count('id')).order_by('-total')
    origins_chart_labels = []
    origins_chart_data = []
    for item in origin_counts:
        origins_chart_labels.append(origin_choices.get(item['origin'], item['origin']))
        origins_chart_data.append(item['total'])

    month_names_pt = ['', 'Jan', 'Fev', 'Mar', 'Abr', 'Mai', 'Jun', 'Jul', 'Ago', 'Set', 'Out', 'Nov', 'Dez']
    vgv_monthly_labels = []
    month_buckets = []
    for idx, i in enumerate(range(5, -1, -1)):
        calc_month = (now.month - i - 1) % 12 + 1
        calc_year = now.year if (now.month - i) > 0 else now.year - 1
        vgv_monthly_labels.append(f"{month_names_pt[calc_month]}/{str(calc_year)[2:]}")
        m_start = timezone.make_aware(datetime(calc_year, calc_month, 1, 0, 0, 0))
        if calc_month == 12:
            m_end = timezone.make_aware(datetime(calc_year + 1, 1, 1, 0, 0, 0))
        else:
            m_end = timezone.make_aware(datetime(calc_year, calc_month + 1, 1, 0, 0, 0))
        month_buckets.append((f"m{idx}", m_start, m_end))

    monthly_aggs = leads_filtered_qs.filter(
        status='won',
        closed_at__gte=month_buckets[0][1],
        closed_at__lt=month_buckets[-1][2],
        closed_value__isnull=False,
    ).aggregate(**{
        key: Sum('closed_value', filter=Q(closed_at__gte=m_start, closed_at__lt=m_end, closed_value__isnull=False))
        for key, m_start, m_end in month_buckets
    })
    vgv_monthly_data = [float(monthly_aggs[key] or Decimal('0.00')) for key, _, _ in month_buckets]

    if sum(vgv_monthly_data) == 0 and float(vgv_fechado_mes) > 0:
        vgv_monthly_data[-1] = float(vgv_fechado_mes)

    lost_reasons_qs = leads_filtered_qs.filter(status='lost').exclude(lost_reason__isnull=True).exclude(lost_reason='').values('lost_reason').annotate(total=Count('id')).order_by('-total')[:6]
    lost_reasons_labels = []
    lost_reasons_data = []
    for lr in lost_reasons_qs:
        lost_reasons_labels.append(lr['lost_reason'])
        lost_reasons_data.append(lr['total'])

    all_agents = list(get_organization_users_qs(user).select_related('profile').order_by('first_name', 'username'))
    agents_ranking = []
    if is_manager:
        ranking_users = list(get_ranking_visible_users_qs(user))
        ranking_user_ids = [ag.id for ag in ranking_users]
        lead_stats_by_agent = {
            row['agent_id']: row
            for row in filter_queryset_by_organization(PropertyLead.objects.all(), user)
            .filter(agent_id__in=ranking_user_ids)
            .values('agent_id')
            .annotate(
                active=Count('id', filter=Q(status='open')),
                vgv_won=Sum('closed_value', filter=won_realized_month_q),
                won_count=Count('id', filter=Q(status='won')),
                lost_count=Count('id', filter=Q(status='lost')),
            )
        }
        visit_stats_by_agent = {
            row['agent_id']: row['cnt']
            for row in filter_queryset_by_organization(PropertyVisit.objects.all(), user)
            .filter(
                agent_id__in=ranking_user_ids,
                status='completed',
                scheduled_date__gte=start_of_month,
            )
            .values('agent_id')
            .annotate(cnt=Count('id'))
        }

        for ag in ranking_users:
            ag_stats = lead_stats_by_agent.get(ag.id, {})
            ag_active = ag_stats.get('active', 0) or 0
            ag_visits_month = visit_stats_by_agent.get(ag.id, 0) or 0
            ag_vgv_won = ag_stats.get('vgv_won') or Decimal('0.00')
            ag_won_count = ag_stats.get('won_count', 0) or 0
            ag_total_concluded = ag_won_count + (ag_stats.get('lost_count', 0) or 0)
            ag_conv_rate = round((ag_won_count / ag_total_concluded) * 100, 1) if ag_total_concluded > 0 else 0.0

            ag_goal = (
                ag.profile.monthly_goal
                if hasattr(ag, 'profile') and ag.profile.monthly_goal is not None
                else Decimal('0.00')
            )
            ag_has_goal = ag_goal > 0
            ag_goal_percent = min(100.0, float(round((ag_vgv_won / ag_goal) * 100, 1))) if ag_has_goal else 0.0

            agents_ranking.append({
                'agent': ag,
                'active_leads': ag_active,
                'visits_month': ag_visits_month,
                'vgv_won': ag_vgv_won,
                'vgv_won_formatted': f"R$ {format_brl(ag_vgv_won)}",
                'conversion_rate': ag_conv_rate,
                'goal': ag_goal,
                'has_goal': ag_has_goal,
                'goal_formatted': f"R$ {format_brl(ag_goal)}" if ag_has_goal else 'Meta não definida',
                'goal_input': format_brl(ag_goal) if ag_has_goal else '',
                'goal_percent': ag_goal_percent,
            })

        agents_ranking.sort(key=lambda x: x['vgv_won'], reverse=True)

    agents = all_agents

    context = {
        'is_manager': is_manager,
        'selected_agent_id': selected_agent_id,
        'trans_type_filter': trans_type_filter,
        'agents': agents,

        'vgv_pipeline': vgv_pipeline,
        'vgv_realizado_mes': vgv_realizado_mes,
        'vgv_estimado_ganhos_mes': vgv_estimado_ganhos_mes,
        'vgv_fechado_mes': vgv_fechado_mes,
        'vgv_vendas_mes': vgv_vendas_mes,
        'vgv_locacao_mes': vgv_locacao_mes,
        'comissao_prevista': comissao_prevista,
        'comissao_prevista_unavailable': comissao_prevista_unavailable,
        'comissao_prevista_partial': comissao_prevista_partial,
        'comissao_realizada': comissao_realizada,
        'comissao_estimada_ganhos': comissao_estimada_ganhos,
        'meta_mensal': meta_mensal,
        'has_meta_mensal': meta_mensal > 0,
        'meta_mensal_input': format_brl(meta_mensal) if meta_mensal > 0 else '',
        'meta_progress_percent': meta_progress_percent,
        'target_agent_id': target_agent.id if target_agent else user.id,
        'target_agent_name': (target_agent.get_full_name() or target_agent.username) if target_agent else (user.get_full_name() or user.username),
        'can_edit_meta': bool(target_agent) or not is_manager,
        'ticket_medio': ticket_medio,
        'tempo_medio_ciclo': tempo_medio_ciclo,
        'taxa_conversao_geral': taxa_conversao_geral,

        'funnel_data': funnel_data,

        # Listas nativas (para json_script seguro sem |safe) + JSON escapado para retrocompatibilidade
        'origins_chart_labels': origins_chart_labels,
        'origins_chart_data': origins_chart_data,
        'vgv_monthly_labels': vgv_monthly_labels,
        'vgv_monthly_data': vgv_monthly_data,
        'lost_reasons_labels': lost_reasons_labels,
        'lost_reasons_data': lost_reasons_data,

        'origins_chart_labels_json': safe_json_dumps(origins_chart_labels),
        'origins_chart_data_json': safe_json_dumps(origins_chart_data),
        'vgv_monthly_labels_json': safe_json_dumps(vgv_monthly_labels),
        'vgv_monthly_data_json': safe_json_dumps(vgv_monthly_data),
        'lost_reasons_labels_json': safe_json_dumps(lost_reasons_labels),
        'lost_reasons_data_json': safe_json_dumps(lost_reasons_data),

        'agents_ranking': agents_ranking,
    }

    return render(request, 'dashboard/dashboard.html', context)


@login_required(login_url='crm_login')
def update_monthly_goal_view(request):
    """Permite ao corretor definir/alterar a própria meta mensal (ou ao gestor ajustar a de um membro)."""
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    safe_next = get_safe_redirect_url(request, request.POST.get('next'), reverse('dashboard'))
    try:
        goal_value = parse_brl_decimal(request.POST.get('monthly_goal'), default=Decimal('0.00'))
    except ValueError:
        messages.error(request, 'Valor de meta mensal inválido.')
        return redirect(safe_next)

    target_user = request.user
    target_user_id = request.POST.get('user_id')
    if target_user_id and is_user_manager(request.user):
        target_user = get_object_or_404(get_organization_users_qs(request.user), pk=target_user_id)

    profile, _ = UserProfile.objects.get_or_create(user=target_user, defaults={'role': 'agent'})
    profile.monthly_goal = goal_value
    profile.save(update_fields=['monthly_goal'])

    if goal_value > 0:
        messages.success(request, f'Meta mensal atualizada para R$ {format_brl(goal_value)}!')
    else:
        messages.info(request, 'Meta mensal removida (definida como não informada).')

    return redirect(safe_next)


# ==========================================
# FASE 7: WEBHOOKS, INTEGRAÇÕES & FEED XML
# ==========================================

@csrf_exempt
@rate_limit('webhook_leads', 60, 60, scope='ip')
def lead_webhook_ingest_view(request):
    """
    Endpoint de Ingestão de Leads via Webhook Seguro (Meta Ads, ZAP, VivaReal, Site, RD Station)
    - Autenticação em tempo constante via hmac.compare_digest exclusivamente no header X-API-KEY
    - Idempotência transacional via WebhookDelivery
    - Rate Limiting de 60 req/min por IP
    """
    if request.method != 'POST':
        return JsonResponse({'error': 'Método não permitido. Utilize POST.'}, status=405)

    if 'api_key' in request.GET:
        log_security_event(
            action='webhook_rejected',
            target='webhook_lead_ingest',
            details='Tentativa de envio de X-API-KEY via query string bloqueada.',
            request=request,
        )
        return JsonResponse({
            'error': 'Acesso não autorizado. Envie o cabeçalho X-API-KEY com uma chave válida.'
        }, status=401)

    provided_key = str(request.headers.get('X-API-KEY') or '')
    expected_key = str(settings.WEBHOOK_API_KEY or '')

    if not provided_key or not expected_key or not hmac.compare_digest(
        provided_key.encode('utf-8'),
        expected_key.encode('utf-8'),
    ):
        log_security_event(
            action='webhook_rejected',
            target='webhook_lead_ingest',
            details='Tentativa de ingestão via webhook com X-API-KEY ausente ou inválida.',
            request=request,
        )
        return JsonResponse({
            'error': 'Acesso não autorizado. Envie o cabeçalho X-API-KEY com uma chave válida.'
        }, status=401)

    try:
        if request.content_type == 'application/json' and request.body:
            data = json.loads(request.body)
        else:
            data = request.POST.dict() or json.loads(request.body.decode('utf-8'))
    except Exception:
        data = request.POST.dict()

    if not isinstance(data, dict):
        data = {}

    name = str(data.get('name') or data.get('nome') or 'Lead da Internet').strip()[:150]
    phone = str(data.get('phone') or data.get('telefone') or data.get('whatsapp') or '').strip()[:30]
    email = str(data.get('email') or '').strip()[:100]
    property_code = str(data.get('property_code') or data.get('codigo_imovel') or '').strip().upper()[:30]
    origin = str(data.get('origin') or data.get('origem') or 'webhook').strip().lower()[:30]
    notes = str(data.get('notes') or data.get('mensagem') or data.get('message') or '').strip()
    preferred_location = str(data.get('location') or data.get('bairro') or '').strip()[:100]

    budget_raw = data.get('budget')
    if budget_raw in (None, ''):
        budget_raw = data.get('valor')
    try:
        budget = parse_brl_decimal(budget_raw, default=Decimal('0.00'))
    except ValueError:
        return JsonResponse({'error': 'Valor de orçamento inválido.'}, status=400)

    raw_tx_type = str(data.get('transaction_type') or data.get('finalidade') or 'buy').strip().lower()
    tx_type_aliases = {
        'rent': 'rent',
        'locacao': 'rent',
        'locação': 'rent',
        'aluguel': 'rent',
        'buy': 'buy',
        'sale': 'buy',
        'venda': 'buy',
        'compra': 'buy',
        'invest': 'invest',
        'investimento': 'invest',
    }
    transaction_type = tx_type_aliases.get(raw_tx_type, 'buy')

    if not phone and not email:
        return JsonResponse({'error': 'É necessário informar ao menos um telefone ou e-mail de contato.'}, status=400)

    matched_property = None
    if property_code:
        matched_property = Property.objects.filter(code__iexact=property_code).first()

    source = (origin or 'webhook')[:64]
    explicit_event_id = (
        request.headers.get('Idempotency-Key')
        or request.headers.get('X-Idempotency-Key')
        or request.headers.get('X-Webhook-Event-Id')
        or request.headers.get('X-Event-Id')
        or data.get('external_event_id')
        or data.get('event_id')
        or data.get('idempotency_key')
        or data.get('leadgen_id')
        or data.get('webhook_event_id')
    )
    canonical_payload = json.dumps(
        {
            'origin': origin,
            'name': name,
            'phone': normalize_phone(phone),
            'email': email.lower(),
            'property_code': property_code,
            'notes': notes,
            'budget': str(budget),
            'transaction_type': transaction_type,
            'preferred_location': preferred_location,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    payload_hash = hashlib.sha256(canonical_payload.encode('utf-8')).hexdigest()
    explicit_event_id_clean = str(explicit_event_id).strip()[:255] if explicit_event_id is not None else ''
    external_event_id = explicit_event_id_clean or f'sha256:{payload_hash}'

    def _build_replay_response(existing_delivery):
        existing_lead = existing_delivery.lead
        return JsonResponse({
            'success': True,
            'duplicate': True,
            'idempotent_replay': True,
            'event_id': external_event_id,
            'lead_id': existing_lead.id if existing_lead else existing_delivery.lead_id_snapshot,
            'lead_deleted': (existing_lead is None),
            'title': existing_lead.title if existing_lead else None,
            'assigned_agent': existing_lead.agent.username if (existing_lead and existing_lead.agent) else None,
            'assigned_agent_name': existing_lead.agent.get_full_name() if (existing_lead and existing_lead.agent) else None,
            'property_linked': matched_property.code if matched_property else None,
            'stage': existing_lead.stage.name if (existing_lead and existing_lead.stage) else None,
        }, status=200)

    def _check_existing_delivery_or_conflict(existing_delivery):
        if existing_delivery is None:
            return None
        if existing_delivery.payload_hash and existing_delivery.payload_hash != payload_hash:
            return JsonResponse(
                {'error': 'Conflito de idempotência: chave já utilizada com payload diferente.'},
                status=409,
            )
        if (
            existing_delivery.status == 'processed'
            or existing_delivery.lead_id is not None
            or existing_delivery.lead_id_snapshot is not None
        ):
            return _build_replay_response(existing_delivery)
        return None

    with transaction.atomic():
        existing = (
            WebhookDelivery.objects.select_for_update(of=('self',))
            .select_related('lead', 'lead__agent', 'lead__stage')
            .filter(source=source, external_event_id=external_event_id)
            .first()
        )
        early_response = _check_existing_delivery_or_conflict(existing)
        if early_response is not None:
            return early_response

        pipeline = Pipeline.objects.filter(is_default=True).first() or Pipeline.objects.first()
        first_stage = Stage.objects.filter(pipeline=pipeline).order_by('order').first() if pipeline else None
        if not pipeline or not first_stage:
            return JsonResponse({'error': 'Pipeline ou etapa inicial não configurados.'}, status=400)

        delivery = existing
        if delivery is None:
            try:
                with transaction.atomic():
                    delivery = WebhookDelivery.objects.create(
                        source=source,
                        external_event_id=external_event_id,
                        payload_hash=payload_hash,
                    )
            except IntegrityError:
                existing_race = (
                    WebhookDelivery.objects.select_for_update(of=('self',))
                    .select_related('lead', 'lead__agent', 'lead__stage')
                    .filter(source=source, external_event_id=external_event_id)
                    .first()
                )
                race_response = _check_existing_delivery_or_conflict(existing_race)
                if race_response is not None:
                    return race_response
                delivery = existing_race

        assigned_agent = assign_lead_smart(property_obj=matched_property)
        lead_org_id = (
            getattr(matched_property, 'organization_id', None)
            or get_user_organization_id(assigned_agent)
        )

        normalized_phone = normalize_phone(phone)
        client = None
        if normalized_phone:
            if assigned_agent is not None:
                client = find_person_by_phone(
                    phone,
                    queryset=Person.objects.filter(assigned_agent=assigned_agent),
                )
            else:
                unassigned_qs = Person.objects.filter(assigned_agent__isnull=True)
                if lead_org_id is not None:
                    unassigned_qs = unassigned_qs.filter(organization_id=lead_org_id)
                client = find_person_by_phone(
                    phone,
                    queryset=unassigned_qs,
                )

        if client is None:
            raw_consent = data.get('lgpd_consent') if 'lgpd_consent' in data else data.get('consent')
            has_consent = parse_strict_bool(raw_consent, default=False)
            client = Person.objects.create(
                phone=normalized_phone or f"sem-fone-{uuid.uuid4().hex[:8]}",
                name=name,
                email=email or None,
                client_type='buyer' if transaction_type == 'buy' else 'renter',
                organization_id=lead_org_id,
                assigned_agent=assigned_agent,
                lgpd_consent=has_consent,
                lgpd_consent_at=timezone.now() if has_consent else None,
                lgpd_legal_basis='consent' if has_consent else '',
                lgpd_origin=f'webhook:{origin}',
            )

        if email and not client.email:
            client.email = email
            client.save(update_fields=['email', 'updated_at'])

        if assigned_agent and not client.assigned_agent_id:
            client.assigned_agent = assigned_agent
            client.save(update_fields=['assigned_agent', 'updated_at'])

        if budget > 0:
            resolved_budget = budget
        elif matched_property:
            if transaction_type == 'rent':
                resolved_budget = matched_property.rental_price or Decimal('0.00')
            else:
                resolved_budget = matched_property.sale_price or Decimal('0.00')
        else:
            resolved_budget = Decimal('0.00')

        lead_title = f"Interesse em {matched_property.code if matched_property else 'Imóvel'} - {name}"
        lead = PropertyLead.objects.create(
            title=lead_title,
            organization_id=lead_org_id,
            client=client,
            pipeline=pipeline,
            stage=first_stage,
            agent=assigned_agent,
            transaction_type=transaction_type,
            property_type=matched_property.property_type if matched_property else 'apartment',
            budget=resolved_budget,
            preferred_location=preferred_location or (matched_property.neighborhood if matched_property else ''),
            origin=origin if origin in dict(PropertyLead.ORIGIN_CHOICES) else 'webhook',
            notes=notes,
            status='open',
            last_contact_at=timezone.now()
        )

        if matched_property:
            lead.interested_properties.add(matched_property)

        agent_info = f"ao corretor {assigned_agent.get_full_name() or assigned_agent.username}" if assigned_agent else "sem corretor atribuído"
        captor_info = f" (Captador do Imóvel [{matched_property.code}])" if matched_property and matched_property.captured_by == assigned_agent else " (Roleta de Corretores)"

        InteractionLog.objects.create(
            lead=lead,
            user=assigned_agent,
            action_type='note',
            content=f"📥 Lead captado via Webhook [{lead.get_origin_display()}]. Atribuído {agent_info}{captor_info}. Mensagem recebida: '{notes or 'Sem mensagem inicial'}'."
        )

        if delivery is not None:
            delivery.lead = lead
            delivery.lead_id_snapshot = lead.id
            delivery.status = 'processed'
            delivery.save(update_fields=['lead', 'lead_id_snapshot', 'status'])

    return JsonResponse({
        'success': True,
        'duplicate': False,
        'event_id': external_event_id,
        'lead_id': lead.id,
        'title': lead.title,
        'assigned_agent': assigned_agent.username if assigned_agent else None,
        'assigned_agent_name': assigned_agent.get_full_name() if assigned_agent else None,
        'property_linked': matched_property.code if matched_property else None,
        'stage': first_stage.name if first_stage else None,
    }, status=201)


def _safe_cdata(val) -> str:
    """Remove caracteres ilegais para XML 1.0 e previne quebra/injeção de bloco CDATA."""
    cleaned = sanitize_xml_control_chars('' if val is None else str(val))
    return cleaned.replace(']]>', ']]]]><![CDATA[>')


def _safe_xml_text(val, *, attr: bool = False) -> str:
    """Remove caracteres ilegais para XML 1.0 e escapa texto/atributos XML."""
    cleaned = sanitize_xml_control_chars('' if val is None else str(val))
    if attr:
        return xml_escape(cleaned, {'"': '&quot;', "'": '&apos;'})
    return xml_escape(cleaned)


def _format_vrsync_number(val) -> str:
    """Formata Decimal para VRSync sem zeros decimais desnecessários quando inteiro."""
    dec = val if isinstance(val, Decimal) else Decimal(str(val or '0'))
    if dec == dec.to_integral_value():
        return str(int(dec))
    return f'{dec:.2f}'


def _format_vrsync_money_int(val) -> str:
    """Formata valor monetário para VRSync como inteiro arredondado sem casas decimais."""
    dec = val if isinstance(val, Decimal) else Decimal(str(val or '0'))
    return str(int(dec.quantize(Decimal('1'), rounding=ROUND_HALF_UP)))


def portal_property_image_view(request, image_id):
    """Serve ou redireciona mídia pública de imóveis disponíveis com URL estável para portais."""
    img = PropertyImage.objects.select_related('property').filter(
        pk=image_id,
        property__status='available',
    ).first()
    if not img or not img.image:
        raise Http404('Mídia não disponível para publicação.')

    if portal_media_base := getattr(settings, 'PORTAL_MEDIA_BASE_URL', ''):
        return redirect(f"{portal_media_base.rstrip('/')}/{img.image.name.lstrip('/')}")

    storage_url = img.image.url
    if storage_url.startswith(('http://', 'https://')):
        return redirect(storage_url)

    try:
        file_handle = img.image.open('rb')
    except FileNotFoundError as exc:
        raise Http404('Mídia não encontrada no armazenamento.') from exc

    response = FileResponse(file_handle, content_type='image/jpeg')
    response['Cache-Control'] = 'public, max-age=86400'
    return response


@rate_limit('export_xml_feed', 30, 60, scope='user_or_ip')
def portal_xml_feed_view(request):
    """
    Gera o Feed XML no padrão VRSync para Portais Imobiliários (Grupo OLX / ZAP / VivaReal)
    - Inclui apenas imóveis disponíveis ('available')
    - BLINDAGEM ATIVA: Omite 100% dos dados de proprietário e taxas de comissão.
    """
    properties = Property.objects.filter(
        status='available'
    ).prefetch_related('images').select_related('captured_by').order_by('code')

    force_raw_xml = (
        request.GET.get('format', '').lower() == 'xml'
        or request.GET.get('raw', '') == '1'
    )
    accept_header = request.headers.get('Accept', '')
    props_list = list(properties)
    if not force_raw_xml and 'text/html' in accept_header:
        if not props_list:
            return render(request, 'properties/feed_empty.html')
        feed_url = request.build_absolute_uri(reverse('portal_xml_feed'))
        return render(request, 'properties/feed_preview.html', {
            'properties': props_list,
            'total_properties': len(props_list),
            'feed_url': feed_url,
        })

    log_security_event(
        action='data_export',
        target='portal_xml_feed',
        details='Exportação pública de imóveis disponíveis via Feed XML de Portais (VRSync).',
        request=request,
    )

    tx_map = {
        'sale': 'For Sale',
        'rent': 'For Rent',
        'both': 'Sale/Rent',
    }
    type_map = {
        'apartment': 'Residential / Apartment',
        'house': 'Residential / Home',
        'penthouse': 'Residential / Penthouse',
        'land': 'Residential / Land Lot',
        'commercial_room': 'Commercial / Office',
        'commercial': 'Commercial / Office',
        'studio': 'Residential / Flat',
        'inn': 'Commercial / Hotel',
        'hotel': 'Commercial / Hotel',
        'rural': 'Residential / Farm Ranch',
        'other': 'Residential / Other',
    }
    portal_media_base = getattr(settings, 'PORTAL_MEDIA_BASE_URL', '').rstrip('/')
    contact_email = (getattr(settings, 'PORTAL_CONTACT_EMAIL', '') or '').strip() or 'contato@imobicrm.com.br'

    xml_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<ListingDataFeed xmlns="http://www.vivareal.com/schemas/1.0/VRSync" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xsi:schemaLocation="http://www.vivareal.com/schemas/1.0/VRSync http://xml.vivareal.com/vrsync.xsd">',
        '  <Header>',
        '    <Provider>ImobiCRM</Provider>',
        f'    <Email>{_safe_xml_text(contact_email)}</Email>',
        '    <ContactName>Equipe Comercial ImobiCRM</ContactName>',
        f'    <PublishDate>{timezone.now().strftime("%Y-%m-%dT%H:%M:%S")}</PublishDate>',
        '  </Header>',
        '  <Listings>',
    ]

    for prop in props_list:
        tx_type = tx_map.get(prop.transaction_type, 'For Sale')
        vrsync_prop_type = type_map.get(prop.property_type, 'Residential / Apartment')
        state_abbr_raw = sanitize_xml_control_chars(str(prop.state or 'MA')).strip()[:2].upper() or 'MA'
        state_abbr_attr = _safe_xml_text(state_abbr_raw, attr=True)
        state_abbr_text = _safe_xml_text(state_abbr_raw)

        xml_lines.append('    <Listing>')
        xml_lines.append(f'      <ListingID>{_safe_xml_text(prop.code or "")}</ListingID>')
        xml_lines.append(f'      <Title><![CDATA[{_safe_cdata(prop.title)}]]></Title>')
        xml_lines.append(f'      <TransactionType>{tx_type}</TransactionType>')
        xml_lines.append('      <PublicationType>STANDARD</PublicationType>')

        xml_lines.append('      <Media>')
        for img in prop.images.all():
            if img.image:
                if portal_media_base:
                    media_url = f"{portal_media_base}/{img.image.name.lstrip('/')}"
                else:
                    media_url = request.build_absolute_uri(
                        reverse('portal_property_image', kwargs={'image_id': img.id})
                    )
                primary_attr = 'true' if img.is_featured else 'false'
                xml_lines.append(f'        <Item medium="image" primary="{primary_attr}">{_safe_xml_text(media_url)}</Item>')
        xml_lines.append('      </Media>')

        xml_lines.append('      <Details>')
        xml_lines.append(f'        <PropertyType>{vrsync_prop_type}</PropertyType>')
        xml_lines.append(f'        <Description><![CDATA[{_safe_cdata(prop.description or "")}]]></Description>')
        if prop.transaction_type in ('sale', 'both'):
            xml_lines.append(f'        <ListPrice currency="BRL">{_format_vrsync_money_int(prop.sale_price)}</ListPrice>')
        if prop.transaction_type in ('rent', 'both'):
            xml_lines.append(
                f'        <RentalPrice currency="BRL" period="Monthly">{_format_vrsync_money_int(prop.rental_price)}</RentalPrice>'
            )
        xml_lines.append(
            f'        <PropertyAdministrationFee currency="BRL">{_format_vrsync_money_int(prop.condo_fee)}</PropertyAdministrationFee>'
        )
        xml_lines.append(f'        <YearlyTax currency="BRL">{_format_vrsync_money_int(prop.iptu)}</YearlyTax>')
        xml_lines.append(f'        <LivingArea unit="square metres">{_format_vrsync_number(prop.usable_area)}</LivingArea>')
        xml_lines.append(f'        <LotArea unit="square metres">{_format_vrsync_number(prop.total_area)}</LotArea>')
        xml_lines.append(f'        <Bedrooms>{prop.bedrooms}</Bedrooms>')
        xml_lines.append(f'        <Suites>{prop.suites}</Suites>')
        xml_lines.append(f'        <Bathrooms>{prop.bathrooms}</Bathrooms>')
        xml_lines.append(f'        <Garage type="Parking Space">{prop.parking_spaces}</Garage>')

        xml_lines.append('        <Features>')
        if prop.pets_allowed:
            xml_lines.append('          <Feature>Pets Allowed</Feature>')
        if prop.gourmet_balcony:
            xml_lines.append('          <Feature>Gourmet Balcony</Feature>')
        if prop.pool:
            xml_lines.append('          <Feature>Pool</Feature>')
        if prop.gym:
            xml_lines.append('          <Feature>Gym</Feature>')
        if prop.elevator:
            xml_lines.append('          <Feature>Elevator</Feature>')
        if prop.morning_sun:
            xml_lines.append('          <Feature>Morning Sun</Feature>')
        xml_lines.append('        </Features>')
        xml_lines.append('      </Details>')

        xml_lines.append('      <Location displayAddress="Neighborhood">')
        xml_lines.append('        <Country abbreviation="BR">Brasil</Country>')
        xml_lines.append(f'        <State abbreviation="{state_abbr_attr}">{state_abbr_text}</State>')
        xml_lines.append(f'        <City><![CDATA[{_safe_cdata(prop.city)}]]></City>')
        if prop.neighborhood:
            xml_lines.append(f'        <Neighborhood><![CDATA[{_safe_cdata(prop.neighborhood)}]]></Neighborhood>')
        xml_lines.append('      </Location>')

        xml_lines.append('      <ContactInfo>')
        xml_lines.append('        <Name>Equipe Comercial ImobiCRM</Name>')
        xml_lines.append(f'        <Email>{_safe_xml_text(contact_email)}</Email>')
        xml_lines.append('      </ContactInfo>')
        xml_lines.append('    </Listing>')

    xml_lines.append('  </Listings>')
    xml_lines.append('</ListingDataFeed>')

    xml_content = '\n'.join(xml_lines)
    return HttpResponse(xml_content, content_type='application/xml; charset=utf-8')


@login_required(login_url='crm_login')
def whatsapp_template_list_view(request):
    """Tela de Gestão de Modelos de Mensagens do WhatsApp"""
    templates_qs = get_accessible_whatsapp_templates_qs(request.user)

    contacts_qs = get_accessible_persons_qs(request.user).exclude(phone='')
    templates_list = list(templates_qs.order_by('category', 'title'))
    whatsapp_page_config = {
        'agentName': request.user.get_full_name() or request.user.username,
        'agentPhone': (request.user.profile.phone or '') if hasattr(request.user, 'profile') else '',
        'templates': [
            {
                'id': tpl.id,
                'title': tpl.title,
                'category': tpl.category,
                'content': tpl.content,
                'is_active': tpl.is_active,
                'is_global': tpl.is_global,
            }
            for tpl in templates_list
        ],
    }

    return render(request, 'templates_whatsapp/list.html', {
        'templates': templates_list,
        'categories': WhatsAppTemplate.CATEGORY_CHOICES,
        'contacts': contacts_qs.order_by('name'),
        'properties': get_visible_properties_for_user(request.user).order_by('-created_at'),
        'whatsapp_page_config': whatsapp_page_config,
    })


@login_required(login_url='crm_login')
def whatsapp_template_save_view(request):
    """Criação ou Edição de Modelo de Mensagem do WhatsApp"""
    if request.method == 'POST':
        template_id = request.POST.get('template_id')
        title = (request.POST.get('title') or '').strip()
        raw_category = (request.POST.get('category') or 'welcome').strip()
        valid_categories = dict(WhatsAppTemplate.CATEGORY_CHOICES)
        category = raw_category if raw_category in valid_categories else 'welcome'
        content = request.POST.get('content', '')
        is_active = 'is_active' in request.POST or request.POST.get('is_active') == 'true'
        requested_global = bool(
            is_user_manager(request.user)
            and parse_strict_bool(request.POST.get('is_global'), default=False)
        )

        if not title:
            messages.error(request, 'O título do modelo é obrigatório.')
            return redirect('whatsapp_template_list')

        if template_id:
            tpl = get_object_or_404(WhatsAppTemplate, pk=template_id)
            if not can_edit_whatsapp_template(request.user, tpl):
                log_security_event(
                    action='unauthorized_access',
                    target=f'WhatsAppTemplate #{template_id}',
                    details='Tentativa bloqueada de edição de template global ou de outro corretor.',
                    request=request,
                )
                return HttpResponseForbidden('Você não tem permissão para editar este modelo.')
            tpl.title = title
            tpl.category = category
            tpl.content = content
            tpl.is_active = is_active
            if is_user_manager(request.user) and 'is_global' in request.POST:
                tpl.is_global = requested_global
            tpl.save()
            messages.success(request, f'Modelo "{tpl.title}" atualizado com sucesso!')
        else:
            tpl = WhatsAppTemplate.objects.create(
                title=title,
                category=category,
                content=content,
                organization=get_user_organization(request.user),
                created_by=request.user,
                is_global=requested_global,
                is_active=is_active,
            )
            messages.success(request, f'Modelo "{tpl.title}" cadastrado com sucesso!')

    return redirect('whatsapp_template_list')


@login_required(login_url='crm_login')
def whatsapp_template_delete_view(request, template_id):
    """Exclusão de Modelo de Mensagem do WhatsApp"""
    tpl = get_object_or_404(WhatsAppTemplate, pk=template_id)
    if not can_edit_whatsapp_template(request.user, tpl):
        log_security_event(
            action='unauthorized_access',
            target=f'WhatsAppTemplate #{template_id}',
            details='Tentativa bloqueada de exclusão de template global ou de outro corretor.',
            request=request,
        )
        return HttpResponseForbidden('Você não tem permissão para excluir este modelo.')

    if request.method == 'POST':
        title = tpl.title
        tpl.delete()
        messages.success(request, f'Modelo "{title}" removido com sucesso.')
    return redirect('whatsapp_template_list')


@login_required(login_url='crm_login')
@require_POST
def lead_template_message_view(request, lead_id, template_id):
    """Renderiza a mensagem de um template para o lead e redireciona direto ao WhatsApp"""
    lead = get_object_or_404(PropertyLead.objects.select_related('client', 'agent'), pk=lead_id)
    if not can_access_lead(request.user, lead):
        raise Http404("Lead não encontrado na sua carteira.")

    template = get_object_or_404(WhatsAppTemplate, pk=template_id)
    if not can_view_whatsapp_template(request.user, template):
        raise Http404("Modelo não encontrado.")

    wa_url = template.render_url(lead, agent=request.user, user=request.user)
    if not wa_url or wa_url == '#':
        messages.error(request, 'Telefone do cliente inválido para WhatsApp.')
        return redirect('kanban')

    InteractionLog.objects.create(
        lead=lead,
        user=request.user,
        action_type='whatsapp_sent',
        content=f"💬 Início de contato no WhatsApp (link aberto) utilizando o modelo '{template.title}'."
    )
    lead.last_contact_at = timezone.now()
    lead.save(update_fields=['last_contact_at', 'updated_at'])

    return redirect(wa_url)


# ==========================================
# MÓDULO DE CONTATOS & CONFORMIDADE LGPD
# ==========================================

@login_required(login_url='crm_login')
@rate_limit('search_contacts', 30, 60, scope='user_or_ip')
def contact_list_view(request):
    """Listagem de contatos / clientes com busca e filtros — vinculados à conta"""
    user_is_mgr = is_user_manager(request.user)
    base_qs = get_accessible_persons_qs(request.user).select_related('assigned_agent')

    client_type = request.GET.get('type', '')
    if client_type:
        base_qs = base_qs.filter(client_type=client_type)

    raw_agent_id = (request.GET.get('agent') or '').strip()
    try:
        agent_pk = _parse_optional_positive_int(raw_agent_id, 'Corretor')
    except ValueError:
        return HttpResponseBadRequest('Parâmetro de ID inválido.')
    agent_id = str(agent_pk) if agent_pk is not None else ''
    if user_is_mgr and agent_pk is not None:
        base_qs = base_qs.filter(assigned_agent_id=agent_pk)

    qs = base_qs
    q = request.GET.get('q', '').strip()
    if q:
        q_doc = normalize_document_chars(q)
        search_filter = (
            Q(name__icontains=q)
            | Q(email__icontains=q)
            | Q(phone__icontains=q)
        )
        if len(q_doc) >= 3:
            doc_bidx = compute_blind_index(q_doc)
            if doc_bidx:
                search_filter = search_filter | Q(document_hash=doc_bidx) | Q(cpf_hash=doc_bidx)
        qs = base_qs.filter(search_filter)

    context = {
        'contacts': qs.order_by('-created_at'),
        'q': q,
        'current_type': client_type,
        'current_agent': agent_id,
        'client_types': order_choices_other_last(Person.CLIENT_TYPES),
        'agents': get_organization_users_qs(request.user).order_by('first_name', 'username'),
        'total': qs.count(),
        'is_manager': user_is_mgr,
    }
    if request.headers.get('HX-Request'):
        return render(request, 'contacts/partials/contact_rows.html', context)
    return render(request, 'contacts/list.html', context)


@login_required(login_url='crm_login')
def contact_create_view(request):
    """Cadastro de novo contato no frontend"""
    user_is_mgr = is_user_manager(request.user)

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        phone = request.POST.get('phone', '').strip()
        email = request.POST.get('email', '').strip() or None
        raw_doc = (request.POST.get('document') or request.POST.get('cpf') or '').strip()
        profession = request.POST.get('profession', '').strip() or None
        birth_date = _parse_optional_date(request.POST.get('birth_date'))
        client_type = (request.POST.get('client_type') or '').strip() or 'buyer'
        notes = request.POST.get('notes', '').strip() or None
        lgpd_origin = (request.POST.get('lgpd_origin') or request.POST.get('origin') or '').strip()

        lgpd_consent = parse_strict_bool(request.POST.get('lgpd_consent'), default=False)
        raw_basis = (request.POST.get('lgpd_legal_basis') or '').strip()
        valid_bases = dict(Person.LEGAL_BASIS_CHOICES)
        if raw_basis in valid_bases and raw_basis:
            lgpd_legal_basis = raw_basis
        else:
            lgpd_legal_basis = 'consent' if lgpd_consent else ''

        if not name or not phone:
            messages.error(request, 'Nome e telefone são obrigatórios.')
            return redirect('contact_create')

        normalized_doc, doc_err = _normalize_cpf_cnpj(raw_doc)
        if doc_err:
            messages.error(request, doc_err)
            return redirect('contact_create')
        document, cpf = _sync_document_and_cpf(normalized_doc)

        if user_is_mgr:
            if 'assigned_agent' in request.POST:
                raw_agent_id = (request.POST.get('assigned_agent') or '').strip()
                if raw_agent_id == '':
                    agent = None
                elif raw_agent_id.isdigit():
                    agent = get_organization_users_qs(request.user).filter(pk=int(raw_agent_id)).first()
                    if agent is None:
                        messages.error(request, 'Corretor selecionado é inválido ou inativo.')
                        return redirect('contact_create')
                else:
                    messages.error(request, 'Corretor selecionado é inválido.')
                    return redirect('contact_create')
            else:
                agent = request.user
        else:
            agent = request.user

        person = Person.objects.create(
            name=name,
            phone=phone,
            email=email,
            secondary_phone=None,
            document=document,
            cpf=cpf,
            profession=profession,
            birth_date=birth_date,
            client_type=client_type,
            notes=notes,
            organization_id=get_user_organization_id(request.user),
            assigned_agent=agent,
            lgpd_consent=lgpd_consent,
            lgpd_consent_at=timezone.now() if lgpd_consent else None,
            lgpd_legal_basis=lgpd_legal_basis,
            lgpd_origin=lgpd_origin,
        )
        messages.success(request, f'Contato "{person.name}" cadastrado com sucesso.')
        return redirect('contact_list')

    return render(request, 'contacts/form.html', {
        'contact': None,
        'client_types': order_choices_other_last(Person.CLIENT_TYPES),
        'agents': get_organization_users_qs(request.user).order_by('first_name', 'username'),
        'form_title': 'Novo Contato',
        'form_action': 'contact_create',
        'is_manager': user_is_mgr,
        'origin_choices': order_choices_other_last(PropertyLead.ORIGIN_CHOICES),
        'selected_origin': 'manual',
        'origin_is_custom': False,
        'legal_basis_choices': Person.LEGAL_BASIS_CHOICES,
        'selected_legal_basis': '',
    })


@login_required(login_url='crm_login')
def contact_edit_view(request, pk):
    """Edição de contato no frontend (isolada por carteira)"""
    person = get_object_or_404(Person, pk=pk)
    user_is_mgr = is_user_manager(request.user)

    if not can_access_person(request.user, person):
        log_security_event(
            action='unauthorized_access',
            target=f'Person #{pk}',
            details='Tentativa bloqueada de edição de contato de outra carteira.',
            request=request,
        )
        raise Http404("Contato não encontrado na sua carteira.")

    if not can_edit_person(request.user, person):
        log_security_event(
            action='unauthorized_access',
            target=f'Person #{pk}',
            details='Tentativa bloqueada de edição de contato compartilhado sob titularidade de outro corretor.',
            request=request,
        )
        return HttpResponseForbidden('Você não tem permissão para editar contato sob titularidade de outro corretor.')

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        phone = request.POST.get('phone', '').strip()
        if not name or not phone:
            messages.error(request, 'Nome e telefone são obrigatórios.')
            return redirect('contact_edit', pk=person.pk)

        updates = {
            'name': name,
            'phone': phone,
            'email': request.POST.get('email', '').strip() or None,
            'notes': request.POST.get('notes', '').strip() or None,
        }
        if request.POST.get('document_masked_present') == '1':
            if parse_strict_bool(request.POST.get('clear_document'), default=False):
                updates['document'] = None
                updates['cpf'] = None
            else:
                raw_doc = (request.POST.get('document') or '').strip()
                if raw_doc and '*' not in raw_doc:
                    normalized_doc, doc_err = _normalize_cpf_cnpj(raw_doc)
                    if doc_err:
                        messages.error(request, doc_err)
                        return redirect('contact_edit', pk=person.pk)
                    updates['document'], updates['cpf'] = _sync_document_and_cpf(normalized_doc)
        elif 'document' in request.POST or 'cpf' in request.POST:
            raw_doc = (request.POST.get('document') or request.POST.get('cpf') or '').strip()
            if not raw_doc:
                updates['document'] = None
                updates['cpf'] = None
            else:
                normalized_doc, doc_err = _normalize_cpf_cnpj(raw_doc)
                if doc_err:
                    messages.error(request, doc_err)
                    return redirect('contact_edit', pk=person.pk)
                updates['document'], updates['cpf'] = _sync_document_and_cpf(normalized_doc)

        if 'profession' in request.POST:
            updates['profession'] = request.POST.get('profession', '').strip() or None
        if 'birth_date' in request.POST:
            updates['birth_date'] = _parse_optional_date(request.POST.get('birth_date'))
        client_type_val = (request.POST.get('client_type') or '').strip()
        if client_type_val:
            updates['client_type'] = client_type_val
        elif not person.client_type:
            updates['client_type'] = 'buyer'

        if user_is_mgr and 'assigned_agent' in request.POST:
            raw_agent_id = (request.POST.get('assigned_agent') or '').strip()
            if raw_agent_id == '':
                updates['assigned_agent'] = None
            elif raw_agent_id.isdigit():
                selected_agent = get_organization_users_qs(request.user).filter(pk=int(raw_agent_id)).first()
                if selected_agent is None:
                    messages.error(request, 'Corretor selecionado é inválido ou inativo.')
                    return redirect('contact_edit', pk=person.pk)
                updates['assigned_agent'] = selected_agent
            else:
                messages.error(request, 'Corretor selecionado é inválido.')
                return redirect('contact_edit', pk=person.pk)

        has_consent_payload = 'lgpd_form_present' in request.POST or 'lgpd_consent' in request.POST
        new_consent_val = parse_strict_bool(request.POST.get('lgpd_consent'), default=False) if has_consent_payload else None

        if 'lgpd_legal_basis' in request.POST:
            raw_basis = (request.POST.get('lgpd_legal_basis') or '').strip()
            valid_bases = dict(Person.LEGAL_BASIS_CHOICES)
            if raw_basis == '' or raw_basis in valid_bases:
                updates['lgpd_legal_basis'] = raw_basis

        if 'lgpd_origin' in request.POST or 'origin' in request.POST:
            updates['lgpd_origin'] = (request.POST.get('lgpd_origin') or request.POST.get('origin') or '').strip()

        regranted_after_revocation = False
        with transaction.atomic():
            try:
                locked_person = Person.objects.select_for_update(of=('self',)).get(pk=person.pk)
            except Person.DoesNotExist as exc:
                raise Http404('Contato não encontrado.') from exc

            if not can_edit_person(request.user, locked_person):
                log_security_event(
                    action='unauthorized_access',
                    target=f'Person #{pk}',
                    details='Tentativa bloqueada de edição concorrente após transferência de titularidade do contato.',
                    request=request,
                )
                return HttpResponseForbidden('Você não tem permissão para editar contato sob titularidade de outro corretor.')

            if has_consent_payload:
                prev_consent = locked_person.lgpd_consent
                prev_revoked_at = locked_person.lgpd_revoked_at
                if not prev_consent and new_consent_val:
                    updates['lgpd_consent_at'] = timezone.now()
                    updates['lgpd_revoked_at'] = None
                    regranted_after_revocation = prev_revoked_at is not None
                elif prev_consent and not new_consent_val:
                    updates['lgpd_revoked_at'] = timezone.now()
                updates['lgpd_consent'] = new_consent_val

            for field_name, field_value in updates.items():
                setattr(locked_person, field_name, field_value)

            update_fields = list(updates.keys())
            if 'updated_at' not in update_fields:
                update_fields.append('updated_at')
            locked_person.save(update_fields=update_fields)
            person = locked_person

        if regranted_after_revocation:
            log_security_event(
                action='lgpd_consent_regranted',
                target=f'Person #{person.pk}',
                details='Titular concedeu novamente o consentimento LGPD após revogação anterior via painel.',
                request=request,
            )
        messages.success(request, f'Contato "{person.name}" atualizado.')
        return redirect('contact_list')

    selected_origin = 'manual' if person.lgpd_origin == 'cadastro_manual' else (person.lgpd_origin or '')
    origin_is_custom = bool(selected_origin and selected_origin not in dict(PropertyLead.ORIGIN_CHOICES))

    return render(request, 'contacts/form.html', {
        'contact': person,
        'client_types': order_choices_other_last(Person.CLIENT_TYPES),
        'agents': get_organization_users_qs(request.user).order_by('first_name', 'username'),
        'form_title': f'Editar — {person.name}',
        'form_action': 'contact_edit',
        'is_manager': user_is_mgr,
        'origin_choices': order_choices_other_last(PropertyLead.ORIGIN_CHOICES),
        'selected_origin': selected_origin,
        'origin_is_custom': origin_is_custom,
        'legal_basis_choices': Person.LEGAL_BASIS_CHOICES,
        'selected_legal_basis': person.lgpd_legal_basis or '',
    })


@login_required(login_url='crm_login')
def contact_detail_view(request, pk):
    """Ficha do contato (isolada por carteira)"""
    person = get_object_or_404(
        Person.objects.select_related('assigned_agent').prefetch_related('leads', 'owned_properties'),
        pk=pk
    )
    if not can_access_person(request.user, person):
        log_security_event(
            action='unauthorized_access',
            target=f'Person #{pk}',
            details='Tentativa bloqueada de visualização de contato de outra carteira.',
            request=request,
        )
        raise Http404("Contato não encontrado na sua carteira.")

    user_is_mgr = is_user_manager(request.user)
    revealed_document = None
    revealed_cpf = None
    if user_is_mgr and request.GET.get('reveal_document') == '1':
        revealed_document = person.document
        revealed_cpf = person.cpf
        log_security_event(
            action='data_export',
            target=f'Person #{person.id}',
            details='Visualização explícita de CPF/documento completo autorizada a gestor.',
            request=request,
        )

    leads_qs = person.leads.select_related('stage', 'pipeline')
    owned_qs = get_visible_properties_for_user(request.user).filter(owner=person)
    if not user_is_mgr:
        leads_qs = leads_qs.filter(agent=request.user)

    prefs = getattr(person, 'preferences', None)
    return render(request, 'contacts/detail.html', {
        'contact': person,
        'person': person,
        'prefs': prefs,
        'leads': leads_qs[:20],
        'owned': owned_qs[:20],
        'is_manager': user_is_mgr,
        'contact_origin_label': _get_origin_label(person.lgpd_origin),
        'revealed_document': revealed_document,
        'revealed_cpf': revealed_cpf,
        'transaction_choices': order_choices_other_last(ClientPreference.TRANSACTION_CHOICES),
        'payment_method_choices': order_choices_other_last(ClientPreference.PAYMENT_METHODS),
        'property_type_choices': order_choices_other_last(Property.PROPERTY_TYPES),
    })


@login_required(login_url='crm_login')
def client_preferences_save_view(request, person_id):
    """Salva/atualiza as preferências de busca do cliente (ClientPreference)"""
    if request.method != 'POST':
        safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('contact_list'))
        return redirect(safe_ref)

    person = get_object_or_404(Person, pk=person_id)
    if not can_access_person(request.user, person):
        raise Http404("Contato não encontrado na sua carteira.")

    if not can_edit_person(request.user, person):
        log_security_event(
            action='unauthorized_access',
            target=f'ClientPreference Person #{person_id}',
            details='Tentativa bloqueada de alterar preferências de contato fora da titularidade do corretor.',
            request=request,
        )
        return HttpResponseForbidden('Você não tem permissão para alterar preferências deste contato.')

    safe_ref = get_safe_redirect_url(request, request.META.get('HTTP_REFERER'), reverse('contact_list'))

    raw_locations = request.POST.get('preferred_locations', '')
    preferred_locations = [x.strip() for x in raw_locations.split(',') if x.strip()]
    property_types = request.POST.getlist('property_types')

    try:
        min_price = parse_brl_decimal(request.POST.get('min_price'), default=Decimal('0.00'))
        max_price = parse_brl_decimal(request.POST.get('max_price'), default=Decimal('0.00'))
        min_area_m2 = parse_brl_decimal(request.POST.get('min_area_m2'), default=Decimal('0.00'))
        min_bedrooms = _parse_strict_non_negative_int(request.POST.get('min_bedrooms'), 'Quartos mínimos', default=0)
        min_suites = _parse_strict_non_negative_int(request.POST.get('min_suites'), 'Suítes mínimas', default=0)
        min_bathrooms = _parse_strict_non_negative_int(request.POST.get('min_bathrooms'), 'Banheiros mínimos', default=0)
        min_parking_spaces = _parse_strict_non_negative_int(
            request.POST.get('min_parking_spaces'), 'Vagas mínimas', default=0
        )
    except ValueError as exc:
        messages.error(request, str(exc))
        return redirect(safe_ref)

    tx_type, pay_method = ClientPreference.normalize_preference_values(
        request.POST.get('transaction_type'),
        request.POST.get('payment_method'),
    )

    defaults = {
        'transaction_type': tx_type,
        'property_types': property_types,
        'preferred_locations': preferred_locations,
        'min_price': min_price,
        'max_price': max_price,
        'payment_method': pay_method,
        'min_bedrooms': min_bedrooms,
        'min_suites': min_suites,
        'min_bathrooms': min_bathrooms,
        'min_parking_spaces': min_parking_spaces,
        'min_area_m2': min_area_m2,
        'pets_allowed': 'pets_allowed' in request.POST,
        'gourmet_balcony': 'gourmet_balcony' in request.POST,
        'pool_or_leisure': 'pool_or_leisure' in request.POST,
        'morning_sun': 'morning_sun' in request.POST,
        'elevator': 'elevator' in request.POST,
        'notes': request.POST.get('notes', '').strip(),
    }

    ClientPreference.objects.update_or_create(person=person, defaults=defaults)
    messages.success(request, f'Preferências de {person.name} atualizadas com sucesso!')
    return redirect(safe_ref)


@login_required(login_url='crm_login')
def contact_anonymize_lgpd_view(request, pk):
    """
    Ação restrita a administradores/gestores para Anonimizar Titular (LGPD).
    Substitui nome por 'Titular Anonimizado #<id>' e limpa telefone, e-mail, documento
    e observações pessoais sem apagar o registro histórico de métricas do CRM.
    """
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    if not is_user_manager(request.user):
        log_security_event(
            action='unauthorized_access',
            target=f'LGPD Anonymize Person #{pk}',
            details='Usuário não-administrador tentou executar anonimização LGPD.',
            request=request,
        )
        return HttpResponseForbidden('Apenas administradores/gestores podem anonimizar titulares (LGPD).')

    person = get_object_or_404(Person, pk=pk)
    if not can_access_person(request.user, person):
        raise Http404('Titular não encontrado na sua organização.')
    anonymize_person_lgpd(person, actor=request.user, request=request)
    ext_status = getattr(person, '_lgpd_external_status', None)
    if ext_status and (ext_status.get('status') == 'pending_external_cleanup' or ext_status.get('pending')):
        messages.warning(
            request,
            f'Os dados locais do titular #{person.id} foram anonimizados conforme a LGPD, '
            'porém há eventos pendentes de remoção no Google Calendar.',
        )
    else:
        messages.success(request, f'Titular #{person.id} anonimizado com sucesso em conformidade com a LGPD.')
    return redirect('contact_detail', pk=person.id)


@login_required(login_url='crm_login')
@rate_limit('export_lgpd_data', 30, 60, scope='user_or_ip')
def contact_export_lgpd_view(request, pk):
    """Exporta relatório estruturado de portabilidade LGPD do titular e registra auditoria."""
    if not is_user_manager(request.user):
        log_security_event(
            action='unauthorized_access',
            target=f'LGPD Export Person #{pk}',
            details='Usuário não-administrador tentou exportar dados pessoais de titular.',
            request=request,
        )
        return HttpResponseForbidden('Apenas administradores/gestores podem exportar dados de titulares.')

    person = get_object_or_404(
        Person.objects.select_related('assigned_agent').prefetch_related(
            'leads__stage',
            'leads__pipeline',
            'leads__agent',
            'leads__interactions__user',
            'leads__visits__visit_property',
            'leads__visits__key_movements',
            'leads__activities__assigned_to',
            'owned_properties',
        ),
        pk=pk,
    )
    if not can_access_person(request.user, person):
        raise Http404('Titular não encontrado na sua organização.')
    log_security_event(
        action='data_export',
        target=f'Person #{person.id}',
        details='Exportação de portabilidade LGPD solicitada para o titular.',
        request=request,
    )

    try:
        prefs = person.preferences
    except ClientPreference.DoesNotExist:
        prefs = None

    preferences_data = None
    if prefs is not None:
        preferences_data = {
            'transaction_type': prefs.transaction_type,
            'property_types': prefs.property_types,
            'preferred_locations': prefs.preferred_locations,
            'min_price': str(prefs.min_price) if prefs.min_price is not None else None,
            'max_price': str(prefs.max_price) if prefs.max_price is not None else None,
            'payment_method': prefs.payment_method,
            'min_bedrooms': prefs.min_bedrooms,
            'min_suites': prefs.min_suites,
            'min_parking_spaces': prefs.min_parking_spaces,
            'min_area_m2': str(prefs.min_area_m2) if prefs.min_area_m2 is not None else None,
            'pets_allowed': prefs.pets_allowed,
            'gourmet_balcony': prefs.gourmet_balcony,
            'pool_or_leisure': prefs.pool_or_leisure,
            'morning_sun': prefs.morning_sun,
            'elevator': prefs.elevator,
            'notes': prefs.notes,
        }

    leads_list = list(person.leads.all())
    leads_data = []
    interactions_data = []
    visits_data = []
    key_movements_data = []
    activities_data = []

    for lead in leads_list:
        leads_data.append({
            'id': lead.id,
            'title': lead.title,
            'pipeline': lead.pipeline.name if lead.pipeline else None,
            'stage': lead.stage.name if lead.stage else None,
            'transaction_type': lead.transaction_type,
            'property_type': lead.property_type,
            'budget': str(lead.budget) if lead.budget is not None else None,
            'origin': lead.origin,
            'notes': lead.notes,
            'lost_reason': lead.lost_reason,
            'loss_reason': lead.lost_reason,
            'agent': (lead.agent.get_full_name() or lead.agent.username) if lead.agent else None,
            'created_at': lead.created_at.isoformat(),
        })
        for interaction in lead.interactions.all():
            interactions_data.append({
                'id': interaction.id,
                'lead_id': lead.id,
                'action_type': interaction.action_type,
                'content': interaction.content,
                'author': (interaction.user.get_full_name() or interaction.user.username) if interaction.user else None,
                'created_at': interaction.created_at.isoformat(),
            })
        for visit in lead.visits.all():
            visit_key_movements = [
                {
                    'id': km.id,
                    'action': km.action,
                    'notes': km.notes,
                    'created_at': km.created_at.isoformat() if km.created_at else None,
                }
                for km in visit.key_movements.all()
            ]
            for km_dict in visit_key_movements:
                key_movements_data.append({
                    'visit_id': visit.id,
                    'lead_id': lead.id,
                    **km_dict,
                })
            visits_data.append({
                'id': visit.id,
                'lead_id': lead.id,
                'property_code': visit.visit_property.code if visit.visit_property else None,
                'property_title': visit.visit_property.title if visit.visit_property else None,
                'scheduled_date': visit.scheduled_date.isoformat() if visit.scheduled_date else None,
                'status': visit.status,
                'meeting_point': visit.meeting_point,
                'rejection_reason': visit.rejection_reason,
                'feedback_notes': visit.feedback_notes,
                'proposal_details': visit.proposal_details,
                'key_notes': visit.key_notes,
                'key_movements': visit_key_movements,
            })
        for activity in lead.activities.all():
            activities_data.append({
                'id': activity.id,
                'lead_id': lead.id,
                'title': activity.title,
                'description': activity.description,
                'due_date': activity.due_date.isoformat() if activity.due_date else None,
                'is_completed': activity.is_completed,
            })

    owned_properties_data = [
        {
            'id': prop.id,
            'code': prop.code,
            'title': prop.title,
            'neighborhood': prop.neighborhood,
            'status': prop.status,
        }
        for prop in person.owned_properties.all()
    ]

    payload = {
        'id': person.id,
        'name': person.name,
        'email': person.email,
        'phone': person.phone,
        'secondary_phone': person.secondary_phone,
        'masked_cpf': person.masked_cpf,
        'masked_document': person.masked_document,
        'profession': person.profession,
        'birth_date': person.birth_date.isoformat() if person.birth_date else None,
        'client_type': person.get_client_type_display(),
        'notes': person.notes,
        'lgpd_consent': person.lgpd_consent,
        'lgpd_consent_at': person.lgpd_consent_at.isoformat() if person.lgpd_consent_at else None,
        'lgpd_revoked_at': person.lgpd_revoked_at.isoformat() if person.lgpd_revoked_at else None,
        'lgpd_legal_basis': person.lgpd_legal_basis,
        'lgpd_origin': person.lgpd_origin,
        'created_at': person.created_at.isoformat(),
        'updated_at': person.updated_at.isoformat(),
        'preferences': preferences_data,
        'leads_count': len(leads_list),
        'leads': leads_data,
        'interactions': interactions_data,
        'visits': visits_data,
        'key_movements': key_movements_data,
        'activities': activities_data,
        'owned_properties': owned_properties_data,
    }
    response = JsonResponse(payload, json_dumps_params={'ensure_ascii': False, 'indent': 2})
    response['Content-Disposition'] = f'attachment; filename="titular-{person.id}-lgpd.json"'
    return response


def privacy_policy_view(request):
    """Rota pública /privacidade/ com a Política de Privacidade e Proteção de Dados (LGPD) do ImobiCRM."""
    return render(request, 'auth/privacy_policy.html')


# ==========================================
# AUTENTICAÇÃO (Frontend)
# ==========================================

@rate_limit('login_post', 5, 60, methods=('POST',), scope='ip')
def crm_login_view(request):
    """Login por e-mail/usuário + senha (frontend CRM) protegido por Rate Limit (5 POST/min por IP)"""
    if request.user.is_authenticated:
        safe_next = get_safe_redirect_url(request, request.GET.get('next'), reverse('kanban'))
        return redirect(safe_next)

    error = None
    if request.method == 'POST':
        login_id = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')
        user = None
        if login_id and password:
            user = authenticate(request, username=login_id, password=password)
            if user is None and '@' in login_id:
                u = User.objects.filter(email__iexact=login_id).first()
                if u and u.username != login_id:
                    user = authenticate(request, username=u.username, password=password)
            if user is not None:
                if not is_user_approved(user):
                    log_security_event(
                        action='login_failed',
                        target=user.username,
                        details='Tentativa bloqueada de login por senha para conta inativa ou pendente de aprovação.',
                        user=user,
                        request=request,
                    )
                    error = 'Sua conta está inativa ou aguardando aprovação de um gestor.'
                else:
                    login(request, user)
                    if not hasattr(user, 'profile') or not UserProfile.objects.filter(user=user).exists():
                        UserProfile.objects.get_or_create(user=user, defaults={'role': 'agent'})
                    log_security_event(
                        action='login_success',
                        target=user.username,
                        details='Login realizado com sucesso no portal ImobiCRM.',
                        user=user,
                        request=request,
                    )
                    raw_next = request.POST.get('next') or request.GET.get('next') or '/'
                    return redirect(get_safe_redirect_url(request, raw_next, '/'))
            else:
                error = 'E-mail/usuário ou senha incorretos.'
        else:
            log_security_event(
                action='login_failed',
                target=login_id or 'credencial_vazia',
                details='Tentativa de login com campos obrigatórios em branco.',
                request=request,
            )
            error = 'Preencha e-mail e senha.'

    return render(request, 'auth/login.html', {
        'error': error,
        'next': request.GET.get('next', ''),
        'google_enabled': bool(getattr(settings, 'GOOGLE_CLIENT_ID', '')),
    })


def crm_logout_view(request):
    logout(request)
    messages.success(request, 'Você saiu da conta.')
    response = redirect('crm_login')
    response['Cache-Control'] = 'no-store, no-cache, must-revalidate, private, max-age=0'
    response['Pragma'] = 'no-cache'
    response['Clear-Site-Data'] = '"cache", "storage"'
    return response


def google_login_start(request):
    """Inicia OAuth Google"""
    client_id = getattr(settings, 'GOOGLE_CLIENT_ID', '')
    if not client_id:
        messages.error(request, 'Login com Google não configurado. Defina GOOGLE_CLIENT_ID nas variáveis de ambiente.')
        return redirect('crm_login')

    state = secrets.token_urlsafe(24)
    request.session['google_oauth_state'] = state
    request.session['google_oauth_next'] = get_safe_redirect_url(request, request.GET.get('next'), '/')

    redirect_uri = getattr(settings, 'GOOGLE_REDIRECT_URI', '') or 'http://127.0.0.1:8000/login/google/callback/'
    params = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': 'openid email profile',
        'state': state,
        'access_type': 'online',
        'prompt': 'select_account',
    }
    url = 'https://accounts.google.com/o/oauth2/v2/auth?' + urllib.parse.urlencode(params)
    return redirect(url)


def google_login_callback(request):
    """Callback OAuth Google — cria/associa usuário e vincula sessão"""
    client_id = getattr(settings, 'GOOGLE_CLIENT_ID', '')
    client_secret = getattr(settings, 'GOOGLE_CLIENT_SECRET', '')
    if not client_id or not client_secret:
        messages.error(request, 'Google OAuth incompleto (CLIENT_ID/SECRET).')
        return redirect('crm_login')

    err = request.GET.get('error')
    if err:
        messages.error(request, f'Google recusou o login: {err}')
        return redirect('crm_login')

    state = request.GET.get('state', '')
    expected_state = request.session.pop('google_oauth_state', None) or ''
    if not state or not expected_state or not hmac.compare_digest(state, expected_state):
        messages.error(request, 'Estado OAuth inválido. Tente novamente.')
        return redirect('crm_login')

    code = request.GET.get('code')
    if not code:
        messages.error(request, 'Código Google ausente.')
        return redirect('crm_login')

    redirect_uri = getattr(settings, 'GOOGLE_REDIRECT_URI', '') or 'http://127.0.0.1:8000/login/google/callback/'
    token_data = urllib.parse.urlencode({
        'code': code,
        'client_id': client_id,
        'client_secret': client_secret,
        'redirect_uri': redirect_uri,
        'grant_type': 'authorization_code',
    }).encode()

    try:
        req = urllib.request.Request(
            'https://oauth2.googleapis.com/token',
            data=token_data,
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            tokens = json.loads(resp.read().decode())
        access_token = tokens.get('access_token')
        if not access_token:
            raise ValueError('Sem access_token')

        req2 = urllib.request.Request(
            'https://openidconnect.googleapis.com/v1/userinfo',
            headers={'Authorization': f'Bearer {access_token}'},
        )
        with urllib.request.urlopen(req2, timeout=15) as resp2:
            info = json.loads(resp2.read().decode())
    except Exception as e:
        messages.error(request, f'Falha ao autenticar com Google: {e}')
        return redirect('crm_login')

    sub = str(info.get('sub') or info.get('id') or '').strip()
    email = (info.get('email') or '').lower().strip()
    if not sub:
        log_security_event(
            action='login_failed',
            target=email or 'google_oauth',
            details='Provedor Google OIDC não retornou identificador estável (sub).',
            request=request,
        )
        messages.error(request, 'Google não retornou identificador de conta válido.')
        return redirect('crm_login')

    if not email:
        messages.error(request, 'Google não retornou e-mail.')
        return redirect('crm_login')

    if info.get('email_verified') is not True:
        log_security_event(
            action='unauthorized_access',
            target=email,
            details='Tentativa bloqueada de login Google com e-mail não verificado.',
            request=request,
        )
        messages.error(request, 'Seu e-mail do Google não está verificado.')
        return redirect('crm_login')

    given = info.get('given_name') or ''
    family = info.get('family_name') or ''

    profile_match = UserProfile.objects.select_related('user').filter(google_sub=sub).first()
    if profile_match is not None:
        user = profile_match.user
        profile = profile_match
    else:
        email_matches = list(User.objects.filter(email__iexact=email)[:2])
        if len(email_matches) > 1:
            log_security_event(
                action='login_failed',
                target=email,
                details='Login Google bloqueado devido a múltiplos usuários com o mesmo e-mail.',
                request=request,
            )
            messages.error(request, 'Conflito de contas para este e-mail. Contate um gestor.')
            return redirect('crm_login')

        if len(email_matches) == 0:
            log_security_event(
                action='unauthorized_access',
                target=email,
                details='Tentativa bloqueada de autocadastro via Google OAuth (conta externa não autorizada).',
                request=request,
            )
            messages.error(
                request,
                'Acesso não autorizado: sua conta Google não está pré-cadastrada. Solicite liberação a um gestor.',
            )
            return redirect('crm_login')

        user = email_matches[0]
        profile, _ = UserProfile.objects.get_or_create(user=user, defaults={'role': 'agent', 'is_approved': False})
        if profile.google_sub and profile.google_sub != sub:
            log_security_event(
                action='unauthorized_access',
                target=user.username,
                details='Conflito de identificador OIDC (sub) no login Google.',
                user=user,
                request=request,
            )
            messages.error(request, 'Identificador Google não confere com a conta vinculada.')
            return redirect('crm_login')

    if not is_user_approved(user):
        log_security_event(
            action='login_failed',
            target=user.username,
            details='Tentativa bloqueada de login Google para conta inativa ou pendente de aprovação.',
            user=user,
            request=request,
        )
        messages.error(request, 'Sua conta está inativa ou aguardando aprovação de um gestor.')
        return redirect('crm_login')

    if not profile.google_sub:
        profile.google_sub = sub
        profile.save(update_fields=['google_sub'])

    if given and not user.first_name:
        user.first_name = given
        user.last_name = family or user.last_name
        user.save(update_fields=['first_name', 'last_name'])

    login(request, user, backend='django.contrib.auth.backends.ModelBackend')
    log_security_event(
        action='login_success',
        target=user.username,
        details='Login realizado via Google OIDC.',
        user=user,
        request=request,
    )

    next_url = get_safe_redirect_url(request, request.session.pop('google_oauth_next', '/'), '/')
    messages.success(request, f'Bem-vindo, {user.get_full_name() or user.email}!')
    return redirect(next_url)


# ==========================================
# INTEGRAÇÃO DE CALENDÁRIOS (Google & Apple)
# ==========================================

@login_required(login_url='crm_login')
def google_calendar_connect_view(request):
    """Inicia o fluxo OAuth2 para autorizar o Google Calendar"""
    client_id = getattr(settings, 'GOOGLE_CLIENT_ID', '')
    if not client_id:
        messages.error(request, 'Google Client ID não configurado no servidor.')
        return redirect('visit_schedule')

    redirect_uri = request.build_absolute_uri(reverse('google_calendar_callback'))
    state = secrets.token_urlsafe(32)
    request.session['google_cal_oauth_state'] = state

    params = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': 'https://www.googleapis.com/auth/calendar.events',
        'access_type': 'offline',
        'prompt': 'consent',
        'state': state,
    }
    auth_url = 'https://accounts.google.com/o/oauth2/v2/auth?' + urllib.parse.urlencode(params)
    return redirect(auth_url)


@login_required(login_url='crm_login')
def google_calendar_callback_view(request):
    """Callback do OAuth2 do Google Calendar: armazena tokens cifrados em repouso e roda sync inicial"""
    expected_state = request.session.pop('google_cal_oauth_state', None) or ''
    state = request.GET.get('state', '')
    if not expected_state or not state or not hmac.compare_digest(state, expected_state):
        messages.error(request, 'Sessão de autorização inválida ou expirada.')
        return redirect('visit_schedule')

    code = request.GET.get('code')
    if not code:
        err = request.GET.get('error', 'desconhecido')
        messages.error(request, f'Permissão negada pelo Google: {err}')
        return redirect('visit_schedule')

    redirect_uri = request.build_absolute_uri(reverse('google_calendar_callback'))
    token_url = 'https://oauth2.googleapis.com/token'
    payload = urllib.parse.urlencode({
        'code': code,
        'client_id': getattr(settings, 'GOOGLE_CLIENT_ID', ''),
        'client_secret': getattr(settings, 'GOOGLE_CLIENT_SECRET', ''),
        'redirect_uri': redirect_uri,
        'grant_type': 'authorization_code',
    }).encode('utf-8')

    try:
        req = urllib.request.Request(token_url, data=payload, headers={'Content-Type': 'application/x-www-form-urlencoded'})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode('utf-8'))
    except Exception as e:
        messages.error(request, f'Erro ao obter tokens do Google: {e}')
        return redirect('visit_schedule')

    access_token = data.get('access_token')
    refresh_token = data.get('refresh_token')
    expires_in = data.get('expires_in', 3600)
    expiry = timezone.now() + timedelta(seconds=expires_in)

    integration, _ = CalendarIntegration.objects.get_or_create(user=request.user)
    integration.google_access_token = access_token
    if refresh_token:
        integration.google_refresh_token = refresh_token
    integration.google_token_expiry = expiry
    integration.google_connected = True
    integration.save()

    from core.calendar_sync import initial_sync_future_visits
    synced = initial_sync_future_visits(request.user)

    messages.success(request, f'Google Agenda conectado com sucesso! {synced} visita(s) futura(s) sincronizada(s).')
    return redirect('visit_schedule')


@login_required(login_url='crm_login')
@require_POST
def google_calendar_sync_now_view(request):
    """Dispara sincronização manual imediata das visitas futuras para o Google Agenda"""
    from core.calendar_sync import initial_sync_future_visits
    synced = initial_sync_future_visits(request.user)
    messages.success(request, f'Sincronização concluída! {synced} visita(s) atualizada(s) no seu Google Agenda.')
    return redirect('visit_schedule')


@rate_limit('export_ical_feed', 30, 60, scope='user_or_ip')
def visit_ical_feed_view(request, token):
    """
    Entrega o feed iCalendar (.ics) de visitas exclusivo para o corretor (ou gestor).
    Permite assinatura única via webcal:// no Apple Calendário, Outlook ou Google Calendar.
    """
    integration = get_object_or_404(
        CalendarIntegration.objects.select_related('user', 'user__profile'),
        ical_token=token,
    )
    user = integration.user
    if not is_user_approved(user):
        log_security_event(
            action='unauthorized_access',
            target=f'visit_ical_feed ({user.username})',
            details='Acesso bloqueado ao feed iCal de usuário inativo ou não aprovado.',
            user=user,
            request=request,
        )
        return HttpResponseForbidden('Feed iCal indisponível para usuário inativo ou não aprovado.')

    log_security_event(
        action='data_export',
        target=f'visit_ical_feed ({user.username})',
        details='Sincronização/exportação do feed iCal (.ics) de visitas.',
        user=user,
        request=request,
    )

    is_mgr = is_user_manager(user)
    visits = get_accessible_visits_qs(user)
    if not is_mgr:
        visits = visits.filter(agent=user)

    visits = visits.exclude(status='canceled').select_related('visit_property', 'lead', 'lead__client', 'agent')

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//ImobiCRM//Agenda de Visitas//PT",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        f"X-WR-CALNAME:Visitas ImobiCRM ({user.first_name or user.username})",
        "X-WR-TIMEZONE:America/Sao_Paulo",
    ]

    def format_dt(dt):
        return dt.astimezone(dt_timezone.utc).strftime('%Y%m%dT%H%M%SZ')

    def clean_ics_text(val):
        return str(val or '').replace('\\', '\\\\').replace('\r', '').replace('\n', '\\n').replace(';', '\\;').replace(',', '\\,')

    for v in visits:
        prop = v.visit_property
        client = v.lead.client.name if v.lead and v.lead.client else "Cliente"
        phone = v.lead.client.phone if v.lead and v.lead.client else ""

        start_str = format_dt(v.scheduled_date)
        end_str = format_dt(v.scheduled_date + timedelta(hours=1))
        created_str = format_dt(v.created_at)

        location = f"{prop.street or ''} {prop.number or ''}, {prop.neighborhood or ''} - {prop.city or ''}".strip(', -')
        summary = f"Visita: [{prop.code}] {prop.title} - {client}"
        description = (
            f"Visita agendada pelo ImobiCRM\\n"
            f"Imóvel: {clean_ics_text(prop.code)} - {clean_ics_text(prop.title)}\\n"
            f"Cliente: {clean_ics_text(client)} ({clean_ics_text(phone)})\\n"
            f"Ponto de Encontro: {clean_ics_text(v.meeting_point or 'No imóvel')}\\n"
            f"Status: {clean_ics_text(v.get_status_display())}\\n"
            f"Chave: {clean_ics_text(v.get_key_status_display())}"
        )

        lines.extend([
            "BEGIN:VEVENT",
            f"UID:imobicrm-visit-{v.id}@imobicrm",
            f"DTSTAMP:{created_str}",
            f"DTSTART:{start_str}",
            f"DTEND:{end_str}",
            f"SUMMARY:{clean_ics_text(summary)}",
            f"LOCATION:{clean_ics_text(location)}",
            f"DESCRIPTION:{description}",
            "STATUS:CONFIRMED",
            "END:VEVENT",
        ])

    lines.append("END:VCALENDAR")
    ics_content = "\r\n".join(lines) + "\r\n"

    response = HttpResponse(ics_content, content_type='text/calendar; charset=utf-8')
    response['Content-Disposition'] = f'inline; filename="visitas-{user.username}.ics"'
    return response


@login_required(login_url='crm_login')
def visit_ical_rotate_token_view(request):
    """Revoga o link iCal atual e gera um novo token secreto UUID4 para o usuário."""
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    integration, _ = CalendarIntegration.objects.get_or_create(user=request.user)
    integration.rotate_ical_token()
    log_security_event(
        action='permission_changed',
        target=f'CalendarIntegration ({request.user.username})',
        details='Token secreto do feed iCal rotacionado manualmente.',
        user=request.user,
        request=request,
    )
    messages.success(request, 'Novo link iCal gerado! A assinatura anterior foi revogada.')
    return redirect('visit_schedule')


# ==========================================
# BUSCA FILTRADA/PAGINADA PARA SELETORES (B3)
# ==========================================

@login_required(login_url='crm_login')
def selector_leads_search_view(request):
    """Retorna leads abertos paginados e filtrados por nome/telefone/título sem corte fixo de 30."""
    q = (request.GET.get('q') or '').strip()
    try:
        page_num = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_num = 1
    page_size = 50

    qs = get_accessible_leads_qs(request.user).filter(status='open').select_related('client').order_by('-created_at')
    if q:
        qs = qs.filter(
            Q(title__icontains=q)
            | Q(client__name__icontains=q)
            | Q(client__phone__icontains=q)
        )

    paginator = Paginator(qs, page_size)
    page_obj = paginator.get_page(page_num)
    results = [
        {
            'id': ld.id,
            'label': f"{ld.client.name} — {ld.title[:35]}",
            'title': ld.title,
            'client_name': ld.client.name,
        }
        for ld in page_obj.object_list
    ]
    return JsonResponse({
        'results': results,
        'page': page_obj.number,
        'has_more': page_obj.has_next(),
        'total': paginator.count,
    })


@login_required(login_url='crm_login')
def selector_properties_search_view(request):
    """Retorna imóveis elegíveis paginados e filtrados por código/título/bairro."""
    q = (request.GET.get('q') or '').strip()
    try:
        page_num = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_num = 1
    page_size = 50

    qs = get_visible_properties_for_user(request.user).filter(status__in=['available', 'reserved']).order_by('code')
    if q:
        qs = qs.filter(
            Q(code__icontains=q)
            | Q(title__icontains=q)
            | Q(neighborhood__icontains=q)
            | Q(building_name__icontains=q)
        )

    paginator = Paginator(qs, page_size)
    page_obj = paginator.get_page(page_num)
    results = [
        {
            'id': prop.id,
            'label': f"[{prop.code}] {prop.title[:35]} - {prop.neighborhood}",
            'code': prop.code,
            'title': prop.title,
            'neighborhood': prop.neighborhood,
        }
        for prop in page_obj.object_list
    ]
    return JsonResponse({
        'results': results,
        'page': page_obj.number,
        'has_more': page_obj.has_next(),
        'total': paginator.count,
    })


def healthcheck_view(request):
    """Healthcheck (/health/) verificando conectividade real com banco de dados e cache."""
    if request.method not in ('GET', 'HEAD'):
        return HttpResponseNotAllowed(['GET', 'HEAD'])

    db_ok = False
    cache_ok = False

    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            row = cursor.fetchone()
            db_ok = bool(row and row[0] == 1)
    except Exception:
        db_ok = False

    probe_key = f'imobicrm_health_{uuid.uuid4().hex}'
    probe_val = uuid.uuid4().hex
    try:
        cache.set(probe_key, probe_val, timeout=10)
        cache_ok = (cache.get(probe_key) == probe_val)
        cache.delete(probe_key)
    except Exception:
        cache_ok = False

    is_healthy = db_ok and cache_ok
    response = JsonResponse(
        {
            'status': 'ok' if is_healthy else 'error',
            'database': 'ok' if db_ok else 'error',
            'cache': 'ok' if cache_ok else 'error',
        },
        status=200 if is_healthy else 503,
    )
    response['Cache-Control'] = 'no-store'
    return response


def service_worker_view(request):
    """Serve o Service Worker PWA na rota raiz /sw.js com escopo '/' e sem cache."""
    if request.method not in ('GET', 'HEAD'):
        return HttpResponseNotAllowed(['GET', 'HEAD'])

    sw_path = Path(settings.BASE_DIR) / 'static' / 'js' / 'sw.js'
    if not sw_path.is_file():
        raise Http404('Service worker não encontrado.')

    sw_source = sw_path.read_text(encoding='utf-8')
    response = HttpResponse(sw_source, content_type='application/javascript; charset=utf-8')
    response['Service-Worker-Allowed'] = '/'
    response['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response
