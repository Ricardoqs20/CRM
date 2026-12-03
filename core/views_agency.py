from django.conf import settings
from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db.models import Case, Count, IntegerField, Q, Value, When
from django.http import Http404, HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from core.models import Person, Property, PropertyLead, Team, UserProfile
from core.security import (
    get_user_organization,
    is_user_manager,
    is_user_org_owner,
    log_security_event,
    rate_limit,
)
from core.services.agency_team import (
    ALLOWED_MANAGED_ROLES,
    AgencyTeamError,
    CrossTenantAccessError,
    SeatLimitExceededError,
    SelfActionForbiddenError,
    add_organization_member,
    create_organization_team,
    set_organization_member_active_state,
    transfer_member_portfolio,
    update_organization_member,
)
from core.utils import parse_strict_bool


def _get_enterprise_contact_url() -> str:
    configured = (getattr(settings, 'ENTERPRISE_CONTACT_URL', '') or '').strip()
    if configured:
        return configured
    from payments.plans import build_whatsapp_support_url

    return build_whatsapp_support_url(
        'Olá! Gostaria de solicitar upgrade para o plano ImobiCRM Imobiliária / Enterprise.'
    )


def _wants_json_response(request) -> bool:
    accept_hdr = (request.headers.get('Accept') or '').lower()
    return 'application/json' in accept_hdr


def _require_agency_panel_access(request, *, owner_only: bool = False):
    """
    Valida fronteira estrita do painel /imobiliaria/equipe/:
    - Usuário precisa pertencer a uma Organization ativa;
    - Contas individual recebem 403 com aviso de upgrade;
    - Ações mutáveis exigem papel 'owner' da própria Organization;
    - Visualização exige 'owner' (ou 'manager' em modo leitura).
    """
    user = request.user
    org = get_user_organization(user)
    if org is None or not org.is_active:
        log_security_event(
            action='unauthorized_access',
            target='AgencyTeamPanel',
            details='Usuário sem organização ativa tentou acessar gestão da imobiliária.',
            request=request,
        )
        return None, HttpResponseForbidden('Organização ativa não encontrada para sua conta.')

    enterprise_url = _get_enterprise_contact_url()
    if org.account_type != 'agency':
        log_security_event(
            action='unauthorized_access',
            target=f'Organization #{org.id}',
            details='Conta individual tentou acessar área multiusuário de imobiliária.',
            request=request,
        )
        if _wants_json_response(request):
            return None, JsonResponse(
                {'error': 'Recurso exclusivo para contas do plano Imobiliária (Agency).'},
                status=403,
            )
        return None, render(
            request,
            'agency/upgrade_required.html',
            {'organization': org, 'enterprise_contact_url': enterprise_url},
            status=403,
        )

    is_owner = is_user_org_owner(user)
    if owner_only:
        if not is_owner:
            log_security_event(
                action='unauthorized_access',
                target=f'Organization #{org.id}',
                details='Usuário não-titular (owner) tentou executar ação de gestão na imobiliária.',
                request=request,
            )
            if _wants_json_response(request):
                return None, JsonResponse(
                    {'error': 'Apenas o titular (owner) da imobiliária pode executar esta ação.'},
                    status=403,
                )
            return None, HttpResponseForbidden('Apenas o titular (owner) da imobiliária pode executar esta ação.')
    else:
        profile = UserProfile.objects.filter(user=user, organization_id=org.id).first()
        if profile is None or profile.role not in ('owner', 'manager') or not is_user_manager(user):
            log_security_event(
                action='unauthorized_access',
                target=f'Organization #{org.id}',
                details='Corretor sem permissão gerencial tentou acessar painel da equipe da imobiliária.',
                request=request,
            )
            if _wants_json_response(request):
                return None, JsonResponse(
                    {'error': 'Acesso restrito ao titular ou gestor da imobiliária.'},
                    status=403,
                )
            return None, HttpResponseForbidden('Acesso restrito ao titular ou gestor da imobiliária.')

    return org, None


def _get_agency_panel_context(
    request,
    org,
    *,
    can_manage_agency: bool,
    form_error: str | None = None,
    generated_credentials: dict | None = None,
) -> dict:
    role_priority = Case(
        When(role='owner', then=Value(0)),
        When(role='manager', then=Value(1)),
        When(role='agent', then=Value(2)),
        default=Value(3),
        output_field=IntegerField(),
    )
    members_qs = (
        UserProfile.objects.filter(organization_id=org.id)
        .select_related('user', 'team')
        .annotate(_role_order=role_priority)
        .order_by('_role_order', 'user__first_name', 'user__username')
    )
    members_list = list(members_qs)
    member_user_ids = [m.user_id for m in members_list]

    lead_counts = {
        row['agent_id']: row['cnt']
        for row in PropertyLead.objects.filter(
            organization_id=org.id,
            agent_id__in=member_user_ids,
            status='open',
        )
        .values('agent_id')
        .annotate(cnt=Count('id'))
    }
    contact_counts = {
        row['assigned_agent_id']: row['cnt']
        for row in Person.objects.filter(
            organization_id=org.id,
            assigned_agent_id__in=member_user_ids,
        )
        .values('assigned_agent_id')
        .annotate(cnt=Count('id'))
    }
    property_counts = {
        row['captured_by_id']: row['cnt']
        for row in Property.objects.filter(
            organization_id=org.id,
            captured_by_id__in=member_user_ids,
        )
        .values('captured_by_id')
        .annotate(cnt=Count('id'))
    }

    member_rows = []
    transfer_targets = []
    for prof in members_list:
        uid = prof.user_id
        open_leads_cnt = int(lead_counts.get(uid, 0))
        contacts_cnt = int(contact_counts.get(uid, 0))
        props_cnt = int(property_counts.get(uid, 0))
        member_rows.append({
            'profile': prof,
            'user': prof.user,
            'open_leads_count': open_leads_cnt,
            'contacts_count': contacts_cnt,
            'properties_count': props_cnt,
            'has_portfolio': (open_leads_cnt + contacts_cnt + props_cnt) > 0,
            'can_edit_row': can_manage_agency and prof.role != 'owner' and uid != request.user.id,
        })
        if prof.user.is_active and prof.is_approved:
            transfer_targets.append(prof.user)

    teams = list(Team.objects.filter(organization_id=org.id, is_active=True).order_by('name'))
    active_count = org.active_members_count()
    seat_limit = org.get_seat_limit()
    seat_percent = min(100, round((active_count / seat_limit) * 100, 1)) if seat_limit > 0 else 100

    return {
        'organization': org,
        'can_manage_agency': can_manage_agency,
        'member_rows': member_rows,
        'teams': teams,
        'transfer_targets': transfer_targets,
        'managed_role_choices': [
            ('agent', 'Corretor de Imóveis'),
            ('manager', 'Gestor / Supervisor'),
        ],
        'active_members_count': active_count,
        'seat_limit': seat_limit,
        'seat_percent': seat_percent,
        'seat_limit_reached': active_count >= seat_limit,
        'enterprise_contact_url': _get_enterprise_contact_url(),
        'form_error': form_error,
        'generated_credentials': generated_credentials,
    }


def _handle_service_exception(request, org, exc: Exception):
    can_manage = is_user_org_owner(request.user)
    if isinstance(exc, CrossTenantAccessError):
        if _wants_json_response(request):
            return JsonResponse({'error': str(exc)}, status=404)
        raise Http404(str(exc))
    if isinstance(exc, SelfActionForbiddenError):
        if _wants_json_response(request):
            return JsonResponse({'error': str(exc)}, status=403)
        return HttpResponseForbidden(str(exc))
    if isinstance(exc, SeatLimitExceededError):
        if _wants_json_response(request):
            return JsonResponse(
                {
                    'error': str(exc),
                    'active_members_count': org.active_members_count(),
                    'seat_limit': org.get_seat_limit(),
                },
                status=409,
            )
        messages.error(request, str(exc))
        ctx = _get_agency_panel_context(request, org, can_manage_agency=can_manage, form_error=str(exc))
        return render(request, 'agency/team_panel.html', ctx, status=409)
    if isinstance(exc, AgencyTeamError):
        if _wants_json_response(request):
            return JsonResponse({'error': str(exc)}, status=400)
        messages.error(request, str(exc))
        ctx = _get_agency_panel_context(request, org, can_manage_agency=can_manage, form_error=str(exc))
        return render(request, 'agency/team_panel.html', ctx, status=400)
    raise exc


@login_required(login_url='crm_login')
def agency_team_panel_view(request):
    """Painel de gestão de corretores e assentos da imobiliária (/imobiliaria/equipe/)."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=False)
    if denied_resp is not None:
        return denied_resp

    generated_creds = request.session.pop('agency_generated_member_credentials', None)
    ctx = _get_agency_panel_context(
        request,
        org,
        can_manage_agency=is_user_org_owner(request.user),
        generated_credentials=generated_creds,
    )
    return render(request, 'agency/team_panel.html', ctx)


@login_required(login_url='crm_login')
@require_POST
def agency_member_add_view(request):
    """Cadastra novo corretor/gestor na organização com trava de assentos."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=True)
    if denied_resp is not None:
        return denied_resp

    raw_must_change = request.POST.get('must_change_password')
    must_change_password = (
        parse_strict_bool(raw_must_change, default=True)
        if 'must_change_password' in request.POST
        else True
    )
    try:
        new_user, new_profile, temp_pwd = add_organization_member(
            org,
            actor=request.user,
            username=request.POST.get('username', ''),
            email=request.POST.get('email', ''),
            first_name=request.POST.get('first_name', ''),
            last_name=request.POST.get('last_name', ''),
            password=request.POST.get('password', ''),
            role=request.POST.get('role', 'agent'),
            team_id=request.POST.get('team_id') or None,
            creci=request.POST.get('creci', ''),
            phone=request.POST.get('phone', ''),
            must_change_password=must_change_password,
            request=request,
        )
    except AgencyTeamError as exc:
        return _handle_service_exception(request, org, exc)

    if temp_pwd:
        request.session['agency_generated_member_credentials'] = {
            'username': new_user.username,
            'temporary_password': temp_pwd,
        }
    messages.success(
        request,
        f'Corretor "{new_user.get_full_name() or new_user.username}" ({new_profile.get_role_display()}) adicionado à imobiliária.',
    )
    if _wants_json_response(request):
        return JsonResponse(
            {
                'success': True,
                'user_id': new_user.id,
                'username': new_user.username,
                'role': new_profile.role,
                'must_change_password': new_profile.must_change_password,
            },
            status=201,
        )
    return redirect('agency_team_panel')


@login_required(login_url='crm_login')
@require_POST
def agency_member_update_view(request, user_id):
    """Atualiza papel (agent <-> manager) e equipe de um membro da organização."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=True)
    if denied_resp is not None:
        return denied_resp

    try:
        profile = update_organization_member(
            org,
            actor=request.user,
            member_user_id=user_id,
            role=request.POST.get('role', ''),
            team_id=request.POST.get('team_id') or None,
            request=request,
        )
    except AgencyTeamError as exc:
        return _handle_service_exception(request, org, exc)

    messages.success(
        request,
        f'Permissões de "{profile.user.get_full_name() or profile.user.username}" atualizadas com sucesso.',
    )
    return redirect('agency_team_panel')


@login_required(login_url='crm_login')
@require_POST
def agency_member_toggle_status_view(request, user_id):
    """Suspende ou reativa um corretor da organização respeitando o limite de assentos."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=True)
    if denied_resp is not None:
        return denied_resp

    target_action = (request.POST.get('action') or '').strip().lower()
    if target_action in ('activate', 'reactivate', 'true', '1'):
        desired_active = True
    elif target_action in ('suspend', 'deactivate', 'false', '0'):
        desired_active = False
    else:
        current = UserProfile.objects.select_related('user').filter(user_id=user_id).first()
        desired_active = not bool(current and current.user.is_active)

    try:
        profile = set_organization_member_active_state(
            org,
            actor=request.user,
            member_user_id=user_id,
            active=desired_active,
            request=request,
        )
    except AgencyTeamError as exc:
        return _handle_service_exception(request, org, exc)

    if desired_active:
        messages.success(
            request,
            f'Corretor "{profile.user.get_full_name() or profile.user.username}" reativado.',
        )
    else:
        messages.warning(
            request,
            f'Corretor "{profile.user.get_full_name() or profile.user.username}" suspenso (histórico preservado e 1 assento liberado).',
        )
    return redirect('agency_team_panel')


@login_required(login_url='crm_login')
@require_POST
def agency_transfer_portfolio_view(request, user_id):
    """Transfere carteira de leads abertos, contatos e imóveis dentro da mesma organização."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=True)
    if denied_resp is not None:
        return denied_resp

    raw_target_id = (request.POST.get('target_user_id') or '').strip()
    if not raw_target_id.isdigit():
        return _handle_service_exception(request, org, AgencyTeamError('Selecione um corretor de destino válido.'))

    scope_keys = ('transfer_leads', 'transfer_contacts', 'transfer_properties', 'scopes_present')
    if any(k in request.POST for k in scope_keys):
        transfer_leads = parse_strict_bool(request.POST.get('transfer_leads'), default=False)
        transfer_contacts = parse_strict_bool(request.POST.get('transfer_contacts'), default=False)
        transfer_properties = parse_strict_bool(request.POST.get('transfer_properties'), default=False)
    else:
        transfer_leads = True
        transfer_contacts = True
        transfer_properties = True

    try:
        result = transfer_member_portfolio(
            org,
            actor=request.user,
            source_user_id=user_id,
            target_user_id=int(raw_target_id),
            transfer_leads=transfer_leads,
            transfer_contacts=transfer_contacts,
            transfer_properties=transfer_properties,
            request=request,
        )
    except AgencyTeamError as exc:
        return _handle_service_exception(request, org, exc)

    messages.success(
        request,
        (
            f"Carteira transferida com sucesso: {result['leads_moved']} lead(s) em aberto, "
            f"{result['contacts_moved']} contato(s) e {result['properties_moved']} imóvel(is)."
        ),
    )
    return redirect('agency_team_panel')


@login_required(login_url='crm_login')
@require_POST
def agency_team_create_view(request):
    """Cria nova equipe dentro da própria organização."""
    org, denied_resp = _require_agency_panel_access(request, owner_only=True)
    if denied_resp is not None:
        return denied_resp

    try:
        team = create_organization_team(
            org,
            actor=request.user,
            name=request.POST.get('name', ''),
            request=request,
        )
    except AgencyTeamError as exc:
        return _handle_service_exception(request, org, exc)

    messages.success(request, f'Equipe "{team.name}" criada com sucesso!')
    return redirect('agency_team_panel')


@login_required(login_url='crm_login')
@rate_limit('account_change_password', 10, 60, methods=('POST',), scope='user_or_ip')
def account_change_password_view(request):
    """Fluxo de troca de senha pessoal (obrigatório no primeiro acesso quando must_change_password=True)."""
    profile = UserProfile.objects.filter(user=request.user).first()
    forced_change = bool(profile and profile.must_change_password)

    if request.method == 'POST':
        current_password = request.POST.get('current_password', '')
        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')

        if not forced_change or current_password:
            if not request.user.check_password(current_password):
                return render(
                    request,
                    'auth/change_password.html',
                    {
                        'forced_change': forced_change,
                        'error': 'A senha atual informada está incorreta.',
                    },
                    status=400,
                )

        if not new_password or new_password != confirm_password:
            return render(
                request,
                'auth/change_password.html',
                {
                    'forced_change': forced_change,
                    'error': 'A nova senha e a confirmação devem ser iguais e não podem ficar vazias.',
                },
                status=400,
            )

        try:
            validate_password(new_password, user=request.user)
        except DjangoValidationError as exc:
            return render(
                request,
                'auth/change_password.html',
                {
                    'forced_change': forced_change,
                    'error': ' '.join(exc.messages),
                },
                status=400,
            )

        request.user.set_password(new_password)
        request.user.save(update_fields=['password'])
        if profile is not None and profile.must_change_password:
            profile.must_change_password = False
            profile.save(update_fields=['must_change_password'])

        update_session_auth_hash(request, request.user)
        log_security_event(
            action='permission_changed',
            target=f'User #{request.user.id} ({request.user.username})',
            details='Senha pessoal atualizada pelo usuário.',
            request=request,
        )
        messages.success(request, 'Senha atualizada com sucesso!')
        return redirect('kanban')

    return render(
        request,
        'auth/change_password.html',
        {'forced_change': forced_change, 'error': None},
    )
