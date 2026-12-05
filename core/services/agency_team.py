import secrets
import string

from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from core.models import Organization, Person, Property, PropertyLead, Team, UserProfile
from core.security import log_security_event


ALLOWED_MANAGED_ROLES = ('agent', 'manager')


class AgencyTeamError(ValueError):
    """Erro base de validação nas operações de gestão da equipe da imobiliária."""

    def __init__(self, message: str, *, audit_target: str = '', audit_details: str = ''):
        super().__init__(message)
        self.audit_target = audit_target
        self.audit_details = audit_details


class SeatLimitExceededError(AgencyTeamError):
    """Levantada quando o limite de corretores ativos da organização foi atingido."""


class CrossTenantAccessError(AgencyTeamError):
    """Levantada quando há tentativa de manipular usuário ou equipe de outra organização."""


class SelfActionForbiddenError(AgencyTeamError):
    """Levantada quando o titular tenta rebaixar ou suspender a própria conta."""


def _generate_temporary_password(length: int = 16) -> str:
    """Gera senha temporária forte compatível com os validadores do Django."""
    upper = secrets.choice(string.ascii_uppercase)
    lower = secrets.choice(string.ascii_lowercase)
    digit = secrets.choice(string.digits)
    symbol = secrets.choice('!@#$%&*')
    alphabet = string.ascii_letters + string.digits + '!@#$%&*'
    rest = [secrets.choice(alphabet) for _ in range(max(8, length - 4))]
    chars = [upper, lower, digit, symbol, *rest]
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)


def _format_seat_limit_message(active_count: int, seat_limit: int) -> str:
    return (
        f'Limite de {active_count} / {seat_limit} corretores ativos atingido para esta imobiliária. '
        'Suspenda um corretor inativo ou entre em contato para migrar para o plano Enterprise.'
    )


def _resolve_org_team(locked_org: Organization, team_id, *, target_label: str):
    if team_id in (None, ''):
        return None
    try:
        parsed_team_id = int(team_id)
    except (TypeError, ValueError) as exc:
        raise AgencyTeamError('Equipe selecionada é inválida.') from exc
    if parsed_team_id <= 0:
        raise AgencyTeamError('Equipe selecionada é inválida.')

    team = Team.objects.filter(pk=parsed_team_id, organization_id=locked_org.id).first()
    if team is None:
        raise CrossTenantAccessError(
            'A equipe selecionada não pertence à sua imobiliária.',
            audit_target=f'{target_label} / Team #{parsed_team_id}',
            audit_details='Tentativa bloqueada de vincular equipe inexistente ou de outra organização.',
        )
    return team


def _log_unauthorized_and_reraise(exc: AgencyTeamError, *, actor: User, request=None):
    if exc.audit_target or exc.audit_details:
        log_security_event(
            action='unauthorized_access',
            target=exc.audit_target,
            details=exc.audit_details,
            user=actor,
            request=request,
        )
    raise exc


def add_organization_member(
    organization: Organization,
    *,
    actor: User,
    username: str,
    email: str = '',
    first_name: str = '',
    last_name: str = '',
    password: str = '',
    role: str = 'agent',
    team_id=None,
    creci: str = '',
    phone: str = '',
    must_change_password: bool = False,
    request=None,
):
    """
    Cadastra um novo corretor/gestor na organização com trava concorrente de assentos
    (SELECT FOR UPDATE na Organization) e sem nunca conceder staff/superuser.
    """
    clean_username = str(username or '').strip()
    clean_email = str(email or '').strip().lower()
    clean_first_name = str(first_name or '').strip()
    clean_last_name = str(last_name or '').strip()
    clean_role = str(role or 'agent').strip()
    clean_creci = str(creci or '').strip()
    clean_phone = str(phone or '').strip()

    if not clean_username:
        raise AgencyTeamError('Informe o nome de usuário do corretor.')
    if len(clean_username) > 150:
        raise AgencyTeamError('O nome de usuário deve ter no máximo 150 caracteres.')
    if clean_role not in ALLOWED_MANAGED_ROLES:
        raise AgencyTeamError('Papel inválido. Escolha Corretor ou Gestor.')
    if User.objects.filter(username__iexact=clean_username).exists():
        raise AgencyTeamError(f'Já existe um usuário cadastrado com o login "{clean_username}".')
    if clean_email and User.objects.filter(email__iexact=clean_email).exists():
        raise AgencyTeamError(f'Já existe um usuário cadastrado com o e-mail "{clean_email}".')

    raw_password = str(password or '')
    generated_temp_password = None
    if not raw_password:
        generated_temp_password = _generate_temporary_password()
        chosen_password = generated_temp_password
    else:
        chosen_password = raw_password

    candidate_user = User(
        username=clean_username,
        email=clean_email,
        first_name=clean_first_name,
        last_name=clean_last_name,
        is_active=True,
        is_staff=False,
        is_superuser=False,
    )
    try:
        validate_password(chosen_password, user=candidate_user)
    except DjangoValidationError as exc:
        raise AgencyTeamError(' '.join(exc.messages)) from exc

    try:
        with transaction.atomic():
            locked_org = Organization.objects.select_for_update().get(pk=organization.pk)
            if not locked_org.is_active:
                raise AgencyTeamError('Esta organização está inativa.')

            active_count = locked_org.active_members_count()
            seat_limit = locked_org.get_seat_limit()
            if active_count >= seat_limit:
                raise SeatLimitExceededError(_format_seat_limit_message(active_count, seat_limit))

            team = _resolve_org_team(
                locked_org,
                team_id,
                target_label=f'Organization #{locked_org.id}',
            )

            candidate_user.set_password(chosen_password)
            try:
                with transaction.atomic():
                    candidate_user.save()
            except IntegrityError as exc:
                raise AgencyTeamError(f'Não foi possível criar o usuário "{clean_username}": login já utilizado.') from exc

            profile = UserProfile.objects.create(
                user=candidate_user,
                organization=locked_org,
                team=team,
                role=clean_role,
                creci=clean_creci or None,
                phone=clean_phone or None,
                is_approved=True,
                must_change_password=bool(must_change_password),
            )
    except CrossTenantAccessError as exc:
        _log_unauthorized_and_reraise(exc, actor=actor, request=request)

    log_security_event(
        action='permission_changed',
        target=f'User #{candidate_user.id} ({candidate_user.username})',
        details=(
            f'Novo membro adicionado na Organização #{locked_org.id} ({locked_org.name}): '
            f'role={clean_role}, team_id={team.id if team else None}, '
            f'must_change_password={bool(must_change_password)}.'
        ),
        user=actor,
        request=request,
    )

    return candidate_user, profile, generated_temp_password


def update_organization_member(
    organization: Organization,
    *,
    actor: User,
    member_user_id: int,
    role: str,
    team_id=None,
    request=None,
):
    """Altera papel (agent <-> manager) e equipe de um membro da mesma organização."""
    clean_role = str(role or '').strip()
    if clean_role not in ALLOWED_MANAGED_ROLES:
        raise AgencyTeamError('Papel inválido. Escolha Corretor ou Gestor.')

    if int(member_user_id) == actor.id:
        log_security_event(
            action='unauthorized_access',
            target=f'User #{member_user_id}',
            details='Tentativa bloqueada de o titular alterar o próprio papel.',
            user=actor,
            request=request,
        )
        raise SelfActionForbiddenError('O titular não pode rebaixar ou alterar o próprio papel.')

    try:
        with transaction.atomic():
            locked_org = Organization.objects.select_for_update().get(pk=organization.pk)
            profile = (
                UserProfile.objects.select_for_update(of=('self',))
                .select_related('user')
                .filter(user_id=member_user_id)
                .first()
            )
            if profile is None or profile.organization_id != locked_org.id:
                raise CrossTenantAccessError(
                    'Membro não encontrado nesta imobiliária.',
                    audit_target=f'User #{member_user_id}',
                    audit_details='Tentativa bloqueada de alterar membro pertencente a outra organização.',
                )

            if profile.role == 'owner':
                raise SelfActionForbiddenError(
                    'Não é permitido rebaixar o titular da organização.',
                    audit_target=f'User #{profile.user_id} ({profile.user.username})',
                    audit_details='Tentativa bloqueada de alterar o papel do titular (owner).',
                )

            team = _resolve_org_team(
                locked_org,
                team_id,
                target_label=f'User #{profile.user_id}',
            )

            old_role = profile.role
            old_team_id = profile.team_id
            profile.role = clean_role
            profile.team = team
            profile.save(update_fields=['role', 'team'])
    except (CrossTenantAccessError, SelfActionForbiddenError) as exc:
        _log_unauthorized_and_reraise(exc, actor=actor, request=request)

    log_security_event(
        action='permission_changed',
        target=f'User #{profile.user_id} ({profile.user.username})',
        details=(
            f'Membro atualizado na Organização #{locked_org.id}: '
            f'role {old_role} -> {clean_role}, team_id {old_team_id} -> {team.id if team else None}.'
        ),
        user=actor,
        request=request,
    )

    return profile


def set_organization_member_active_state(
    organization: Organization,
    *,
    actor: User,
    member_user_id: int,
    active: bool,
    request=None,
):
    """
    Suspende ou reativa um corretor da mesma organização preservando 100% do histórico.
    Ao reativar, valida o limite de assentos sob lock da Organization.
    """
    if int(member_user_id) == actor.id:
        log_security_event(
            action='unauthorized_access',
            target=f'User #{member_user_id}',
            details='Tentativa bloqueada de o titular suspender/desativar a própria conta.',
            user=actor,
            request=request,
        )
        raise SelfActionForbiddenError('O titular não pode suspender ou desativar a própria conta.')

    try:
        with transaction.atomic():
            locked_org = Organization.objects.select_for_update().get(pk=organization.pk)
            profile = (
                UserProfile.objects.select_for_update(of=('self',))
                .select_related('user')
                .filter(user_id=member_user_id)
                .first()
            )
            if profile is None or profile.organization_id != locked_org.id:
                raise CrossTenantAccessError(
                    'Membro não encontrado nesta imobiliária.',
                    audit_target=f'User #{member_user_id}',
                    audit_details='Tentativa bloqueada de alterar status de usuário de outra organização.',
                )

            if profile.role == 'owner' and not active:
                raise SelfActionForbiddenError(
                    'Não é permitido suspender o titular da organização.',
                    audit_target=f'User #{profile.user_id} ({profile.user.username})',
                    audit_details='Tentativa bloqueada de suspender o titular da organização.',
                )

            locked_user = User.objects.select_for_update().get(pk=profile.user_id)
            if active and not locked_user.is_active:
                active_count = locked_org.active_members_count()
                seat_limit = locked_org.get_seat_limit()
                if active_count >= seat_limit:
                    raise SeatLimitExceededError(_format_seat_limit_message(active_count, seat_limit))

            locked_user.is_active = bool(active)
            locked_user.save(update_fields=['is_active'])

            profile.is_approved = bool(active)
            profile.save(update_fields=['is_approved'])
            active_now = locked_org.active_members_count()
            seat_limit_now = locked_org.get_seat_limit()
    except (CrossTenantAccessError, SelfActionForbiddenError) as exc:
        _log_unauthorized_and_reraise(exc, actor=actor, request=request)

    status_label = 'ativado' if active else 'suspenso'
    log_security_event(
        action='permission_changed',
        target=f'User #{locked_user.id} ({locked_user.username})',
        details=(
            f'Membro {status_label} na Organização #{locked_org.id} '
            f'(assentos ativos agora: {active_now}/{seat_limit_now}).'
        ),
        user=actor,
        request=request,
    )

    return profile


def transfer_member_portfolio(
    organization: Organization,
    *,
    actor: User,
    source_user_id: int,
    target_user_id: int,
    transfer_leads: bool = True,
    transfer_contacts: bool = True,
    transfer_properties: bool = True,
    request=None,
) -> dict[str, int]:
    """
    Transfere leads em aberto, contatos e/ou imóveis captados entre membros
    da mesma organização dentro de transaction.atomic() com auditoria LGPD.
    """
    if not (transfer_leads or transfer_contacts or transfer_properties):
        raise AgencyTeamError('Selecione ao menos um tipo de carteira para transferir.')
    if int(source_user_id) == int(target_user_id):
        raise AgencyTeamError('Selecione um corretor de destino diferente do corretor de origem.')

    try:
        with transaction.atomic():
            locked_org = Organization.objects.select_for_update().get(pk=organization.pk)
            source_profile = (
                UserProfile.objects.select_related('user')
                .filter(user_id=source_user_id)
                .first()
            )
            target_profile = (
                UserProfile.objects.select_related('user')
                .filter(user_id=target_user_id)
                .first()
            )

            if source_profile is None or source_profile.organization_id != locked_org.id:
                raise CrossTenantAccessError(
                    'Corretor de origem não encontrado nesta imobiliária.',
                    audit_target=f'PortfolioTransfer User #{source_user_id} -> User #{target_user_id}',
                    audit_details='Tentativa bloqueada de transferir carteira de usuário de outra organização.',
                )

            if target_profile is None or target_profile.organization_id != locked_org.id:
                raise CrossTenantAccessError(
                    'Corretor de destino não encontrado nesta imobiliária.',
                    audit_target=f'PortfolioTransfer User #{source_user_id} -> User #{target_user_id}',
                    audit_details='Tentativa bloqueada de transferir carteira para usuário de outra organização.',
                )

            if not (target_profile.user.is_active and target_profile.is_approved):
                raise AgencyTeamError('O corretor de destino precisa estar ativo e aprovado.')

            now = timezone.now()
            leads_moved = 0
            contacts_moved = 0
            properties_moved = 0

            if transfer_leads:
                leads_moved = PropertyLead.objects.filter(
                    organization_id=locked_org.id,
                    agent_id=source_profile.user_id,
                    status='open',
                ).update(agent_id=target_profile.user_id, updated_at=now)

            if transfer_contacts:
                contacts_moved = Person.objects.filter(
                    organization_id=locked_org.id,
                    assigned_agent_id=source_profile.user_id,
                ).update(assigned_agent_id=target_profile.user_id, updated_at=now)

            if transfer_properties:
                properties_moved = Property.objects.filter(
                    organization_id=locked_org.id,
                    captured_by_id=source_profile.user_id,
                ).update(captured_by_id=target_profile.user_id, updated_at=now)
    except CrossTenantAccessError as exc:
        _log_unauthorized_and_reraise(exc, actor=actor, request=request)

    log_security_event(
        action='permission_changed',
        target=f'PortfolioTransfer User #{source_profile.user_id} -> User #{target_profile.user_id}',
        details=(
            f'Transferência de carteira na Organização #{locked_org.id} '
            f'({source_profile.user.username} -> {target_profile.user.username}): '
            f'leads_abertos={leads_moved}, contatos={contacts_moved}, imoveis={properties_moved}.'
        ),
        user=actor,
        request=request,
    )

    return {
        'leads_moved': leads_moved,
        'contacts_moved': contacts_moved,
        'properties_moved': properties_moved,
    }


def create_organization_team(
    organization: Organization,
    *,
    actor: User,
    name: str,
    request=None,
) -> Team:
    """Cria nova equipe estritamente vinculada à organização atual."""
    clean_name = str(name or '').strip()
    if not clean_name:
        raise AgencyTeamError('Informe o nome da equipe.')
    if len(clean_name) > 120:
        raise AgencyTeamError('O nome da equipe deve ter no máximo 120 caracteres.')

    with transaction.atomic():
        locked_org = Organization.objects.select_for_update().get(pk=organization.pk)
        try:
            with transaction.atomic():
                team = Team.objects.create(
                    organization=locked_org,
                    name=clean_name,
                    is_active=True,
                )
        except IntegrityError as exc:
            raise AgencyTeamError(f'Já existe uma equipe chamada "{clean_name}" nesta imobiliária.') from exc

        log_security_event(
            action='permission_changed',
            target=f'Team #{team.id} ({team.name})',
            details=f'Equipe criada na Organização #{locked_org.id} ({locked_org.name}).',
            user=actor,
            request=request,
        )
    return team
