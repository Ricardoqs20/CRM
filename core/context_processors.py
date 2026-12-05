from core.models import UserProfile
from core.security import get_user_organization, is_user_manager, is_user_org_owner
from payments.logic import is_subscription_titular
from payments.plans import build_whatsapp_support_url, get_support_whatsapp_digits


def user_role_context(request):
    """Expõe flags de permissão, organização, assinatura e suporte oficial WhatsApp para os templates."""
    user = getattr(request, 'user', None)
    is_auth = bool(user is not None and getattr(user, 'is_authenticated', False))
    is_super = bool(is_auth and getattr(user, 'is_superuser', False))
    org = get_user_organization(user) if is_auth else None

    profile_role = ''
    if is_auth and org is not None:
        profile_role = (
            UserProfile.objects.filter(user_id=user.pk, organization_id=org.pk)
            .values_list('role', flat=True)
            .first()
            or ''
        )

    is_agency_agent_only = bool(
        is_auth
        and not is_super
        and org is not None
        and org.account_type == 'agency'
        and profile_role in ('agent', 'assistant')
    )
    can_manage_subscription = bool(is_auth and is_subscription_titular(user, org))

    org_label = f' ({org.name})' if org is not None else ''
    support_msg = f'Olá! Preciso de suporte no ImobiCRM{org_label}.'
    forgot_password_msg = 'Olá, esqueci minha senha de acesso ao ImobiCRM e preciso redefinir.'
    enterprise_msg = f'Olá! Gostaria de conhecer o plano ImobiCRM Enterprise (31+ corretores){org_label}.'

    return {
        'is_user_manager': is_user_manager(user),
        'is_user_org_owner': is_user_org_owner(user),
        'user_organization': org,
        'support_whatsapp_number': get_support_whatsapp_digits(),
        'support_whatsapp_url': build_whatsapp_support_url(support_msg),
        'forgot_password_whatsapp_url': build_whatsapp_support_url(forgot_password_msg),
        'enterprise_whatsapp_url': build_whatsapp_support_url(enterprise_msg),
        'is_agency_agent_only': is_agency_agent_only,
        'can_manage_subscription': can_manage_subscription,
    }
