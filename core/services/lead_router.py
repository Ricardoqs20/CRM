from django.contrib.auth.models import User
from core.models import PropertyLead, UserProfile


def _is_eligible_routing_agent(user) -> bool:
    """Retorna True apenas se o usuário estiver ativo e possuir perfil aprovado como corretor ou gestor."""
    if not user or not getattr(user, 'pk', None) or not getattr(user, 'is_active', False):
        return False
    return UserProfile.objects.filter(
        user=user,
        is_approved=True,
        role__in=('agent', 'manager'),
    ).exists()


def assign_lead_smart(property_obj=None):
    """
    Roteamento e Distribuição Inteligente de Leads (Fase 7):
    - Regra 1 (Prioridade do Captador): Se o lead veio interessado em um imóvel específico que possui
      corretor captador ativo e aprovado, o lead é atribuído diretamente ao captador.
    - Regra 2 (Roleta Circular / Round-Robin): Se for busca genérica ou o captador estiver inelegível,
      distribui de forma circular e equitativa entre todos os corretores/gestores ativos e aprovados.
    """
    # 1. Prioridade do Captador
    if property_obj and _is_eligible_routing_agent(property_obj.captured_by):
        return property_obj.captured_by

    # 2. Roleta Circular entre Corretores Ativos e Aprovados
    active_agents_qs = (
        User.objects.filter(
            is_active=True,
            profile__is_approved=True,
            profile__role__in=['agent', 'manager'],
        )
        .distinct()
        .order_by('id')
    )

    if not active_agents_qs.exists():
        return None

    active_agents = list(active_agents_qs)
    if len(active_agents) == 1:
        return active_agents[0]

    # Busca o último lead atribuído para avançar para o próximo na fila circular
    last_lead = PropertyLead.objects.filter(agent__in=active_agents).order_by('-created_at').first()
    if last_lead and last_lead.agent in active_agents:
        last_index = active_agents.index(last_lead.agent)
        next_agent = active_agents[(last_index + 1) % len(active_agents)]
    else:
        next_agent = active_agents[0]

    return next_agent
