from django.contrib.auth.models import User
from django.db import IntegrityError, transaction
from core.models import LeadRouterState, PropertyLead, UserProfile


def _is_eligible_routing_agent(user) -> bool:
    """Retorna True apenas se o usuário estiver ativo e possuir perfil aprovado como corretor, gestor ou dono."""
    if not user or not getattr(user, 'pk', None) or not getattr(user, 'is_active', False):
        return False
    return UserProfile.objects.filter(
        user=user,
        is_approved=True,
        role__in=('agent', 'manager', 'owner'),
    ).exists()


def assign_lead_smart(property_obj=None):
    """
    Roteamento e Distribuição Inteligente de Leads (Fase 7):
    - Regra 1 (Prioridade do Captador): Se o lead veio interessado em um imóvel específico que possui
      corretor captador ativo e aprovado, o lead é atribuído diretamente ao captador.
    - Regra 2 (Roleta Circular / Round-Robin): Se for busca genérica ou o captador estiver inelegível,
      distribui de forma circular e equitativa entre todos os corretores/gestores ativos e aprovados
      da mesma Organization do imóvel (ou do escopo padrão quando sem imóvel).
    """
    # 1. Prioridade do Captador
    if property_obj and _is_eligible_routing_agent(property_obj.captured_by):
        return property_obj.captured_by

    # 2. Roleta Circular entre Corretores Ativos e Aprovados (com lock transacional)
    with transaction.atomic():
        agents_qs = User.objects.filter(
            is_active=True,
            profile__is_approved=True,
            profile__role__in=['agent', 'manager', 'owner'],
        )
        prop_org_id = getattr(property_obj, 'organization_id', None) if property_obj is not None else None
        if prop_org_id is not None:
            agents_qs = agents_qs.filter(profile__organization_id=prop_org_id)
        active_agents = list(
            agents_qs
            .distinct()
            .order_by('id')
        )

        if not active_agents:
            return None

        try:
            state = LeadRouterState.objects.select_for_update().get(scope='default')
        except LeadRouterState.DoesNotExist:
            try:
                with transaction.atomic():
                    LeadRouterState.objects.create(scope='default')
            except IntegrityError:
                pass
            state = LeadRouterState.objects.select_for_update().get(scope='default')

        last_agent_id = state.last_agent_id
        if last_agent_id is None:
            last_lead = PropertyLead.objects.filter(agent__in=active_agents).order_by('-created_at', '-id').first()
            last_agent_id = last_lead.agent_id if last_lead else None

        agent_ids = [agent.id for agent in active_agents]
        if last_agent_id in agent_ids:
            next_agent = active_agents[(agent_ids.index(last_agent_id) + 1) % len(active_agents)]
        else:
            next_agent = active_agents[0]

        state.last_agent = next_agent
        state.save(update_fields=['last_agent', 'updated_at'])
        return next_agent
