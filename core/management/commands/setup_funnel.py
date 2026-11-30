from django.core.management.base import BaseCommand, CommandError
from django.db import models, transaction

from core.models import Pipeline, Stage

DEFAULT_STAGES = [
    # order, name, type, color
    (1, 'Novo Lead', 'open', '#2563eb'),
    (2, 'Em Atendimento', 'open', '#d97706'),
    (3, 'Visita Agendada', 'open', '#7c3aed'),
    (4, 'Proposta / Negociação', 'open', '#db2777'),
    (5, 'Fechado (Ganho)', 'won', '#059669'),
    (6, 'Perdido (Arquivado)', 'lost', '#64748b'),
]

LEGACY_STAGE_ORDER_MAP = {
    '1. Novo Lead': 1,
    '2. Em Atendimento': 2,
    '3. Visita Agendada': 3,
    '4. Proposta / Negociação': 4,
    '5. Fechado (Ganho)': 5,
    '6. Perdido (Arquivado)': 6,
}


def sync_pipeline_stages(
    pipeline,
    stages_spec=None,
    remap_extra_to_order=None,
    stdout=None,
    style=None,
):
    """Sincroniza etapas padrão do funil preservando ou remanejando leads com segurança."""
    spec = stages_spec or DEFAULT_STAGES
    valid_orders = {order for order, _, _, _ in spec}
    if remap_extra_to_order is not None and remap_extra_to_order not in valid_orders:
        raise CommandError(
            f'Ordem de destino inválida para --remap-extra-to-order: {remap_extra_to_order}. '
            f'Use um valor em {sorted(valid_orders)}.'
        )

    order_to_legacy = {order: legacy_name for legacy_name, order in LEGACY_STAGE_ORDER_MAP.items()}

    with transaction.atomic():
        stage_objects = {}
        canonical_ids = set()

        for order, name, s_type, color in spec:
            legacy_name = order_to_legacy.get(order)
            q_filter = models.Q(order=order)
            if legacy_name:
                q_filter |= models.Q(name=legacy_name)

            candidates = list(Stage.objects.filter(pipeline=pipeline).filter(q_filter).order_by('id'))
            if not candidates:
                target_stage = Stage.objects.create(
                    pipeline=pipeline,
                    order=order,
                    name=name,
                    stage_type=s_type,
                    color=color,
                )
            else:
                target_stage = (
                    next((s for s in candidates if s.name == name), None)
                    or next((s for s in candidates if legacy_name and s.name == legacy_name), None)
                    or next((s for s in candidates if s.order == order), candidates[0])
                )
                target_stage.order = order
                target_stage.name = name
                target_stage.stage_type = s_type
                target_stage.color = color
                target_stage.save()

                for dup in candidates:
                    if dup.id == target_stage.id:
                        continue
                    lead_count = dup.leads.count()
                    if dup.name in LEGACY_STAGE_ORDER_MAP:
                        if lead_count > 0:
                            dup.leads.update(stage=target_stage)
                            if stdout:
                                msg = (
                                    f'  [{pipeline.name}] {lead_count} lead(s) migrado(s) da etapa '
                                    f'legada "{dup.name}" para "{target_stage.name}".'
                                )
                                stdout.write(style.WARNING(msg) if style else msg)
                        dup.delete()
                    elif lead_count == 0:
                        dup.delete()

            stage_objects[order] = target_stage
            canonical_ids.add(target_stage.id)

        extra_stages = Stage.objects.filter(pipeline=pipeline).exclude(id__in=canonical_ids).order_by('order', 'id')
        for extra_stage in extra_stages:
            lead_count = extra_stage.leads.count()
            if lead_count > 0:
                if remap_extra_to_order is not None:
                    dest_stage = stage_objects[remap_extra_to_order]
                    extra_stage.leads.update(stage=dest_stage)
                    if stdout:
                        msg = (
                            f'  [{pipeline.name}] {lead_count} lead(s) remanejado(s) da etapa '
                            f'"{extra_stage.name}" para "{dest_stage.name}" antes da remoção.'
                        )
                        stdout.write(style.WARNING(msg) if style else msg)
                    extra_stage.delete()
                else:
                    if stdout:
                        msg = (
                            f'  [{pipeline.name}] Etapa extra "{extra_stage.name}" preservada '
                            f'({lead_count} lead(s) vinculado(s)).'
                        )
                        stdout.write(style.WARNING(msg) if style else msg)
            else:
                extra_stage.delete()

    return stage_objects


class Command(BaseCommand):
    help = 'Configura as 6 etapas padrão do funil imobiliário (Vendas e Locação).'

    STAGES = DEFAULT_STAGES

    DESCRIPTIONS = {
        'Novo Lead': 'Acabou de chegar. Qualifique o contato (o que quer e se tem orçamento).',
        'Em Atendimento': 'Contato estabelecido. Apresente imóveis e tire dúvidas.',
        'Visita Agendada': 'Interesse real. Agende visita, confirme horário e controle chaves.',
        'Proposta / Negociação': 'Quer fechar. Envie proposta, negocie valores e documentação.',
        'Fechado (Ganho)': 'Negócio concluído. Contrato assinado e comissão.',
        'Perdido (Arquivado)': 'Não compra agora. Guarde para reabordagem futura.',
    }

    def add_arguments(self, parser):
        parser.add_argument(
            '--remap-extra-to-order',
            type=int,
            default=None,
            help='Ordem da etapa padrão (1 a 6) para remanejar leads de etapas extras antes de excluí-las. Padrão: preserva etapas com leads.',
        )

    def handle(self, *args, **options):
        remap_extra_to_order = options.get('remap_extra_to_order')

        sales, _ = Pipeline.objects.get_or_create(
            name='Vendas de Imóveis',
            defaults={'is_default': True, 'is_active': True},
        )
        sales.is_default = True
        sales.is_active = True
        sales.save()

        rent, _ = Pipeline.objects.get_or_create(
            name='Locação de Imóveis',
            defaults={'is_default': False, 'is_active': True},
        )

        for pipeline in (sales, rent):
            stage_objects = sync_pipeline_stages(
                pipeline,
                stages_spec=self.STAGES,
                remap_extra_to_order=remap_extra_to_order,
                stdout=self.stdout,
                style=self.style,
            )
            for order in sorted(stage_objects):
                self.stdout.write(f'  [{pipeline.name}] {order}. {stage_objects[order].name}')

        self.stdout.write(self.style.SUCCESS('Funil configurado com sucesso.'))
        self.stdout.write('')
        for name, desc in self.DESCRIPTIONS.items():
            self.stdout.write(f'  • {name}: {desc}')
