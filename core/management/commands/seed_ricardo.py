import datetime
import io
import logging
import os
import random
import secrets
import sys

from django.conf import settings
from django.contrib.auth.models import User
from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand, CommandError
from django.db import models, transaction
from django.utils import timezone
from PIL import Image

from core.models.activities import Activity, InteractionLog
from core.models.clients import ClientPreference, Person
from core.models.integrations import WhatsAppTemplate
from core.models.leads import Pipeline, PropertyLead, Stage
from core.models.properties import Property, PropertyImage
from core.models.users import UserProfile
from core.models.visits import PropertyVisit

DEMO_TAG = '[SEED-RICARDO]'
DEMO_EMAIL_DOMAIN = '@seed-ricardo.demo.local'
DEMO_PROP_PREFIX = 'SRD'
DEMO_LGPD_ORIGIN = 'seed_ricardo_demo'
DEMO_PIPELINE_NAME = 'Padrão [SEED-RICARDO]'

logger = logging.getLogger(__name__)

# Lista de bairros de São Luís - MA
NEIGHBORHOODS = ['Renascença', 'Calhau', "Ponta d'Areia", "Olho d'Água", 'Cohama', 'Turu']


def _assert_safe_environment(allow_staging: bool) -> None:
    """Bloqueia execução fora de ambiente local sem confirmação dupla explícita."""
    db_conf = settings.DATABASES.get('default', {})
    db_engine = db_conf.get('ENGINE', '')
    db_host = (db_conf.get('HOST') or '').strip()
    env_flag = os.environ.get('ALLOW_DEMO_SEED', '').strip() == '1'

    is_local_sqlite = (
        bool(settings.DEBUG)
        and db_engine == 'django.db.backends.sqlite3'
        and db_host in ('', 'localhost', '127.0.0.1')
    )
    if not is_local_sqlite and not (allow_staging and env_flag):
        raise CommandError(
            'Execução recusada por segurança: seed_ricardo só pode rodar com DEBUG=True '
            'e SQLite local, ou com --allow-staging e ALLOW_DEMO_SEED=1 definidos no ambiente.'
        )


def random_phone():
    """Gera telefone fictício no formato (98) 9xxxx-xxxx."""
    return f"(98) 9{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"


def get_or_create_ricardo():
    """Obtém ou cria o usuário corretor Ricardo sem senha fixa no código."""
    qs = User.objects.filter(
        models.Q(username__icontains='ricardo')
        | models.Q(first_name__icontains='ricardo')
        | models.Q(email__icontains='ricardo')
    )
    if qs.exists():
        user = qs.first()
    else:
        user = User.objects.create_user(
            username='ricardo',
            email=f'ricardo{DEMO_EMAIL_DOMAIN}',
            password=secrets.token_urlsafe(16),
            first_name='Ricardo',
            last_name='Silva',
        )
    UserProfile.objects.get_or_create(user=user, defaults={'role': 'agent'})
    return user


def create_contacts(user, count=15):
    """Cria ou reaproveita contatos de demonstração marcados para o seed."""
    created = []
    for i in range(count):
        name = f"Cliente {i + 1}"
        email = f"cliente{i + 1}{DEMO_EMAIL_DOMAIN}"
        phone = random_phone()
        client_type = random.choice(['buyer', 'renter', 'owner'])

        existing_person = Person.objects.filter(email=email).first()
        if existing_person is not None:
            if existing_person.lgpd_origin != DEMO_LGPD_ORIGIN:
                msg = (
                    f"Aviso [seed_ricardo]: contato real '{email}' (id={existing_person.id}) "
                    f"já existe com lgpd_origin='{existing_person.lgpd_origin}'; ignorado sem alteração."
                )
                logger.warning(msg)
                print(msg, file=sys.stderr)
                continue
            person = existing_person
        else:
            person, was_created = Person.objects.get_or_create(
                email=email,
                defaults={
                    'name': name,
                    'phone': phone,
                    'client_type': client_type,
                    'assigned_agent': user,
                    'lgpd_origin': DEMO_LGPD_ORIGIN,
                },
            )
            if not was_created and person.lgpd_origin != DEMO_LGPD_ORIGIN:
                msg = (
                    f"Aviso [seed_ricardo]: contato real '{email}' (id={person.id}) "
                    f"já existe com lgpd_origin='{person.lgpd_origin}'; ignorado sem alteração."
                )
                logger.warning(msg)
                print(msg, file=sys.stderr)
                continue

        if person.client_type in ['buyer', 'renter']:
            ClientPreference.objects.get_or_create(
                person=person,
                defaults={
                    'transaction_type': 'buy' if person.client_type == 'buyer' else 'rent',
                    'preferred_locations': random.sample(NEIGHBORHOODS, k=3),
                    'min_price': random.choice([100000, 200000, 300000]),
                    'max_price': random.choice([400000, 500000, 600000]),
                    'min_bedrooms': random.randint(1, 3),
                    'pets_allowed': random.choice([True, False]),
                },
            )
        created.append(person)
    return created


def create_properties(user, owners, count=12):
    """Cria ou reaproveita imóveis fictícios identificados por prefixo e tag."""
    created = []
    for i in range(count):
        prop_type = random.choice(['apartment', 'house', 'penthouse', 'commercial', 'land'])
        neighborhood = random.choice(NEIGHBORHOODS)
        title = f"{prop_type.title()} {i + 1} em {neighborhood}"
        code = f"{DEMO_PROP_PREFIX}{i + 1:04d}"
        sale_price = random.choice([250000, 350000, 500000, 750000]) if random.choice([True, False]) else 0
        rental_price = random.choice([1500, 2000, 2500, 3000]) if sale_price == 0 else 0
        status = random.choice(['available', 'reserved', 'sold', 'rented'])
        owner = random.choice(owners) if owners else None

        existing_prop = Property.objects.filter(code=code).first()
        if existing_prop is not None:
            if DEMO_TAG not in (existing_prop.description or ''):
                msg = (
                    f"Aviso [seed_ricardo]: imóvel real '{code}' (id={existing_prop.id}) "
                    f"não possui marca '{DEMO_TAG}'; ignorado sem alteração."
                )
                logger.warning(msg)
                print(msg, file=sys.stderr)
                continue
            prop = existing_prop
            prop_created = False
        else:
            prop, prop_created = Property.objects.get_or_create(
                code=code,
                defaults={
                    'title': title,
                    'description': f"{DEMO_TAG} Imóvel fictício gerado para testes.",
                    'property_type': prop_type,
                    'transaction_type': 'sale' if sale_price > 0 else 'rent',
                    'status': status,
                    'sale_price': sale_price,
                    'rental_price': rental_price,
                    'neighborhood': neighborhood,
                    'city': 'São Luís',
                    'state': 'MA',
                    'bedrooms': random.randint(1, 4),
                    'bathrooms': random.randint(1, 3),
                    'parking_spaces': random.randint(0, 2),
                    'usable_area': random.randint(50, 200),
                    'total_area': random.randint(60, 250),
                    'owner': owner,
                    'captured_by': user,
                },
            )
            if not prop_created and DEMO_TAG not in (prop.description or ''):
                msg = (
                    f"Aviso [seed_ricardo]: imóvel real '{code}' (id={prop.id}) "
                    f"não possui marca '{DEMO_TAG}'; ignorado sem alteração."
                )
                logger.warning(msg)
                print(msg, file=sys.stderr)
                continue

        if prop_created or not prop.images.exists():
            for j in range(random.randint(1, 2)):
                img = Image.new(
                    'RGB',
                    (800, 600),
                    color=(random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)),
                )
                buffer = io.BytesIO()
                img.save(buffer, format='JPEG', quality=85)
                buffer.seek(0)
                image_file = ContentFile(buffer.read(), name=f"seed_ricardo_{code}_{j}.jpg")
                PropertyImage.objects.create(property=prop, image=image_file, is_featured=(j == 0))
        created.append(prop)
    return created


def get_or_create_default_pipeline():
    """Cria ou obtém o pipeline dedicado da demonstração sem alterar pipelines reais."""
    has_default = Pipeline.objects.filter(is_default=True).exists()
    pipeline, _ = Pipeline.objects.get_or_create(
        name=DEMO_PIPELINE_NAME,
        defaults={'is_default': not has_default, 'is_active': True},
    )
    stages_spec = [
        ('Novo Lead', 'open', '#2563eb'),
        ('Contato Inicial', 'open', '#0ea5e9'),
        ('Qualificação', 'open', '#d97706'),
        ('Visita Agendada', 'open', '#7c3aed'),
        ('Proposta / Negociação', 'open', '#db2777'),
        ('Fechado (Ganho)', 'won', '#059669'),
    ]
    for order, (name, stg_type, color) in enumerate(stages_spec, start=1):
        stg, created = Stage.objects.get_or_create(
            pipeline=pipeline,
            order=order,
            defaults={'name': name, 'stage_type': stg_type, 'color': color},
        )
        if not created and stg.stage_type != stg_type:
            stg.stage_type = stg_type
            stg.save(update_fields=['stage_type'])
    return pipeline


def create_leads(user, contacts, properties, pipeline, count=15):
    """Cria leads de demonstração de forma idempotente."""
    if not contacts or not properties:
        return []
    stages = list(Stage.objects.filter(pipeline=pipeline).order_by('order'))
    created = []
    for i in range(count):
        prefix = f"{DEMO_TAG} Lead {i + 1} - "
        existing = PropertyLead.objects.filter(title__startswith=prefix, pipeline=pipeline).first()
        if existing:
            created.append(existing)
            continue

        client = random.choice(contacts)
        prop = random.choice(properties)
        title = f"{prefix}{prop.title}"
        chosen_stage = random.choice(stages)
        budget = prop.sale_price if prop.sale_price > 0 else prop.rental_price
        is_won = chosen_stage.stage_type == 'won'
        lead = PropertyLead.objects.create(
            title=title,
            client=client,
            pipeline=pipeline,
            stage=chosen_stage,
            agent=user,
            transaction_type='buy' if prop.transaction_type == 'sale' else 'rent',
            property_type=prop.property_type,
            budget=budget,
            closed_value=budget if is_won and budget else None,
            closed_at=(timezone.now() - datetime.timedelta(days=random.randint(1, 15))) if is_won else None,
            preferred_location=prop.neighborhood,
            origin='manual',
            status='won' if is_won else 'open',
            last_contact_at=timezone.now() - datetime.timedelta(hours=random.choice([24, 72, 120])),
        )
        lead.interested_properties.add(prop)
        created.append(lead)
    return created


def create_visits(user, leads, properties, count=8):
    """Cria visitas de demonstração marcadas com key_notes=DEMO_TAG."""
    if not leads or not properties:
        return []
    existing = list(
        PropertyVisit.objects.filter(lead__title__startswith=DEMO_TAG, key_notes=DEMO_TAG)
    )
    if len(existing) >= count:
        return existing[:count]

    created = list(existing)
    for _ in range(count - len(existing)):
        lead = random.choice(leads)
        prop = random.choice(properties)
        scheduled = timezone.now() + datetime.timedelta(days=random.choice([-2, -1, 0, 1, 2]))
        status = random.choice(['scheduled', 'confirmed', 'completed', 'canceled'])
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=user,
            scheduled_date=scheduled,
            status=status,
            key_status=random.choice(['concierge', 'with_owner', 'at_agency', 'with_agent', 'returned']),
            key_notes=DEMO_TAG,
        )
        created.append(visit)
    return created


def create_activities(user, leads, properties, count=10):
    """Cria tarefas de demonstração de forma idempotente."""
    if not leads or not properties:
        return []
    created = []
    for i in range(count):
        title = f"{DEMO_TAG} Atividade {i + 1}"
        lead = random.choice(leads)
        prop = random.choice(properties)
        due = timezone.now() + datetime.timedelta(days=random.choice([-1, 0, 1, 3]))
        activity, _ = Activity.objects.get_or_create(
            title=title,
            assigned_to=user,
            defaults={
                'activity_type': 'follow_up',
                'task_type': random.choice([t[0] for t in Activity.TASK_TYPES]),
                'priority': random.choice(['low', 'medium', 'high']),
                'due_date': due,
                'lead': lead,
                'related_property': prop,
                'description': f'{DEMO_TAG} Tarefa gerada automaticamente para testes.',
            },
        )
        created.append(activity)
    return created


def create_whatsapp_templates(user):
    """Cria templates de WhatsApp marcados com DEMO_TAG."""
    templates = []
    msgs = [
        ('Abordagem Inicial', 'Olá {nome}, tudo bem? Sou {corretor} da ImobiCRM. Vi seu interesse em {imovel} e gostaria de ajudar.'),
        ('Agendamento Visita', 'Confirmando visita ao imóvel {imovel} em {data} às {horario}. Aguardo sua confirmação.'),
        ('Pós‑visita', 'Oi {nome}, como foi a visita ao {imovel}? Caso tenha dúvidas, estou à disposição.'),
        ('Envio Proposta', 'Segue proposta para {imovel} conforme conversamos. Qualquer ajuste, me avise.'),
    ]
    for title, body in msgs:
        tmpl, _ = WhatsAppTemplate.objects.get_or_create(
            title=f"{DEMO_TAG} {title}",
            defaults={
                'content': body,
                'created_by': user,
                'is_active': True,
            },
        )
        templates.append(tmpl)
    return templates


class Command(BaseCommand):
    help = 'Seed fictitious data for Ricardo (São Luís – MA) com isolamento estrito de dados demo.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Remove apenas os dados explicitamente marcados pela carga demo seed_ricardo.',
        )
        parser.add_argument(
            '--allow-staging',
            action='store_true',
            help='Autoriza execução fora de SQLite local apenas quando ALLOW_DEMO_SEED=1 estiver no ambiente.',
        )

    def handle(self, *args, **options):
        _assert_safe_environment(options.get('allow_staging', False))

        if options['clear']:
            with transaction.atomic():
                demo_leads = PropertyLead.objects.filter(title__startswith=DEMO_TAG)
                demo_props = Property.objects.filter(
                    code__startswith=DEMO_PROP_PREFIX,
                    description__contains=DEMO_TAG,
                )
                demo_persons = Person.objects.filter(
                    models.Q(email__endswith=DEMO_EMAIL_DOMAIN)
                    | models.Q(lgpd_origin=DEMO_LGPD_ORIGIN)
                )

                PropertyVisit.objects.filter(key_notes=DEMO_TAG).delete()
                Activity.objects.filter(
                    models.Q(title__startswith=DEMO_TAG)
                    | models.Q(description__contains=DEMO_TAG)
                ).delete()

                safe_lead_ids = list(
                    demo_leads.filter(visits__isnull=True, activities__isnull=True)
                    .values_list('id', flat=True)
                    .distinct()
                )
                demo_leads_safe = PropertyLead.objects.filter(id__in=safe_lead_ids)
                InteractionLog.objects.filter(lead__in=demo_leads_safe).delete()
                demo_leads_safe.delete()

                safe_prop_ids = list(
                    demo_props.filter(
                        interested_leads__isnull=True,
                        visits__isnull=True,
                        activities__isnull=True,
                    )
                    .values_list('id', flat=True)
                    .distinct()
                )
                demo_props_safe = Property.objects.filter(id__in=safe_prop_ids)
                PropertyImage.objects.filter(
                    models.Q(image__icontains='seed_ricardo_')
                    | models.Q(property__in=demo_props_safe)
                ).delete()
                demo_props_safe.delete()

                safe_person_ids = list(
                    demo_persons.filter(leads__isnull=True, owned_properties__isnull=True)
                    .values_list('id', flat=True)
                    .distinct()
                )
                demo_persons_safe = Person.objects.filter(id__in=safe_person_ids)
                ClientPreference.objects.filter(person__in=demo_persons_safe).delete()
                demo_persons_safe.delete()

                WhatsAppTemplate.objects.filter(title__startswith=DEMO_TAG).delete()

                for demo_pipeline in Pipeline.objects.filter(name=DEMO_PIPELINE_NAME):
                    has_remaining_leads = PropertyLead.objects.filter(
                        models.Q(stage__pipeline=demo_pipeline) | models.Q(pipeline=demo_pipeline)
                    ).exists()
                    if not has_remaining_leads:
                        Stage.objects.filter(pipeline=demo_pipeline).delete()
                        demo_pipeline.delete()

            self.stdout.write(self.style.WARNING('Dados demo do seed_ricardo removidos com segurança.'))
            return

        user = get_or_create_ricardo()
        self.stdout.write(self.style.SUCCESS(f'Usuário Ricardo: {user.username}'))

        contacts = create_contacts(user)
        self.stdout.write(self.style.SUCCESS(f'Contatos demo processados: {len(contacts)}.'))

        owners = [c for c in contacts if c.client_type == 'owner'] or contacts
        properties = create_properties(user, owners)
        self.stdout.write(self.style.SUCCESS(f'Imóveis demo processados: {len(properties)}.'))

        pipeline = get_or_create_default_pipeline()
        self.stdout.write(self.style.SUCCESS(f'Pipeline "{pipeline.name}" pronto.'))

        leads = create_leads(user, contacts, properties, pipeline)
        self.stdout.write(self.style.SUCCESS(f'Leads demo processados: {len(leads)}.'))

        visits = create_visits(user, leads, properties)
        self.stdout.write(self.style.SUCCESS(f'Visitas demo processadas: {len(visits)}.'))

        activities = create_activities(user, leads, properties)
        self.stdout.write(self.style.SUCCESS(f'Atividades demo processadas: {len(activities)}.'))

        templates = create_whatsapp_templates(user)
        self.stdout.write(self.style.SUCCESS(f'Templates WhatsApp demo processados: {len(templates)}.'))

        self.stdout.write(self.style.SUCCESS('Seed concluído.'))
