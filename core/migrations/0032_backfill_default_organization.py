from django.db import migrations


DEFAULT_ORG_NAME = 'Imobiliária Padrão'


def backfill_default_organization(apps, schema_editor):
    Organization = apps.get_model('core', 'Organization')
    Team = apps.get_model('core', 'Team')
    UserProfile = apps.get_model('core', 'UserProfile')
    WhatsAppTemplate = apps.get_model('core', 'WhatsAppTemplate')
    Person = apps.get_model('core', 'Person')
    Property = apps.get_model('core', 'Property')
    PropertyLead = apps.get_model('core', 'PropertyLead')
    PropertyVisit = apps.get_model('core', 'PropertyVisit')
    Activity = apps.get_model('core', 'Activity')

    default_org = (
        Organization.objects.filter(name=DEFAULT_ORG_NAME)
        .order_by('id')
        .first()
    )
    if default_org is None:
        default_org = Organization.objects.create(
            name=DEFAULT_ORG_NAME,
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )

    for model_cls in (
        Team,
        UserProfile,
        WhatsAppTemplate,
        Person,
        Property,
        PropertyLead,
        PropertyVisit,
        Activity,
    ):
        model_cls.objects.filter(organization__isnull=True).update(organization=default_org)


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0031_organization_multitenant'),
    ]

    operations = [
        migrations.RunPython(backfill_default_organization, migrations.RunPython.noop),
    ]
