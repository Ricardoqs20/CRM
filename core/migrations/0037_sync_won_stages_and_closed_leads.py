import re
import unicodedata

from django.db import migrations
from django.utils import timezone


def _normalize_label(value: str) -> str:
    ascii_text = (
        unicodedata.normalize('NFKD', str(value or ''))
        .encode('ascii', 'ignore')
        .decode('ascii')
        .strip()
        .lower()
    )
    return re.sub(r'^\d+\.\s*', '', ascii_text)


def sync_won_stages_and_closed_leads(apps, schema_editor):
    Stage = apps.get_model('core', 'Stage')
    PropertyLead = apps.get_model('core', 'PropertyLead')

    for stg in Stage.objects.filter(stage_type='open'):
        norm_name = _normalize_label(stg.name)
        if norm_name.startswith('fechado') or norm_name == 'ganho':
            stg.stage_type = 'won'
            stg.save(update_fields=['stage_type'])

    now = timezone.now()
    for lead in PropertyLead.objects.filter(stage__stage_type='won').iterator():
        changed_fields = []
        if lead.status != 'won':
            lead.status = 'won'
            changed_fields.append('status')
        if not lead.closed_at:
            lead.closed_at = lead.updated_at or lead.created_at or now
            changed_fields.append('closed_at')
        if lead.lost_reason:
            lead.lost_reason = ''
            changed_fields.append('lost_reason')
        if lead.closed_value is None and lead.budget and lead.budget > 0:
            lead.closed_value = lead.budget
            changed_fields.append('closed_value')
        if changed_fields:
            lead.save(update_fields=changed_fields)


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0036_propertylead_closed_property_and_more'),
    ]

    operations = [
        migrations.RunPython(
            sync_won_stages_and_closed_leads,
            migrations.RunPython.noop,
        ),
    ]
