import re

from django.db import migrations


def backfill_property_code_sequences(apps, schema_editor):
    Property = apps.get_model('core', 'Property')
    PropertyCodeSequence = apps.get_model('core', 'PropertyCodeSequence')

    pattern = re.compile(r'^([A-Za-z]{1,4})(\d+)$')
    max_by_key = {}

    for org_id, code in (
        Property.objects.exclude(organization_id__isnull=True)
        .values_list('organization_id', 'code')
        .iterator()
    ):
        cleaned = str(code or '').strip()
        match = pattern.fullmatch(cleaned)
        if not match:
            continue
        prefix = ''.join(ch for ch in match.group(1).upper() if ch.isascii() and ch.isalpha())[:4]
        if not prefix:
            continue
        num = int(match.group(2))
        key = (org_id, prefix)
        if num > max_by_key.get(key, 0):
            max_by_key[key] = num

    for (org_id, prefix), max_num in max_by_key.items():
        seq, created = PropertyCodeSequence.objects.get_or_create(
            organization_id=org_id,
            prefix=prefix,
            defaults={'last_number': max_num},
        )
        if not created and max_num > seq.last_number:
            seq.last_number = max_num
            seq.save(update_fields=['last_number'])


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0034_propertycodesequence_alter_property_code_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_property_code_sequences, migrations.RunPython.noop),
    ]
