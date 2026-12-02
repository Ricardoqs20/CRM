from django.db import migrations

from core.utils import normalize_phone


def backfill_person_phone_normalized(apps, schema_editor):
    """Preenche phone_normalized em lotes a partir de Person.phone sem materializar toda a tabela."""
    Person = apps.get_model('core', 'Person')
    db_alias = schema_editor.connection.alias
    batch_size = 500
    last_id = 0

    while True:
        batch = list(
            Person.objects.using(db_alias)
            .filter(id__gt=last_id)
            .order_by('id')[:batch_size]
        )
        if not batch:
            break
        last_id = batch[-1].id

        to_update = []
        for person in batch:
            expected = normalize_phone(person.phone)[:32]
            if (person.phone_normalized or '') != expected:
                person.phone_normalized = expected
                to_update.append(person)

        if to_update:
            Person.objects.using(db_alias).bulk_update(
                to_update,
                ['phone_normalized'],
                batch_size=batch_size,
            )


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0028_person_phone_normalized'),
    ]

    operations = [
        migrations.RunPython(
            backfill_person_phone_normalized,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
