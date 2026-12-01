from django.db import migrations

from core.crypto import is_encrypted, reencrypt_value


def encrypt_legacy_sensitive_data_forward(apps, schema_editor):
    """
    Cifra registros legados em texto plano de CPF/documento/CNPJ/tokens OAuth
    (de forma idempotente) e marca templates legados sem autor (created_by IS NULL)
    como globais da imobiliária (is_global=True).
    """
    WhatsAppTemplate = apps.get_model('core', 'WhatsAppTemplate')
    WhatsAppTemplate.objects.filter(created_by__isnull=True, is_global=False).update(is_global=True)

    targets = [
        ('core_person', ('document', 'cpf')),
        ('core_company', ('cnpj',)),
        ('core_calendarintegration', ('google_access_token', 'google_refresh_token')),
    ]

    connection = schema_editor.connection
    quote_name = schema_editor.quote_name

    with connection.cursor() as cursor:
        for table_name, columns in targets:
            quoted_table = quote_name(table_name)
            quoted_cols = ', '.join(quote_name(col) for col in columns)
            cursor.execute(f"SELECT {quote_name('id')}, {quoted_cols} FROM {quoted_table}")
            rows = cursor.fetchall()

            for row in rows:
                row_id = row[0]
                updates = {}
                for idx, col in enumerate(columns, start=1):
                    raw_val = row[idx]
                    if raw_val in (None, ''):
                        continue
                    text_val = str(raw_val)
                    if not is_encrypted(text_val):
                        new_cipher, changed = reencrypt_value(text_val)
                        if changed:
                            updates[col] = new_cipher

                if updates:
                    set_clause = ', '.join(f"{quote_name(col)} = %s" for col in updates)
                    params = list(updates.values()) + [row_id]
                    cursor.execute(
                        f"UPDATE {quoted_table} SET {set_clause} WHERE {quote_name('id')} = %s",
                        params,
                    )


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0016_fase2a_lgpd_crypto_consent_and_templates'),
    ]

    operations = [
        migrations.RunPython(
            encrypt_legacy_sensitive_data_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
