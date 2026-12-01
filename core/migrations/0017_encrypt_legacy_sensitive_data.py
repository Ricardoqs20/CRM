import logging

from django.db import migrations

from core.crypto import decrypt_value, is_encrypted, reencrypt_value

logger = logging.getLogger(__name__)


def encrypt_legacy_sensitive_data_forward(apps, schema_editor):
    """
    Cifra registros legados em texto plano de CPF/documento/CNPJ/tokens OAuth
    em lotes paginados por ID (de forma idempotente), validando valores já
    prefixados com decrypt_value() e adiando colunas varchar(255) cujo
    ciphertext exceda 255 caracteres para a migração 0021 (TextField).
    """
    batch_size = 500
    targets = [
        ('core_person', ('document', 'cpf'), 255),
        ('core_company', ('cnpj',), 255),
        ('core_calendarintegration', ('google_access_token', 'google_refresh_token'), None),
    ]

    connection = schema_editor.connection
    quote_name = schema_editor.quote_name
    quoted_id = quote_name('id')

    with connection.cursor() as cursor:
        for table_name, columns, max_len in targets:
            quoted_table = quote_name(table_name)
            quoted_cols = ', '.join(quote_name(col) for col in columns)
            last_id = 0

            while True:
                cursor.execute(
                    f"SELECT {quoted_id}, {quoted_cols} FROM {quoted_table} "
                    f"WHERE {quoted_id} > %s ORDER BY {quoted_id} LIMIT {batch_size}",
                    [last_id],
                )
                rows = cursor.fetchall()
                if not rows:
                    break

                last_id = rows[-1][0]

                for row in rows:
                    row_id = row[0]
                    updates = {}
                    for idx, col in enumerate(columns, start=1):
                        raw_val = row[idx]
                        if raw_val in (None, ''):
                            continue
                        text_val = str(raw_val)
                        if is_encrypted(text_val):
                            decrypt_value(text_val)
                            continue

                        new_cipher, changed = reencrypt_value(text_val)
                        if changed and new_cipher:
                            if max_len is not None and len(new_cipher) > max_len:
                                logger.warning(
                                    'Valor cifrado excede %d caracteres em %s.%s (id=%s); '
                                    'adiando cifragem para a migração 0021.',
                                    max_len,
                                    table_name,
                                    col,
                                    row_id,
                                )
                                continue
                            updates[col] = new_cipher

                    if updates:
                        set_clause = ', '.join(f"{quote_name(col)} = %s" for col in updates)
                        params = list(updates.values()) + [row_id]
                        cursor.execute(
                            f"UPDATE {quoted_table} SET {set_clause} WHERE {quoted_id} = %s",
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
