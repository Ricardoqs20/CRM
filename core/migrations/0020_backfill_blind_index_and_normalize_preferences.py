from django.db import migrations

from core.crypto import compute_blind_index, decrypt_value


def backfill_blind_index_and_normalize_preferences(apps, schema_editor):
    """
    1. Normaliza valores legados divergentes de ClientPreference.payment_method
       ('trade_in' -> 'exchange', 'installment' -> 'installments').
    2. Preenche document_hash e cpf_hash (blind index HMAC) para contatos existentes
       de forma idempotente sem alterar os valores cifrados originais.
    """
    ClientPreference = apps.get_model('core', 'ClientPreference')
    ClientPreference.objects.filter(payment_method='trade_in').update(payment_method='exchange')
    ClientPreference.objects.filter(payment_method='installment').update(payment_method='installments')

    connection = schema_editor.connection
    quote_name = schema_editor.quote_name
    table = quote_name('core_person')
    col_id = quote_name('id')
    col_doc = quote_name('document')
    col_cpf = quote_name('cpf')
    col_doc_hash = quote_name('document_hash')
    col_cpf_hash = quote_name('cpf_hash')

    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT {col_id}, {col_doc}, {col_cpf}, {col_doc_hash}, {col_cpf_hash} FROM {table}"
        )
        rows = cursor.fetchall()

        for row_id, raw_doc, raw_cpf, cur_doc_hash, cur_cpf_hash in rows:
            plain_doc = decrypt_value(raw_doc) if raw_doc else ''
            plain_cpf = decrypt_value(raw_cpf) if raw_cpf else ''
            expected_doc_hash = compute_blind_index(plain_doc) if plain_doc else ''
            expected_cpf_hash = compute_blind_index(plain_cpf) if plain_cpf else ''

            if expected_doc_hash != (cur_doc_hash or '') or expected_cpf_hash != (cur_cpf_hash or ''):
                cursor.execute(
                    f"UPDATE {table} SET {col_doc_hash} = %s, {col_cpf_hash} = %s WHERE {col_id} = %s",
                    [expected_doc_hash, expected_cpf_hash, row_id],
                )


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0019_fase3a_indexes_blind_index_and_preferences'),
    ]

    operations = [
        migrations.RunPython(
            backfill_blind_index_and_normalize_preferences,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
