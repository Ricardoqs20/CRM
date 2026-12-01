import core.crypto
from django.db import migrations
from django.db.models import F

from core.crypto import compute_blind_index, decrypt_value, is_encrypted, reencrypt_value


def _encrypt_or_validate(raw_val) -> tuple[str | None, str]:
    """
    Valida valor já cifrado (ou cifra valor em texto plano via reencrypt_value).
    Retorna (novo_valor_para_gravar_ou_None, texto_plano).
    """
    if raw_val in (None, ''):
        return None, ''
    text_val = str(raw_val)
    if is_encrypted(text_val):
        return None, decrypt_value(text_val)
    plain_val = decrypt_value(text_val)
    new_cipher, changed = reencrypt_value(text_val)
    return (new_cipher if changed else None), plain_val


def _backfill_remaining_documents(schema_editor) -> None:
    """
    Varre core_person e core_company em lotes por ID após ampliação para TextField,
    cifrando valores remanescentes sem prefixo enc:: e recalculando blind indexes divergentes.
    """
    batch_size = 500
    connection = schema_editor.connection
    quote_name = schema_editor.quote_name
    col_id = quote_name('id')

    with connection.cursor() as cursor:
        person_table = quote_name('core_person')
        col_doc = quote_name('document')
        col_cpf = quote_name('cpf')
        col_doc_hash = quote_name('document_hash')
        col_cpf_hash = quote_name('cpf_hash')
        last_id = 0

        while True:
            cursor.execute(
                f"SELECT {col_id}, {col_doc}, {col_cpf}, {col_doc_hash}, {col_cpf_hash} "
                f"FROM {person_table} WHERE {col_id} > %s ORDER BY {col_id} LIMIT {batch_size}",
                [last_id],
            )
            rows = cursor.fetchall()
            if not rows:
                break

            last_id = rows[-1][0]
            for row_id, raw_doc, raw_cpf, cur_doc_hash, cur_cpf_hash in rows:
                updates = {}

                new_doc, plain_doc = _encrypt_or_validate(raw_doc)
                if new_doc is not None:
                    updates['document'] = new_doc
                expected_doc_hash = compute_blind_index(plain_doc) if plain_doc else ''
                if expected_doc_hash != (cur_doc_hash or ''):
                    updates['document_hash'] = expected_doc_hash

                new_cpf, plain_cpf = _encrypt_or_validate(raw_cpf)
                if new_cpf is not None:
                    updates['cpf'] = new_cpf
                expected_cpf_hash = compute_blind_index(plain_cpf) if plain_cpf else ''
                if expected_cpf_hash != (cur_cpf_hash or ''):
                    updates['cpf_hash'] = expected_cpf_hash

                if updates:
                    set_clause = ', '.join(f"{quote_name(col)} = %s" for col in updates)
                    params = list(updates.values()) + [row_id]
                    cursor.execute(
                        f"UPDATE {person_table} SET {set_clause} WHERE {col_id} = %s",
                        params,
                    )

        company_table = quote_name('core_company')
        col_cnpj = quote_name('cnpj')
        last_id = 0

        while True:
            cursor.execute(
                f"SELECT {col_id}, {col_cnpj} FROM {company_table} "
                f"WHERE {col_id} > %s ORDER BY {col_id} LIMIT {batch_size}",
                [last_id],
            )
            rows = cursor.fetchall()
            if not rows:
                break

            last_id = rows[-1][0]
            for row_id, raw_cnpj in rows:
                new_cnpj, _ = _encrypt_or_validate(raw_cnpj)
                if new_cnpj is not None:
                    cursor.execute(
                        f"UPDATE {company_table} SET {col_cnpj} = %s WHERE {col_id} = %s",
                        [new_cnpj, row_id],
                    )


def _backfill_legacy_key_custody(apps) -> None:
    """
    Popula PropertyKeyCustody e PropertyKeyMovement de forma idempotente para
    visitas legadas com key_status='with_agent', usando a visita mais recente por imóvel.
    """
    PropertyVisit = apps.get_model('core', 'PropertyVisit')
    PropertyKeyCustody = apps.get_model('core', 'PropertyKeyCustody')
    PropertyKeyMovement = apps.get_model('core', 'PropertyKeyMovement')

    seen_property_ids: set[int] = set()
    visits = (
        PropertyVisit.objects
        .filter(key_status='with_agent')
        .order_by(
            'visit_property_id',
            F('key_withdrawn_at').desc(nulls_last=True),
            '-scheduled_date',
            '-id',
        )
        .iterator(chunk_size=200)
    )

    for visit in visits:
        if visit.visit_property_id in seen_property_ids:
            continue
        seen_property_ids.add(visit.visit_property_id)

        effective_withdrawn_at = visit.key_withdrawn_at or visit.scheduled_date or visit.created_at
        custody, created = PropertyKeyCustody.objects.get_or_create(
            property_id=visit.visit_property_id,
        )

        if created or custody.status != 'with_agent' or custody.current_visit_id is None:
            custody.status = 'with_agent'
            custody.current_holder_id = visit.agent_id
            custody.current_visit_id = visit.id
            custody.withdrawn_at = effective_withdrawn_at
            custody.save(update_fields=[
                'status',
                'current_holder',
                'current_visit',
                'withdrawn_at',
                'updated_at',
            ])

        if not PropertyKeyMovement.objects.filter(
            custody=custody,
            visit_id=visit.id,
            action='withdraw',
        ).exists():
            PropertyKeyMovement.objects.create(
                custody=custody,
                property_id=visit.visit_property_id,
                visit_id=visit.id,
                action='withdraw',
                actor_id=visit.agent_id,
                holder_id=visit.agent_id,
                notes='Backfill automático de chave em circulação (migração 0021)',
            )


def backfill_documents_and_legacy_key_custody(apps, schema_editor):
    """
    Executa o backfill pós-ampliação para TextField de documentos/blind indexes
    e o backfill idempotente de custódia de chaves em circulação (A22).
    """
    _backfill_remaining_documents(schema_editor)
    _backfill_legacy_key_custody(apps)


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0020_backfill_blind_index_and_normalize_preferences'),
    ]

    operations = [
        migrations.AlterField(
            model_name='person',
            name='document',
            field=core.crypto.EncryptedTextField(blank=True, null=True, verbose_name='CPF / CNPJ'),
        ),
        migrations.AlterField(
            model_name='person',
            name='cpf',
            field=core.crypto.EncryptedTextField(blank=True, null=True, verbose_name='CPF'),
        ),
        migrations.AlterField(
            model_name='company',
            name='cnpj',
            field=core.crypto.EncryptedTextField(blank=True, null=True, verbose_name='CNPJ'),
        ),
        migrations.RunPython(
            backfill_documents_and_legacy_key_custody,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
