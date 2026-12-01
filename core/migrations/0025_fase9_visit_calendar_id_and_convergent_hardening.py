import re

from django.db import connection, migrations, models
from django.db.models import F
from django.utils import timezone

from core.crypto import DecryptionError, compute_blind_index, decrypt_value


def _ensure_postgres_property_defaults(schema_editor) -> None:
    """
    Garante no PostgreSQL que as 5 colunas NOT NULL de core_property adicionadas na 0024
    tenham DEFAULT persistente e ausência de NULLs legados.
    """
    if schema_editor is None:
        return
    conn = getattr(schema_editor, 'connection', None)
    if getattr(conn, 'vendor', '') != 'postgresql':
        return

    quote_name = schema_editor.quote_name
    table = quote_name('core_property')
    column_specs = [
        ('cep', "''"),
        ('observations', "''"),
        ('sun_position', "''"),
        ('share_with_team', 'FALSE'),
        ('external_features', "'[]'::jsonb"),
    ]
    with conn.cursor() as cursor:
        for col_name, default_expr in column_specs:
            col = quote_name(col_name)
            cursor.execute(f"UPDATE {table} SET {col} = {default_expr} WHERE {col} IS NULL")
            cursor.execute(f"ALTER TABLE {table} ALTER COLUMN {col} SET DEFAULT {default_expr}")
            cursor.execute(f"ALTER TABLE {table} ALTER COLUMN {col} SET NOT NULL")


def _backfill_property_cep_and_sun_position(apps) -> None:
    """
    Preenche Property.cep a partir de zip_code legado e sun_position='morning_sun'
    quando morning_sun=True, sem sobrescrever valores já existentes.
    """
    Property = apps.get_model('core', 'Property')

    for prop in (
        Property.objects
        .filter(cep='')
        .exclude(zip_code__isnull=True)
        .exclude(zip_code='')
        .only('id', 'zip_code')
        .iterator(chunk_size=500)
    ):
        raw_zip = str(prop.zip_code or '').strip()
        if not raw_zip:
            continue
        digits = re.sub(r'\D', '', raw_zip)
        formatted_cep = f'{digits[:5]}-{digits[5:]}' if len(digits) == 8 else raw_zip[:9]
        if formatted_cep:
            Property.objects.filter(pk=prop.pk, cep='').update(cep=formatted_cep)

    Property.objects.filter(sun_position='', morning_sun=True).update(sun_position='morning_sun')


def _append_key_note(visit, note_text: str) -> None:
    existing_notes = visit.key_notes or ''
    if note_text not in existing_notes:
        combined = f"{existing_notes}\n{note_text}" if existing_notes else note_text
        visit.key_notes = combined[:255]


def _reconcile_key_custody(apps) -> None:
    """
    Reconcilia de forma idempotente PropertyKeyCustody, PropertyVisit e PropertyKeyMovement,
    desassociando visitas de corretores divergentes ou já devolvidas.
    """
    PropertyVisit = apps.get_model('core', 'PropertyVisit')
    PropertyKeyCustody = apps.get_model('core', 'PropertyKeyCustody')
    PropertyKeyMovement = apps.get_model('core', 'PropertyKeyMovement')
    now = timezone.now()

    def _mark_visits_returned(property_id, returned_at, note_text: str, *, exclude_visit_id=None) -> None:
        qs = PropertyVisit.objects.filter(visit_property_id=property_id, key_status='with_agent')
        if exclude_visit_id is not None:
            qs = qs.exclude(pk=exclude_visit_id)
        for stale_visit in qs:
            stale_visit.key_status = 'returned'
            stale_visit.key_returned_at = stale_visit.key_returned_at or returned_at
            _append_key_note(stale_visit, note_text)
            stale_visit.save(update_fields=['key_status', 'key_returned_at', 'key_notes'])

    def _find_eligible_visit(custody):
        if custody.current_holder_id is None:
            return None
        candidate_visits = (
            PropertyVisit.objects
            .filter(
                visit_property_id=custody.property_id,
                key_status='with_agent',
                agent_id=custody.current_holder_id,
            )
            .order_by(F('key_withdrawn_at').desc(nulls_last=True), '-scheduled_date', '-id')
        )
        for candidate in candidate_visits:
            last_candidate_mov = (
                PropertyKeyMovement.objects
                .filter(visit_id=candidate.id)
                .order_by('-created_at', '-id')
                .first()
            )
            if last_candidate_mov and last_candidate_mov.action == 'return':
                continue
            return candidate
        return None

    for custody in PropertyKeyCustody.objects.filter(status='with_agent'):
        last_mov = (
            PropertyKeyMovement.objects
            .filter(custody_id=custody.pk)
            .order_by('-created_at', '-id')
            .first()
        )
        returned_after_withdraw = bool(
            custody.returned_at
            and (not custody.withdrawn_at or custody.returned_at >= custody.withdrawn_at)
        )
        if (last_mov and last_mov.action == 'return') or returned_after_withdraw:
            resolved_returned_at = custody.returned_at or (last_mov.created_at if last_mov else now)
            custody.status = 'available'
            custody.current_holder_id = None
            custody.current_visit_id = None
            custody.returned_at = resolved_returned_at
            custody.save(update_fields=['status', 'current_holder', 'current_visit', 'returned_at'])
            _mark_visits_returned(
                custody.property_id,
                resolved_returned_at,
                '[Reconciliação automática 0025] Custódia já devolvida segundo histórico de chaves.',
            )
            continue

        if custody.current_visit_id is None:
            chosen = _find_eligible_visit(custody)
            if chosen is not None:
                custody.current_visit_id = chosen.id
                custody.save(update_fields=['current_visit'])
                _mark_visits_returned(
                    custody.property_id,
                    now,
                    '[Reconciliação automática 0025] Custódia ativa vinculada à visita oficial do imóvel.',
                    exclude_visit_id=chosen.id,
                )
            else:
                _mark_visits_returned(
                    custody.property_id,
                    now,
                    '[Reconciliação automática 0025] Visita divergente ou já devolvida para custódia sem visita vinculada.',
                )
            continue

        visit = PropertyVisit.objects.filter(pk=custody.current_visit_id).first()
        visit_has_return = False
        if visit is not None:
            last_visit_mov = (
                PropertyKeyMovement.objects
                .filter(visit_id=visit.id)
                .order_by('-created_at', '-id')
                .first()
            )
            visit_has_return = bool(last_visit_mov and last_visit_mov.action == 'return')

        agent_divergent = bool(
            visit is not None
            and custody.current_holder_id is not None
            and visit.agent_id != custody.current_holder_id
        )

        if visit is None or agent_divergent or visit_has_return:
            custody.current_visit_id = None
            replacement = _find_eligible_visit(custody)
            if replacement is not None:
                custody.current_visit_id = replacement.id
                custody.save(update_fields=['current_visit'])
                _mark_visits_returned(
                    custody.property_id,
                    now,
                    '[Reconciliação automática 0025] Visita divergente ou devolvida substituída pela visita oficial do detentor atual.',
                    exclude_visit_id=replacement.id,
                )
            else:
                custody.save(update_fields=['current_visit'])
                _mark_visits_returned(
                    custody.property_id,
                    now,
                    '[Reconciliação automática 0025] Visita divergente ou já devolvida desassociada da custódia ativa.',
                )
            continue

        if visit.key_status == 'returned':
            visit.key_status = 'with_agent'
            visit.key_returned_at = None
            visit.key_withdrawn_at = (
                visit.key_withdrawn_at
                or custody.withdrawn_at
                or visit.scheduled_date
                or now
            )
            visit.save(update_fields=['key_status', 'key_returned_at', 'key_withdrawn_at'])

        _mark_visits_returned(
            custody.property_id,
            now,
            '[Reconciliação automática 0025] Custódia ativa vinculada à visita oficial do imóvel.',
            exclude_visit_id=custody.current_visit_id,
        )

    for custody in PropertyKeyCustody.objects.exclude(status='with_agent'):
        _mark_visits_returned(
            custody.property_id,
            custody.returned_at or custody.updated_at or now,
            '[Reconciliação automática 0025] Custódia já registrada em estado posterior no imóvel.',
        )


def _compute_expected_hash_update(raw_val, cur_hash) -> str | None:
    """Decifra valor e retorna o novo blind index caso divirja do armazenado; None se idêntico ou ilegível."""
    if raw_val in (None, ''):
        plain_val = ''
    else:
        try:
            plain_val = decrypt_value(raw_val)
        except DecryptionError:
            return None
    expected_hash = compute_blind_index(plain_val) if plain_val else ''
    if expected_hash != (cur_hash or ''):
        return expected_hash
    return None


def _reindex_person_blind_indexes(schema_editor) -> None:
    """
    Reindexa document_hash e cpf_hash em lotes de 500 registros por ID em core_person
    usando compute_blind_index, atualizando apenas colunas divergentes.
    """
    batch_size = 500
    conn = schema_editor.connection if schema_editor is not None else connection
    if conn is None:
        return
    quote_name = schema_editor.quote_name if schema_editor is not None else conn.ops.quote_name

    person_table = quote_name('core_person')
    col_id = quote_name('id')
    col_doc = quote_name('document')
    col_cpf = quote_name('cpf')
    col_doc_hash = quote_name('document_hash')
    col_cpf_hash = quote_name('cpf_hash')
    last_id = 0

    with conn.cursor() as cursor:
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

                new_doc_hash = _compute_expected_hash_update(raw_doc, cur_doc_hash)
                if new_doc_hash is not None:
                    updates['document_hash'] = new_doc_hash

                new_cpf_hash = _compute_expected_hash_update(raw_cpf, cur_cpf_hash)
                if new_cpf_hash is not None:
                    updates['cpf_hash'] = new_cpf_hash

                if updates:
                    set_clause = ', '.join(f"{quote_name(col)} = %s" for col in updates)
                    params = list(updates.values()) + [row_id]
                    cursor.execute(
                        f"UPDATE {person_table} SET {set_clause} WHERE {col_id} = %s",
                        params,
                    )


def convergent_hardening_0025(apps, schema_editor):
    """
    Executa endurecimento convergente e idempotente da Fase 9:
    (a) DEFAULT persistente + NOT NULL no PostgreSQL para colunas de core_property;
    (b) Backfill idempotente de Property.cep e Property.sun_position;
    (c) Reconciliação de PropertyKeyCustody e PropertyVisit;
    (d) Reindexação HMAC em lotes por ID de core_person.
    """
    _ensure_postgres_property_defaults(schema_editor)
    _backfill_property_cep_and_sun_position(apps)
    _reconcile_key_custody(apps)
    _reindex_person_blind_indexes(schema_editor)


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0024_fase7_properties_teams_features_and_cep'),
    ]

    operations = [
        migrations.AddField(
            model_name='propertyvisit',
            name='google_calendar_id',
            field=models.CharField(
                blank=True,
                db_default='',
                default='',
                max_length=255,
                verbose_name='ID do Calendário no Google Agenda',
            ),
        ),
        migrations.RunPython(convergent_hardening_0025, reverse_code=migrations.RunPython.noop),
    ]
