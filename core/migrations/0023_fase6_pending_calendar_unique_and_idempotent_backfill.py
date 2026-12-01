import contextlib
from collections import defaultdict

from django.db import connections, migrations, models, transaction
from django.db.models import F
from django.utils import timezone


def _get_real_db_alias(schema_editor) -> str | None:
    """Retorna o alias real do banco se presente em django.db.connections; None para mocks."""
    if schema_editor is None:
        return None
    conn = getattr(schema_editor, 'connection', None)
    alias = getattr(conn, 'alias', None)
    if isinstance(alias, str) and alias in connections:
        return alias
    return None


def deduplicate_pending_calendar_deletions(apps, schema_editor):
    """
    Remove duplicatas pendentes (resolved=False) de PendingCalendarDeletion
    com mesma chave (user_id, google_event_id, calendar_id) antes da
    aplicação da UniqueConstraint parcial.
    """
    PendingCalendarDeletion = apps.get_model('core', 'PendingCalendarDeletion')
    db_alias = _get_real_db_alias(schema_editor)
    ctx = transaction.atomic(using=db_alias) if db_alias is not None else contextlib.nullcontext()

    with ctx:
        grouped = defaultdict(list)
        pending_rows = (
            PendingCalendarDeletion.objects
            .filter(resolved=False)
            .order_by('-updated_at', '-id')
        )
        for row in pending_rows:
            key = (row.user_id, row.google_event_id, row.calendar_id)
            grouped[key].append(row)

        for rows in grouped.values():
            if len(rows) <= 1:
                continue

            keeper = rows[0]
            duplicates = rows[1:]

            total_attempts = sum((item.attempts or 0) for item in rows)
            keeper_visit_id = keeper.visit_id
            if keeper_visit_id is None:
                for item in duplicates:
                    if item.visit_id is not None:
                        keeper_visit_id = item.visit_id
                        break

            keeper_last_error = keeper.last_error or ''
            if not keeper_last_error:
                for item in duplicates:
                    if item.last_error:
                        keeper_last_error = item.last_error
                        break

            keeper.attempts = total_attempts
            keeper.visit_id = keeper_visit_id
            keeper.last_error = keeper_last_error
            keeper.save(update_fields=['attempts', 'visit', 'last_error'])

            PendingCalendarDeletion.objects.filter(
                pk__in=[item.pk for item in duplicates]
            ).delete()


def _ensure_pending_calendar_unique_index(apps, schema_editor):
    """
    Cria de forma idempotente o índice único parcial em PendingCalendarDeletion
    após a deduplicação, permitindo retomada segura em bases parcialmente migradas.
    """
    if schema_editor is None:
        return
    conn = getattr(schema_editor, 'connection', None)
    if conn is None:
        return
    vendor = getattr(conn, 'vendor', '')
    table = schema_editor.quote_name('core_pendingcalendardeletion')
    idx = schema_editor.quote_name('uniq_pending_calendar_deletion_user_event_cal')
    col_user = schema_editor.quote_name('user_id')
    col_event = schema_editor.quote_name('google_event_id')
    col_cal = schema_editor.quote_name('calendar_id')
    col_resolved = schema_editor.quote_name('resolved')

    if vendor == 'postgresql':
        sql = (
            f"CREATE UNIQUE INDEX IF NOT EXISTS {idx} "
            f"ON {table} ({col_user}, {col_event}, {col_cal}) "
            f"WHERE NOT {col_resolved}"
        )
    else:
        sql = (
            f"CREATE UNIQUE INDEX IF NOT EXISTS {idx} "
            f"ON {table} ({col_user}, {col_event}, {col_cal}) "
            f"WHERE {col_resolved} = 0"
        )

    with conn.cursor() as cursor:
        cursor.execute(sql)


def _drop_pending_calendar_unique_index(apps, schema_editor):
    """Remove o índice único parcial de PendingCalendarDeletion na reversão."""
    if schema_editor is None:
        return
    conn = getattr(schema_editor, 'connection', None)
    if conn is None:
        return
    idx = schema_editor.quote_name('uniq_pending_calendar_deletion_user_event_cal')
    with conn.cursor() as cursor:
        cursor.execute(f"DROP INDEX IF EXISTS {idx}")


def _append_key_note(visit, note_text: str) -> None:
    existing_notes = visit.key_notes or ''
    if note_text not in existing_notes:
        combined = f"{existing_notes}\n{note_text}" if existing_notes else note_text
        visit.key_notes = combined[:255]


def ensure_webhook_default_and_reconcile_custody(apps, schema_editor):
    """
    Garante idempotência para bases vindas da 0012 ou de versões anteriores da 0021/0022:
    - Ajusta DEFAULT/NOT NULL de WebhookDelivery.status no PostgreSQL e executa backfill.
    - Reconcilia PropertyKeyCustody / PropertyVisit preservando a visita oficial da custódia.
    """
    WebhookDelivery = apps.get_model('core', 'WebhookDelivery')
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

    def _find_eligible_visit_for_custody(custody):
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

    db_alias = _get_real_db_alias(schema_editor)
    ctx = transaction.atomic(using=db_alias) if db_alias is not None else contextlib.nullcontext()

    with ctx:
        if schema_editor is not None and getattr(schema_editor.connection, 'vendor', '') == 'postgresql':
            table = schema_editor.quote_name(WebhookDelivery._meta.db_table)
            col = schema_editor.quote_name('status')
            with schema_editor.connection.cursor() as cursor:
                cursor.execute(f"ALTER TABLE {table} ALTER COLUMN {col} SET DEFAULT 'processed'")
                cursor.execute(f"ALTER TABLE {table} ALTER COLUMN {col} SET NOT NULL")

        WebhookDelivery.objects.filter(
            lead_id__isnull=False,
            lead_id_snapshot__isnull=True,
        ).update(
            lead_id_snapshot=F('lead_id'),
            status='processed',
        )
        WebhookDelivery.objects.exclude(status='processed').update(status='processed')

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
                    '[Reconciliação automática 0023] Custódia já devolvida segundo histórico de chaves.',
                )
                continue

            if custody.current_visit_id is None:
                chosen = _find_eligible_visit_for_custody(custody)
                if chosen is not None:
                    custody.current_visit_id = chosen.id
                    custody.save(update_fields=['current_visit'])
                    _mark_visits_returned(
                        custody.property_id,
                        now,
                        '[Reconciliação automática 0023] Custódia ativa vinculada à visita oficial do imóvel.',
                        exclude_visit_id=chosen.id,
                    )
                else:
                    _mark_visits_returned(
                        custody.property_id,
                        now,
                        '[Reconciliação automática 0023] Visita divergente ou já devolvida para custódia sem visita vinculada.',
                    )
                continue

            visit = PropertyVisit.objects.filter(pk=custody.current_visit_id).first()
            if visit is not None and custody.current_holder_id is not None and visit.agent_id != custody.current_holder_id:
                custody.current_visit_id = None
                replacement = _find_eligible_visit_for_custody(custody)
                if replacement is not None:
                    custody.current_visit_id = replacement.id
                    custody.save(update_fields=['current_visit'])
                    _mark_visits_returned(
                        custody.property_id,
                        now,
                        '[Reconciliação automática 0023] Visita divergente substituída pela visita oficial do detentor atual.',
                        exclude_visit_id=replacement.id,
                    )
                else:
                    custody.save(update_fields=['current_visit'])
                    _mark_visits_returned(
                        custody.property_id,
                        now,
                        '[Reconciliação automática 0023] Visita vinculada pertence a outro corretor e foi marcada como devolvida.',
                    )
                continue

            if visit is not None:
                last_visit_mov = (
                    PropertyKeyMovement.objects
                    .filter(visit_id=visit.id)
                    .order_by('-created_at', '-id')
                    .first()
                )
                if last_visit_mov and last_visit_mov.action == 'return':
                    resolved_returned_at = custody.returned_at or last_visit_mov.created_at or now
                    custody.status = 'available'
                    custody.current_holder_id = None
                    custody.current_visit_id = None
                    custody.returned_at = resolved_returned_at
                    custody.save(update_fields=['status', 'current_holder', 'current_visit', 'returned_at'])
                    _mark_visits_returned(
                        custody.property_id,
                        resolved_returned_at,
                        '[Reconciliação automática 0023] Visita oficial já possui devolução registrada no histórico de chaves.',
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
                '[Reconciliação automática 0023] Custódia ativa vinculada à visita oficial do imóvel.',
                exclude_visit_id=custody.current_visit_id,
            )

        for custody in PropertyKeyCustody.objects.exclude(status='with_agent'):
            _mark_visits_returned(
                custody.property_id,
                custody.returned_at or custody.updated_at or now,
                '[Reconciliação automática 0023] Custódia já registrada em estado posterior no imóvel.',
            )


class Migration(migrations.Migration):

    atomic = False

    dependencies = [
        ('core', '0022_fase4b_pending_calendar_and_webhook_terminal'),
    ]

    operations = [
        migrations.RunPython(deduplicate_pending_calendar_deletions, migrations.RunPython.noop),
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.RunPython(
                    _ensure_pending_calendar_unique_index,
                    reverse_code=_drop_pending_calendar_unique_index,
                ),
            ],
            state_operations=[
                migrations.AddConstraint(
                    model_name='pendingcalendardeletion',
                    constraint=models.UniqueConstraint(
                        condition=models.Q(('resolved', False)),
                        fields=('user', 'google_event_id', 'calendar_id'),
                        name='uniq_pending_calendar_deletion_user_event_cal',
                    ),
                ),
            ],
        ),
        migrations.RunPython(ensure_webhook_default_and_reconcile_custody, migrations.RunPython.noop),
    ]
