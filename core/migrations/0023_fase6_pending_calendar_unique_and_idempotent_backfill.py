from collections import defaultdict

from django.db import migrations, models
from django.db.models import F
from django.utils import timezone


def deduplicate_pending_calendar_deletions(apps, schema_editor):
    """
    Remove duplicatas pendentes (resolved=False) de PendingCalendarDeletion
    com mesma chave (user_id, google_event_id, calendar_id) antes da
    aplicação da UniqueConstraint parcial.
    """
    PendingCalendarDeletion = apps.get_model('core', 'PendingCalendarDeletion')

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

    PropertyVisit = apps.get_model('core', 'PropertyVisit')
    PropertyKeyCustody = apps.get_model('core', 'PropertyKeyCustody')
    now = timezone.now()

    for custody in PropertyKeyCustody.objects.filter(status='with_agent', current_visit_id__isnull=False):
        visit = PropertyVisit.objects.filter(pk=custody.current_visit_id).first()
        if visit is not None and visit.key_status == 'returned':
            visit.key_status = 'with_agent'
            visit.key_returned_at = None
            visit.key_withdrawn_at = (
                visit.key_withdrawn_at
                or custody.withdrawn_at
                or visit.scheduled_date
                or now
            )
            visit.save(update_fields=['key_status', 'key_returned_at', 'key_withdrawn_at'])

        other_active_visits = (
            PropertyVisit.objects
            .filter(visit_property_id=custody.property_id, key_status='with_agent')
            .exclude(pk=custody.current_visit_id)
        )
        for other_visit in other_active_visits:
            other_visit.key_status = 'returned'
            other_visit.key_returned_at = other_visit.key_returned_at or now
            _append_key_note(
                other_visit,
                '[Reconciliação automática 0023] Custódia ativa vinculada à visita oficial do imóvel.',
            )
            other_visit.save(update_fields=['key_status', 'key_returned_at', 'key_notes'])

    for custody in PropertyKeyCustody.objects.exclude(status='with_agent'):
        stale_visits = PropertyVisit.objects.filter(
            visit_property_id=custody.property_id,
            key_status='with_agent',
        )
        for stale_visit in stale_visits:
            stale_visit.key_status = 'returned'
            stale_visit.key_returned_at = stale_visit.key_returned_at or custody.updated_at or now
            _append_key_note(
                stale_visit,
                '[Reconciliação automática 0023] Custódia já registrada em estado posterior no imóvel.',
            )
            stale_visit.save(update_fields=['key_status', 'key_returned_at', 'key_notes'])


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0022_fase4b_pending_calendar_and_webhook_terminal'),
    ]

    operations = [
        migrations.RunPython(deduplicate_pending_calendar_deletions, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name='pendingcalendardeletion',
            constraint=models.UniqueConstraint(
                condition=models.Q(('resolved', False)),
                fields=('user', 'google_event_id', 'calendar_id'),
                name='uniq_pending_calendar_deletion_user_event_cal',
            ),
        ),
        migrations.RunPython(ensure_webhook_default_and_reconcile_custody, migrations.RunPython.noop),
    ]
