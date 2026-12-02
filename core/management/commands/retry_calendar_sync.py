from django.core.management.base import BaseCommand

from core.calendar_sync import retry_pending_calendar_syncs


class Command(BaseCommand):
    help = 'Reprocessa sincronizações pendentes ou com falha transitória no Google Agenda.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--force',
            action='store_true',
            default=False,
            help='Ignora a janela de backoff e tenta reprocessar todas as pendências imediatamente.',
        )
        parser.add_argument(
            '--limit',
            type=int,
            default=100,
            help='Quantidade máxima de visitas processadas por execução (padrão: 100).',
        )

    def handle(self, *args, **options):
        force = bool(options.get('force'))
        limit = int(options.get('limit') or 100)
        summary = retry_pending_calendar_syncs(force=force, limit=limit)
        self.stdout.write(
            self.style.SUCCESS(
                f"Sincronização Google Agenda: processadas={summary['processed']} | "
                f"sincronizadas={summary['synced']} | pendentes={summary['still_pending']} | "
                f"exclusoes_resolvidas={summary['resolved_deletions']}"
            )
        )
