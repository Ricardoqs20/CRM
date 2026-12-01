import logging
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction
from core.crypto import DecryptionError, ENC_PREFIX, reencrypt_value

logger = logging.getLogger(__name__)

SENSITIVE_TARGETS = (
    ('core_person', ('document', 'cpf')),
    ('core_company', ('cnpj',)),
    ('core_calendarintegration', ('google_access_token', 'google_refresh_token')),
)


class Command(BaseCommand):
    help = (
        'Inspeciona e recifra campos sensíveis em repouso (CPF, CNPJ e tokens OAuth) '
        'para a chave e versão criptográfica ativa.'
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run',
            action='store_true',
            default=False,
            help='Executa apenas simulação e diagnóstico sem alterar registros no banco.',
        )

    def handle(self, *args, **options):
        dry_run = bool(options.get('dry_run'))
        quote_name = connection.ops.quote_name

        total_checked = 0
        reencrypted = 0
        already_current = 0
        failed = 0
        pending_updates: list[tuple[str, str, list[tuple[str, int]]]] = []

        with connection.cursor() as cursor:
            for table, columns in SENSITIVE_TARGETS:
                q_table = quote_name(table)
                for column in columns:
                    q_col = quote_name(column)
                    cursor.execute(
                        f"SELECT id, {q_col} FROM {q_table} "
                        f"WHERE {q_col} IS NOT NULL AND {q_col} != '' ORDER BY id"
                    )
                    rows = cursor.fetchall()
                    col_updates: list[tuple[str, int]] = []

                    for row_id, raw_val in rows:
                        total_checked += 1
                        try:
                            new_val, changed = reencrypt_value(raw_val)
                        except DecryptionError:
                            failed += 1
                            msg = (
                                f'Falha de decifragem em {table}.{column} (id={row_id}): '
                                'verifique FIELD_ENCRYPTION_KEYS / FIELD_ENCRYPTION_KEY.'
                            )
                            logger.error(msg)
                            self.stderr.write(self.style.ERROR(msg))
                            continue

                        if changed:
                            reencrypted += 1
                            col_updates.append((new_val, row_id))
                        else:
                            already_current += 1

                    if col_updates:
                        pending_updates.append((table, column, col_updates))

        if not dry_run and pending_updates:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    for table, column, col_updates in pending_updates:
                        q_table = quote_name(table)
                        q_col = quote_name(column)
                        sql = f'UPDATE {q_table} SET {q_col} = %s WHERE id = %s'
                        for new_val, row_id in col_updates:
                            cursor.execute(sql, [new_val, row_id])

        mode_label = 'DRY-RUN' if dry_run else 'APLICADO'
        self.stdout.write(
            f'[{mode_label}] Verificados={total_checked} | '
            f'Recifrados={reencrypted} | Atualizados/Vigentes={already_current} | Falhas={failed}'
        )

        if not dry_run:
            remaining_plaintext = 0
            prefix_len = len(ENC_PREFIX)
            with connection.cursor() as cursor:
                for table, columns in SENSITIVE_TARGETS:
                    q_table = quote_name(table)
                    for column in columns:
                        q_col = quote_name(column)
                        cursor.execute(
                            f"SELECT COUNT(*) FROM {q_table} "
                            f"WHERE {q_col} IS NOT NULL AND {q_col} != '' "
                            f"AND SUBSTR({q_col}, 1, {prefix_len}) != %s",
                            [ENC_PREFIX],
                        )
                        count_plain = int(cursor.fetchone()[0] or 0)
                        if count_plain > 0:
                            remaining_plaintext += count_plain
                            self.stderr.write(
                                self.style.ERROR(
                                    f'Cobertura incompleta em {table}.{column}: '
                                    f'{count_plain} registro(s) sem prefixo {ENC_PREFIX}.'
                                )
                            )

            if failed > 0 or remaining_plaintext > 0:
                raise CommandError(
                    f'Recifragem concluída com pendências: falhas={failed}, '
                    f'registros_em_texto_claro={remaining_plaintext}.'
                )

            self.stdout.write(
                self.style.SUCCESS(
                    'Verificação de cobertura concluída: 0 registros sensíveis em texto claro e 0 falhas.'
                )
            )
