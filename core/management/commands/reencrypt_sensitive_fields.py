import logging
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction
from core.crypto import (
    DecryptionError,
    ENC_PREFIX,
    compute_blind_index,
    decrypt_value,
    reencrypt_value,
)

logger = logging.getLogger(__name__)

BATCH_SIZE = 500

NON_PERSON_SENSITIVE_TARGETS = (
    ('core_company', ('cnpj',)),
    ('core_calendarintegration', ('google_access_token', 'google_refresh_token')),
)

SENSITIVE_TARGETS = (
    ('core_person', ('document', 'cpf')),
    *NON_PERSON_SENSITIVE_TARGETS,
)


class Command(BaseCommand):
    help = (
        'Inspeciona e recifra campos sensíveis em repouso (CPF, CNPJ e tokens OAuth) '
        'para a chave e versão criptográfica ativa, recalculando blind indexes.'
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
        hashes_updated = 0
        failed = 0
        pending_updates: dict[tuple[str, str], list[tuple[str, int]]] = {}

        def _queue_update(table_name: str, col_name: str, new_val: str, row_id: int) -> None:
            pending_updates.setdefault((table_name, col_name), []).append((new_val, row_id))

        with connection.cursor() as cursor:
            # 1. core_person: leitura paginada em lotes por ID com recifragem e atualização de blind index
            q_person_table = quote_name('core_person')
            q_doc = quote_name('document')
            q_cpf = quote_name('cpf')
            q_doc_hash = quote_name('document_hash')
            q_cpf_hash = quote_name('cpf_hash')

            last_id = 0
            while True:
                cursor.execute(
                    f"SELECT id, {q_doc}, {q_cpf}, {q_doc_hash}, {q_cpf_hash} "
                    f"FROM {q_person_table} "
                    f"WHERE id > %s ORDER BY id LIMIT {BATCH_SIZE}",
                    [last_id],
                )
                rows = cursor.fetchall()
                if not rows:
                    break
                last_id = rows[-1][0]

                for row_id, raw_doc, raw_cpf, cur_doc_hash, cur_cpf_hash in rows:
                    field_specs = (
                        ('document', raw_doc, 'document_hash', cur_doc_hash),
                        ('cpf', raw_cpf, 'cpf_hash', cur_cpf_hash),
                    )
                    for col_name, raw_val, hash_col_name, cur_hash in field_specs:
                        if raw_val is None or raw_val == '':
                            if (cur_hash or '') != '':
                                hashes_updated += 1
                                _queue_update('core_person', hash_col_name, '', row_id)
                            continue

                        total_checked += 1
                        try:
                            new_val, changed = reencrypt_value(raw_val)
                            plain_val = decrypt_value(new_val if changed else raw_val)
                        except DecryptionError:
                            failed += 1
                            msg = (
                                f'Falha de decifragem em core_person.{col_name} (id={row_id}): '
                                'verifique FIELD_ENCRYPTION_KEYS / FIELD_ENCRYPTION_KEY.'
                            )
                            logger.error(msg)
                            self.stderr.write(self.style.ERROR(msg))
                            continue

                        if changed:
                            reencrypted += 1
                            _queue_update('core_person', col_name, new_val, row_id)
                        else:
                            already_current += 1

                        expected_hash = compute_blind_index(plain_val)
                        if expected_hash != (cur_hash or ''):
                            hashes_updated += 1
                            _queue_update('core_person', hash_col_name, expected_hash, row_id)

            # 2. Demais tabelas sensíveis: leitura paginada em lotes por ID
            for table, columns in NON_PERSON_SENSITIVE_TARGETS:
                q_table = quote_name(table)
                for column in columns:
                    q_col = quote_name(column)
                    last_id = 0
                    while True:
                        cursor.execute(
                            f"SELECT id, {q_col} FROM {q_table} "
                            f"WHERE id > %s AND {q_col} IS NOT NULL AND {q_col} != '' "
                            f"ORDER BY id LIMIT {BATCH_SIZE}",
                            [last_id],
                        )
                        rows = cursor.fetchall()
                        if not rows:
                            break
                        last_id = rows[-1][0]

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
                                _queue_update(table, column, new_val, row_id)
                            else:
                                already_current += 1

        if not dry_run and pending_updates:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    for (table, column), col_updates in pending_updates.items():
                        q_table = quote_name(table)
                        q_col = quote_name(column)
                        sql = f'UPDATE {q_table} SET {q_col} = %s WHERE id = %s'
                        for new_val, row_id in col_updates:
                            cursor.execute(sql, [new_val, row_id])

        mode_label = 'DRY-RUN' if dry_run else 'APLICADO'
        self.stdout.write(
            f'[{mode_label}] Verificados={total_checked} | '
            f'Recifrados={reencrypted} | Atualizados/Vigentes={already_current} | '
            f'HashesAtualizados={hashes_updated} | Falhas={failed}'
        )

        if dry_run:
            if failed > 0:
                raise CommandError(
                    f'DRY-RUN falhou: {failed} registro(s) não puderam ser decifrados.'
                )
            return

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
