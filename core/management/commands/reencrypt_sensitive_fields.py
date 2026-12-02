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

BATCH_SIZE = 100
MAX_CAS_RETRIES = 3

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
        parser.add_argument(
            '--batch-size',
            type=int,
            default=BATCH_SIZE,
            help=f'Tamanho máximo do lote por transação (padrão: {BATCH_SIZE}).',
        )

    def _before_cas_update(self, table: str, column: str, row_id: int) -> None:
        """Hook executado imediatamente antes de cada UPDATE otimista (CAS)."""
        return None

    @staticmethod
    def _eq_predicate(quoted_col: str, value) -> tuple[str, list]:
        if value is None:
            return f'{quoted_col} IS NULL', []
        return f'{quoted_col} = %s', [value]

    def _evaluate_person_field(self, col_name: str, raw_val, cur_hash, row_id: int) -> dict:
        if raw_val is None or raw_val == '':
            hash_changed = (cur_hash or '') != ''
            return {
                'checked': 0,
                'failed': False,
                'reencrypted': False,
                'already_current': False,
                'hash_changed': hash_changed,
                'needs_update': hash_changed,
                'value_changed': False,
                'target_val': raw_val,
                'target_hash': '',
            }

        try:
            new_val, changed = reencrypt_value(raw_val)
            plain_val = decrypt_value(new_val if changed else raw_val)
        except DecryptionError:
            msg = (
                f'Falha de decifragem em core_person.{col_name} (id={row_id}): '
                'verifique FIELD_ENCRYPTION_KEYS / FIELD_ENCRYPTION_KEY.'
            )
            logger.error(msg)
            self.stderr.write(self.style.ERROR(msg))
            return {
                'checked': 1,
                'failed': True,
                'reencrypted': False,
                'already_current': False,
                'hash_changed': False,
                'needs_update': False,
                'value_changed': False,
                'target_val': raw_val,
                'target_hash': cur_hash or '',
            }

        expected_hash = compute_blind_index(plain_val)
        hash_changed = expected_hash != (cur_hash or '')
        return {
            'checked': 1,
            'failed': False,
            'reencrypted': changed,
            'already_current': not changed,
            'hash_changed': hash_changed,
            'needs_update': bool(changed or hash_changed),
            'value_changed': changed,
            'target_val': new_val if changed else raw_val,
            'target_hash': expected_hash,
        }

    def _apply_person_field_cas(
        self,
        cursor,
        quote_name,
        row_id: int,
        col_name: str,
        hash_col_name: str,
        raw_val,
        cur_hash,
        eval_res: dict,
    ) -> dict:
        q_table = quote_name('core_person')
        q_col = quote_name(col_name)
        q_hash = quote_name(hash_col_name)

        cur_val = raw_val
        cur_h = cur_hash
        current_eval = eval_res
        conflicts_reloaded = 0

        for attempt in range(MAX_CAS_RETRIES + 1):
            if current_eval['failed']:
                return {
                    'reencrypted': 0,
                    'already_current': 0,
                    'hashes_updated': 0,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 1,
                }
            if not current_eval['needs_update']:
                return {
                    'reencrypted': 1 if current_eval['reencrypted'] else 0,
                    'already_current': 1 if current_eval['already_current'] else 0,
                    'hashes_updated': 0,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 0,
                }

            self._before_cas_update('core_person', col_name, row_id)
            pred_col_sql, pred_col_params = self._eq_predicate(q_col, cur_val)
            pred_hash_sql, pred_hash_params = self._eq_predicate(q_hash, cur_h)

            if cur_val is None or cur_val == '':
                sql = (
                    f'UPDATE {q_table} SET {q_hash} = %s '
                    f'WHERE id = %s AND {pred_col_sql} AND {pred_hash_sql}'
                )
                params = [current_eval['target_hash'], row_id, *pred_col_params, *pred_hash_params]
            else:
                sql = (
                    f'UPDATE {q_table} SET {q_col} = %s, {q_hash} = %s '
                    f'WHERE id = %s AND {pred_col_sql} AND {pred_hash_sql}'
                )
                params = [
                    current_eval['target_val'],
                    current_eval['target_hash'],
                    row_id,
                    *pred_col_params,
                    *pred_hash_params,
                ]

            cursor.execute(sql, params)
            if cursor.rowcount == 1:
                return {
                    'reencrypted': 1 if current_eval['reencrypted'] else 0,
                    'already_current': 1 if current_eval['already_current'] else 0,
                    'hashes_updated': 1 if current_eval['hash_changed'] else 0,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 0,
                }

            conflicts_reloaded += 1
            if attempt >= MAX_CAS_RETRIES:
                logger.warning(
                    'Conflito otimista persistente ao atualizar core_person.%s (id=%s); registro preservado.',
                    col_name,
                    row_id,
                )
                break

            cursor.execute(
                f'SELECT {q_col}, {q_hash} FROM {q_table} WHERE id = %s',
                [row_id],
            )
            fresh = cursor.fetchone()
            if fresh is None:
                break

            cur_val, cur_h = fresh
            current_eval = self._evaluate_person_field(col_name, cur_val, cur_h, row_id)

        return {
            'reencrypted': 0,
            'already_current': 0,
            'hashes_updated': 0,
            'conflicts_reloaded': conflicts_reloaded,
            'failed': 0,
        }

    def _apply_single_column_cas(
        self,
        cursor,
        quote_name,
        table: str,
        column: str,
        row_id: int,
        raw_val,
        new_val: str,
    ) -> dict:
        q_table = quote_name(table)
        q_col = quote_name(column)

        cur_val = raw_val
        target_val = new_val
        conflicts_reloaded = 0

        for attempt in range(MAX_CAS_RETRIES + 1):
            self._before_cas_update(table, column, row_id)
            pred_sql, pred_params = self._eq_predicate(q_col, cur_val)
            cursor.execute(
                f'UPDATE {q_table} SET {q_col} = %s WHERE id = %s AND {pred_sql}',
                [target_val, row_id, *pred_params],
            )
            if cursor.rowcount == 1:
                return {
                    'reencrypted': 1,
                    'already_current': 0,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 0,
                }

            conflicts_reloaded += 1
            if attempt >= MAX_CAS_RETRIES:
                logger.warning(
                    'Conflito otimista persistente ao atualizar %s.%s (id=%s); registro preservado.',
                    table,
                    column,
                    row_id,
                )
                break

            cursor.execute(f'SELECT {q_col} FROM {q_table} WHERE id = %s', [row_id])
            fresh = cursor.fetchone()
            if fresh is None:
                break

            fresh_val = fresh[0]
            if fresh_val is None or fresh_val == '':
                break

            try:
                re_val, changed = reencrypt_value(fresh_val)
            except DecryptionError:
                msg = (
                    f'Falha de decifragem em {table}.{column} (id={row_id}): '
                    'verifique FIELD_ENCRYPTION_KEYS / FIELD_ENCRYPTION_KEY.'
                )
                logger.error(msg)
                self.stderr.write(self.style.ERROR(msg))
                return {
                    'reencrypted': 0,
                    'already_current': 0,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 1,
                }

            if not changed:
                return {
                    'reencrypted': 0,
                    'already_current': 1,
                    'conflicts_reloaded': conflicts_reloaded,
                    'failed': 0,
                }

            cur_val = fresh_val
            target_val = re_val

        return {
            'reencrypted': 0,
            'already_current': 0,
            'conflicts_reloaded': conflicts_reloaded,
            'failed': 0,
        }

    def handle(self, *args, **options):
        dry_run = bool(options.get('dry_run'))
        batch_size = int(options.get('batch_size') or BATCH_SIZE)
        if batch_size < 1:
            raise CommandError('--batch-size deve ser um inteiro maior ou igual a 1.')

        quote_name = connection.ops.quote_name

        total_checked = 0
        reencrypted = 0
        already_current = 0
        hashes_updated = 0
        conflicts_reloaded = 0
        failed = 0

        # 1. core_person: processamento em lotes curtos por ID com recifragem + blind index CAS atômicos
        q_person_table = quote_name('core_person')
        q_doc = quote_name('document')
        q_cpf = quote_name('cpf')
        q_doc_hash = quote_name('document_hash')
        q_cpf_hash = quote_name('cpf_hash')

        last_id = 0
        while True:
            with connection.cursor() as read_cursor:
                read_cursor.execute(
                    f'SELECT id, {q_doc}, {q_cpf}, {q_doc_hash}, {q_cpf_hash} '
                    f'FROM {q_person_table} '
                    f'WHERE id > %s ORDER BY id LIMIT %s',
                    [last_id, batch_size],
                )
                rows = read_cursor.fetchall()

            if not rows:
                break
            last_id = rows[-1][0]

            batch_updates = []
            for row_id, raw_doc, raw_cpf, cur_doc_hash, cur_cpf_hash in rows:
                field_specs = (
                    ('document', raw_doc, 'document_hash', cur_doc_hash),
                    ('cpf', raw_cpf, 'cpf_hash', cur_cpf_hash),
                )
                for col_name, raw_val, hash_col_name, cur_hash in field_specs:
                    eval_res = self._evaluate_person_field(col_name, raw_val, cur_hash, row_id)
                    total_checked += eval_res['checked']
                    if eval_res['failed']:
                        failed += 1
                        continue
                    if not eval_res['needs_update']:
                        if eval_res['already_current']:
                            already_current += 1
                        continue
                    if dry_run:
                        if eval_res['reencrypted']:
                            reencrypted += 1
                        elif eval_res['already_current']:
                            already_current += 1
                        if eval_res['hash_changed']:
                            hashes_updated += 1
                    else:
                        batch_updates.append((row_id, col_name, hash_col_name, raw_val, cur_hash, eval_res))

            if not dry_run and batch_updates:
                with transaction.atomic():
                    with connection.cursor() as write_cursor:
                        for row_id, col_name, hash_col_name, raw_val, cur_hash, eval_res in batch_updates:
                            res = self._apply_person_field_cas(
                                write_cursor,
                                quote_name,
                                row_id,
                                col_name,
                                hash_col_name,
                                raw_val,
                                cur_hash,
                                eval_res,
                            )
                            reencrypted += res['reencrypted']
                            already_current += res['already_current']
                            hashes_updated += res['hashes_updated']
                            conflicts_reloaded += res['conflicts_reloaded']
                            failed += res['failed']

        # 2. Demais tabelas sensíveis: processamento em lotes curtos por ID com CAS
        for table, columns in NON_PERSON_SENSITIVE_TARGETS:
            q_table = quote_name(table)
            for column in columns:
                q_col = quote_name(column)
                last_id = 0
                while True:
                    with connection.cursor() as read_cursor:
                        read_cursor.execute(
                            f'SELECT id, {q_col} FROM {q_table} '
                            f"WHERE id > %s AND {q_col} IS NOT NULL AND {q_col} != '' "
                            f'ORDER BY id LIMIT %s',
                            [last_id, batch_size],
                        )
                        rows = read_cursor.fetchall()

                    if not rows:
                        break
                    last_id = rows[-1][0]

                    batch_updates = []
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

                        if not changed:
                            already_current += 1
                            continue

                        if dry_run:
                            reencrypted += 1
                        else:
                            batch_updates.append((row_id, raw_val, new_val))

                    if not dry_run and batch_updates:
                        with transaction.atomic():
                            with connection.cursor() as write_cursor:
                                for row_id, raw_val, new_val in batch_updates:
                                    res = self._apply_single_column_cas(
                                        write_cursor,
                                        quote_name,
                                        table,
                                        column,
                                        row_id,
                                        raw_val,
                                        new_val,
                                    )
                                    reencrypted += res['reencrypted']
                                    already_current += res['already_current']
                                    conflicts_reloaded += res['conflicts_reloaded']
                                    failed += res['failed']

        mode_label = 'DRY-RUN' if dry_run else 'APLICADO'
        self.stdout.write(
            f'[{mode_label}] Verificados={total_checked} | '
            f'Recifrados={reencrypted} | Atualizados/Vigentes={already_current} | '
            f'HashesAtualizados={hashes_updated} | ConflitosRecarregados={conflicts_reloaded} | Falhas={failed}'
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
                        f'SELECT COUNT(*) FROM {q_table} '
                        f"WHERE {q_col} IS NOT NULL AND {q_col} != '' "
                        f'AND SUBSTR({q_col}, 1, {prefix_len}) != %s',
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
