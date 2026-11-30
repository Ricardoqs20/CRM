#!/usr/bin/env python
"""Recria o banco SQLite local para desenvolvimento e carrega contatos fictícios."""
import argparse
import getpass
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
sys.path.insert(0, str(BASE))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'crm_api.settings')

REMOTE_DB_TOKENS = ('postgres', 'mysql', 'rds.amazonaws.com')


def load_local_env() -> None:
    """Carrega variáveis do arquivo .env local quando python-dotenv estiver instalado."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(BASE / '.env')


def ensure_local_dev_env() -> None:
    """Bloqueia execução fora de ambiente local de desenvolvimento (DEBUG=True + SQLite local)."""
    load_local_env()

    debug_raw = os.environ.get('DEBUG', '').strip().lower()
    if debug_raw not in ('1', 'true', 'yes', 'on'):
        print(
            'BLOQUEADO: DEBUG não está explicitamente habilitado como desenvolvimento local '
            f"(DEBUG={os.environ.get('DEBUG', '')!r}). "
            'Este script não pode rodar em produção ou sem DEBUG=True.'
        )
        sys.exit(1)

    database_url = os.environ.get('DATABASE_URL', '').strip()
    if database_url:
        db_lower = database_url.lower()
        parsed = urlparse(database_url)
        is_local_sqlite = (
            db_lower.startswith('sqlite:///')
            and parsed.scheme == 'sqlite'
            and parsed.netloc in ('', 'localhost')
            and not any(token in db_lower for token in REMOTE_DB_TOKENS)
        )
        if not is_local_sqlite:
            print(
                'BLOQUEADO: DATABASE_URL aponta para banco não-SQLite ou potencialmente remoto '
                '(proteção contra execução em produção/RDS). Abortando.'
            )
            sys.exit(1)


def ensure_django_sqlite_debug(settings) -> None:
    """Revalida após django.setup() que DEBUG é True e o engine ativo é SQLite."""
    engine = settings.DATABASES.get('default', {}).get('ENGINE', '')
    if settings.DEBUG is not True or engine != 'django.db.backends.sqlite3':
        print(
            'BLOQUEADO: configuração ativa do Django inválida para reset local '
            f'(DEBUG={settings.DEBUG!r}, ENGINE={engine!r}). Abortando.'
        )
        sys.exit(1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Recria o db.sqlite3 local de desenvolvimento e popula contatos fictícios.'
    )
    parser.add_argument(
        '--yes',
        '-y',
        action='store_true',
        help='Confirma backup e recriação do db.sqlite3 sem prompt interativo.',
    )
    parser.add_argument(
        '--create-dev-agent',
        action='store_true',
        help=(
            'Cria um usuário corretor comum (is_staff=False, is_superuser=False, role=agent) '
            'usando DEV_AGENT_PASSWORD ou prompt seguro.'
        ),
    )
    return parser.parse_args()


def confirm_reset(db_path: Path, auto_yes: bool) -> None:
    if auto_yes:
        return
    try:
        answer = input(
            f"Confirmar backup e recriação do banco local '{db_path.name}'? "
            "Digite 'sim' ou 'yes' para continuar: "
        )
    except (EOFError, KeyboardInterrupt):
        print('\nOperação cancelada.')
        sys.exit(1)

    if answer.strip().lower() not in ('s', 'sim', 'y', 'yes'):
        print('Operação cancelada pelo usuário.')
        sys.exit(1)


def read_dev_agent_password() -> str:
    password = os.environ.get('DEV_AGENT_PASSWORD', '')
    if not password.strip():
        try:
            password = getpass.getpass('Senha para o corretor de desenvolvimento: ')
        except (EOFError, KeyboardInterrupt):
            print('\nEntrada de senha cancelada.')
            sys.exit(1)
    if not password or not password.strip():
        print('ERRO: senha vazia não é permitida. Defina DEV_AGENT_PASSWORD ou informe uma senha.')
        sys.exit(1)
    return password


def main() -> None:
    args = parse_args()
    ensure_local_dev_env()
    confirm_reset(BASE / 'db.sqlite3', args.yes)

    dev_agent_password = read_dev_agent_password() if args.create_dev_agent else None

    db = BASE / 'db.sqlite3'
    if db.exists():
        backup = BASE / 'db.sqlite3.bak'
        try:
            if backup.exists():
                backup.unlink()
            db.rename(backup)
            print(f'Backup: {backup.name}')
        except Exception as exc:
            print(f'Não foi possível renomear db.sqlite3: {exc}')
            print('Feche o runserver / VS Code e tente de novo.')
            sys.exit(1)

    import django
    django.setup()

    from django.conf import settings
    ensure_django_sqlite_debug(settings)

    from django.contrib.auth.models import User
    from django.core.management import call_command
    from django.utils import timezone
    from core.models import Person, UserProfile

    print('Aplicando migrations...')
    call_command('migrate', interactive=False, verbosity=1)

    dev_agent = None
    if args.create_dev_agent:
        dev_agent, _ = User.objects.get_or_create(
            username='corretor',
            defaults={
                'first_name': 'Corretor',
                'last_name': 'Dev',
                'email': 'corretor@imobicrm.local',
            },
        )
        dev_agent.set_password(dev_agent_password)
        dev_agent.is_staff = False
        dev_agent.is_superuser = False
        dev_agent.is_active = True
        dev_agent.save()

        UserProfile.objects.update_or_create(
            user=dev_agent,
            defaults={
                'role': 'agent',
                'creci': '12345-F',
                'phone': '98999990001',
                'monthly_goal': 800000,
                'bio': 'Corretor de desenvolvimento local',
            },
        )
        print(
            f"Corretor dev criado/atualizado: username='{dev_agent.username}' "
            '(is_staff=False, is_superuser=False, role=agent)'
        )

    contacts = [
        ('Ana Paula Souza', 'ana.souza@email.com', '98991112233', 'buyer'),
        ('Bruno Mendes', 'bruno.mendes@email.com', '98992223344', 'owner'),
        ('Carla Ferreira', 'carla.ferreira@email.com', '98993334455', 'renter'),
        ('Diego Almeida', 'diego.almeida@email.com', '98994445566', 'buyer'),
        ('Elena Costa', 'elena.costa@email.com', '98995556677', 'investor'),
    ]
    now = timezone.now()
    for name, email, phone, ctype in contacts:
        Person.objects.get_or_create(
            email=email,
            defaults={
                'name': name,
                'phone': phone,
                'client_type': ctype,
                'assigned_agent': dev_agent,
                'lgpd_consent': True,
                'lgpd_consent_at': now,
                'lgpd_origin': 'dev_reset_db',
            },
        )
    print(f'Contatos: {Person.objects.count()}')

    try:
        call_command('seed_real_estate', verbosity=0)
        print('Seed de imóveis aplicado.')
    except Exception as exc:
        print(f'Seed opcional não rodou: {exc}')

    print('\nOK. Banco local pronto. Rode: python manage.py runserver')


if __name__ == '__main__':
    main()
