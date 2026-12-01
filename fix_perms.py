#!/usr/bin/env python
"""Associa um usuário existente ao grupo 'Corretores' sem conceder acesso ou permissões ao Django Admin."""
import argparse
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

BASE = Path(__file__).resolve().parent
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
            'BLOQUEADO: configuração ativa do Django inválida para ajuste local de permissões '
            f'(DEBUG={settings.DEBUG!r}, ENGINE={engine!r}). Abortando.'
        )
        sys.exit(1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Configura usuário existente no grupo 'Corretores' sem privilégios de Django Admin."
    )
    parser.add_argument(
        '--username',
        required=True,
        help='Username do usuário existente a ser configurado.',
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ensure_local_dev_env()

    import django
    django.setup()

    from django.conf import settings
    ensure_django_sqlite_debug(settings)

    from django.contrib.auth.models import Group, User
    from core.models import UserProfile

    user = User.objects.filter(username=args.username).first()
    if user is None:
        print(f"ERRO: usuário '{args.username}' não encontrado. Nenhum usuário foi criado.")
        sys.exit(1)

    user.is_superuser = False
    user.is_staff = False
    user.save()

    UserProfile.objects.get_or_create(user=user, defaults={'role': 'agent'})

    group, _ = Group.objects.get_or_create(name='Corretores')
    group.permissions.clear()
    user.groups.add(group)

    print(f"OK: usuário='{user.username}' configurado no grupo 'Corretores'.")
    print(f'  is_staff={user.is_staff} is_superuser={user.is_superuser}')
    print(f"  permissões no grupo 'Corretores': {group.permissions.count()} (sem acesso ao Django Admin)")


if __name__ == '__main__':
    main()
