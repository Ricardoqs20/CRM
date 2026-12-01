#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-$HOME/imobicrm}"
cd "$APP_DIR"

if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

APP_DIR="${APP_DIR:-$HOME/imobicrm}"
SERVICE_NAME="${SERVICE_NAME:-imobicrm}"
SOCKET_PATH="${SOCKET_PATH:-/run/imobicrm/imobicrm.sock}"
HEALTHCHECK_HOST="${HEALTHCHECK_HOST:-18.220.198.164.sslip.io}"
HEALTHCHECK_PATH="${HEALTHCHECK_PATH:-/health/}"
REDIS_URL="${REDIS_URL:-}"

cd "$APP_DIR"

PREV_COMMIT=$(git rev-parse HEAD)
BUILD_VENV=""
TEST_WORKTREE=""
VENV_UPDATED=0
SERVICE_TOUCHED=0
MIGRATIONS_APPLIED=0
ROLLBACK_NEEDED=1

check_health() {
    local max_attempts="${1:-15}"
    local attempt
    local http_code
    for attempt in $(seq 1 "$max_attempts"); do
        http_code=$(curl -sS -o /dev/null -w "%{http_code}" \
            --unix-socket "$SOCKET_PATH" \
            -H "Host: $HEALTHCHECK_HOST" \
            -H "X-Forwarded-Proto: https" \
            "http://localhost${HEALTHCHECK_PATH}" 2>/dev/null || echo "000")
        if [ "$http_code" = "200" ]; then
            return 0
        fi
        echo "    Aguardando resposta HTTP 200 (recebido: ${http_code}, tentativa ${attempt}/${max_attempts})..."
        sleep 1
    done
    return 1
}

cleanup() {
    local exit_code=$?
    if [ -n "$BUILD_VENV" ] && [ -d "$BUILD_VENV" ]; then
        rm -rf "$BUILD_VENV"
    fi
    if [ -n "$TEST_WORKTREE" ] && [ -d "$TEST_WORKTREE" ]; then
        rm -rf "$TEST_WORKTREE"
    fi
    if [ "$exit_code" -ne 0 ] && [ "$ROLLBACK_NEEDED" -eq 1 ]; then
        echo "==> Falha detectada no deploy; executando rollback para $PREV_COMMIT..."
        git reset --hard "$PREV_COMMIT"
        if [ "$VENV_UPDATED" -eq 1 ] && [ -x "$APP_DIR/venv/bin/pip" ]; then
            echo "==> Restaurando dependências Python do commit anterior..."
            "$APP_DIR/venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt" || true
        fi
        if [ "$MIGRATIONS_APPLIED" -eq 1 ]; then
            echo "AVISO: O comando migrate foi iniciado no banco RDS antes da falha e pode ter alterado o esquema; o rollback de código depende de compatibilidade retroativa." >&2
        fi
        if [ "$SERVICE_TOUCHED" -eq 1 ]; then
            echo "==> Reiniciando serviço $SERVICE_NAME após rollback..."
            sudo systemctl restart "$SERVICE_NAME" || true
            if ! check_health 10; then
                if [ "$MIGRATIONS_APPLIED" -eq 1 ]; then
                    echo "ERRO CRÍTICO: Healthcheck pós-rollback falhou (esperado HTTP 200) após o início do migrate no RDS! Interrompa o tráfego/serviço imediatamente, valide o esquema ou restaure o snapshot pré-deploy do RDS." >&2
                else
                    echo "ERRO CRÍTICO: Healthcheck pós-rollback falhou! Interrompa o tráfego/serviço e verifique os logs." >&2
                fi
                return 1
            fi
        fi
    fi
    return "$exit_code"
}
trap cleanup EXIT

echo "==> [1/7] Atualizando repositório (git pull --ff-only)..."
git pull --ff-only
NEW_COMMIT=$(git rev-parse HEAD)

echo "==> [2/7] Criando virtualenv e checkout limpo temporários isolados..."
BUILD_VENV=$(mktemp -d /tmp/imobicrm-deploy-venv-XXXXXX)
TEST_WORKTREE=$(mktemp -d /tmp/imobicrm-deploy-src-XXXXXX)
git archive "$NEW_COMMIT" | tar -x -C "$TEST_WORKTREE"
"$APP_DIR/venv/bin/python" -m venv "$BUILD_VENV"
"$BUILD_VENV/bin/pip" install --no-cache-dir -r "$TEST_WORKTREE/requirements.txt"

echo "==> [3/7] Executando check e testes isolados em crm_api.settings_test..."
(
    cd "$TEST_WORKTREE"
    "$BUILD_VENV/bin/python" manage.py check --settings=crm_api.settings_test
    "$BUILD_VENV/bin/python" manage.py test --settings=crm_api.settings_test
)
rm -rf "$BUILD_VENV" "$TEST_WORKTREE"
BUILD_VENV=""
TEST_WORKTREE=""

echo "==> [4/7] Testes aprovados! Atualizando virtualenv de produção..."
# shellcheck disable=SC1091
source "$APP_DIR/venv/bin/activate"
VENV_UPDATED=1
pip install --no-cache-dir -r "$APP_DIR/requirements.txt"

echo "==> [5/7] Validando configuração de produção..."
python manage.py check
python manage.py check --deploy

echo "==> [6/7] Parando $SERVICE_NAME, aplicando migrations e coletando estáticos..."
SERVICE_TOUCHED=1
sudo systemctl stop "$SERVICE_NAME"
MIGRATIONS_APPLIED=1
python manage.py migrate --noinput
if [ -z "${REDIS_URL:-}" ]; then
    echo "    REDIS_URL ausente; garantindo tabela de cache no banco (createcachetable)..."
    python manage.py createcachetable
fi
python manage.py collectstatic --noinput

echo "==> [7/7] Iniciando serviço $SERVICE_NAME e verificando saúde HTTP..."
sudo systemctl start "$SERVICE_NAME"
sudo systemctl is-active --quiet "$SERVICE_NAME"

if ! check_health 15; then
    echo "ERRO: Healthcheck HTTP falhou em http://localhost${HEALTHCHECK_PATH} via socket $SOCKET_PATH" >&2
    exit 1
fi

ROLLBACK_NEEDED=0
echo "==> Deploy concluído com sucesso!"
