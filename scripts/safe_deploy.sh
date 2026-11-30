#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-$HOME/imobicrm}"
SERVICE_NAME="${SERVICE_NAME:-imobicrm}"
SOCKET_PATH="${SOCKET_PATH:-/run/imobicrm/imobicrm.sock}"
HEALTHCHECK_HOST="${HEALTHCHECK_HOST:-18.220.198.164.sslip.io}"
HEALTHCHECK_PATH="${HEALTHCHECK_PATH:-/login/}"

cd "$APP_DIR"

PREV_COMMIT=$(git rev-parse HEAD)
BUILD_VENV=""
ROLLBACK_NEEDED=1

cleanup() {
    local exit_code=$?
    if [ -n "$BUILD_VENV" ] && [ -d "$BUILD_VENV" ]; then
        rm -rf "$BUILD_VENV"
    fi
    if [ "$exit_code" -ne 0 ] && [ "$ROLLBACK_NEEDED" -eq 1 ]; then
        echo "==> Falha detectada antes do deploy; executando rollback para $PREV_COMMIT..."
        git reset --hard "$PREV_COMMIT"
    fi
    return "$exit_code"
}
trap cleanup EXIT

echo "==> [1/7] Atualizando repositório (git pull --ff-only)..."
git pull --ff-only

echo "==> [2/7] Criando virtualenv temporário isolado e instalando dependências..."
BUILD_VENV=$(mktemp -d /tmp/imobicrm-deploy-venv-XXXXXX)
"$APP_DIR/venv/bin/python" -m venv "$BUILD_VENV"
"$BUILD_VENV/bin/pip" install --no-cache-dir -r requirements.txt

echo "==> [3/7] Executando check e testes isolados em crm_api.settings_test..."
"$BUILD_VENV/bin/python" manage.py check --settings=crm_api.settings_test
"$BUILD_VENV/bin/python" manage.py test --settings=crm_api.settings_test

echo "==> [4/7] Testes aprovados! Atualizando virtualenv de produção e carregando .env..."
ROLLBACK_NEEDED=0
rm -rf "$BUILD_VENV"
BUILD_VENV=""

# shellcheck disable=SC1091
source venv/bin/activate
pip install --no-cache-dir -r requirements.txt
if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

echo "==> [5/7] Validando configuração de produção..."
python manage.py check
python manage.py check --deploy

echo "==> [6/7] Aplicando migrations e coletando arquivos estáticos..."
python manage.py migrate --noinput
python manage.py collectstatic --noinput

echo "==> [7/7] Reiniciando serviço $SERVICE_NAME e verificando saúde HTTP..."
sudo systemctl restart "$SERVICE_NAME"
sudo systemctl is-active --quiet "$SERVICE_NAME"

HEALTHCHECK_OK=0
for attempt in $(seq 1 15); do
    if curl -fsS -o /dev/null \
        --unix-socket "$SOCKET_PATH" \
        -H "Host: $HEALTHCHECK_HOST" \
        -H "X-Forwarded-Proto: https" \
        "http://localhost${HEALTHCHECK_PATH}"; then
        HEALTHCHECK_OK=1
        break
    fi
    echo "    Aguardando resposta HTTP (${attempt}/15)..."
    sleep 1
done

if [ "$HEALTHCHECK_OK" -ne 1 ]; then
    echo "ERRO: Healthcheck HTTP falhou em http://localhost${HEALTHCHECK_PATH} via socket $SOCKET_PATH" >&2
    exit 1
fi

echo "==> Deploy concluído com sucesso!"
