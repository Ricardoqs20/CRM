import json
import logging
from typing import Any

import mercadopago
from django.conf import settings

logger = logging.getLogger(__name__)


class MercadoPagoError(Exception):
    """Exceção lançada em falhas de comunicação ou resposta inválida da API do Mercado Pago."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload or {}


class MercadoPagoService:
    """Camada de integração encapsulada exclusivamente para assinaturas recorrentes (/preapproval) no Mercado Pago."""

    def __init__(self, access_token: str | None = None) -> None:
        token = (access_token if access_token is not None else getattr(settings, 'MP_ACCESS_TOKEN', '')).strip()
        if not token:
            raise MercadoPagoError('MP_ACCESS_TOKEN não configurado.')
        self.sdk = mercadopago.SDK(token)

    def _handle_response(self, raw_result: Any, operation: str) -> dict[str, Any]:
        """Valida o status HTTP da resposta do SDK e extrai o payload JSON."""
        if not isinstance(raw_result, dict):
            logger.error('Resposta inesperada do Mercado Pago em %s: tipo=%s', operation, type(raw_result).__name__)
            raise MercadoPagoError(f'Resposta inválida do Mercado Pago em {operation}.')

        status_code = raw_result.get('status')
        payload = raw_result.get('response')
        if not isinstance(payload, dict):
            payload = {'raw': payload} if payload is not None else {}

        if not isinstance(status_code, int) or status_code < 200 or status_code >= 300:
            payload_detail = json.dumps(payload, ensure_ascii=False, default=str) if payload else f'HTTP {status_code}'
            logger.warning(
                'Erro na API do Mercado Pago em %s (status=%s): %s',
                operation,
                status_code,
                payload_detail,
            )
            raise MercadoPagoError(
                f'Falha no Mercado Pago ({operation}, HTTP {status_code}): {payload_detail}',
                status_code=status_code if isinstance(status_code, int) else None,
                payload=payload,
            )

        return payload

    def create_card_subscription(
        self,
        payer_email: str,
        card_token_id: str,
        reason: str,
        amount: float,
        external_reference: str,
        frequency: int = 1,
        frequency_type: str = 'months',
        back_url: str | None = None,
    ) -> dict[str, Any]:
        """Cria assinatura recorrente (mensal ou anual) via endpoint /preapproval."""
        resolved_back_url = (back_url or getattr(settings, 'MP_BACK_URL', '') or '').strip()
        payload: dict[str, Any] = {
            'payer_email': (payer_email or '').strip(),
            'card_token_id': (card_token_id or '').strip(),
            'reason': (reason or '').strip(),
            'external_reference': str(external_reference or '').strip(),
            'status': 'authorized',
            'auto_recurring': {
                'frequency': int(frequency),
                'frequency_type': str(frequency_type or 'months').strip(),
                'transaction_amount': round(float(amount), 2),
                'currency_id': 'BRL',
            },
        }
        if resolved_back_url:
            payload['back_url'] = resolved_back_url
        try:
            result = self.sdk.preapproval().create(payload)
        except Exception as exc:
            logger.exception(
                'Exceção ao criar assinatura no Mercado Pago (external_reference=%s)',
                payload['external_reference'],
            )
            raise MercadoPagoError(f'Erro ao comunicar com o Mercado Pago ao criar assinatura: {exc}') from exc

        return self._handle_response(result, 'create_card_subscription')

    def cancel_subscription(self, preapproval_id: str) -> dict[str, Any]:
        """Cancela a renovação automática de uma assinatura via PUT /preapproval/{id}."""
        cleaned_id = str(preapproval_id or '').strip()
        if not cleaned_id:
            raise ValueError('preapproval_id é obrigatório para cancelamento.')

        try:
            result = self.sdk.preapproval().update(cleaned_id, {'status': 'cancelled'})
        except Exception as exc:
            logger.exception('Exceção ao cancelar assinatura %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao cancelar assinatura no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'cancel_subscription')

    def get_subscription(self, preapproval_id: str) -> dict[str, Any]:
        """Consulta dados atualizados de uma assinatura (/preapproval/{id}) no Mercado Pago."""
        cleaned_id = str(preapproval_id or '').strip()
        if not cleaned_id:
            raise ValueError('preapproval_id é obrigatório.')

        try:
            result = self.sdk.preapproval().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar assinatura %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar assinatura no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_subscription')

    def get_authorized_payment(self, authorized_payment_id: str) -> dict[str, Any]:
        """Consulta detalhes de uma cobrança recorrente (/authorized_payments/{id}) no Mercado Pago."""
        cleaned_id = str(authorized_payment_id or '').strip()
        if not cleaned_id:
            raise ValueError('authorized_payment_id é obrigatório.')

        try:
            result = self.sdk.invoice().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar cobrança recorrente %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar cobrança recorrente no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_authorized_payment')

    def get_payment(self, payment_id: str) -> dict[str, Any]:
        """Consulta dados atualizados de um pagamento (/v1/payments/{id}) associado a assinatura."""
        cleaned_id = str(payment_id or '').strip()
        if not cleaned_id:
            raise ValueError('payment_id é obrigatório.')

        try:
            result = self.sdk.payment().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar pagamento %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar pagamento no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_payment')
