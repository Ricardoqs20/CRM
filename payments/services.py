import json
import logging
from typing import Any

import mercadopago
from django.conf import settings
from mercadopago.config import RequestOptions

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
    """Camada de integração encapsulada com o SDK oficial do Mercado Pago."""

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

    def create_one_off_order(
        self,
        order_data: dict[str, Any],
        idempotency_key: str,
    ) -> dict[str, Any]:
        """Cria Order avulsa (Cartão ou Pix) na API /v1/orders enviando X-Idempotency-Key."""
        cleaned_key = (idempotency_key or '').strip()
        if not cleaned_key:
            raise ValueError('idempotency_key é obrigatório para criar orders no Mercado Pago.')

        request_options = RequestOptions(
            custom_headers={'X-Idempotency-Key': cleaned_key},
        )
        try:
            result = self.sdk.order().create(order_data, request_options=request_options)
        except Exception as exc:
            logger.exception('Exceção ao criar order avulsa no Mercado Pago (idempotency_key=%s)', cleaned_key)
            raise MercadoPagoError(f'Erro ao comunicar com o Mercado Pago ao criar order: {exc}') from exc

        return self._handle_response(result, 'create_one_off_order')

    def get_order(self, order_id: str) -> dict[str, Any]:
        """Consulta dados atualizados de uma Order (/v1/orders/{order_id}) no Mercado Pago."""
        cleaned_id = str(order_id or '').strip()
        if not cleaned_id:
            raise ValueError('order_id é obrigatório.')

        try:
            result = self.sdk.order().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar order %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar order no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_order')

    def create_card_subscription(
        self,
        payer_email: str,
        card_token_id: str,
        reason: str,
        amount: float,
        external_reference: str,
        back_url: str | None = None,
    ) -> dict[str, Any]:
        """Cria assinatura recorrente mensal no cartão via endpoint /preapproval."""
        resolved_back_url = (back_url or getattr(settings, 'MP_BACK_URL', '') or '').strip()
        payload: dict[str, Any] = {
            'payer_email': (payer_email or '').strip(),
            'card_token_id': (card_token_id or '').strip(),
            'reason': (reason or '').strip(),
            'external_reference': str(external_reference or '').strip(),
            'status': 'authorized',
            'auto_recurring': {
                'frequency': 1,
                'frequency_type': 'months',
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

    def get_payment(self, payment_id: str) -> dict[str, Any]:
        """Consulta dados atualizados de um pagamento no Mercado Pago."""
        cleaned_id = str(payment_id or '').strip()
        if not cleaned_id:
            raise ValueError('payment_id é obrigatório.')

        try:
            result = self.sdk.payment().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar pagamento %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar pagamento no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_payment')

    def get_subscription(self, preapproval_id: str) -> dict[str, Any]:
        """Consulta dados atualizados de uma assinatura (preapproval) no Mercado Pago."""
        cleaned_id = str(preapproval_id or '').strip()
        if not cleaned_id:
            raise ValueError('preapproval_id é obrigatório.')

        try:
            result = self.sdk.preapproval().get(cleaned_id)
        except Exception as exc:
            logger.exception('Exceção ao consultar assinatura %s no Mercado Pago', cleaned_id)
            raise MercadoPagoError(f'Erro ao consultar assinatura no Mercado Pago: {exc}') from exc

        return self._handle_response(result, 'get_subscription')
