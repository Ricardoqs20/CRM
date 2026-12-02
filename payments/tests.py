from datetime import timedelta
from decimal import Decimal
import hashlib
import hmac
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.models import UserProfile
from payments.models import Payment, Subscription
from payments.services import MercadoPagoError, MercadoPagoService

User = get_user_model()

TEST_WEBHOOK_SECRET = 'whsec_test_imobicrm_secret_123'


def build_mp_signature(*, data_id: str, request_id: str, ts: str = '1735689600', secret: str = TEST_WEBHOOK_SECRET) -> str:
    manifest = f'id:{data_id};request-id:{request_id};ts:{ts};'
    digest = hmac.new(secret.encode('utf-8'), manifest.encode('utf-8'), hashlib.sha256).hexdigest()
    return f'ts={ts},v1={digest}'


@override_settings(
    MP_ACCESS_TOKEN='APP_USR-test-token',
    MP_PUBLIC_KEY='APP_USR-test-public',
    MP_WEBHOOK_SECRET=TEST_WEBHOOK_SECRET,
    MP_MONTHLY_PLAN_PRICE=Decimal('99.90'),
    MP_PLAN_DURATION_DAYS=30,
)
class MercadoPagoPaymentsTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='corretor_mp',
            email='corretor@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        profile, _ = UserProfile.objects.get_or_create(user=self.user)
        profile.is_approved = True
        profile.save(update_fields=['is_approved'])

        self.checkout_url = reverse('payments:checkout')
        self.process_payment_url = reverse('payments:process_payment')
        self.create_subscription_url = reverse('payments:create_subscription')
        self.webhook_url = reverse('payments:mercadopago_webhook')

    def test_process_payment_requires_authentication(self):
        response = self.client.post(
            self.process_payment_url,
            data=json.dumps({'payment_method_id': 'pix'}),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response['Location'])

    @patch('payments.views.MercadoPagoService')
    def test_process_payment_ignores_client_amount_and_returns_pix_qr(self, mock_service_cls):
        self.client.force_login(self.user)

        mock_service = mock_service_cls.return_value
        mock_service.create_one_off_order.return_value = {
            'id': 'ORD01PIX987654',
            'status': 'action_required',
            'status_detail': 'waiting_payment',
            'total_amount': '99.90',
            'transactions': {
                'payments': [
                    {
                        'id': 'PAY01PIX987654',
                        'status': 'action_required',
                        'status_detail': 'waiting_transfer',
                        'amount': '99.90',
                        'payment_method': {
                            'id': 'pix',
                            'type': 'bank_transfer',
                            'qr_code': '00020101021226870014BR.GOV.BCB.PIX',
                            'qr_code_base64': 'iVBORw0KGgoAAAANSUhEUg==',
                            'ticket_url': 'https://www.mercadopago.com.br/payments/PAY01PIX987654/ticket',
                        },
                    }
                ]
            },
        }

        response = self.client.post(
            self.process_payment_url,
            data=json.dumps(
                {
                    'payment_method_id': 'pix',
                    'selected_payment_method': 'bank_transfer',
                    'transaction_amount': 0.01,
                    'external_reference': 'sub:999999',
                    'payer': {'email': 'comprador@imobicrm.com.br'},
                }
            ),
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['order_id'], 'ORD01PIX987654')
        self.assertEqual(body['payment_id'], 'PAY01PIX987654')
        self.assertEqual(body['status'], 'action_required')
        self.assertEqual(body['amount'], '99.90')
        self.assertEqual(body['qr_code'], '00020101021226870014BR.GOV.BCB.PIX')
        self.assertEqual(body['qr_code_base64'], 'iVBORw0KGgoAAAANSUhEUg==')
        self.assertIn('ticket', body['ticket_url'])

        sub = Subscription.objects.get(user=self.user)
        self.assertEqual(sub.status, Subscription.STATUS_PENDING)
        self.assertFalse(sub.is_active)

        sent_order = mock_service.create_one_off_order.call_args[0][0]
        self.assertEqual(sent_order['type'], 'online')
        self.assertEqual(sent_order['total_amount'], '99.90')
        self.assertEqual(sent_order['external_reference'], f'sub_{sub.id}')
        self.assertNotIn(':', sent_order['external_reference'])
        tx_payment = sent_order['transactions']['payments'][0]
        self.assertEqual(tx_payment['amount'], '99.90')
        self.assertEqual(tx_payment['payment_method'], {'id': 'pix', 'type': 'bank_transfer'})
        self.assertTrue(mock_service.create_one_off_order.call_args.kwargs['idempotency_key'])

        payment = Payment.objects.get(mp_payment_id='PAY01PIX987654')
        self.assertEqual(payment.amount, Decimal('99.90'))
        self.assertEqual(payment.status, Payment.STATUS_PENDING)
        self.assertEqual(payment.payment_method, 'pix')

    @patch('payments.views.MercadoPagoService')
    def test_process_payment_processed_card_order_activates_subscription(self, mock_service_cls):
        self.client.force_login(self.user)

        mock_service = mock_service_cls.return_value
        mock_service.create_one_off_order.return_value = {
            'id': 'ORD01CARD555444',
            'status': 'processed',
            'status_detail': 'accredited',
            'total_amount': '99.90',
            'transactions': {
                'payments': [
                    {
                        'id': 'PAY01CARD555444',
                        'status': 'processed',
                        'status_detail': 'accredited',
                        'amount': '99.90',
                        'payment_method': {
                            'id': 'visa',
                            'type': 'credit_card',
                            'installments': 1,
                        },
                    }
                ]
            },
        }

        response = self.client.post(
            self.process_payment_url,
            data=json.dumps(
                {
                    'payment_method_id': 'visa',
                    'selected_payment_method': 'credit_card',
                    'token': 'card_tok_abc',
                    'installments': 1,
                    'transaction_amount': 1.00,
                }
            ),
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['order_id'], 'ORD01CARD555444')
        self.assertEqual(body['payment_id'], 'PAY01CARD555444')
        self.assertEqual(body['status'], 'processed')

        sent_order = mock_service.create_one_off_order.call_args[0][0]
        self.assertEqual(sent_order['total_amount'], '99.90')
        self.assertEqual(
            sent_order['transactions']['payments'][0]['payment_method'],
            {'id': 'visa', 'type': 'credit_card', 'token': 'card_tok_abc', 'installments': 1},
        )

        sub = Subscription.objects.get(user=self.user)
        self.assertEqual(sub.status, Subscription.STATUS_ACTIVE)
        self.assertTrue(sub.is_active)
        self.assertIsNotNone(sub.expires_at)
        delta_days = (sub.expires_at - timezone.now()).total_seconds() / 86400
        self.assertAlmostEqual(delta_days, 30, delta=0.1)

    @patch('payments.views.MercadoPagoService')
    def test_create_subscription_ignores_client_amount_and_activates_card_plan(self, mock_service_cls):
        self.client.force_login(self.user)

        mock_service = mock_service_cls.return_value
        mock_service.create_card_subscription.return_value = {
            'id': 'preapproval_xyz_001',
            'status': 'authorized',
        }

        response = self.client.post(
            self.create_subscription_url,
            data=json.dumps(
                {
                    'card_token_id': 'tok_card_999',
                    'payer_email': 'assinante@imobicrm.com.br',
                    'amount': 0.50,
                }
            ),
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['preapproval_id'], 'preapproval_xyz_001')
        self.assertEqual(body['status'], 'authorized')
        self.assertEqual(body['subscription_status'], Subscription.STATUS_ACTIVE)

        sub = Subscription.objects.get(user=self.user)
        self.assertEqual(sub.mp_preapproval_id, 'preapproval_xyz_001')
        self.assertEqual(sub.plan_type, Subscription.PLAN_MONTHLY_CARD)
        self.assertEqual(sub.status, Subscription.STATUS_ACTIVE)
        self.assertTrue(sub.is_active)

        call_kwargs = mock_service.create_card_subscription.call_args.kwargs
        self.assertEqual(call_kwargs['amount'], 99.90)
        self.assertEqual(call_kwargs['external_reference'], f'sub:{sub.id}')
        self.assertEqual(call_kwargs['card_token_id'], 'tok_card_999')
        self.assertEqual(call_kwargs['back_url'], 'http://testserver/dashboard/')

    @patch('payments.views.MercadoPagoService')
    def test_webhook_rejects_invalid_or_missing_signature(self, mock_service_cls):
        payload = {'type': 'order', 'data': {'id': 'ORD01INVALID'}}

        resp_missing = self.client.post(
            f'{self.webhook_url}?data.id=ORD01INVALID&type=order',
            data=json.dumps(payload),
            content_type='application/json',
        )
        self.assertEqual(resp_missing.status_code, 401)

        resp_tampered = self.client.post(
            f'{self.webhook_url}?data.id=ORD01INVALID&type=order',
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID='req-001',
            HTTP_X_SIGNATURE='ts=1735689600,v1=deadbeef0000',
        )
        self.assertEqual(resp_tampered.status_code, 401)
        mock_service_cls.return_value.get_order.assert_not_called()
        mock_service_cls.return_value.get_payment.assert_not_called()

    @patch('payments.views.MercadoPagoService')
    def test_webhook_order_processed_is_strictly_idempotent(self, mock_service_cls):
        sub = Subscription.objects.create(user=self.user, status=Subscription.STATUS_PENDING)
        order_id = 'ORD01ABC998877'
        tx_payment_id = 'PAY01XYZ998877'
        req_id = 'req-order-1'
        signature = build_mp_signature(data_id=order_id.lower(), request_id=req_id)

        mock_service = mock_service_cls.return_value
        mock_service.get_order.return_value = {
            'id': order_id,
            'status': 'processed',
            'status_detail': 'accredited',
            'total_amount': '99.90',
            'external_reference': f'sub_{sub.id}',
            'transactions': {
                'payments': [
                    {
                        'id': tx_payment_id,
                        'status': 'processed',
                        'amount': '99.90',
                        'payment_method': {'id': 'pix', 'type': 'bank_transfer'},
                    }
                ]
            },
        }

        payload = {'type': 'order', 'data': {'id': order_id}}
        url = f'{self.webhook_url}?data.id={order_id}&type=order'

        resp_first = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_first.status_code, 200)
        mock_service.get_order.assert_called_with(order_id)

        sub.refresh_from_db()
        first_expires_at = sub.expires_at
        self.assertEqual(sub.status, Subscription.STATUS_ACTIVE)
        self.assertEqual(sub.plan_type, Subscription.PLAN_MONTHLY_PIX)
        self.assertIsNotNone(first_expires_at)

        # Segundo webhook de order duplicado não pode estender mais +30 dias
        resp_second = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_second.status_code, 200)

        sub.refresh_from_db()
        self.assertEqual(sub.expires_at, first_expires_at)
        self.assertEqual(Payment.objects.filter(mp_payment_id=tx_payment_id).count(), 1)

    @patch('payments.views.MercadoPagoService')
    def test_webhook_payment_approved_is_strictly_idempotent(self, mock_service_cls):
        sub = Subscription.objects.create(user=self.user, status=Subscription.STATUS_PENDING)
        data_id = '77889900'
        req_id = 'req-idemp-1'
        signature = build_mp_signature(data_id=data_id, request_id=req_id)

        mock_service = mock_service_cls.return_value
        mock_service.get_payment.return_value = {
            'id': int(data_id),
            'status': 'approved',
            'transaction_amount': 99.90,
            'payment_method_id': 'pix',
            'external_reference': f'sub:{sub.id}',
        }

        payload = {'type': 'payment', 'data': {'id': data_id}}
        url = f'{self.webhook_url}?data.id={data_id}&type=payment'

        resp_first = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_first.status_code, 200)

        sub.refresh_from_db()
        first_expires_at = sub.expires_at
        self.assertEqual(sub.status, Subscription.STATUS_ACTIVE)
        self.assertEqual(sub.plan_type, Subscription.PLAN_MONTHLY_PIX)
        self.assertIsNotNone(first_expires_at)

        # Segundo webhook idêntico não deve somar +30 dias novamente
        resp_second = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_second.status_code, 200)

        sub.refresh_from_db()
        self.assertEqual(sub.expires_at, first_expires_at)
        self.assertEqual(Payment.objects.filter(mp_payment_id=data_id).count(), 1)

    @patch('payments.views.MercadoPagoService')
    def test_webhook_subscription_preapproval_syncs_and_is_idempotent(self, mock_service_cls):
        sub = Subscription.objects.create(user=self.user, status=Subscription.STATUS_PENDING)
        preapproval_id = '2c93808499abcd'
        req_id = 'req-sub-1'
        signature = build_mp_signature(data_id=preapproval_id, request_id=req_id)

        mock_service = mock_service_cls.return_value
        mock_service.get_subscription.return_value = {
            'id': preapproval_id,
            'status': 'authorized',
            'external_reference': f'sub:{sub.id}',
        }

        payload = {'type': 'subscription_preapproval', 'data': {'id': preapproval_id}}
        url = f'{self.webhook_url}?data.id={preapproval_id}&type=subscription_preapproval'

        resp_1 = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_1.status_code, 200)

        sub.refresh_from_db()
        first_expires_at = sub.expires_at
        self.assertEqual(sub.mp_preapproval_id, preapproval_id)
        self.assertEqual(sub.status, Subscription.STATUS_ACTIVE)
        self.assertEqual(sub.plan_type, Subscription.PLAN_MONTHLY_CARD)
        self.assertGreater(first_expires_at, timezone.now() + timedelta(days=29))

        # Segundo evento authorized repetido não deve duplicar os 30 dias
        resp_2 = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_2.status_code, 200)
        sub.refresh_from_db()
        self.assertEqual(sub.expires_at, first_expires_at)

    def test_checkout_requires_authentication(self):
        response = self.client.get(self.checkout_url)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response['Location'])

    def test_checkout_renders_for_authenticated_user(self):
        self.client.force_login(self.user)
        response = self.client.get(self.checkout_url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['mp_public_key'], 'APP_USR-test-public')
        self.assertEqual(response.context['plan_price'], 99.9)
        self.assertEqual(response.context['plan_price_brl'], '99,90')
        self.assertEqual(response.context['user_email'], 'corretor@imobicrm.com.br')
        self.assertIn('csrftoken', response.cookies)
        self.assertIn('no-store', response.get('Cache-Control', ''))

        html = response.content.decode('utf-8')
        self.assertIn('https://sdk.mercadopago.com/js/v2', html)
        self.assertIn('mp-checkout-config', html)
        self.assertIn('mp-card-brick-container', html)
        self.assertIn('mp-payment-brick-container', html)
        self.assertIn('mp-status-brick-container', html)

    @patch('payments.views.MercadoPagoService')
    def test_approved_user_middleware_allows_unapproved_user_on_checkout_and_payment_apis(self, mock_service_cls):
        unapproved_user = User.objects.create_user(
            username='novo_corretor',
            email='novo@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        profile, _ = UserProfile.objects.get_or_create(user=unapproved_user)
        profile.is_approved = False
        profile.save(update_fields=['is_approved'])

        self.client.force_login(unapproved_user)

        checkout_resp = self.client.get(self.checkout_url)
        self.assertEqual(checkout_resp.status_code, 200)

        mock_service = mock_service_cls.return_value
        mock_service.create_one_off_order.return_value = {
            'id': 'ORD01UNAPPROVED',
            'status': 'action_required',
            'total_amount': '99.90',
            'transactions': {
                'payments': [
                    {
                        'id': 'PAY01UNAPPROVED',
                        'status': 'action_required',
                        'amount': '99.90',
                        'payment_method': {'id': 'pix', 'type': 'bank_transfer'},
                    }
                ]
            },
        }
        pay_resp = self.client.post(
            self.process_payment_url,
            data=json.dumps({'payment_method_id': 'pix'}),
            content_type='application/json',
        )
        self.assertEqual(pay_resp.status_code, 200)

        mock_service.create_card_subscription.return_value = {
            'id': 'preapproval_unapproved_01',
            'status': 'authorized',
        }
        sub_resp = self.client.post(
            self.create_subscription_url,
            data=json.dumps({'card_token_id': 'tok_123', 'payer_email': 'novo@imobicrm.com.br'}),
            content_type='application/json',
        )
        self.assertEqual(sub_resp.status_code, 200)

    @patch('payments.services.mercadopago.SDK')
    def test_service_uses_sdk_order_create_with_idempotency_key_and_get(self, mock_sdk_cls):
        mock_sdk = mock_sdk_cls.return_value
        mock_order_resource = mock_sdk.order.return_value
        mock_order_resource.create.return_value = {
            'status': 201,
            'response': {'id': 'ORD01SVC', 'status': 'action_required'},
        }
        mock_order_resource.get.return_value = {
            'status': 200,
            'response': {'id': 'ORD01SVC', 'status': 'processed'},
        }

        service = MercadoPagoService(access_token='APP_USR-svc-test')
        created = service.create_one_off_order({'type': 'online'}, idempotency_key='idem-key-123')
        self.assertEqual(created['id'], 'ORD01SVC')
        _, create_kwargs = mock_order_resource.create.call_args
        self.assertEqual(
            create_kwargs['request_options'].custom_headers['X-Idempotency-Key'],
            'idem-key-123',
        )

        fetched = service.get_order('ORD01SVC')
        self.assertEqual(fetched['status'], 'processed')
        mock_order_resource.get.assert_called_once_with('ORD01SVC')

    @patch('payments.services.mercadopago.SDK')
    def test_service_order_error_includes_full_mp_response_body(self, mock_sdk_cls):
        mock_sdk = mock_sdk_cls.return_value
        mock_sdk.order.return_value.create.return_value = {
            'status': 400,
            'response': {
                'errors': [
                    {
                        'code': 'invalid_payment_method',
                        'message': 'card token invalid or expired',
                    }
                ]
            },
        }

        service = MercadoPagoService(access_token='APP_USR-svc-test')
        with self.assertRaises(MercadoPagoError) as ctx:
            service.create_one_off_order({'type': 'online'}, idempotency_key='idem-err-1')

        err_msg = str(ctx.exception)
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn('HTTP 400', err_msg)
        self.assertIn('invalid_payment_method', err_msg)
        self.assertIn('card token invalid or expired', err_msg)

    @patch('payments.services.mercadopago.SDK')
    def test_service_create_card_subscription_sends_back_url(self, mock_sdk_cls):
        mock_preapproval = mock_sdk_cls.return_value.preapproval.return_value
        mock_preapproval.create.return_value = {
            'status': 201,
            'response': {'id': 'pre_123', 'status': 'authorized'},
        }

        service = MercadoPagoService(access_token='APP_USR-svc-test')
        service.create_card_subscription(
            payer_email='corretor@imobicrm.com.br',
            card_token_id='tok_abc',
            reason='Assinatura Mensal ImobiCRM',
            amount=99.90,
            external_reference='sub:1',
            back_url='https://imobicrm.com.br/dashboard/',
        )

        sent_payload = mock_preapproval.create.call_args[0][0]
        self.assertEqual(sent_payload['back_url'], 'https://imobicrm.com.br/dashboard/')
