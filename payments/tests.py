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

from core.models import Organization, SecurityAuditLog, UserProfile
from payments.models import Payment, Subscription
from payments.plans import (
    PLAN_AGENCY_ANNUAL,
    PLAN_AGENCY_MONTHLY,
    PLAN_INDIVIDUAL_ANNUAL,
    PLAN_INDIVIDUAL_MONTHLY,
    get_plan_catalog,
    get_plan_spec,
)
from payments.services import MercadoPagoError, MercadoPagoService

User = get_user_model()

TEST_WEBHOOK_SECRET = 'whsec_test_imobicrm_secret_123'


def build_mp_signature(
    *,
    data_id: str,
    request_id: str,
    ts: str = '1735689600',
    secret: str = TEST_WEBHOOK_SECRET,
) -> str:
    manifest = f'id:{data_id};request-id:{request_id};ts:{ts};'
    digest = hmac.new(secret.encode('utf-8'), manifest.encode('utf-8'), hashlib.sha256).hexdigest()
    return f'ts={ts},v1={digest}'


@override_settings(
    MP_ACCESS_TOKEN='APP_USR-test-token',
    MP_PUBLIC_KEY='APP_USR-test-public',
    MP_WEBHOOK_SECRET=TEST_WEBHOOK_SECRET,
    MP_INDIVIDUAL_MONTHLY_PRICE=Decimal('249.99'),
    MP_INDIVIDUAL_ANNUAL_PRICE=Decimal('2499.90'),
    MP_AGENCY_MONTHLY_PRICE=Decimal('2499.99'),
    MP_AGENCY_ANNUAL_PRICE=Decimal('24999.90'),
    SUPPORT_WHATSAPP_NUMBER='5598992216778',
)
class MercadoPagoRecurringSaaSTests(TestCase):
    def setUp(self):
        self.individual_org = Organization.objects.create(
            name='Corretor Autônomo Teste',
            account_type='individual',
            max_active_users=1,
            is_active=True,
        )
        self.user = User.objects.create_user(
            username='corretor_mp',
            email='corretor@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        self.individual_org.owner = self.user
        self.individual_org.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.user,
            organization=self.individual_org,
            role='agent',
            is_approved=True,
        )

        self.checkout_url = reverse('payments:checkout')
        self.subscription_detail_url = reverse('payments:subscription_detail')
        self.subscription_pending_url = reverse('payments:subscription_pending')
        self.create_subscription_url = reverse('payments:create_subscription')
        self.cancel_subscription_url = reverse('payments:cancel_subscription')
        self.webhook_url = reverse('payments:mercadopago_webhook')

    def test_plan_catalog_has_only_four_recurring_plans_and_no_oneoff_or_semiannual(self):
        catalog = get_plan_catalog()
        self.assertEqual(
            set(catalog.keys()),
            {
                PLAN_INDIVIDUAL_MONTHLY,
                PLAN_INDIVIDUAL_ANNUAL,
                PLAN_AGENCY_MONTHLY,
                PLAN_AGENCY_ANNUAL,
            },
        )

        ind_m = catalog[PLAN_INDIVIDUAL_MONTHLY]
        ind_a = catalog[PLAN_INDIVIDUAL_ANNUAL]
        ag_m = catalog[PLAN_AGENCY_MONTHLY]
        ag_a = catalog[PLAN_AGENCY_ANNUAL]

        self.assertEqual(ind_m.price, Decimal('249.99'))
        self.assertEqual(ind_m.frequency, 1)
        self.assertEqual(ind_m.frequency_type, 'months')
        self.assertEqual(ind_m.seat_limit, 1)

        self.assertEqual(ind_a.price, Decimal('2499.90'))
        self.assertEqual(ind_a.frequency, 12)
        self.assertEqual(ind_a.frequency_type, 'months')
        self.assertEqual(ind_a.highlight_badge, 'Ganhe 2 meses grátis')
        self.assertEqual(ind_a.monthly_equivalent, Decimal('208.33'))
        self.assertEqual(ind_a.annual_savings, Decimal('499.98'))

        self.assertEqual(ag_m.price, Decimal('2499.99'))
        self.assertEqual(ag_m.frequency, 1)
        self.assertEqual(ag_m.frequency_type, 'months')
        self.assertEqual(ag_m.seat_limit, 30)

        self.assertEqual(ag_a.price, Decimal('24999.90'))
        self.assertEqual(ag_a.frequency, 12)
        self.assertEqual(ag_a.frequency_type, 'months')
        self.assertEqual(ag_a.highlight_badge, 'Ganhe 2 meses grátis')
        self.assertEqual(ag_a.monthly_equivalent, Decimal('2083.33'))
        self.assertEqual(ag_a.annual_savings, Decimal('4999.98'))

        for invalid_code in ('semiannual', 'individual_semiannual', 'one_off', 'pix', 'monthly_pix'):
            with self.assertRaises(ValueError):
                get_plan_spec(invalid_code)

        # Rota e métodos exclusivos de pagamento avulso foram completamente removidos
        self.assertFalse(hasattr(MercadoPagoService, 'create_one_off_order'))
        self.assertFalse(hasattr(MercadoPagoService, 'get_order'))
        self.client.force_login(self.user)
        legacy_resp = self.client.post(
            '/payments/api/process-payment/',
            data=json.dumps({'payment_method_id': 'pix'}),
            content_type='application/json',
        )
        self.assertEqual(legacy_resp.status_code, 404)

    @patch('payments.views.MercadoPagoService')
    def test_create_subscription_rejects_oneoff_semiannual_and_ignores_client_amount(self, mock_service_cls):
        self.client.force_login(self.user)
        mock_service = mock_service_cls.return_value

        for bad_plan in ('semiannual', 'one_off', 'pix', ''):
            resp = self.client.post(
                self.create_subscription_url,
                data=json.dumps(
                    {
                        'plan_code': bad_plan,
                        'card_token_id': 'tok_123',
                        'payer_email': 'corretor@imobicrm.com.br',
                    }
                ),
                content_type='application/json',
            )
            self.assertEqual(resp.status_code, 400)
        mock_service.create_card_subscription.assert_not_called()

        mock_service.create_card_subscription.return_value = {
            'id': 'preapproval_ind_annual_01',
            'status': 'authorized',
        }
        response = self.client.post(
            self.create_subscription_url,
            data=json.dumps(
                {
                    'plan_code': PLAN_INDIVIDUAL_ANNUAL,
                    'card_token_id': 'tok_card_annual',
                    'payer_email': 'assinante@imobicrm.com.br',
                    'amount': 0.01,
                }
            ),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['plan_code'], PLAN_INDIVIDUAL_ANNUAL)
        self.assertEqual(body['billing_cycle'], 'annual')
        self.assertTrue(body['auto_renew'])
        self.assertFalse(body['cancel_at_period_end'])
        self.assertEqual(body['subscription_status'], Subscription.STATUS_ACTIVE)

        sub = Subscription.objects.get(organization=self.individual_org)
        self.assertTrue(sub.auto_renew)
        self.assertFalse(sub.cancel_at_period_end)
        self.assertTrue(sub.is_active)
        self.assertEqual(sub.plan_code, PLAN_INDIVIDUAL_ANNUAL)
        self.assertIsNotNone(sub.current_period_end)
        self.assertGreater(sub.current_period_end, timezone.now() + timedelta(days=360))

        call_kwargs = mock_service.create_card_subscription.call_args.kwargs
        self.assertEqual(call_kwargs['amount'], 2499.90)
        self.assertEqual(call_kwargs['frequency'], 12)
        self.assertEqual(call_kwargs['frequency_type'], 'months')
        self.assertEqual(call_kwargs['external_reference'], f'sub:{sub.id}|plan:{PLAN_INDIVIDUAL_ANNUAL}')

    @patch('payments.views.MercadoPagoService')
    def test_upgrade_individual_to_agency_updates_org_and_unlocks_team_panel(self, mock_service_cls):
        self.client.force_login(self.user)
        # Antes do upgrade, conta individual recebe 403 no painel da equipe
        pre_resp = self.client.get(reverse('agency_team_panel'))
        self.assertEqual(pre_resp.status_code, 403)

        mock_service = mock_service_cls.return_value
        mock_service.create_card_subscription.return_value = {
            'id': 'preapproval_agency_up_01',
            'status': 'authorized',
        }
        upgrade_resp = self.client.post(
            self.create_subscription_url,
            data=json.dumps(
                {
                    'plan_code': PLAN_AGENCY_MONTHLY,
                    'card_token_id': 'tok_upgrade',
                    'payer_email': 'corretor@imobicrm.com.br',
                }
            ),
            content_type='application/json',
        )
        self.assertEqual(upgrade_resp.status_code, 200)

        self.individual_org.refresh_from_db()
        self.assertEqual(self.individual_org.account_type, 'agency')
        self.assertEqual(self.individual_org.max_active_users, 30)
        profile = UserProfile.objects.get(user=self.user)
        self.assertEqual(profile.role, 'owner')

        # Painel /imobiliaria/equipe/ agora está liberado!
        post_resp = self.client.get(reverse('agency_team_panel'))
        self.assertEqual(post_resp.status_code, 200)

    @patch('payments.views.MercadoPagoService')
    def test_downgrade_agency_to_individual_blocked_when_more_than_one_active_member(self, mock_service_cls):
        agency_org = Organization.objects.create(
            name='Imobiliária Downgrade Teste',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        owner = User.objects.create_user(
            username='ag_owner',
            email='owner@ag.com.br',
            password='StrongPassword!2026',
        )
        agency_org.owner = owner
        agency_org.save(update_fields=['owner'])
        UserProfile.objects.create(user=owner, organization=agency_org, role='owner', is_approved=True)

        agent = User.objects.create_user(
            username='ag_agent',
            email='agent@ag.com.br',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(user=agent, organization=agency_org, role='agent', is_approved=True)

        Subscription.objects.create(
            user=owner,
            organization=agency_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_AGENCY_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=15),
        )

        self.client.force_login(owner)
        blocked_resp = self.client.post(
            self.create_subscription_url,
            data=json.dumps(
                {
                    'plan_code': PLAN_INDIVIDUAL_MONTHLY,
                    'card_token_id': 'tok_downgrade',
                    'payer_email': 'owner@ag.com.br',
                }
            ),
            content_type='application/json',
        )
        self.assertEqual(blocked_resp.status_code, 409)
        self.assertIn('mais de' if 'mais' in blocked_resp.json()['error'] else 'usuários ativos', blocked_resp.json()['error'])
        mock_service_cls.return_value.create_card_subscription.assert_not_called()

        # Desativa o 2º membro -> agora com 1 ativo o downgrade é permitido
        agent.is_active = False
        agent.save(update_fields=['is_active'])
        mock_service_cls.return_value.create_card_subscription.return_value = {
            'id': 'preapproval_down_ok',
            'status': 'authorized',
        }
        ok_resp = self.client.post(
            self.create_subscription_url,
            data=json.dumps(
                {
                    'plan_code': PLAN_INDIVIDUAL_MONTHLY,
                    'card_token_id': 'tok_downgrade_ok',
                    'payer_email': 'owner@ag.com.br',
                }
            ),
            content_type='application/json',
        )
        self.assertEqual(ok_resp.status_code, 200)
        agency_org.refresh_from_db()
        self.assertEqual(agency_org.account_type, 'individual')
        self.assertEqual(agency_org.max_active_users, 1)

    @patch('payments.views.MercadoPagoService')
    def test_self_serve_cancel_and_webhook_preserve_access_until_period_end(self, mock_service_cls):
        future_end = timezone.now() + timedelta(days=20)
        sub = Subscription.objects.create(
            user=self.user,
            organization=self.individual_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_INDIVIDUAL_MONTHLY,
            billing_cycle='monthly',
            mp_preapproval_id='preapproval_cancel_01',
            auto_renew=True,
            cancel_at_period_end=False,
            current_period_end=future_end,
        )

        mock_service = mock_service_cls.return_value
        mock_service.cancel_subscription.return_value = {
            'id': 'preapproval_cancel_01',
            'status': 'cancelled',
        }

        self.client.force_login(self.user)
        cancel_resp = self.client.post(
            self.cancel_subscription_url,
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(cancel_resp.status_code, 200)
        mock_service.cancel_subscription.assert_called_once_with('preapproval_cancel_01')

        sub.refresh_from_db()
        self.assertFalse(sub.auto_renew)
        self.assertTrue(sub.cancel_at_period_end)
        self.assertEqual(sub.status, Subscription.STATUS_CANCELED)
        self.assertTrue(sub.is_active)
        self.assertEqual(sub.current_period_end, future_end)

        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='permission_changed',
                target=f'Subscription #{sub.id}',
            ).exists()
        )

        # Mesmo após webhook de cancelamento do MP, o acesso continua liberado até current_period_end
        mock_service.get_subscription.return_value = {
            'id': 'preapproval_cancel_01',
            'status': 'cancelled',
            'external_reference': f'sub:{sub.id}|plan:{PLAN_INDIVIDUAL_MONTHLY}',
        }
        req_id = 'req-cancel-wh'
        sig = build_mp_signature(data_id='preapproval_cancel_01', request_id=req_id)
        wh_resp = self.client.post(
            f'{self.webhook_url}?data.id=preapproval_cancel_01&type=subscription_preapproval',
            data=json.dumps({'type': 'subscription_preapproval', 'data': {'id': 'preapproval_cancel_01'}}),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=sig,
        )
        self.assertEqual(wh_resp.status_code, 200)

        sub.refresh_from_db()
        self.assertTrue(sub.is_active)
        dash_resp = self.client.get(reverse('dashboard'))
        self.assertEqual(dash_resp.status_code, 200)

        # Quando current_period_end expirar, o acesso é bloqueado para checkout
        sub.current_period_end = timezone.now() - timedelta(minutes=1)
        sub.save(update_fields=['current_period_end'])
        self.assertFalse(sub.is_active)
        expired_dash_resp = self.client.get(reverse('dashboard'))
        self.assertEqual(expired_dash_resp.status_code, 302)
        self.assertIn(self.checkout_url, expired_dash_resp['Location'])

    @patch('payments.views.MercadoPagoService')
    def test_webhook_authorized_payment_renews_monthly_and_annual_idempotently(self, mock_service_cls):
        start_end = timezone.now() + timedelta(days=5)
        sub = Subscription.objects.create(
            user=self.user,
            organization=self.individual_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_AGENCY_ANNUAL,
            billing_cycle='annual',
            mp_preapproval_id='pre_annual_99',
            auto_renew=True,
            current_period_end=start_end,
        )

        invoice_id = 'INV998877'
        req_id = 'req-inv-1'
        signature = build_mp_signature(data_id=invoice_id.lower(), request_id=req_id)
        mock_service = mock_service_cls.return_value
        mock_service.get_authorized_payment.return_value = {
            'id': invoice_id,
            'status': 'processed',
            'preapproval_id': 'pre_annual_99',
            'external_reference': f'sub:{sub.id}|plan:{PLAN_AGENCY_ANNUAL}',
            'transaction_amount': 24999.90,
            'payment': {
                'id': 'PAY_REC_998877',
                'status': 'approved',
                'transaction_amount': 24999.90,
                'payment_method_id': 'master',
            },
        }

        payload = {'type': 'subscription_authorized_payment', 'data': {'id': invoice_id}}
        url = f'{self.webhook_url}?data.id={invoice_id}&type=subscription_authorized_payment'

        resp_1 = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_1.status_code, 200)
        mock_service.get_authorized_payment.assert_called_with(invoice_id)

        sub.refresh_from_db()
        renewed_end = sub.current_period_end
        self.assertIsNotNone(renewed_end)
        self.assertGreater(renewed_end, start_end + timedelta(days=360))
        self.assertEqual(Payment.objects.filter(mp_payment_id='PAY_REC_998877').count(), 1)

        # Segundo evento igual é idempotente e não soma +12 meses novamente
        resp_2 = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=signature,
        )
        self.assertEqual(resp_2.status_code, 200)
        sub.refresh_from_db()
        self.assertEqual(sub.current_period_end, renewed_end)
        self.assertEqual(Payment.objects.filter(mp_payment_id='PAY_REC_998877').count(), 1)

        # Renovação mensal (+1 mês) em nova cobrança recorrente
        monthly_end = timezone.now() + timedelta(days=3)
        sub_m = Subscription.objects.create(
            user=User.objects.create_user(username='monthly_renew_u', email='m@test.com', password='123'),
            organization=Organization.objects.create(name='Org Mensal Renew', account_type='individual'),
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_INDIVIDUAL_MONTHLY,
            billing_cycle='monthly',
            mp_preapproval_id='pre_monthly_77',
            auto_renew=True,
            current_period_end=monthly_end,
        )
        inv_m = 'INV_MONTHLY_77'
        req_m = 'req-inv-m'
        sig_m = build_mp_signature(data_id=inv_m.lower(), request_id=req_m)
        mock_service.get_authorized_payment.return_value = {
            'id': inv_m,
            'status': 'processed',
            'preapproval_id': 'pre_monthly_77',
            'external_reference': f'sub:{sub_m.id}|plan:{PLAN_INDIVIDUAL_MONTHLY}',
            'transaction_amount': 249.99,
            'payment': {
                'id': 'PAY_REC_MONTHLY_77',
                'status': 'approved',
                'transaction_amount': 249.99,
                'payment_method_id': 'visa',
            },
        }
        resp_m = self.client.post(
            f'{self.webhook_url}?data.id={inv_m}&type=subscription_authorized_payment',
            data=json.dumps({'type': 'subscription_authorized_payment', 'data': {'id': inv_m}}),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_m,
            HTTP_X_SIGNATURE=sig_m,
        )
        self.assertEqual(resp_m.status_code, 200)
        sub_m.refresh_from_db()
        delta_days = (sub_m.current_period_end - monthly_end).days
        self.assertIn(delta_days, (28, 29, 30, 31))

    @patch('payments.views.MercadoPagoService')
    def test_webhook_rejects_invalid_hmac_and_ignores_legacy_orders(self, mock_service_cls):
        resp_missing = self.client.post(
            f'{self.webhook_url}?data.id=12345&type=subscription_preapproval',
            data=json.dumps({'type': 'subscription_preapproval', 'data': {'id': '12345'}}),
            content_type='application/json',
        )
        self.assertEqual(resp_missing.status_code, 401)

        # Webhook legado 'order' com assinatura válida deve ser ignorado sem chamar MP SDK
        order_id = 'ORD_LEGACY_01'
        req_id = 'req-ord-leg'
        sig = build_mp_signature(data_id=order_id.lower(), request_id=req_id)
        resp_order = self.client.post(
            f'{self.webhook_url}?data.id={order_id}&type=order',
            data=json.dumps({'type': 'order', 'data': {'id': order_id}}),
            content_type='application/json',
            HTTP_X_REQUEST_ID=req_id,
            HTTP_X_SIGNATURE=sig,
        )
        self.assertEqual(resp_order.status_code, 200)
        self.assertTrue(resp_order.json().get('ignored'))
        mock_service_cls.return_value.get_subscription.assert_not_called()
        mock_service_cls.return_value.get_authorized_payment.assert_not_called()
        mock_service_cls.return_value.get_payment.assert_not_called()

    def test_checkout_and_subscription_pages_render_whatsapp_and_no_oneoff_ui(self):
        Subscription.objects.create(
            user=self.user,
            organization=self.individual_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_INDIVIDUAL_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=15),
        )
        self.client.force_login(self.user)

        checkout_resp = self.client.get(self.checkout_url)
        self.assertEqual(checkout_resp.status_code, 200)
        checkout_html = checkout_resp.content.decode('utf-8')
        self.assertIn('249,99', checkout_html)
        self.assertIn('2.499,90', checkout_html)
        self.assertIn('2.499,99', checkout_html)
        self.assertIn('24.999,90', checkout_html)
        self.assertIn('Ganhe 2 meses grátis', checkout_html)
        self.assertIn('Assinatura com renovação automática. Você pode cancelar quando quiser na aba Assinatura.', checkout_html)
        self.assertIn('Enterprise (31+ corretores)', checkout_html)
        self.assertIn('https://wa.me/5598992216778', checkout_html)
        self.assertNotIn('Pagamento Avulso', checkout_html)
        self.assertNotIn('mp-payment-brick-container', checkout_html)
        self.assertNotIn('Semestral', checkout_html)

        detail_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(detail_resp.status_code, 200)
        detail_html = detail_resp.content.decode('utf-8')
        self.assertIn('Cancelar renovação automática', detail_html)
        self.assertIn('https://wa.me/5598992216778', detail_html)

    @patch('payments.services.mercadopago.SDK')
    def test_service_cancel_subscription_and_get_authorized_payment(self, mock_sdk_cls):
        mock_sdk = mock_sdk_cls.return_value
        mock_sdk.preapproval.return_value.update.return_value = {
            'status': 200,
            'response': {'id': 'pre_cancel_1', 'status': 'cancelled'},
        }
        mock_sdk.invoice.return_value.get.return_value = {
            'status': 200,
            'response': {'id': 'inv_1', 'status': 'processed'},
        }

        service = MercadoPagoService(access_token='APP_USR-svc-test')
        cancelled = service.cancel_subscription('pre_cancel_1')
        self.assertEqual(cancelled['status'], 'cancelled')
        mock_sdk.preapproval.return_value.update.assert_called_once_with('pre_cancel_1', {'status': 'cancelled'})

        invoice = service.get_authorized_payment('inv_1')
        self.assertEqual(invoice['id'], 'inv_1')
        mock_sdk.invoice.return_value.get.assert_called_once_with('inv_1')

        mock_sdk.preapproval.return_value.update.return_value = {
            'status': 400,
            'response': {'message': 'cannot cancel preapproval'},
        }
        with self.assertRaises(MercadoPagoError) as ctx:
            service.cancel_subscription('pre_cancel_1')
        self.assertEqual(ctx.exception.status_code, 400)
