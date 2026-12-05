from datetime import timedelta
from decimal import Decimal
import hashlib
import hmac
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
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
        cache.clear()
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

    def tearDown(self):
        cache.clear()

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

    def test_split_screen_checkout_preselected_plan_csp_and_no_oneoff(self):
        self.client.force_login(self.user)
        resp = self.client.get(f'{self.checkout_url}?plan={PLAN_AGENCY_ANNUAL}')
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')

        self.assertEqual(resp.context['mp_public_key'], 'APP_USR-test-public')
        self.assertEqual(resp.context['default_plan_code'], PLAN_AGENCY_ANNUAL)
        self.assertIn('https://sdk.mercadopago.com/js/v2', html)
        self.assertIn('maxInstallments: 1', html)
        self.assertIn('APP_USR-test-public', html)
        self.assertIn('Acessar meu Dashboard', html)
        self.assertIn('Confirmando pagamento com a operadora...', html)
        self.assertNotIn('Pagamento Avulso', html)
        self.assertNotIn('Semestral', html)

        csp_header = resp.headers.get('Content-Security-Policy', '')
        self.assertIn('https://sdk.mercadopago.com', csp_header)
        self.assertIn('https://api.mercadopago.com', csp_header)
        self.assertIn('https://*.mercadopago.com', csp_header)
        self.assertIn('https://*.mlstatic.com', csp_header)
        self.assertNotIn('unsafe-eval', csp_header)

    @patch('payments.views.MercadoPagoService')
    def test_transparent_checkout_error_translation_and_raw_card_rejection(self, mock_service_cls):
        self.client.force_login(self.user)

        # Servidor jamais aceita número de cartão ou CVV bruto
        raw_resp = self.client.post(
            self.create_subscription_url,
            data=json.dumps({
                'plan_code': PLAN_INDIVIDUAL_MONTHLY,
                'card_number': '4111111111111111',
                'cvv': '123',
            }),
            content_type='application/json',
        )
        self.assertEqual(raw_resp.status_code, 400)
        self.assertIn('Dados brutos de cartão', raw_resp.json()['error'])
        mock_service_cls.return_value.create_card_subscription.assert_not_called()

        # Erros comuns do gateway são traduzidos para português sem vazar JSON/payload bruto
        error_cases = [
            ({'status_detail': 'cc_rejected_insufficient_amount'}, 400, 'Saldo ou limite insuficiente'),
            ({'status_detail': 'cc_rejected_card_expired'}, 400, 'Cartão expirado'),
            ({'status_detail': 'cc_rejected_bad_filled_security_code'}, 400, 'Dados do cartão inválidos'),
            ({'message': 'internal gateway failure'}, 502, 'comunicação com o Mercado Pago'),
        ]
        for mp_payload, status_code, expected_pt_msg in error_cases:
            mock_service_cls.return_value.create_card_subscription.side_effect = MercadoPagoError(
                'Falha técnica MP raw payload',
                status_code=status_code,
                payload=mp_payload,
            )
            err_resp = self.client.post(
                self.create_subscription_url,
                data=json.dumps({
                    'plan_code': PLAN_INDIVIDUAL_MONTHLY,
                    'card_token_id': 'tok_decline_test',
                    'payer_email': 'corretor@imobicrm.com.br',
                }),
                content_type='application/json',
            )
            self.assertEqual(err_resp.status_code, status_code)
            err_msg = err_resp.json()['error']
            self.assertIn(expected_pt_msg, err_msg)
            self.assertNotIn('status_detail', err_msg)
            self.assertNotIn('tok_decline_test', err_msg)

    def test_subscription_status_polling_strictly_scoped_to_authenticated_organization(self):
        other_org = Organization.objects.create(
            name='Imobiliária Externa',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        other_owner = User.objects.create_user(
            username='ext_owner',
            email='ext@org.com',
            password='StrongPassword!2026',
        )
        other_org.owner = other_owner
        other_org.save(update_fields=['owner'])
        UserProfile.objects.create(user=other_owner, organization=other_org, role='owner', is_approved=True)
        Subscription.objects.create(
            user=other_owner,
            organization=other_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_AGENCY_ANNUAL,
            billing_cycle='annual',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=30),
        )

        # Usuário local tem assinatura pendente; tentativa de forjar organization_id alheio via GET é ignorada
        local_sub = Subscription.objects.create(
            user=self.user,
            organization=self.individual_org,
            status=Subscription.STATUS_PENDING,
            plan_code=PLAN_INDIVIDUAL_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
        )
        self.client.force_login(self.user)
        status_url = reverse('payments:subscription_status')
        resp_pending = self.client.get(f'{status_url}?organization_id={other_org.id}&org={other_org.id}')
        self.assertEqual(resp_pending.status_code, 200)
        data_pending = resp_pending.json()
        self.assertEqual(data_pending['organization_id'], self.individual_org.id)
        self.assertFalse(data_pending['is_active'])

        # Após ativação da própria Organization, polling retorna ativo imediatamente
        local_sub.status = Subscription.STATUS_ACTIVE
        local_sub.current_period_end = timezone.now() + timedelta(days=30)
        local_sub.save(update_fields=['status', 'current_period_end'])
        resp_active = self.client.get(status_url)
        self.assertEqual(resp_active.status_code, 200)
        self.assertTrue(resp_active.json()['is_active'])
        self.assertEqual(resp_active.json()['plan_code'], PLAN_INDIVIDUAL_MONTHLY)

    def test_subscription_detail_shows_seat_usage_badges_and_upgrade_banner(self):
        # Individual ativo exibe banner de upgrade e badge Renovação Automática Ativa
        sub = Subscription.objects.create(
            user=self.user,
            organization=self.individual_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_INDIVIDUAL_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=15),
        )
        self.client.force_login(self.user)
        ind_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(ind_resp.status_code, 200)
        self.assertContains(ind_resp, 'Renovação Automática Ativa')
        self.assertContains(ind_resp, 'Conhecer Plano Imobiliária')

        # Agency exibe barra de uso de assentos e badge de cancelamento agendado com data
        agency_org = Organization.objects.create(
            name='Imobiliária Assentos',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        ag_owner = User.objects.create_user(username='ag_seats_owner', email='s@ag.com', password='123')
        agency_org.owner = ag_owner
        agency_org.save(update_fields=['owner'])
        UserProfile.objects.create(user=ag_owner, organization=agency_org, role='owner', is_approved=True)
        ag_member = User.objects.create_user(username='ag_seats_m2', email='m2@ag.com', password='123')
        UserProfile.objects.create(user=ag_member, organization=agency_org, role='agent', is_approved=True)

        period_end = timezone.now() + timedelta(days=10)
        Subscription.objects.create(
            user=ag_owner,
            organization=agency_org,
            status=Subscription.STATUS_CANCELED,
            plan_code=PLAN_AGENCY_ANNUAL,
            billing_cycle='annual',
            auto_renew=False,
            cancel_at_period_end=True,
            current_period_end=period_end,
        )
        self.client.force_login(ag_owner)
        ag_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(ag_resp.status_code, 200)
        self.assertContains(ag_resp, '2 / 30 corretores ativos')
        expected_end_str = timezone.localtime(period_end).strftime('%d/%m/%Y')
        self.assertContains(ag_resp, f'Cancelamento agendado para {expected_end_str}')

    def test_sidebar_subscription_link_and_direct_access_without_redirect_loop(self):
        dashboard_url = reverse('dashboard')

        # 1. Owner de imobiliária COM assinatura ativa: vê o botão na sidebar e acessa HTTP 200
        agency_org = Organization.objects.create(
            name='Imobiliária Sidebar Ativa',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        active_owner = User.objects.create_user(
            username='sidebar_active_owner',
            email='active_owner@ag.com',
            password='StrongPassword!2026',
        )
        agency_org.owner = active_owner
        agency_org.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=active_owner,
            organization=agency_org,
            role='owner',
            is_approved=True,
        )
        Subscription.objects.create(
            user=active_owner,
            organization=agency_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_AGENCY_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=20),
        )

        self.client.force_login(active_owner)
        dash_resp = self.client.get(dashboard_url)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, f'href="{self.subscription_detail_url}"')
        self.assertContains(dash_resp, '<span>Assinatura</span>')

        sub_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(sub_resp.status_code, 200)
        self.assertContains(sub_resp, 'Cancelar renovação automática')

        # 2. Owner SEM assinatura ativa (mesmo com REQUIRE_ORGANIZATION_SUBSCRIPTION=True): HTTP 200 sem loop
        no_sub_org = Organization.objects.create(
            name='Imobiliária Sem Plano',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        no_sub_owner = User.objects.create_user(
            username='sidebar_nosub_owner',
            email='nosub_owner@ag.com',
            password='StrongPassword!2026',
        )
        no_sub_org.owner = no_sub_owner
        no_sub_org.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=no_sub_owner,
            organization=no_sub_org,
            role='owner',
            is_approved=True,
        )

        self.client.force_login(no_sub_owner)
        with override_settings(REQUIRE_ORGANIZATION_SUBSCRIPTION=True):
            nosub_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(nosub_resp.status_code, 200)
        self.assertContains(nosub_resp, 'Sem assinatura ativa')
        self.assertContains(nosub_resp, 'Escolher plano / Assinar agora')
        self.assertContains(nosub_resp, f'href="{self.checkout_url}"')

        # 3. Superuser (Administrador) sem assinatura: vê botão na sidebar e acessa HTTP 200 sem loop
        superuser = User.objects.create_superuser(
            username='admin_sidebar_test',
            email='admin@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        self.client.force_login(superuser)
        admin_dash_resp = self.client.get(dashboard_url)
        self.assertEqual(admin_dash_resp.status_code, 200)
        self.assertContains(admin_dash_resp, f'href="{self.subscription_detail_url}"')
        self.assertContains(admin_dash_resp, '<span>Assinatura</span>')

        admin_sub_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(admin_sub_resp.status_code, 200)
        self.assertContains(admin_sub_resp, 'Escolher plano / Assinar agora')
        self.assertContains(admin_sub_resp, f'href="{self.checkout_url}"')

        # 4. Corretor não-titular em agency não vê botão de gestão na sidebar e tem visão somente leitura
        agent_user = User.objects.create_user(
            username='sidebar_agent_user',
            email='agent@ag.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=agent_user,
            organization=agency_org,
            role='agent',
            is_approved=True,
        )
        self.client.force_login(agent_user)
        agent_dash_resp = self.client.get(dashboard_url)
        self.assertEqual(agent_dash_resp.status_code, 200)
        self.assertNotContains(agent_dash_resp, f'href="{self.subscription_detail_url}"')

        agent_sub_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(agent_sub_resp.status_code, 200)
        self.assertContains(agent_sub_resp, 'administrada exclusivamente pelo titular responsável da imobiliária')

    def test_subscription_pending_isolated_layout_without_sidebar_or_quick_property_modal(self):
        pending_org = Organization.objects.create(
            name='Imobiliária Pendente Layout',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        owner = User.objects.create_user(
            username='pending_layout_owner',
            email='pending_owner@ag.com',
            password='StrongPassword!2026',
        )
        pending_org.owner = owner
        pending_org.save(update_fields=['owner'])
        UserProfile.objects.create(user=owner, organization=pending_org, role='owner', is_approved=True)
        Subscription.objects.create(
            user=owner,
            organization=pending_org,
            status=Subscription.STATUS_PENDING,
            plan_code=PLAN_AGENCY_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
        )

        agent = User.objects.create_user(
            username='pending_layout_agent',
            email='pending_agent@ag.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(user=agent, organization=pending_org, role='agent', is_approved=True)

        self.client.force_login(agent)
        resp = self.client.get(self.subscription_pending_url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'A assinatura da sua imobiliária está pendente')
        self.assertContains(resp, 'Sair do Sistema')
        self.assertContains(resp, reverse('crm_logout'))

        # Layout isolado: não renderiza sidebar operacional nem modais globais do CRM
        self.assertNotContains(resp, 'Captação Rápida de Imóvel')
        self.assertNotContains(resp, 'Novo Registro')
        self.assertNotContains(resp, 'Templates WhatsApp')
        self.assertNotContains(resp, 'Relatórios')
        self.assertNotContains(resp, 'alpine.min.js')

        # Em /payments/checkout/ e /payments/assinatura/, usa alpine-csp.min.js compatível com CSP sem unsafe-eval
        self.client.force_login(owner)
        checkout_resp = self.client.get(self.checkout_url)
        self.assertEqual(checkout_resp.status_code, 200)
        self.assertContains(checkout_resp, 'alpine-csp.min.js')
        self.assertNotContains(checkout_resp, 'alpine.min.js')

        detail_resp = self.client.get(self.subscription_detail_url)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, 'alpine-csp.min.js')
        self.assertNotContains(detail_resp, 'alpine.min.js')
