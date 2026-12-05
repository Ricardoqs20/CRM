import importlib
import json
import os
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.conf import settings as active_settings
from django.core.cache import cache, caches
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, connection, models
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.contrib.auth.models import User

import crm_api.settings as project_settings
from core.crypto import decrypt_value, encrypt_value, is_encrypted, mask_document
from core.models import (
    Activity,
    CalendarIntegration,
    ClientPreference,
    Organization,
    PendingCalendarDeletion,
    Person,
    Pipeline,
    Property,
    PropertyImage,
    PropertyKeyCustody,
    PropertyKeyMovement,
    PropertyLead,
    PropertyVisit,
    SecurityAuditLog,
    Stage,
    Team,
    UserProfile,
    WhatsAppTemplate,
    get_or_create_default_organization,
)
from core.security import anonymize_ip


class SecurityHardeningLGPDTestCase(TestCase):
    """Suíte completa de validação de Segurança, Criptografia, LGPD, Anti-IDOR e Rate Limiting."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(username='sec_manager', password='StrongPassword!123')
        self.manager_profile = UserProfile.objects.create(user=self.manager, role='manager')

        self.agent_a = User.objects.create_user(username='sec_agent_a', password='StrongPassword!123')
        self.agent_a_profile = UserProfile.objects.create(user=self.agent_a, role='agent')

        self.agent_b = User.objects.create_user(username='sec_agent_b', password='StrongPassword!123')
        self.agent_b_profile = UserProfile.objects.create(user=self.agent_b, role='agent')

        self.pipeline = Pipeline.objects.create(name='Funil Principal', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado', order=5, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido', order=6, stage_type='lost')

        self.person_a = Person.objects.create(
            name='Fernanda Titular LGPD',
            email='fernanda@cliente.com.br',
            phone='(98) 98111-9988',
            secondary_phone='(98) 3222-1100',
            document='123.456.789-01',
            client_type='buyer',
            assigned_agent=self.agent_a,
            notes='Cliente VIP com renda comprovada.',
            lgpd_consent=True,
            lgpd_consent_at=timezone.now(),
            lgpd_origin='site_imobiliaria',
        )
        ClientPreference.objects.create(
            person=self.person_a,
            transaction_type='buy',
            max_price=900000,
            notes='Prefere andar alto.',
        )

        self.prop_a = Property.objects.create(
            code='SEC001',
            title='Apartamento Seguro Ponta dAreia',
            neighborhood='Ponta dAreia',
            sale_price=850000,
            captured_by=self.agent_a,
            owner=self.person_a,
            status='available',
        )

        self.lead_a = PropertyLead.objects.create(
            title='Compra Fernanda Titular LGPD',
            client=self.person_a,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent_a,
            budget=850000,
            closed_value=850000,
            transaction_type='buy',
            status='won',
            notes='Anotação confidencial do financiamento.',
            closed_at=timezone.now(),
        )

        self.visit_a = PropertyVisit.objects.create(
            lead=self.lead_a,
            visit_property=self.prop_a,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
        )

        self.task_a = Activity.objects.create(
            title='Enviar minuta contratual',
            due_date=timezone.now() + timedelta(hours=4),
            assigned_to=self.agent_a,
            lead=self.lead_a,
        )

        self.global_tpl = WhatsAppTemplate.objects.create(
            title='Modelo Global Imobiliária',
            category='welcome',
            content='Olá {nome_cliente}',
            created_by=None,
            is_global=True,
        )
        self.agent_a_tpl = WhatsAppTemplate.objects.create(
            title='Modelo Exclusivo Agente A',
            category='match',
            content='Oi {primeiro_nome}',
            created_by=self.agent_a,
        )

    def tearDown(self):
        cache.clear()

    # ------------------------------------------------------------------
    # 1. ENDURECIMENTO DE CONFIGURAÇÕES E SEGREDOS
    # ------------------------------------------------------------------
    def test_production_secret_validation_blocks_insecure_defaults(self):
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_secrets(
                False, 'django-insecure-qualquer-coisa', 'prod-webhook-998877'
            )
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_secrets(
                False, 'your-secret-key-here', 'prod-webhook-998877'
            )
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_secrets(
                False, 'prod-super-strong-secret-key-2026', 'dev-local-webhook-key'
            )
        # Valores fortes em produção não levantam exceção
        project_settings.validate_production_secrets(
            False, 'prod-super-strong-secret-key-2026', 'prod-super-strong-webhook-2026'
        )

    def test_production_settings_enable_https_and_security_headers(self):
        env_overrides = {
            'DEBUG': 'False',
            'SECRET_KEY': 'prod-valid-secret-key-for-reload-test-999',
            'WEBHOOK_API_KEY': 'prod-valid-webhook-key-for-reload-test-999',
            'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
            'ALLOW_LOCAL_MEDIA_IN_PROD': 'True',
        }
        with patch.dict(os.environ, env_overrides, clear=False):
            importlib.reload(project_settings)
            try:
                self.assertFalse(project_settings.DEBUG)
                self.assertEqual(project_settings.SECURE_PROXY_SSL_HEADER, ('HTTP_X_FORWARDED_PROTO', 'https'))
                self.assertTrue(project_settings.SESSION_COOKIE_SECURE)
                self.assertTrue(project_settings.CSRF_COOKIE_SECURE)
                self.assertTrue(project_settings.SESSION_COOKIE_HTTPONLY)
                self.assertEqual(project_settings.SECURE_HSTS_SECONDS, 31536000)
                self.assertTrue(project_settings.SECURE_HSTS_INCLUDE_SUBDOMAINS)
                self.assertTrue(project_settings.SECURE_CONTENT_TYPE_NOSNIFF)
                self.assertEqual(project_settings.X_FRAME_OPTIONS, 'DENY')
                self.assertEqual(project_settings.SECURE_REFERRER_POLICY, 'strict-origin-when-cross-origin')
            finally:
                with patch.dict(
                    os.environ,
                    {
                        'DEBUG': 'True',
                        'DATABASE_URL': '',
                        'AWS_STORAGE_BUCKET_NAME': '',
                        'ALLOW_LOCAL_MEDIA_IN_PROD': 'False',
                    },
                    clear=False,
                ):
                    importlib.reload(project_settings)

    # ------------------------------------------------------------------
    # 2. CRIPTOGRAFIA EM REPOUSO & LEITURA RETROATIVA
    # ------------------------------------------------------------------
    @override_settings(FIELD_ENCRYPTION_KEY='dedicated-field-key-test-2026')
    def test_crypto_encrypt_decrypt_and_masking(self):
        cipher = encrypt_value('123.456.789-01')
        self.assertTrue(is_encrypted(cipher))
        self.assertNotIn('123.456.789-01', cipher)
        # Idempotência
        self.assertEqual(encrypt_value(cipher), cipher)
        self.assertEqual(decrypt_value(cipher), '123.456.789-01')
        # Leitura retroativa em texto plano
        self.assertEqual(decrypt_value('999.888.777-66'), '999.888.777-66')
        # Mascaramento CPF e CNPJ
        self.assertEqual(mask_document('123.456.789-01'), '***.456.789-**')
        self.assertEqual(mask_document('12.345.678/0001-90'), '**.345.678/0001-**')

    def test_person_document_and_oauth_tokens_encrypted_in_database_and_retroactive_read(self):
        cal = CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='ya29.super_secret_access_token',
            google_refresh_token='1//super_secret_refresh_token',
        )

        with connection.cursor() as cur:
            cur.execute("SELECT document FROM core_person WHERE id = %s", [self.person_a.id])
            raw_doc = cur.fetchone()[0]
            cur.execute(
                "SELECT google_access_token, google_refresh_token FROM core_calendarintegration WHERE id = %s",
                [cal.id],
            )
            raw_access, raw_refresh = cur.fetchone()

        # No banco de dados, os valores estão cifrados (não em texto plano)
        self.assertTrue(raw_doc.startswith('enc::'))
        self.assertNotIn('123.456.789-01', raw_doc)
        self.assertTrue(raw_access.startswith('enc::'))
        self.assertTrue(raw_refresh.startswith('enc::'))
        self.assertNotIn('super_secret', raw_access)

        # Pelo ORM, descriptografa transparentemente
        self.person_a.refresh_from_db()
        cal.refresh_from_db()
        self.assertEqual(self.person_a.document, '123.456.789-01')
        self.assertEqual(self.person_a.masked_document, '***.456.789-**')
        self.assertEqual(cal.google_access_token, 'ya29.super_secret_access_token')
        self.assertEqual(cal.google_refresh_token, '1//super_secret_refresh_token')

        # Simula registro legado em texto plano direto no banco e valida leitura retroativa
        with connection.cursor() as cur:
            cur.execute("UPDATE core_person SET document = %s WHERE id = %s", ['111.222.333-44', self.person_a.id])
        self.person_a.refresh_from_db()
        self.assertEqual(self.person_a.document, '111.222.333-44')

        # Tela de detalhe exibe apenas o documento mascarado
        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('contact_detail', kwargs={'pk': self.person_a.id}))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, '***.222.333-**')
        self.assertNotContains(res, '111.222.333-44')

    # ------------------------------------------------------------------
    # 3. CONFORMIDADE LGPD, PRIVACIDADE & AUDITORIA
    # ------------------------------------------------------------------
    def test_public_privacy_policy_and_login_link(self):
        res_priv = self.client.get(reverse('privacy_policy'))
        self.assertEqual(res_priv.status_code, 200)
        self.assertContains(res_priv, 'Política de Privacidade')
        self.assertContains(res_priv, 'Finalidade do Tratamento')
        self.assertContains(res_priv, 'Direitos do Titular')
        self.assertContains(res_priv, 'Encarregado')

        res_login = self.client.get(reverse('crm_login'))
        self.assertEqual(res_login.status_code, 200)
        self.assertContains(res_login, reverse('privacy_policy'))

    def test_security_audit_logs_failed_login_permission_change_and_anonymized_ip(self):
        self.assertEqual(anonymize_ip('192.168.15.87'), '192.168.15.0')

        # Login falho
        res = self.client.post(
            reverse('crm_login'),
            {'email': 'sec_agent_a', 'password': 'WrongPassword'},
            REMOTE_ADDR='203.0.113.42',
        )
        self.assertEqual(res.status_code, 200)
        fail_log = SecurityAuditLog.objects.filter(action='login_failed', target='sec_agent_a').first()
        self.assertIsNotNone(fail_log)
        self.assertEqual(fail_log.ip_address, '203.0.113.0')

        # Alteração de permissão / papel
        self.agent_b_profile.role = 'manager'
        self.agent_b_profile.save()
        perm_log = SecurityAuditLog.objects.filter(action='permission_changed').first()
        self.assertIsNotNone(perm_log)
        self.assertIn('manager', perm_log.details)

    def test_lgpd_anonymization_restricted_to_admin_and_preserves_crm_metrics(self):
        # Corretor comum não pode anonimizar (403)
        self.client.force_login(self.agent_a)
        res_forbidden = self.client.post(reverse('contact_anonymize_lgpd', kwargs={'pk': self.person_a.id}))
        self.assertEqual(res_forbidden.status_code, 403)
        self.person_a.refresh_from_db()
        self.assertEqual(self.person_a.name, 'Fernanda Titular LGPD')

        # Gestor/Admin anonimiza com sucesso
        self.client.force_login(self.manager)
        res_ok = self.client.post(reverse('contact_anonymize_lgpd', kwargs={'pk': self.person_a.id}))
        self.assertEqual(res_ok.status_code, 302)

        self.person_a.refresh_from_db()
        self.lead_a.refresh_from_db()

        self.assertEqual(self.person_a.name, f'Titular Anonimizado #{self.person_a.id}')
        self.assertEqual(self.person_a.phone, '')
        self.assertIsNone(self.person_a.email)
        self.assertIsNone(self.person_a.document)
        self.assertIsNone(self.person_a.notes)
        self.assertFalse(self.person_a.lgpd_consent)

        # Métricas históricas do lead (VGV fechado) preservadas integralmente
        self.assertEqual(self.lead_a.status, 'won')
        self.assertEqual(float(self.lead_a.budget), 850000.0)
        self.assertIsNone(self.lead_a.notes)

        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(float(res_dash.context['vgv_fechado_mes']), 850000.0)

        anon_log = SecurityAuditLog.objects.filter(action='lgpd_anonymize').first()
        self.assertIsNotNone(anon_log)

    # ------------------------------------------------------------------
    # 4. ANTI-IDOR, ANTI-XSS E PROTEÇÃO DE WEBHOOK
    # ------------------------------------------------------------------
    def test_anti_idor_blocks_cross_agent_access_across_modules(self):
        self.client.force_login(self.agent_b)

        # Lead de agent_a -> 404 para agent_b
        self.assertEqual(self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_a.id})).status_code, 404)
        self.assertEqual(self.client.post(reverse('lead_add_note', kwargs={'pk': self.lead_a.id}), {'content': 'invasao'}).status_code, 404)
        self.assertEqual(self.client.post(reverse('lead_move_stage', kwargs={'pk': self.lead_a.id}), {'stage_id': self.stage_open.id}).status_code, 404)

        # Imóvel captado por agent_a -> edição bloqueada (403) para agent_b
        self.assertEqual(self.client.get(reverse('property_edit', kwargs={'pk': self.prop_a.id})).status_code, 403)
        self.assertEqual(self.client.post(reverse('property_edit', kwargs={'pk': self.prop_a.id}), {'title': 'Hack'}).status_code, 403)

        # Contato de agent_a -> visualização e edição bloqueadas (404) para agent_b
        self.assertEqual(self.client.get(reverse('contact_detail', kwargs={'pk': self.person_a.id})).status_code, 404)
        self.assertEqual(self.client.get(reverse('contact_edit', kwargs={'pk': self.person_a.id})).status_code, 404)

        # Visita e Tarefa de agent_a -> 404 para agent_b
        self.assertEqual(self.client.post(reverse('visit_key_action', kwargs={'visit_id': self.visit_a.id}), {'action_type': 'withdraw'}).status_code, 404)
        self.assertEqual(self.client.post(reverse('task_toggle_complete', kwargs={'task_id': self.task_a.id})).status_code, 404)

        # Templates WhatsApp globais ou de agent_a -> edição/exclusão bloqueada (403) para agent_b
        self.assertEqual(self.client.post(reverse('whatsapp_template_delete', kwargs={'template_id': self.global_tpl.id})).status_code, 403)
        self.assertEqual(self.client.post(reverse('whatsapp_template_delete', kwargs={'template_id': self.agent_a_tpl.id})).status_code, 403)

        # DRF API isolada por carteira (com paginação padrão A9)
        res_api_leads = self.client.get('/api/leads/')
        self.assertEqual(res_api_leads.status_code, 200)
        api_leads_payload = res_api_leads.json()
        self.assertEqual(api_leads_payload['count'], 0)
        self.assertEqual(api_leads_payload['results'], [])

    def test_dashboard_prevents_stored_xss_in_lost_reasons_and_login_blocks_open_redirect(self):
        PropertyLead.objects.create(
            title='Lead XSS',
            client=self.person_a,
            pipeline=self.pipeline,
            stage=self.stage_lost,
            agent=self.agent_a,
            status='lost',
            lost_reason='</script><script>alert("xss")</script>',
            closed_at=timezone.now(),
        )
        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('dashboard'))
        self.assertEqual(res.status_code, 200)
        html = res.content.decode('utf-8')
        self.assertNotIn('</script><script>alert("xss")</script>', html)

        # Open Redirect bloqueado no login
        self.client.logout()
        res_login = self.client.post(
            reverse('crm_login'),
            {'email': 'sec_agent_a', 'password': 'StrongPassword!123', 'next': 'https://evil.attacker.com/phish'},
        )
        self.assertEqual(res_login.status_code, 302)
        self.assertEqual(res_login['Location'], '/')

    # ------------------------------------------------------------------
    # 5. RATE LIMITING (LOGIN, WEBHOOKS, BUSCAS/EXPORTAÇÕES)
    # ------------------------------------------------------------------
    def test_rate_limit_login_blocks_after_5_posts_and_audits(self):
        cache.clear()
        url = reverse('crm_login')
        for _ in range(5):
            r = self.client.post(url, {'email': 'sec_agent_a', 'password': 'bad'}, REMOTE_ADDR='198.51.100.10')
            self.assertEqual(r.status_code, 200)

        r6 = self.client.post(url, {'email': 'sec_agent_a', 'password': 'bad'}, REMOTE_ADDR='198.51.100.10')
        self.assertEqual(r6.status_code, 429)
        self.assertTrue(
            SecurityAuditLog.objects.filter(action='rate_limit_exceeded', ip_address='198.51.100.0').exists()
        )

    @override_settings(WEBHOOK_API_KEY='rate-limit-webhook-secret')
    def test_rate_limit_webhook_blocks_after_60_requests(self):
        cache.clear()
        url = reverse('webhook_lead_ingest')
        for i in range(60):
            r = self.client.post(
                url,
                data=json.dumps({'name': f'Lead {i}', 'phone': f'9899000{i:04d}'}),
                content_type='application/json',
                HTTP_X_API_KEY='rate-limit-webhook-secret',
                REMOTE_ADDR='198.51.100.25',
            )
            self.assertEqual(r.status_code, 201)

        r61 = self.client.post(
            url,
            data=json.dumps({'name': 'Lead Flood', 'phone': '98990009999'}),
            content_type='application/json',
            HTTP_X_API_KEY='rate-limit-webhook-secret',
            REMOTE_ADDR='198.51.100.25',
        )
        self.assertEqual(r61.status_code, 429)

    def test_rate_limit_heavy_exports_and_searches_blocks_after_30_requests(self):
        cache.clear()
        self.client.force_login(self.agent_a)
        search_url = reverse('contact_list') + '?q=123'
        for _ in range(30):
            r = self.client.get(search_url)
            self.assertEqual(r.status_code, 200)

        r31 = self.client.get(search_url)
        self.assertEqual(r31.status_code, 429)


class Phase1AInfraAndDataSafetyTests(TestCase):
    """Testes de aceite da Fase 1A: C1-C3, A16-A17, M16."""

    def test_a16_debug_defaults_false_requires_database_url_and_supports_s3_iam_role(self):
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_database(False, '')
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_database(False, 'sqlite:///tmp.sqlite3')
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_production_media(False, '', allow_local_media=False)

        env_absent_debug = dict(os.environ)
        env_absent_debug.pop('DEBUG', None)
        env_absent_debug.update({
            'SECRET_KEY': 'prod-strong-secret-key-xyz-999',
            'WEBHOOK_API_KEY': 'prod-strong-webhook-key-xyz-999',
            'DATABASE_URL': '',
            'AWS_STORAGE_BUCKET_NAME': '',
        })
        with patch.dict(os.environ, env_absent_debug, clear=True):
            with patch('dotenv.load_dotenv', return_value=False):
                with self.assertRaises(ImproperlyConfigured):
                    importlib.reload(project_settings)

        # DEBUG=False com SQLite em DATABASE_URL deve levantar ImproperlyConfigured
        env_sqlite_prod = {
            'DEBUG': 'False',
            'SECRET_KEY': 'prod-strong-secret-key-xyz-999',
            'WEBHOOK_API_KEY': 'prod-strong-webhook-key-xyz-999',
            'DATABASE_URL': 'sqlite:///tmp.sqlite3',
            'AWS_STORAGE_BUCKET_NAME': 'imobicrm-media-prod',
        }
        with patch.dict(os.environ, env_sqlite_prod, clear=False):
            with patch('dotenv.load_dotenv', return_value=False):
                with self.assertRaises(ImproperlyConfigured):
                    importlib.reload(project_settings)

        # DEBUG=False sem AWS_STORAGE_BUCKET_NAME e sem ALLOW_LOCAL_MEDIA_IN_PROD=True deve levantar ImproperlyConfigured
        env_no_media_prod = {
            'DEBUG': 'False',
            'SECRET_KEY': 'prod-strong-secret-key-xyz-999',
            'WEBHOOK_API_KEY': 'prod-strong-webhook-key-xyz-999',
            'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
            'AWS_STORAGE_BUCKET_NAME': '',
            'ALLOW_LOCAL_MEDIA_IN_PROD': 'False',
        }
        with patch.dict(os.environ, env_no_media_prod, clear=False):
            with patch('dotenv.load_dotenv', return_value=False):
                with self.assertRaises(ImproperlyConfigured):
                    importlib.reload(project_settings)

        # S3 com apenas AWS_STORAGE_BUCKET_NAME (IAM Role sem chaves estáticas)
        env_s3_iam = dict(os.environ)
        env_s3_iam.pop('EMAIL_BACKEND', None)
        env_s3_iam.update({
            'DEBUG': 'False',
            'SECRET_KEY': 'prod-strong-secret-key-xyz-999',
            'WEBHOOK_API_KEY': 'prod-strong-webhook-key-xyz-999',
            'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
            'AWS_STORAGE_BUCKET_NAME': 'imobicrm-media-prod',
            'AWS_ACCESS_KEY_ID': '',
            'AWS_SECRET_ACCESS_KEY': '',
            'AWS_S3_REGION_NAME': 'us-east-1',
        })
        try:
            with patch.dict(os.environ, env_s3_iam, clear=True):
                with patch('dotenv.load_dotenv', return_value=False):
                    importlib.reload(project_settings)
                    self.assertFalse(project_settings.DEBUG)
                    self.assertEqual(
                        project_settings.EMAIL_BACKEND,
                        'django.core.mail.backends.console.EmailBackend',
                    )
                    self.assertEqual(
                        project_settings.STORAGES['default']['BACKEND'],
                        'storages.backends.s3.S3Storage',
                    )
                    opts = project_settings.STORAGES['default']['OPTIONS']
                    self.assertEqual(opts['bucket_name'], 'imobicrm-media-prod')
                    self.assertNotIn('access_key', opts)
                    self.assertNotIn('secret_key', opts)
        finally:
            with patch.dict(
                os.environ,
                {
                    'DEBUG': 'True',
                    'DATABASE_URL': '',
                    'AWS_STORAGE_BUCKET_NAME': '',
                    'ALLOW_LOCAL_MEDIA_IN_PROD': 'False',
                },
                clear=False,
            ):
                importlib.reload(project_settings)

    def test_a17_test_suite_uses_isolated_temp_storage_and_locmem_cache(self):
        import tempfile
        from io import BytesIO
        from pathlib import Path
        from PIL import Image
        from django.conf import settings as active_settings
        from django.core.files.storage import default_storage
        from django.core.files.uploadedfile import SimpleUploadedFile
        from core.models import PropertyImage

        temp_root = Path(tempfile.gettempdir()).resolve()
        media_root = Path(active_settings.MEDIA_ROOT).resolve()
        self.assertTrue(str(media_root).startswith(str(temp_root)))
        self.assertNotEqual(media_root, (Path(active_settings.BASE_DIR) / 'media').resolve())
        self.assertEqual(
            active_settings.STORAGES['default']['BACKEND'],
            'django.core.files.storage.FileSystemStorage',
        )
        self.assertEqual(
            active_settings.CACHES['default']['BACKEND'],
            'django.core.cache.backends.locmem.LocMemCache',
        )

        agent = User.objects.create_user(username='agent_media_iso', password='123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        prop = Property.objects.create(
            code='ISO001',
            title='Imóvel Storage Isolado',
            property_type='apartment',
            transaction_type='sale',
            sale_price=400000,
            neighborhood='Renascença',
            captured_by=agent,
        )
        img = Image.new('RGB', (60, 60), color='green')
        buf = BytesIO()
        img.save(buf, format='JPEG')
        buf.seek(0)
        pimg = PropertyImage.objects.create(
            property=prop,
            image=SimpleUploadedFile('iso_test.jpg', buf.read(), content_type='image/jpeg'),
        )
        saved_path = Path(default_storage.path(pimg.image.name)).resolve()
        self.assertTrue(str(saved_path).startswith(str(media_root)))

    def test_c1_seed_ricardo_clear_preserves_real_portfolio_and_blocks_unsafe_env(self):
        from django.core.management import call_command
        from django.core.management.base import CommandError

        real_agent = User.objects.create_user(username='corretor_real_c1', password='123')
        UserProfile.objects.create(user=real_agent, role='agent')
        real_person = Person.objects.create(
            name='Cliente Real Preservado C1',
            email='real.c1@cliente.com.br',
            phone='98991110000',
            assigned_agent=real_agent,
            lgpd_origin='whatsapp',
        )
        real_pref = ClientPreference.objects.create(person=real_person, transaction_type='buy')
        real_prop = Property.objects.create(
            code='REAL901',
            title='Apartamento Real Carteira C1',
            property_type='apartment',
            transaction_type='sale',
            sale_price=950000,
            neighborhood='Calhau',
            owner=real_person,
            captured_by=real_agent,
        )
        real_pipe = Pipeline.objects.create(name='Pipeline Real C1', is_default=False)
        real_stage = Stage.objects.create(pipeline=real_pipe, name='Etapa Real C1', order=1, stage_type='open')
        real_lead = PropertyLead.objects.create(
            title='Lead Real Carteira C1',
            client=real_person,
            pipeline=real_pipe,
            stage=real_stage,
            agent=real_agent,
            budget=950000,
        )
        real_visit = PropertyVisit.objects.create(
            lead=real_lead,
            visit_property=real_prop,
            agent=real_agent,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='scheduled',
        )
        real_activity = Activity.objects.create(
            title='Follow-up Real C1',
            due_date=timezone.now() + timedelta(days=1),
            assigned_to=real_agent,
            lead=real_lead,
            related_property=real_prop,
        )
        real_tpl = WhatsAppTemplate.objects.create(
            title='Template Real C1',
            category='welcome',
            content='Olá',
            created_by=real_agent,
        )

        # Bloqueia quando DEBUG=False sem --allow-staging + ALLOW_DEMO_SEED=1
        with override_settings(DEBUG=False):
            with self.assertRaises(CommandError):
                call_command('seed_ricardo')

        # Executa seed + --clear com DEBUG=True e garante preservação integral dos dados reais
        with override_settings(DEBUG=True):
            call_command('seed_ricardo')
            self.assertTrue(PropertyLead.objects.filter(title__startswith='[SEED-RICARDO]').exists())
            call_command('seed_ricardo', clear=True)

        self.assertFalse(PropertyLead.objects.filter(title__startswith='[SEED-RICARDO]').exists())
        self.assertFalse(Property.objects.filter(code__startswith='SRD').exists())
        self.assertTrue(Person.objects.filter(pk=real_person.pk).exists())
        self.assertTrue(ClientPreference.objects.filter(pk=real_pref.pk).exists())
        self.assertTrue(Property.objects.filter(pk=real_prop.pk).exists())
        self.assertTrue(PropertyLead.objects.filter(pk=real_lead.pk).exists())
        self.assertTrue(PropertyVisit.objects.filter(pk=real_visit.pk).exists())
        self.assertTrue(Activity.objects.filter(pk=real_activity.pk).exists())
        self.assertTrue(WhatsAppTemplate.objects.filter(pk=real_tpl.pk).exists())
        self.assertTrue(Stage.objects.filter(pk=real_stage.pk).exists())

    def test_c2_stage_protect_prevents_cascade_and_setup_commands_preserve_leads(self):
        from django.core.management import call_command
        from django.db.models import ProtectedError

        sales = Pipeline.objects.create(name='Vendas de Imóveis', is_default=True)
        legacy_stage = Stage.objects.create(pipeline=sales, name='1. Novo Lead', order=1, stage_type='open')
        extra_stage = Stage.objects.create(pipeline=sales, name='Etapa Custom C2', order=99, stage_type='open')

        agent = User.objects.create_user(username='agent_c2', password='123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        person = Person.objects.create(name='Cliente C2', phone='98992221111', assigned_agent=agent)
        lead_legacy = PropertyLead.objects.create(
            title='Negócio Etapa Legada C2',
            client=person,
            pipeline=sales,
            stage=legacy_stage,
            agent=agent,
            budget=500000,
        )
        lead_extra = PropertyLead.objects.create(
            title='Negócio Etapa Extra C2',
            client=person,
            pipeline=sales,
            stage=extra_stage,
            agent=agent,
            budget=600000,
        )

        # Excluir diretamente etapa ocupada deve lançar ProtectedError
        with self.assertRaises(ProtectedError):
            extra_stage.delete()

        # setup_funnel e seed_real_estate não podem apagar negócios vinculados
        call_command('setup_funnel')
        call_command('seed_real_estate')

        lead_legacy.refresh_from_db()
        lead_extra.refresh_from_db()
        self.assertEqual(lead_legacy.stage.name, 'Novo Lead')
        self.assertEqual(lead_extra.stage_id, extra_stage.id)
        self.assertTrue(Stage.objects.filter(pk=extra_stage.pk).exists())

    def test_c3_dev_scripts_have_no_hardcoded_passwords_and_block_prod_env(self):
        import subprocess
        import sys
        from pathlib import Path
        from django.conf import settings as active_settings

        base_dir = Path(active_settings.BASE_DIR)
        for script_name in ('reset_db.py', 'fix_perms.py'):
            script_path = base_dir / script_name
            source = script_path.read_text(encoding='utf-8')
            self.assertNotIn('admin123', source)
            self.assertNotIn('corretor123', source)

            # Bloqueia quando DEBUG está ausente/False
            env_prod = dict(os.environ)
            env_prod['DEBUG'] = 'False'
            env_prod['DATABASE_URL'] = ''
            res_no_debug = subprocess.run(
                [sys.executable, str(script_path)],
                env=env_prod,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_no_debug.returncode, 0, f'{script_name} deveria bloquear com DEBUG=False')

            # Bloqueia quando DATABASE_URL aponta para banco remoto mesmo com DEBUG=True
            env_rds = dict(os.environ)
            env_rds['DEBUG'] = 'True'
            env_rds['DATABASE_URL'] = 'postgres://user:pass@prod-db.rds.amazonaws.com:5432/imobicrm'
            res_rds = subprocess.run(
                [sys.executable, str(script_path)],
                env=env_rds,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_rds.returncode, 0, f'{script_name} deveria bloquear com DATABASE_URL remoto')


class Phase1BSecurityTests(TestCase):
    """Testes de aceite da Fase 1B: C4-C5, A1-A6, A10."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(username='f1b_manager', email='gestor@crm.local', password='StrongPassword!123')
        self.manager_profile = UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='f1b_agent_a', email='agenta@crm.local', password='StrongPassword!123')
        self.agent_a_profile = UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='f1b_agent_b', email='agentb@crm.local', password='StrongPassword!123')
        self.agent_b_profile = UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 1B', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')

    @override_settings(WEBHOOK_API_KEY='fase1b-webhook-secret')
    def test_fase1b_shared_contact_isolation_across_admin_api_ui_owner_and_reports(self):
        import http.client
        from django.contrib import admin
        from django.core.exceptions import PermissionDenied
        from django.test import RequestFactory
        from core.admin import PersonAdmin, PropertyAdmin, PropertyLeadAdmin
        from core.services.report_exporter import build_report_data

        person_shared = Person.objects.create(
            name='Cliente Compartilhado F1B',
            phone='(98) 98888-7777',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )
        person_only_a = Person.objects.create(
            name='Privado Exclusivo Agent A',
            phone='(98) 97777-6666',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        person_unassigned = Person.objects.create(
            name='Proprietario Sem Carteira F1B',
            phone='(98) 96666-5555',
            client_type='owner',
            assigned_agent=None,
        )
        lead_a = PropertyLead.objects.create(
            title='Negocio Sigiloso Agent A',
            client=person_shared,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=500000,
        )
        lead_b = PropertyLead.objects.create(
            title='Negocio Ativo Agent B',
            client=person_shared,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
            budget=650000,
        )
        team_f1b = Team.objects.create(name='Equipe F1B', is_active=True)
        self.agent_a_profile.team = team_f1b
        self.agent_a_profile.save(update_fields=['team'])
        self.agent_b_profile.team = team_f1b
        self.agent_b_profile.save(update_fields=['team'])

        prop_a = Property.objects.create(
            code='F1BA01',
            title='Imovel Captado Agent A',
            neighborhood='Calhau',
            sale_price=900000,
            agreed_commission_rate=6.00,
            owner=person_only_a,
            captured_by=self.agent_a,
            share_owner_contact=False,
            share_with_team=True,
        )
        prop_a_priv = Property.objects.create(
            code='F1BAPRIV',
            title='Imovel Privado Agent A',
            neighborhood='Calhau',
            sale_price=750000,
            owner=person_only_a,
            captured_by=self.agent_a,
            share_with_team=False,
        )
        prop_b = Property.objects.create(
            code='F1BB01',
            title='Imovel Captado Agent B',
            neighborhood='Renascenca',
            sale_price=700000,
            captured_by=self.agent_b,
        )

        # 1. Admin isolation
        from django.contrib.auth.models import Permission
        self.agent_b.is_staff = True
        self.agent_b.save(update_fields=['is_staff'])
        rf = RequestFactory()
        req_b = rf.get('/admin/')
        req_b.user = self.agent_b
        req_a = rf.get('/admin/')
        req_a.user = self.agent_a

        p_admin = PersonAdmin(Person, admin.site)
        p_qs_b = p_admin.get_queryset(req_b)
        self.assertIn(person_shared, p_qs_b)
        self.assertNotIn(person_only_a, p_qs_b)
        self.assertNotIn(person_unassigned, p_qs_b)
        # Sem permissão core.view_person no modelo, has_view_permission deve negar
        self.assertFalse(p_admin.has_view_permission(req_b, person_shared))
        view_person_perm = Permission.objects.get(
            codename='view_person',
            content_type__app_label='core',
        )
        self.agent_b.user_permissions.add(view_person_perm)
        self.agent_b = User.objects.get(pk=self.agent_b.pk)
        req_b.user = self.agent_b

        self.assertTrue(p_admin.has_view_permission(req_b, person_shared))
        self.assertFalse(p_admin.has_view_permission(req_b, person_only_a))
        self.assertFalse(p_admin.has_change_permission(req_b, person_shared))
        self.assertFalse(p_admin.has_delete_permission(req_b, person_shared))
        self.assertFalse(p_admin.has_delete_permission(req_a, person_shared))
        with self.assertRaises(PermissionDenied):
            p_admin.delete_model(req_b, person_shared)
        with self.assertRaises(PermissionDenied):
            p_admin.delete_model(req_a, person_shared)

        l_admin = PropertyLeadAdmin(PropertyLead, admin.site)
        l_qs_b = l_admin.get_queryset(req_b)
        self.assertIn(lead_b, l_qs_b)
        self.assertNotIn(lead_a, l_qs_b)
        self.assertFalse(l_admin.has_view_permission(req_b, lead_a))
        client_field_b = l_admin.formfield_for_foreignkey(PropertyLead._meta.get_field('client'), req_b)
        self.assertIn(person_shared, client_field_b.queryset)
        self.assertNotIn(person_only_a, client_field_b.queryset)

        prop_admin = PropertyAdmin(Property, admin.site)
        owner_field_b = prop_admin.formfield_for_foreignkey(Property._meta.get_field('owner'), req_b)
        self.assertNotIn(person_only_a, owner_field_b.queryset)
        self.assertNotIn(person_unassigned, owner_field_b.queryset)

        # 2. DRF API isolation (GET/PATCH/DELETE + owner privacy)
        self.client.force_login(self.agent_b)
        res_persons = self.client.get('/api/persons/')
        self.assertEqual(res_persons.status_code, 200)
        returned_ids = {item['id'] for item in res_persons.json()}
        self.assertIn(person_shared.id, returned_ids)
        self.assertNotIn(person_only_a.id, returned_ids)
        self.assertNotIn(person_unassigned.id, returned_ids)

        res_patch_shared = self.client.patch(
            f'/api/persons/{person_shared.id}/',
            data=json.dumps({'name': 'Hack Nome'}),
            content_type='application/json',
        )
        self.assertEqual(res_patch_shared.status_code, 403)

        res_del_b = self.client.delete(f'/api/persons/{person_shared.id}/')
        self.assertEqual(res_del_b.status_code, 403)

        self.client.force_login(self.agent_a)
        res_del_a = self.client.delete(f'/api/persons/{person_shared.id}/')
        self.assertEqual(res_del_a.status_code, 403)
        self.assertTrue(PropertyLead.objects.filter(pk=lead_b.id).exists())

        self.client.force_login(self.agent_b)
        res_bad_lead = self.client.post(
            '/api/leads/',
            data=json.dumps({
                'title': 'Invasao Client',
                'client': person_only_a.id,
                'pipeline': self.pipeline.id,
                'stage': self.stage_open.id,
            }),
            content_type='application/json',
        )
        self.assertEqual(res_bad_lead.status_code, 400)

        res_transfer_lead = self.client.patch(
            f'/api/leads/{lead_b.id}/',
            data=json.dumps({'agent': self.agent_a.id}),
            content_type='application/json',
        )
        self.assertIn(res_transfer_lead.status_code, (400, 403))
        lead_b.refresh_from_db()
        self.assertEqual(lead_b.agent_id, self.agent_b.id)

        res_prop_a = self.client.get(f'/api/properties/{prop_a.id}/')
        self.assertEqual(res_prop_a.status_code, 200)
        prop_payload = res_prop_a.json()
        self.assertIsNone(prop_payload['owner'])
        self.assertIsNone(prop_payload['owner_name'])
        self.assertIsNone(prop_payload['agreed_commission_rate'])

        res_prop_a_priv = self.client.get(f'/api/properties/{prop_a_priv.id}/')
        self.assertEqual(res_prop_a_priv.status_code, 404)

        agent_outsider = User.objects.create_user(
            username='f1b_agent_outsider', email='outsider@crm.local', password='StrongPassword!123'
        )
        UserProfile.objects.create(user=agent_outsider, role='agent', is_approved=True)
        self.client.force_login(agent_outsider)
        self.assertEqual(self.client.get(f'/api/properties/{prop_a.id}/').status_code, 404)
        self.client.force_login(self.agent_b)

        # 3. Ficha de contato (leitura compartilhada sem vazar lead alheio; edicao bloqueada)
        res_detail = self.client.get(reverse('contact_detail', kwargs={'pk': person_shared.id}))
        self.assertEqual(res_detail.status_code, 200)
        self.assertEqual(list(res_detail.context['leads']), [lead_b])
        self.assertContains(res_detail, f'#{lead_b.id}')
        self.assertNotContains(res_detail, f'#{lead_a.id}')

        res_edit_shared = self.client.get(reverse('contact_edit', kwargs={'pk': person_shared.id}))
        self.assertEqual(res_edit_shared.status_code, 403)

        res_detail_priv = self.client.get(reverse('contact_detail', kwargs={'pk': person_only_a.id}))
        self.assertEqual(res_detail_priv.status_code, 404)

        # 4. Seletor de proprietario na UI
        res_prop_form = self.client.get(reverse('property_create'))
        self.assertEqual(res_prop_form.status_code, 200)
        self.assertNotContains(res_prop_form, person_unassigned.name)
        self.assertNotContains(res_prop_form, person_only_a.name)
        self.assertNotContains(res_prop_form, person_shared.name)

        self.client.post(
            reverse('property_edit', kwargs={'pk': prop_b.id}),
            {
                'code': prop_b.code,
                'title': prop_b.title,
                'property_type': prop_b.property_type,
                'transaction_type': prop_b.transaction_type,
                'sale_price': '700000.00',
                'neighborhood': prop_b.neighborhood,
                'owner': person_unassigned.id,
            },
        )
        prop_b.refresh_from_db()
        self.assertIsNone(prop_b.owner)

        # 5. Exportacao de relatorios unificada
        report_b = build_report_data(self.agent_b, {'dataset': 'contacts'})
        exported_names = {row[1] for row in report_b['rows']}
        self.assertIn(person_shared.name, exported_names)
        self.assertNotIn(person_only_a.name, exported_names)
        self.assertNotIn(person_unassigned.name, exported_names)

        # 6. Telefones compartilhados/duplicados nao levantam MultipleObjectsReturned
        dup1 = Person.objects.create(name='Duplicado 1', phone='(98) 99999-8888', assigned_agent=self.agent_a)
        dup2 = Person.objects.create(name='Duplicado 2', phone='98999998888', assigned_agent=self.agent_a)
        res_quick = self.client.post(
            reverse('lead_quick_create'),
            {
                'title': 'Lead Novo Mesma Linha',
                'client_name': 'Cliente B Mesma Linha',
                'client_phone': '(98) 99999-8888',
                'transaction_type': 'buy',
                'property_type': 'apartment',
                'budget': '400000',
            },
        )
        self.assertEqual(res_quick.status_code, 302)
        new_lead = PropertyLead.objects.filter(title='Lead Novo Mesma Linha').first()
        self.assertIsNotNone(new_lead)
        self.assertNotIn(new_lead.client_id, (dup1.id, dup2.id))
        self.assertEqual(new_lead.client.assigned_agent_id, self.agent_b.id)

        res_webhook = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps({'name': 'Webhook Repetido', 'phone': '(98) 99999-8888'}),
            content_type='application/json',
            HTTP_X_API_KEY='fase1b-webhook-secret',
            REMOTE_ADDR='198.51.100.77',
        )
        self.assertEqual(res_webhook.status_code, 201)

    @override_settings(GOOGLE_CLIENT_ID='test-client-id', GOOGLE_CLIENT_SECRET='test-client-secret')
    def test_fase1b_google_login_blocks_external_signup_and_lead_router_requires_approval(self):
        from unittest.mock import MagicMock
        from django.contrib.auth.models import Group
        from core.services.lead_router import assign_lead_smart

        def _make_google_urlopen(userinfo_payload):
            tok_resp = MagicMock()
            tok_resp.read.return_value = json.dumps({'access_token': 'tok-ok'}).encode('utf-8')
            tok_resp.__enter__.return_value = tok_resp
            tok_resp.__exit__.return_value = False

            info_resp = MagicMock()
            info_resp.read.return_value = json.dumps(userinfo_payload).encode('utf-8')
            info_resp.__enter__.return_value = info_resp
            info_resp.__exit__.return_value = False
            return [tok_resp, info_resp]

        # 1. Conta Google externa desconhecida é bloqueada e NÃO entra em Corretores
        session = self.client.session
        session['google_oauth_state'] = 'state-ext-1'
        session.save()

        with patch('core.views.urllib.request.urlopen', side_effect=_make_google_urlopen({
            'sub': 'google-ext-999',
            'email': 'invasor@gmail.com',
            'email_verified': True,
            'given_name': 'Invasor',
        })):
            res_ext = self.client.get(reverse('google_callback'), {'state': 'state-ext-1', 'code': 'abc'})

        self.assertEqual(res_ext.status_code, 302)
        self.assertFalse(User.objects.filter(email__iexact='invasor@gmail.com').exists())
        corretores_grp = Group.objects.filter(name='Corretores').first()
        if corretores_grp:
            self.assertFalse(corretores_grp.user_set.filter(email='invasor@gmail.com').exists())
        self.assertTrue(
            SecurityAuditLog.objects.filter(action='unauthorized_access', target='invasor@gmail.com').exists()
        )

        # 2. Usuário pré-cadastrado aprovado vincula google_sub; conflito de sub é bloqueado
        session = self.client.session
        session['google_oauth_state'] = 'state-ok-1'
        session.save()
        with patch('core.views.urllib.request.urlopen', side_effect=_make_google_urlopen({
            'sub': 'google-sub-agent-a',
            'email': 'agenta@crm.local',
            'email_verified': True,
        })):
            res_ok = self.client.get(reverse('google_callback'), {'state': 'state-ok-1', 'code': 'abc'})

        self.assertEqual(res_ok.status_code, 302)
        self.agent_a_profile.refresh_from_db()
        self.assertEqual(self.agent_a_profile.google_sub, 'google-sub-agent-a')

        self.client.logout()
        session = self.client.session
        session['google_oauth_state'] = 'state-conflict-1'
        session.save()
        with patch('core.views.urllib.request.urlopen', side_effect=_make_google_urlopen({
            'sub': 'google-sub-atacante',
            'email': 'agenta@crm.local',
            'email_verified': True,
        })):
            res_conflict = self.client.get(reverse('google_callback'), {'state': 'state-conflict-1', 'code': 'abc'})
        self.assertEqual(res_conflict.status_code, 302)
        self.assertNotIn('_auth_user_id', self.client.session)

        # 3. Roleta (lead_router) nunca distribui para usuários não aprovados ou sem perfil
        UserProfile.objects.filter(user__in=[self.manager, self.agent_a, self.agent_b]).update(is_approved=False)
        unapproved_user = User.objects.create_user(username='pendente', password='123', is_active=True)
        UserProfile.objects.create(user=unapproved_user, role='agent', is_approved=False)
        no_profile_user = User.objects.create_user(username='sem_perfil', password='123', is_active=True)
        prop_unapproved = Property.objects.create(
            code='PROPUN',
            title='Imovel Captador Pendente',
            neighborhood='Calhau',
            captured_by=unapproved_user,
        )

        self.assertIsNone(assign_lead_smart(property_obj=prop_unapproved))

        self.agent_b_profile.is_approved = True
        self.agent_b_profile.save(update_fields=['is_approved'])
        chosen = assign_lead_smart(property_obj=prop_unapproved)
        self.assertEqual(chosen, self.agent_b)
        self.assertNotIn(chosen, (unapproved_user, no_profile_user))

    def test_fase1b_xss_blocked_in_whatsapp_templates_and_property_view_mode(self):
        self.client.force_login(self.agent_a)
        xss_payload = "`${alert('xss')}` </script><img src=x onerror=alert(1)>"
        res_save = self.client.post(
            reverse('whatsapp_template_save'),
            {
                'title': 'Tpl XSS Test',
                'category': 'categoria_invalida_xss',
                'content': xss_payload,
                'is_active': 'true',
            },
        )
        self.assertEqual(res_save.status_code, 302)
        tpl = WhatsAppTemplate.objects.get(title='Tpl XSS Test')
        self.assertEqual(tpl.category, 'welcome')

        res_list = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_list.status_code, 200)
        html_tpl = res_list.content.decode('utf-8')
        self.assertNotIn(f'sendWhatsApp(`{xss_payload}`)', html_tpl)
        self.assertIn(f'sendWhatsAppById({tpl.id})', html_tpl)
        self.assertNotIn('</script><img src=x onerror=alert(1)>', html_tpl)

        # Reflected XSS em view_mode bloqueado via whitelist + json_script
        res_props = self.client.get(reverse('property_list'), {'view_mode': "'};alert(1);//"})
        self.assertEqual(res_props.status_code, 200)
        self.assertEqual(res_props.context['view_mode'], 'grid')
        html_props = res_props.content.decode('utf-8')
        self.assertNotIn("alert(1)", html_props)

    def test_fase1b_ical_inactive_user_rotation_and_no_token_in_audit_log(self):
        integration = CalendarIntegration.objects.create(user=self.agent_a)
        initial_token = integration.ical_token

        # Ativo consegue acessar feed
        res_active = self.client.get(reverse('visit_ical_feed', kwargs={'token': initial_token}))
        self.assertEqual(res_active.status_code, 200)

        # Rotação manual via view
        self.client.force_login(self.agent_a)
        res_rotate = self.client.post(reverse('visit_ical_rotate_token'))
        self.assertEqual(res_rotate.status_code, 302)
        integration.refresh_from_db()
        manual_token = integration.ical_token
        self.assertNotEqual(manual_token, initial_token)
        self.assertEqual(
            self.client.get(reverse('visit_ical_feed', kwargs={'token': initial_token})).status_code,
            404,
        )

        # Desativar usuário rotaciona token e bloqueia mesmo o novo token com 403
        self.agent_a.is_active = False
        self.agent_a.save()
        integration.refresh_from_db()
        deactivated_token = integration.ical_token
        self.assertNotEqual(deactivated_token, manual_token)
        self.assertEqual(
            self.client.get(reverse('visit_ical_feed', kwargs={'token': manual_token})).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(reverse('visit_ical_feed', kwargs={'token': deactivated_token})).status_code,
            403,
        )

        # Reativar e mudar cargo também rotaciona token
        self.agent_a.is_active = True
        self.agent_a.save()
        integration.refresh_from_db()
        token_before_role = integration.ical_token
        self.agent_a_profile.role = 'manager'
        self.agent_a_profile.save()
        integration.refresh_from_db()
        self.assertNotEqual(integration.ical_token, token_before_role)

        # Disparar rate limit no feed iCal e garantir que nenhum token vaze no SecurityAuditLog
        cache.clear()
        current_token = integration.ical_token
        url_feed = reverse('visit_ical_feed', kwargs={'token': current_token})
        for _ in range(30):
            r = self.client.get(url_feed, REMOTE_ADDR='198.51.100.88')
            self.assertEqual(r.status_code, 200)
        r31 = self.client.get(url_feed, REMOTE_ADDR='198.51.100.88')
        self.assertEqual(r31.status_code, 429)

        all_tokens = {str(initial_token), str(manual_token), str(deactivated_token), str(current_token)}
        for log in SecurityAuditLog.objects.all():
            for tok in all_tokens:
                self.assertNotIn(tok, log.target or '')
                self.assertNotIn(tok, log.details or '')

    def test_fase1b_ssrf_dns_rebinding_pins_ip_and_blocks_private_redirect(self):
        import http.client
        import socket
        import ssl
        from unittest.mock import MagicMock
        from core.services.portal_importer import SSRFBlockedError, fetch_and_extract_property

        html_ok = b'<html><head><title>Apartamento Pinning OK</title></head><body></body></html>'
        mock_http_resp = MagicMock()
        mock_http_resp.status = 200
        mock_http_resp.code = 200
        mock_http_resp.reason = 'OK'
        mock_http_resp.headers = http.client.HTTPMessage()
        mock_http_resp.headers['Content-Type'] = 'text/html; charset=utf-8'
        mock_http_resp.info.return_value = mock_http_resp.headers
        mock_http_resp.geturl.return_value = 'https://www.zapimoveis.com.br/imovel/teste-pinning/'
        mock_http_resp.read.return_value = html_ok
        mock_http_resp.close.return_value = None
        mock_http_resp.__enter__.return_value = mock_http_resp
        mock_http_resp.__exit__.return_value = False

        fake_sock = MagicMock()
        dns_calls = [
            [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))],
        ]

        with patch('core.services.portal_importer.socket.getaddrinfo', side_effect=dns_calls) as mock_dns, \
             patch('core.services.portal_importer.socket.create_connection', return_value=fake_sock) as mock_conn, \
             patch.object(ssl.SSLContext, 'wrap_socket', return_value=fake_sock) as mock_wrap, \
             patch.object(http.client.HTTPSConnection, 'getresponse', return_value=mock_http_resp):
            result = fetch_and_extract_property('https://www.zapimoveis.com.br/imovel/teste-pinning/')

        self.assertEqual(result['data']['title'], 'Apartamento Pinning OK')
        self.assertEqual(mock_dns.call_count, 1)
        self.assertEqual(mock_conn.call_args[0][0], ('93.184.216.34', 443))
        self.assertEqual(mock_wrap.call_args.kwargs.get('server_hostname'), 'www.zapimoveis.com.br')

        # Redirecionamento 302 para host que resolve para IP de metadata deve bloquear
        redirect_resp = MagicMock()
        redirect_resp.status = 302
        redirect_resp.code = 302
        redirect_resp.reason = 'Found'
        redirect_resp.headers = http.client.HTTPMessage()
        redirect_resp.headers['Location'] = 'https://rebind.evil.example/latest/meta-data/'
        redirect_resp.info.return_value = redirect_resp.headers
        redirect_resp.geturl.return_value = 'https://www.zapimoveis.com.br/imovel/redirect-ssrf/'
        redirect_resp.read.return_value = b''
        redirect_resp.close.return_value = None
        redirect_resp.__enter__.return_value = redirect_resp
        redirect_resp.__exit__.return_value = False

        redirect_dns = [
            [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443))],
        ]

        with patch('core.services.portal_importer.socket.getaddrinfo', side_effect=redirect_dns), \
             patch('core.services.portal_importer.socket.create_connection', return_value=fake_sock), \
             patch.object(ssl.SSLContext, 'wrap_socket', return_value=fake_sock), \
             patch.object(http.client.HTTPSConnection, 'getresponse', return_value=redirect_resp):
            with self.assertRaises(SSRFBlockedError):
                fetch_and_extract_property('https://www.zapimoveis.com.br/imovel/redirect-ssrf/')


class Phase2ALGPDComplianceTests(TestCase):
    """Testes de aceitação da Fase 2A (A7-A9, A11-A12, M2, M13, M18)."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(username='p2a_manager', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager')

        self.agent_a = User.objects.create_user(username='p2a_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent')

        self.agent_b = User.objects.create_user(username='p2a_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent')

        self.pipeline = Pipeline.objects.create(name='Funil Fase 2A', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_a7_cpf_encrypted_in_db_masked_in_detail_api_and_audited_reveal(self):
        person = Person.objects.create(
            name='Titular CPF Sigiloso',
            phone='(98) 98888-1122',
            cpf='123.456.789-00',
            document='123.456.789-00',
            assigned_agent=self.agent_a,
        )

        with connection.cursor() as cur:
            cur.execute("SELECT cpf, document FROM core_person WHERE id = %s", [person.id])
            raw_cpf, raw_doc = cur.fetchone()

        self.assertTrue(raw_cpf.startswith('enc::'))
        self.assertTrue(raw_doc.startswith('enc::'))
        self.assertNotIn('123.456.789-00', raw_cpf)

        # Corretor vê CPF mascarado e NÃO pode revelar CPF completo mesmo com ?reveal_document=1
        self.client.force_login(self.agent_a)
        res_agent = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}) + '?reveal_document=1')
        self.assertEqual(res_agent.status_code, 200)
        self.assertContains(res_agent, '***.456.789-**')
        self.assertNotContains(res_agent, '123.456.789-00')

        # Formulário de edição não despeja CPF cru em claro
        res_edit_form = self.client.get(reverse('contact_edit', kwargs={'pk': person.id}))
        self.assertEqual(res_edit_form.status_code, 200)
        self.assertNotContains(res_edit_form, '123.456.789-00')
        self.assertContains(res_edit_form, 'document_masked_present')

        # API DRF retorna masked_cpf e omite cpf em claro
        res_api = self.client.get(f'/api/persons/{person.id}/')
        self.assertEqual(res_api.status_code, 200)
        api_data = res_api.json()
        self.assertEqual(api_data['masked_cpf'], '***.456.789-**')
        self.assertNotIn('cpf', api_data)

        # Gestor padrão também vê mascarado; com ?reveal_document=1 revela e gera auditoria
        self.client.force_login(self.manager)
        res_mgr_default = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}))
        self.assertContains(res_mgr_default, '***.456.789-**')
        self.assertNotContains(res_mgr_default, '123.456.789-00')

        res_mgr_reveal = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}) + '?reveal_document=1')
        self.assertContains(res_mgr_reveal, '123.456.789-00')
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='data_export',
                target=f'Person #{person.id}',
                user=self.manager,
            ).exists()
        )

    def test_m2_key_rotation_reencryption_and_decryption_error_on_invalid_key(self):
        from io import StringIO
        from django.core.management import call_command
        from core.crypto import DecryptionError

        with override_settings(
            FIELD_ENCRYPTION_KEYS=['chave-antiga-2025'],
            FIELD_ENCRYPTION_KEY='chave-antiga-2025',
            FIELD_ENCRYPTION_KEY_VERSION='v1',
        ):
            person = Person.objects.create(
                name='Rotacao Chave',
                phone='98991112233',
                cpf='321.654.987-00',
                document='321.654.987-00',
                assigned_agent=self.agent_a,
            )
            with connection.cursor() as cur:
                cur.execute("SELECT cpf FROM core_person WHERE id = %s", [person.id])
                old_cipher = cur.fetchone()[0]
            self.assertTrue(old_cipher.startswith('enc::v1::'))

        # Sem a chave antiga, falha explicitamente com DecryptionError (nunca devolve o texto cifrado)
        with override_settings(
            FIELD_ENCRYPTION_KEYS=['chave-totalmente-errada'],
            FIELD_ENCRYPTION_KEY='chave-totalmente-errada',
            FIELD_ENCRYPTION_KEY_VERSION='v2',
        ):
            with self.assertRaises(DecryptionError):
                decrypt_value(old_cipher)

        # Com [nova, antiga], lê normalmente e o comando reencrypt_sensitive_fields migra para v2
        with override_settings(
            FIELD_ENCRYPTION_KEYS=['chave-nova-2026', 'chave-antiga-2025'],
            FIELD_ENCRYPTION_KEY='chave-nova-2026',
            FIELD_ENCRYPTION_KEY_VERSION='v2',
        ):
            self.assertEqual(decrypt_value(old_cipher), '321.654.987-00')
            out = StringIO()
            call_command('reencrypt_sensitive_fields', stdout=out)
            self.assertIn('[APLICADO]', out.getvalue())
            self.assertIn('0 falhas', out.getvalue())

            with connection.cursor() as cur:
                cur.execute("SELECT cpf FROM core_person WHERE id = %s", [person.id])
                rotated_cipher = cur.fetchone()[0]
            self.assertTrue(rotated_cipher.startswith('enc::v2::'))

        # Agora apenas com a nova chave consegue ler os dados re-cifrados
        with override_settings(
            FIELD_ENCRYPTION_KEYS=['chave-nova-2026'],
            FIELD_ENCRYPTION_KEY='chave-nova-2026',
            FIELD_ENCRYPTION_KEY_VERSION='v2',
        ):
            person.refresh_from_db()
            self.assertEqual(person.cpf, '321.654.987-00')

    def test_a8_atomic_anonymization_scrubs_interactions_and_tracks_google_calendar(self):
        from unittest.mock import MagicMock
        from core.models import InteractionLog
        from core.security import anonymize_person_lgpd

        person = Person.objects.create(
            name='Carlos Henrique Moura',
            phone='(98) 98444-7788',
            secondary_phone='(98) 3211-0099',
            email='carlos.moura@exemplo.com',
            cpf='444.555.666-77',
            document='444.555.666-77',
            profession='Engenheiro Civil',
            assigned_agent=self.agent_a,
            lgpd_consent=True,
            lgpd_consent_at=timezone.now(),
        )
        lead = PropertyLead.objects.create(
            title='Compra Apt - Carlos Henrique Moura (98 98444-7788)',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        log_msg = InteractionLog.objects.create(
            lead=lead,
            user=self.agent_a,
            action_type='note',
            content='Carlos Henrique Moura enviou CPF 444.555.666-77. Mensagem recebida: Me ligue no 98 98444-7788 ou carlos.moura@exemplo.com.',
        )
        prop = Property.objects.create(
            code='A801',
            title='Cobertura Teste A8',
            sale_price=750000,
            captured_by=self.agent_a,
        )
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=2),
            feedback_notes='Cliente Carlos adorou a vista',
            proposal_details='Proposta para CPF 444.555.666-77',
            google_event_id='gcal-evt-pending-1',
        )
        act = Activity.objects.create(
            title='Ligar para Carlos Henrique Moura no 98 98444-7788',
            description='Confirmar e-mail carlos.moura@exemplo.com',
            due_date=timezone.now() + timedelta(hours=3),
            assigned_to=self.agent_a,
            lead=lead,
        )

        # Cenário 1: Falha na API do Google Calendar -> anonimização local persiste e status externo fica pendente
        failing_service = MagicMock()
        failing_service.events.return_value.delete.return_value.execute.side_effect = RuntimeError('API Google 503')
        failing_integration = CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='tok-ok',
            google_refresh_token='ref-ok',
        )
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(failing_service, failing_integration)):
            anonymize_person_lgpd(person, actor=self.manager)

        person.refresh_from_db()
        lead.refresh_from_db()
        log_msg.refresh_from_db()
        visit.refresh_from_db()
        act.refresh_from_db()

        self.assertEqual(person.name, f'Titular Anonimizado #{person.id}')
        self.assertEqual(person.phone, '')
        self.assertIsNone(person.cpf)
        self.assertIsNone(person.email)
        self.assertIsNotNone(person.lgpd_revoked_at)
        for sensitive in ('Carlos Henrique Moura', '98444', '444.555.666-77', 'carlos.moura@exemplo.com', 'Me ligue'):
            self.assertNotIn(sensitive, log_msg.content)
            self.assertNotIn(sensitive, lead.title)
            self.assertNotIn(sensitive, act.title)
            self.assertNotIn(sensitive, act.description)
        self.assertIsNone(visit.feedback_notes)
        self.assertIsNone(visit.proposal_details)
        self.assertEqual(person._lgpd_external_status['status'], 'pending_external_cleanup')
        self.assertEqual(visit.google_event_id, 'gcal-evt-pending-1')
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='lgpd_anonymize',
                target=f'Person #{person.id}',
                details__icontains='pending_external_cleanup',
            ).exists()
        )

        # Cenário 2: View emite warning quando limpeza externa do Google Calendar falha e success quando funciona
        person2 = Person.objects.create(
            name='Outro Titular Calendar',
            phone='(98) 98777-6655',
            assigned_agent=self.agent_a,
        )
        lead2 = PropertyLead.objects.create(
            title='Lead Calendar Ok',
            client=person2,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        with patch('core.calendar_sync.sync_visit_to_google'):
            visit2 = PropertyVisit.objects.create(
                lead=lead2,
                visit_property=prop,
                agent=self.agent_a,
                scheduled_date=timezone.now() + timedelta(days=3),
                google_event_id='gcal-evt-ok-2',
            )
        ok_service = MagicMock()
        self.client.force_login(self.manager)
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(ok_service, failing_integration)):
            res_ok = self.client.post(
                reverse('contact_anonymize_lgpd', kwargs={'pk': person2.id}),
                follow=True,
            )
        self.assertEqual(res_ok.status_code, 200)
        visit2.refresh_from_db()
        self.assertIsNone(visit2.google_event_id)
        ok_msgs = [str(m) for m in res_ok.context['messages']]
        self.assertTrue(any('removidos do Google Calendar' in m or 'conformidade com a LGPD' in m for m in ok_msgs))

    @override_settings(WEBHOOK_API_KEY='test-webhook-key-p2a')
    def test_a9_affirmative_lgpd_consent_and_revocation_tracking(self):
        # 1. Webhook com consent="false" ou lgpd_consent="false" salva False e lgpd_consent_at=None
        res_wh1 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps({
                'name': 'Lead Sem Consentimento',
                'phone': '98981110001',
                'consent': 'false',
            }),
            content_type='application/json',
            HTTP_X_API_KEY='test-webhook-key-p2a',
        )
        self.assertEqual(res_wh1.status_code, 201)
        p_wh1 = Person.objects.get(name='Lead Sem Consentimento')
        self.assertFalse(p_wh1.lgpd_consent)
        self.assertIsNone(p_wh1.lgpd_consent_at)

        res_wh2 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps({
                'name': 'Lead Com Consentimento',
                'phone': '98981110002',
                'lgpd_consent': 'true',
            }),
            content_type='application/json',
            HTTP_X_API_KEY='test-webhook-key-p2a',
        )
        self.assertEqual(res_wh2.status_code, 201)
        p_wh2 = Person.objects.get(name='Lead Com Consentimento')
        self.assertTrue(p_wh2.lgpd_consent)
        self.assertIsNotNone(p_wh2.lgpd_consent_at)
        self.assertEqual(p_wh2.lgpd_legal_basis, 'consent')

        # 2. Formulário de criação traz checkbox desmarcado por padrão e POST sem marcar salva False
        self.client.force_login(self.agent_a)
        res_form = self.client.get(reverse('contact_create'))
        self.assertEqual(res_form.status_code, 200)
        self.assertRegex(
            res_form.content.decode('utf-8'),
            r'<input[^>]*name="lgpd_consent"(?![^>]*checked)',
        )

        res_create = self.client.post(reverse('contact_create'), {
            'name': 'Contato Sem Checkbox',
            'phone': '98981110003',
        })
        self.assertEqual(res_create.status_code, 302)
        p_no_chk = Person.objects.get(name='Contato Sem Checkbox')
        self.assertFalse(p_no_chk.lgpd_consent)
        self.assertIsNone(p_no_chk.lgpd_consent_at)

        # 3. Revogação na edição registra lgpd_revoked_at
        res_grant = self.client.post(reverse('contact_edit', kwargs={'pk': p_no_chk.id}), {
            'name': p_no_chk.name,
            'phone': p_no_chk.phone,
            'lgpd_form_present': '1',
            'lgpd_consent': 'on',
            'lgpd_legal_basis': 'contract_execution',
        })
        self.assertEqual(res_grant.status_code, 302)
        p_no_chk.refresh_from_db()
        self.assertTrue(p_no_chk.lgpd_consent)
        self.assertIsNotNone(p_no_chk.lgpd_consent_at)
        self.assertEqual(p_no_chk.lgpd_legal_basis, 'contract_execution')
        self.assertIsNone(p_no_chk.lgpd_revoked_at)

        res_revoke = self.client.post(reverse('contact_edit', kwargs={'pk': p_no_chk.id}), {
            'name': p_no_chk.name,
            'phone': p_no_chk.phone,
            'lgpd_form_present': '1',
        })
        self.assertEqual(res_revoke.status_code, 302)
        p_no_chk.refresh_from_db()
        self.assertFalse(p_no_chk.lgpd_consent)
        self.assertIsNotNone(p_no_chk.lgpd_revoked_at)

    def test_a12_excel_export_neutralizes_formula_injection_cells(self):
        from io import BytesIO
        from openpyxl import load_workbook
        from core.services.report_exporter import export_report_xlsx

        payloads = [
            '=SUM(A1:A2)',
            '+1+1',
            '-2+3',
            '@SUM(1,1)',
            '\t=CMD()',
            '  =HYPERLINK("http://evil.example","Clique")',
        ]
        report_data = {
            'dataset_label': '=RelatorioPerigoso',
            'columns': ['Nome', 'Observação'],
            'col_types': ['text', 'text'],
            'excel_rows': [[p, p] for p in payloads],
            'rows': [[p, p] for p in payloads],
            'total_count': len(payloads),
            'filter_summary': ['=FILTER'],
            'summary_cards': [{'label': '+KPI', 'value': '-99'}],
        }
        xlsx_bytes = export_report_xlsx(report_data, generated_by=self.manager)
        wb = load_workbook(BytesIO(xlsx_bytes), data_only=False)
        ws = wb.active

        for row in ws.iter_rows():
            for cell in row:
                if cell.value not in (None, ''):
                    self.assertNotEqual(cell.data_type, 'f', f'Fórmula ativa detectada em {cell.coordinate}: {cell.value}')
                    if isinstance(cell.value, str) and cell.value in [f"'{p}" for p in payloads]:
                        self.assertEqual(cell.data_type, 's')
                        self.assertTrue(cell.value.startswith("'"))

        # Verifica explicitamente que =SUM(A1:A2) foi neutralizada para texto
        cell_values = [c.value for r in ws.iter_rows() for c in r if isinstance(c.value, str)]
        self.assertIn("'=SUM(A1:A2)", cell_values)
        self.assertNotIn("=SUM(A1:A2)", cell_values)

    def test_m13_deleted_author_does_not_expose_private_whatsapp_template(self):
        author = User.objects.create_user(username='p2a_deleted_author', password='StrongPassword!123')
        UserProfile.objects.create(user=author, role='agent')

        private_tpl = WhatsAppTemplate.objects.create(
            title='Script Secreto Autor Removido',
            category='proposal',
            content='Mensagem privada {nome_cliente}',
            created_by=author,
            is_global=False,
        )
        person_b = Person.objects.create(
            name='Cliente Agente B',
            phone='98982223344',
            assigned_agent=self.agent_b,
        )
        lead_b = PropertyLead.objects.create(
            title='Lead B M13',
            client=person_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
        )

        # Exclui o autor (created_by passa para NULL via SET_NULL)
        author.delete()
        private_tpl.refresh_from_db()
        self.assertIsNone(private_tpl.created_by)
        self.assertFalse(private_tpl.is_global)

        # Outro corretor NÃO vê e NÃO pode disparar este template órfão privado
        self.client.force_login(self.agent_b)
        res_list = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_list.status_code, 200)
        self.assertNotContains(res_list, 'Script Secreto Autor Removido')

        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead_b.id}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertNotContains(res_drawer, 'Script Secreto Autor Removido')

        res_send = self.client.post(
            reverse('lead_template_message', kwargs={'lead_id': lead_b.id, 'template_id': private_tpl.id})
        )
        self.assertEqual(res_send.status_code, 404)

    def test_m18_lgpd_portability_export_complete_inventory_and_manager_only(self):
        from datetime import date
        from core.models import InteractionLog

        person = Person.objects.create(
            name='Maria Portabilidade Completa',
            email='maria.lgpd@exemplo.com',
            phone='98983334455',
            cpf='777.888.999-00',
            document='777.888.999-00',
            profession='Médica',
            birth_date=date(1989, 7, 20),
            notes='Prefere contato à tarde.',
            assigned_agent=self.agent_a,
            lgpd_consent=True,
            lgpd_consent_at=timezone.now(),
            lgpd_legal_basis='consent',
        )
        ClientPreference.objects.create(
            person=person,
            transaction_type='buy',
            preferred_locations=['Calhau', 'Renascença'],
            min_bedrooms=3,
        )
        prop_owned = Property.objects.create(
            code='M18P',
            title='Apartamento Próprio Maria',
            neighborhood='Calhau',
            sale_price=950000,
            owner=person,
            captured_by=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Compra Alto Padrão',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        InteractionLog.objects.create(
            lead=lead,
            user=self.agent_a,
            action_type='note',
            content='Visita solicitada para sexta.',
        )
        PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_owned,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            feedback_notes='Gostou da planta.',
        )
        Activity.objects.create(
            title='Enviar ficha do imóvel',
            description='Encaminhar memorial descritivo.',
            due_date=timezone.now() + timedelta(days=2),
            assigned_to=self.agent_a,
            lead=lead,
        )

        # Corretor comum recebe 403
        self.client.force_login(self.agent_a)
        res_forbidden = self.client.get(reverse('contact_export_lgpd', kwargs={'pk': person.id}))
        self.assertEqual(res_forbidden.status_code, 403)

        # Gestor recebe inventário completo
        self.client.force_login(self.manager)
        res_ok = self.client.get(reverse('contact_export_lgpd', kwargs={'pk': person.id}))
        self.assertEqual(res_ok.status_code, 200)
        data = res_ok.json()
        self.assertEqual(data['birth_date'], '1989-07-20')
        self.assertEqual(data['profession'], 'Médica')
        self.assertEqual(data['masked_cpf'], '***.888.999-**')
        self.assertEqual(data['lgpd_legal_basis'], 'consent')
        self.assertIsNotNone(data['preferences'])
        self.assertEqual(data['preferences']['preferred_locations'], ['Calhau', 'Renascença'])
        self.assertEqual(data['leads_count'], 1)
        self.assertEqual(len(data['leads']), 1)
        self.assertEqual(len(data['interactions']), 1)
        self.assertEqual(len(data['visits']), 1)
        self.assertEqual(len(data['activities']), 1)
        self.assertEqual(len(data['owned_properties']), 1)
        self.assertEqual(data['owned_properties'][0]['code'], 'M18P')

    def test_a11_pwa_scope_htmx_no_cache_and_logout_clear_site_data(self):
        from pathlib import Path
        from django.conf import settings as dj_settings

        sw_path = Path(dj_settings.BASE_DIR) / 'static' / 'js' / 'sw.js'
        sw_content = sw_path.read_text(encoding='utf-8')
        self.assertNotIn("'/'", sw_content)
        self.assertNotIn('"/"', sw_content)
        self.assertIn('/static/offline.html', sw_content)
        self.assertIn('imobicrm-static-v2', sw_content)
        self.assertIn('CLEAR_AUTH_CACHES', sw_content)

        self.client.force_login(self.agent_a)
        res_contacts = self.client.get(reverse('contact_list'))
        self.assertEqual(res_contacts.status_code, 200)
        cache_header = res_contacts.headers.get('Cache-Control', '')
        self.assertIn('no-store', cache_header)
        self.assertContains(res_contacts, '"historyCacheSize": 0')
        self.assertContains(res_contacts, 'hx-history="false"')

        res_logout = self.client.get(reverse('crm_logout'))
        self.assertEqual(res_logout.status_code, 302)
        self.assertIn('no-store', res_logout.headers.get('Cache-Control', ''))
        self.assertIn('"cache"', res_logout.headers.get('Clear-Site-Data', ''))
        self.assertIn('"storage"', res_logout.headers.get('Clear-Site-Data', ''))


class Phase2BIntegrationsConcurrencyHTTPTests(TestCase):
    """Testes de aceitação da Fase 2B (A20-A23, M3-M5)."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(username='p2b_manager', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='p2b_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='p2b_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 2B', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    @override_settings(WEBHOOK_API_KEY='fase2b-webhook-secret')
    def test_a20_webhook_idempotency_and_round_robin_router_state(self):
        from core.models import InteractionLog, LeadRouterState, WebhookDelivery

        payload = {
            'name': 'Lead Idempotente',
            'phone': '(98) 98123-4567',
            'email': 'idempotente@exemplo.com',
            'origin': 'portal_zap',
            'notes': 'Interessado no lançamento.',
            'budget': '650.000',
        }
        headers = {
            'HTTP_X_API_KEY': 'fase2b-webhook-secret',
            'HTTP_IDEMPOTENCY_KEY': 'evt-zap-2026-001',
        }

        res1 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps(payload),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res1.status_code, 201)
        data1 = res1.json()
        self.assertFalse(data1['duplicate'])
        lead_id = data1['lead_id']

        # Reentrega com mesmo Idempotency-Key reutiliza lead existente sem duplicar
        res2 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps(payload),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res2.status_code, 200)
        data2 = res2.json()
        self.assertTrue(data2['duplicate'])
        self.assertEqual(data2['lead_id'], lead_id)
        self.assertEqual(PropertyLead.objects.filter(client__name='Lead Idempotente').count(), 1)
        self.assertEqual(WebhookDelivery.objects.count(), 1)
        self.assertEqual(InteractionLog.objects.filter(lead_id=lead_id).count(), 1)

        # Segundo evento distinto avança na roleta persistida (LeadRouterState)
        res3 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps({
                'name': 'Lead Roleta 2',
                'phone': '(98) 98123-9999',
                'origin': 'portal_zap',
            }),
            content_type='application/json',
            HTTP_X_API_KEY='fase2b-webhook-secret',
            HTTP_IDEMPOTENCY_KEY='evt-zap-2026-002',
        )
        self.assertEqual(res3.status_code, 201)
        data3 = res3.json()
        self.assertNotEqual(data3['assigned_agent'], data1['assigned_agent'])
        state = LeadRouterState.objects.get(scope='default')
        self.assertEqual(state.last_agent.username, data3['assigned_agent'])

    def test_a22_exclusive_physical_key_custody_and_overdue_timer_preservation(self):
        from core.models import KeyCustodyConflictError, PropertyKeyCustody, PropertyKeyMovement, withdraw_property_key

        shared_team = Team.objects.create(name='Equipe Compartilhada A22', is_active=True)
        UserProfile.objects.filter(user__in=[self.agent_a, self.agent_b]).update(team=shared_team)

        prop = Property.objects.create(
            code='KEY2B01',
            title='Apartamento Chave Unica',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=self.agent_a,
            share_with_team=True,
        )
        person_a = Person.objects.create(name='Cliente Chave A', phone='98988881111', assigned_agent=self.agent_a)
        lead_a = PropertyLead.objects.create(
            title='Lead Chave A', client=person_a, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )
        visit_a = PropertyVisit.objects.create(
            lead=lead_a, visit_property=prop, agent=self.agent_a, scheduled_date=timezone.now() + timedelta(hours=2)
        )

        # Corretor A retira a chave via POST
        self.client.force_login(self.agent_a)
        res_w1 = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': visit_a.id}),
            {'action_type': 'withdraw'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_w1.status_code, 302)
        custody = PropertyKeyCustody.objects.get(property=prop)
        self.assertEqual(custody.status, 'with_agent')
        self.assertEqual(custody.current_holder, self.agent_a)
        original_withdrawn_at = custody.withdrawn_at

        # Repetir retirada pelo mesmo corretor NÃO reinicia withdrawn_at e lança conflito
        res_dup = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': visit_a.id}),
            {'action_type': 'withdraw'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_dup.status_code, 409)
        custody.refresh_from_db()
        self.assertEqual(custody.withdrawn_at, original_withdrawn_at)

        # Outro corretor (agent_b) NÃO consegue retirar a mesma chave simultaneamente
        with self.assertRaises(KeyCustodyConflictError):
            withdraw_property_key(prop, holder=self.agent_b, actor=self.agent_b)

        # Agendamento simultâneo pelo corretor B pedindo key_status='with_agent' é bloqueado
        person_b = Person.objects.create(name='Cliente Chave B', phone='98988882222', assigned_agent=self.agent_b)
        lead_b = PropertyLead.objects.create(
            title='Lead Chave B', client=person_b, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_b
        )
        self.client.force_login(self.agent_b)
        res_sched_conflict = self.client.post(
            reverse('visit_schedule_create'),
            {
                'lead_id': lead_b.id,
                'property_id': prop.id,
                'scheduled_date_date': (timezone.localdate() + timedelta(days=1)).isoformat(),
                'scheduled_date_time': '10:00',
                'key_status': 'with_agent',
            },
        )
        self.assertEqual(res_sched_conflict.status_code, 302)
        self.assertEqual(PropertyVisit.objects.filter(lead=lead_b).count(), 0)

        # Gestor ou Corretor A devolve a chave; histórico imutável mantém withdraw + return
        self.client.force_login(self.agent_a)
        res_ret = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': visit_a.id}),
            {'action_type': 'return'},
        )
        self.assertEqual(res_ret.status_code, 302)
        custody.refresh_from_db()
        self.assertEqual(custody.status, 'available')
        self.assertEqual(PropertyKeyMovement.objects.filter(property=prop).count(), 2)

    def test_a21_calendar_sync_on_commit_no_overwrite_and_error_classification(self):
        from unittest.mock import MagicMock
        from core.calendar_sync import sync_visit_to_google

        prop = Property.objects.create(
            code='GCAL2B',
            title='Casa Google Sync',
            neighborhood='Renascença',
            sale_price=800000,
            captured_by=self.agent_a,
        )
        person = Person.objects.create(name='Cliente Sync', phone='98987771234', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Sync', client=person, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )
        integ_a = CalendarIntegration.objects.create(
            user=self.agent_a, google_connected=True, google_access_token='tok-a', google_refresh_token='ref-a'
        )
        integ_b = CalendarIntegration.objects.create(
            user=self.agent_b, google_connected=True, google_access_token='tok-b', google_refresh_token='ref-b'
        )

        mock_service_a = MagicMock()
        mock_service_a.events.return_value.insert.return_value.execute.return_value = {'id': 'gcal-evt-unique-1'}

        # 1. Agendamento com key_status='with_agent' roda sync apenas no on_commit e não sobrescreve google_event_id
        self.client.force_login(self.agent_a)
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service_a, integ_a)):
            with self.captureOnCommitCallbacks(execute=True):
                res = self.client.post(
                    reverse('visit_schedule_create'),
                    {
                        'lead_id': lead.id,
                        'property_id': prop.id,
                        'scheduled_date_date': (timezone.localdate() + timedelta(days=2)).isoformat(),
                        'scheduled_date_time': '15:00',
                        'key_status': 'with_agent',
                    },
                )
        self.assertEqual(res.status_code, 302)
        visit = PropertyVisit.objects.get(lead=lead)
        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'gcal-evt-unique-1')
        self.assertEqual(visit.key_status, 'with_agent')
        self.assertEqual(mock_service_a.events.return_value.insert.call_count, 1)

        # 2. Erro transitório 503 no patch() NÃO recria nem duplica evento
        transient_err = RuntimeError('Service Unavailable')
        transient_err.resp = type('Resp', (), {'status': 503})()
        mock_service_a.events.return_value.patch.return_value.execute.side_effect = transient_err
        mock_service_a.events.return_value.insert.reset_mock()

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service_a, integ_a)):
            sync_visit_to_google(visit.id)

        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'gcal-evt-unique-1')
        self.assertEqual(mock_service_a.events.return_value.insert.call_count, 0)

        # 3. Erro 404 (evento deletado no Google) limpa e recria uma vez
        not_found_err = RuntimeError('Not Found')
        not_found_err.resp = type('Resp', (), {'status': 404})()
        mock_service_a.events.return_value.patch.return_value.execute.side_effect = not_found_err
        mock_service_a.events.return_value.insert.return_value.execute.return_value = {'id': 'gcal-evt-recreated-2'}

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service_a, integ_a)):
            sync_visit_to_google(visit.id)

        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'gcal-evt-recreated-2')

        # 4. Trocar corretor remove evento no calendário do antigo antes de criar no novo
        mock_service_b = MagicMock()
        mock_service_b.events.return_value.insert.return_value.execute.return_value = {'id': 'gcal-evt-agentb-3'}
        mock_service_a.events.return_value.delete.reset_mock()

        def _svc_for(u):
            if u.id == self.agent_a.id:
                return (mock_service_a, integ_a)
            if u.id == self.agent_b.id:
                return (mock_service_b, integ_b)
            return (None, None)

        with patch('core.calendar_sync.get_calendar_service_for_user', side_effect=_svc_for):
            with self.captureOnCommitCallbacks(execute=True):
                visit.agent = self.agent_b
                visit.save()

        mock_service_a.events.return_value.delete.assert_called_once_with(
            calendarId='primary', eventId='gcal-evt-recreated-2'
        )
        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'gcal-evt-agentb-3')

    def test_m3_mutations_require_post_and_whatsapp_checks_phone_before_logging(self):
        from core.models import InteractionLog

        prop = Property.objects.create(code='M3P1', title='Apto M3', neighborhood='Turu', sale_price=300000, captured_by=self.agent_a)
        person_no_phone = Person.objects.create(name='Sem Fone M3', phone='sem-fone-abc12345', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead M3', client=person_no_phone, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )
        task = Activity.objects.create(
            title='Tarefa M3', due_date=timezone.now() + timedelta(hours=2), assigned_to=self.agent_a, lead=lead
        )
        tpl = WhatsAppTemplate.objects.create(
            title='Template M3', category='welcome', content='Olá {nome_cliente}', created_by=self.agent_a
        )

        self.client.force_login(self.agent_a)

        # GET nas mutações deve retornar 405
        self.assertEqual(
            self.client.get(reverse('task_toggle_complete', kwargs={'task_id': task.id})).status_code,
            405,
        )
        self.assertEqual(
            self.client.get(reverse('lead_toggle_property_link', kwargs={'lead_id': lead.id, 'property_id': prop.id})).status_code,
            405,
        )

        # POST com estado explícito
        res_task = self.client.post(
            reverse('task_toggle_complete', kwargs={'task_id': task.id}),
            {'completed': 'true'},
        )
        self.assertEqual(res_task.status_code, 200)
        task.refresh_from_db()
        self.assertTrue(task.is_completed)

        # GET em lead_template_message agora exige POST (405 sem gravar InteractionLog)
        logs_before = InteractionLog.objects.filter(lead=lead, action_type='whatsapp_sent').count()
        self.assertEqual(
            self.client.get(reverse('lead_template_message', kwargs={'lead_id': lead.id, 'template_id': tpl.id})).status_code,
            405,
        )
        self.assertEqual(InteractionLog.objects.filter(lead=lead, action_type='whatsapp_sent').count(), logs_before)

        # WhatsApp com telefone inválido via POST NÃO grava InteractionLog
        res_wa_invalid = self.client.post(
            reverse('lead_template_message', kwargs={'lead_id': lead.id, 'template_id': tpl.id})
        )
        self.assertEqual(res_wa_invalid.status_code, 302)
        self.assertEqual(InteractionLog.objects.filter(lead=lead, action_type='whatsapp_sent').count(), logs_before)

        # Com telefone válido via POST redireciona e registra abertura/início de contato
        person_no_phone.phone = '(98) 98111-2233'
        person_no_phone.save()
        res_wa_ok = self.client.post(
            reverse('lead_template_message', kwargs={'lead_id': lead.id, 'template_id': tpl.id})
        )
        self.assertEqual(res_wa_ok.status_code, 302)
        self.assertTrue(res_wa_ok['Location'].startswith('https://wa.me/5598981112233'))
        wa_log = InteractionLog.objects.filter(lead=lead, action_type='whatsapp_sent').first()
        self.assertIsNotNone(wa_log)
        self.assertIn('Início de contato no WhatsApp (link aberto)', wa_log.content)

    @override_settings(WEBHOOK_API_KEY='fase2b-http-secret')
    def test_m4_webhook_rejects_query_key_proxy_ip_admin_and_drf_rate_limits(self):
        from django.test import RequestFactory
        from core.security import get_client_ip

        # 1. Chave correta na query string DEVE ser rejeitada (401)
        res_qs = self.client.post(
            reverse('webhook_lead_ingest') + '?api_key=fase2b-http-secret',
            data=json.dumps({'name': 'Invasor Query', 'phone': '98999990000'}),
            content_type='application/json',
        )
        self.assertEqual(res_qs.status_code, 401)
        self.assertTrue(
            SecurityAuditLog.objects.filter(action='webhook_rejected', details__icontains='query string').exists()
        )

        # 2. get_client_ip confia apenas no TRUSTED_PROXY_COUNT da direita (ignora spoof à esquerda)
        rf = RequestFactory()
        req_spoof = rf.get('/', HTTP_X_FORWARDED_FOR='1.2.3.4, 198.51.100.77', REMOTE_ADDR='10.0.0.5')
        with override_settings(TRUSTED_PROXY_COUNT=1):
            self.assertEqual(get_client_ip(req_spoof), '198.51.100.77')
        with override_settings(TRUSTED_PROXY_COUNT=0):
            self.assertEqual(get_client_ip(req_spoof), '10.0.0.5')

        # 3. Rate limit em POST /admin/login/
        cache.clear()
        for _ in range(5):
            r_adm = self.client.post(
                '/admin/login/',
                {'username': 'nobody', 'password': 'wrong'},
                REMOTE_ADDR='198.51.100.91',
            )
            self.assertNotEqual(r_adm.status_code, 429)
        r_adm6 = self.client.post(
            '/admin/login/',
            {'username': 'nobody', 'password': 'wrong'},
            REMOTE_ADDR='198.51.100.91',
        )
        self.assertEqual(r_adm6.status_code, 429)

        # 4. Rate limit em tentativas Basic auth no DRF /api/
        cache.clear()
        bad_basic = 'Basic aW52YWxpZDppbnZhbGlk'
        for _ in range(10):
            r_api = self.client.get(
                '/api/persons/',
                HTTP_AUTHORIZATION=bad_basic,
                REMOTE_ADDR='198.51.100.92',
            )
            self.assertIn(r_api.status_code, (401, 403))
        r_api11 = self.client.get(
            '/api/persons/',
            HTTP_AUTHORIZATION=bad_basic,
            REMOTE_ADDR='198.51.100.92',
        )
        self.assertEqual(r_api11.status_code, 429)

        # 5. Em produção (DEBUG=False) sem REDIS_URL usa DatabaseCache em vez de LocMemCache
        with patch.dict(
            os.environ,
            {
                'DEBUG': 'False',
                'SECRET_KEY': 'prod-strong-secret-key-fase2b-testing-999',
                'WEBHOOK_API_KEY': 'prod-strong-webhook-key-fase2b-999',
                'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
                'ALLOW_LOCAL_MEDIA_IN_PROD': 'True',
                'REDIS_URL': '',
                'CACHE_BACKEND': '',
            },
            clear=False,
        ):
            try:
                importlib.reload(project_settings)
                self.assertEqual(
                    project_settings.CACHES['default']['BACKEND'],
                    'django.core.cache.backends.db.DatabaseCache',
                )
            finally:
                with patch.dict(
                    os.environ,
                    {
                        'DEBUG': 'True',
                        'DATABASE_URL': '',
                        'REDIS_URL': '',
                        'ALLOW_LOCAL_MEDIA_IN_PROD': 'False',
                    },
                    clear=False,
                ):
                    importlib.reload(project_settings)

    def test_a23_vrsync_xml_schema_and_stable_portal_media_urls(self):
        import xml.etree.ElementTree as ET
        from io import BytesIO
        from PIL import Image
        from django.core.files.uploadedfile import SimpleUploadedFile
        from core.models import PropertyImage

        buf = BytesIO()
        Image.new('RGB', (64, 64), color=(10, 40, 120)).save(buf, format='JPEG')
        img_file = SimpleUploadedFile('fachada.jpg', buf.getvalue(), content_type='image/jpeg')

        prop_avail = Property.objects.create(
            code='VRS001',
            title='Cobertura Vista Mar',
            description='4 suítes amplas',
            property_type='penthouse',
            transaction_type='sale',
            sale_price=1450000,
            neighborhood='Ponta dAreia',
            bedrooms=4,
            suites=4,
            bathrooms=5,
            parking_spaces=3,
            usable_area=240,
            status='available',
            captured_by=self.agent_a,
        )
        img_obj = PropertyImage.objects.create(property=prop_avail, image=img_file, is_featured=True)

        # Imóvel rascunho não pode expor foto no endpoint público do portal
        buf2 = BytesIO()
        Image.new('RGB', (32, 32), color=(200, 10, 10)).save(buf2, format='JPEG')
        prop_draft = Property.objects.create(
            code='VRSDRF', title='Rascunho', neighborhood='Calhau', status='draft', captured_by=self.agent_a
        )
        img_draft = PropertyImage.objects.create(
            property=prop_draft,
            image=SimpleUploadedFile('draft.jpg', buf2.getvalue(), content_type='image/jpeg'),
        )

        res_xml = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(res_xml.status_code, 200)
        xml_str = res_xml.content.decode('utf-8')
        root = ET.fromstring(xml_str)
        ns = {'vr': 'http://www.vivareal.com/schemas/1.0/VRSync'}
        self.assertEqual(root.tag, '{http://www.vivareal.com/schemas/1.0/VRSync}ListingDataFeed')
        self.assertIsNotNone(root.find('vr:Header', ns))
        listings = root.findall('vr:Listings/vr:Listing', ns)
        self.assertEqual(len(listings), 1)
        self.assertEqual(listings[0].findtext('vr:ListingID', default='', namespaces=ns), 'VRS001')
        self.assertEqual(listings[0].findtext('vr:TransactionType', default='', namespaces=ns), 'For Sale')
        self.assertEqual(listings[0].findtext('vr:Details/vr:ListPrice', default='', namespaces=ns), '1450000')
        self.assertTrue(listings[0].findtext('vr:ContactInfo/vr:Email', default='', namespaces=ns))
        media_item = listings[0].find('vr:Media/vr:Item', ns)
        self.assertIsNotNone(media_item)
        media_url = media_item.text or ''
        self.assertIn(f'/integrations/portal-media/{img_obj.id}/', media_url)
        self.assertNotIn('X-Amz-Signature', media_url)

        # Endpoint de mídia entrega foto do imóvel disponível e bloqueia (404) imóvel não publicado
        res_media_ok = self.client.get(reverse('portal_property_image', kwargs={'image_id': img_obj.id}))
        self.assertEqual(res_media_ok.status_code, 200)
        if hasattr(res_media_ok, 'close'):
            res_media_ok.close()
        res_media_draft = self.client.get(reverse('portal_property_image', kwargs={'image_id': img_draft.id}))
        self.assertEqual(res_media_draft.status_code, 404)

    def test_m5_strict_validation_unique_code_and_strict_money_parser(self):
        from core.utils import parse_brl_decimal

        with self.assertRaises(ValueError):
            parse_brl_decimal('abc')
        with self.assertRaises(ValueError):
            parse_brl_decimal('-500,00')

        self.client.force_login(self.agent_a)

        # Lead quick create com orçamento inválido NÃO cria Person órfão
        res_bad_lead = self.client.post(reverse('lead_quick_create'), {
            'title': 'Lead Preço Inválido',
            'client_name': 'Cliente Sem Orfao',
            'client_phone': '98985550000',
            'budget': 'nao-numero',
        })
        self.assertEqual(res_bad_lead.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Cliente Sem Orfao').exists())

        # Property create com preço inválido retorna 400 e preserva campos digitados no form
        res_bad_prop = self.client.post(reverse('property_create'), {
            'code': 'M5ERR1',
            'title': 'Apartamento Digitado Preservado',
            'property_type': 'apartment',
            'transaction_type': 'sale',
            'sale_price': 'valor_invalido',
            'neighborhood': 'Olho dAgua',
        })
        self.assertEqual(res_bad_prop.status_code, 400)
        self.assertContains(res_bad_prop, 'Apartamento Digitado Preservado', status_code=400)
        self.assertFalse(Property.objects.filter(code='M5ERR1').exists())

        # Property quick create gera códigos únicos mesmo sob colisão simulada
        Property.objects.create(code='AP100000', title='Existente', neighborhood='Centro', captured_by=self.agent_a)
        with patch('core.views.secrets.randbelow', side_effect=[0, 1]):
            res_q = self.client.post(reverse('property_quick_create'), {
                'title': 'Rapido Unico',
                'transaction_type': 'sale',
                'property_type': 'apartment',
                'neighborhood': 'Calhau',
                'price': '450.000',
            })
        self.assertEqual(res_q.status_code, 302)
        self.assertTrue(Property.objects.filter(code='AP100001', title='Rapido Unico').exists())


class Phase3ABackendPerformanceTests(TestCase):
    """Testes de aceitação da Fase 3A (M1, M8-M11, M14-M15)."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(username='p3a_manager', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='p3a_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='p3a_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 3A', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_m1_migration_chain_graph_integrity_and_no_hardcoded_pipeline_defaults(self):
        from django.db.migrations.loader import MigrationLoader
        from django.db.migrations.operations import AddField, DeleteModel

        loader = MigrationLoader(connection, ignore_no_migrations=False)
        self.assertFalse(loader.detect_conflicts())
        leaves = loader.graph.leaf_nodes('core')
        self.assertEqual(len(leaves), 1)
        self.assertEqual(leaves[0][1], '0037_sync_won_stages_and_closed_leads')

        # Nenhuma migração posterior à 0003 deve usar default=1 em Pipeline/Stage ou DeleteModel em entidades core
        protected_models = {'person', 'pipeline', 'stage', 'property', 'propertylead', 'propertyvisit'}
        for (app_label, mig_name), mig in loader.disk_migrations.items():
            if app_label != 'core' or mig_name <= '0003_z':
                continue
            for op in mig.operations:
                if isinstance(op, DeleteModel):
                    self.assertNotIn(
                        op.name.lower(),
                        protected_models,
                        f'Migração {mig_name} não pode remover entidade {op.name}.',
                    )
                elif isinstance(op, AddField) and op.field.is_relation:
                    rel_model = getattr(op.field.remote_field, 'model', None)
                    rel_str = str(rel_model).lower()
                    if 'pipeline' in rel_str or 'stage' in rel_str:
                        self.assertNotEqual(
                            op.field.default,
                            1,
                            f'Migração {mig_name} assumiu default=1 em {op.model_name}.{op.name}.',
                        )

    def test_m8_complete_visit_lifecycle_and_authorized_status_transitions(self):
        from core.models import InteractionLog

        person = Person.objects.create(name='Cliente Visita M8', phone='98981112200', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Visita M8', client=person, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )
        prop = Property.objects.create(
            code='M8VIS1', title='Casa Visita M8', neighborhood='Calhau', sale_price=600000, captured_by=self.agent_a
        )

        # 1. Criação via visit_schedule_create inicia como 'scheduled' (nunca 'confirmed' automático)
        self.client.force_login(self.agent_a)
        res_create = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead.id,
            'property_id': prop.id,
            'scheduled_date_date': (timezone.localdate() + timedelta(days=1)).isoformat(),
            'scheduled_date_time': '10:30',
            'key_status': 'concierge',
        })
        self.assertEqual(res_create.status_code, 302)
        visit = PropertyVisit.objects.get(lead=lead, visit_property=prop)
        self.assertEqual(visit.status, 'scheduled')

        # Agenda exibe ações do card para Confirmar, Concluir e Cancelar
        res_cal = self.client.get(reverse('visit_schedule'))
        self.assertContains(res_cal, reverse('visit_update_status', kwargs={'visit_id': visit.id}))

        # GET retorna 405; outro corretor recebe 404
        self.assertEqual(
            self.client.get(reverse('visit_update_status', kwargs={'visit_id': visit.id})).status_code,
            405,
        )
        self.client.force_login(self.agent_b)
        self.assertEqual(
            self.client.post(reverse('visit_update_status', kwargs={'visit_id': visit.id}), {'action': 'confirm'}).status_code,
            404,
        )

        # 2. Confirmar visita autorizada
        self.client.force_login(self.agent_a)
        res_conf = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit.id}),
            {'action': 'confirm'},
        )
        self.assertEqual(res_conf.status_code, 302)
        visit.refresh_from_db()
        self.assertEqual(visit.status, 'confirmed')

        # 3. Concluir visita com avaliação e parecer
        res_comp = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit.id}),
            {
                'action': 'complete',
                'client_rating': '5',
                'feedback_notes': 'Excelente iluminação e localização.',
            },
        )
        self.assertEqual(res_comp.status_code, 302)
        visit.refresh_from_db()
        self.assertEqual(visit.status, 'completed')
        self.assertEqual(visit.client_rating, 5)
        self.assertEqual(visit.feedback_notes, 'Excelente iluminação e localização.')
        self.assertTrue(
            InteractionLog.objects.filter(lead=lead, action_type='visit_completed').exists()
        )

        # Visita já concluída não pode ser confirmada retroativamente
        res_reconf = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit.id}),
            {'action': 'confirm'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_reconf.status_code, 400)
        visit.refresh_from_db()
        self.assertEqual(visit.status, 'completed')

        # 4. Cancelamento de visita agendada
        visit2 = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=2),
            status='scheduled',
        )
        res_cancel = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit2.id}),
            {'action': 'cancel'},
        )
        self.assertEqual(res_cancel.status_code, 302)
        visit2.refresh_from_db()
        self.assertEqual(visit2.status, 'canceled')

    def test_m9_m14_reports_sql_pagination_filters_vgv_alignment_and_export_limits(self):
        from core.services.report_exporter import (
            MAX_PDF_EXPORT_ROWS,
            build_report_data,
            export_report_pdf,
        )

        person = Person.objects.create(name='Titular Relatorio M9', phone='98982220001', assigned_agent=self.agent_a)
        for i in range(28):
            PropertyLead.objects.create(
                title=f'Lead Paginado {i:02d}',
                client=person,
                pipeline=self.pipeline,
                stage=self.stage_open,
                agent=self.agent_a,
                budget=100000,
                status='open',
            )

        # Lead criado em mês anterior mas fechado neste mês com closed_value real diferente do budget
        stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado', order=5, stage_type='won')
        today = timezone.localdate()
        last_month_dt = timezone.now() - timedelta(days=40)
        won_lead = PropertyLead.objects.create(
            title='Lead Fechado Real',
            client=person,
            pipeline=self.pipeline,
            stage=stage_won,
            agent=self.agent_a,
            budget=800000,
            closed_value=950000,
            status='won',
            closed_at=timezone.now(),
        )
        PropertyLead.objects.filter(pk=won_lead.pk).update(created_at=last_month_dt)

        # Paginação SQL: página 1 traz no máximo 25 linhas materializadas, mas total_count=29 e KPI agrega todos os 29
        self.client.force_login(self.manager)
        res_p1 = self.client.get(reverse('reports_index'), {'dataset': 'leads', 'page': 1})
        self.assertEqual(res_p1.status_code, 200)
        self.assertEqual(res_p1.context['total_count'], 29)
        self.assertEqual(len(res_p1.context['page_obj'].object_list), 25)
        cards = {c['label']: c['value'] for c in res_p1.context['summary_cards']}
        self.assertEqual(cards['Total de Leads'], '29')
        self.assertEqual(cards['VGV Ganho (Fechamento)'], 'R$ 950.000,00')

        res_p2 = self.client.get(reverse('reports_index'), {'dataset': 'leads', 'page': 2})
        self.assertEqual(len(res_p2.context['page_obj'].object_list), 4)

        # Filtro por período de fechamento neste mês encontra VGV Ganho alinhado ao closed_value (950k)
        month_start = today.replace(day=1).isoformat()
        report_won_month = build_report_data(
            self.manager,
            {'dataset': 'leads', 'date_from': month_start, 'date_to': today.isoformat()},
            page=1,
        )
        cards_month = {c['label']: c['value'] for c in report_won_month['summary_cards']}
        self.assertEqual(cards_month['VGV Ganho (Fechamento)'], 'R$ 950.000,00')
        self.assertTrue(any('Ref. de data:' in chip for chip in report_won_month['filter_summary']))

        # Dataset contatos oculta filtros incompatíveis (sem status de imóvel e sem stage/neighborhood/property_type)
        res_contacts = self.client.get(reverse('reports_index'), {'dataset': 'contacts'})
        self.assertEqual(res_contacts.status_code, 200)
        self.assertNotIn('property_type', res_contacts.context['supported_filters'])
        self.assertNotIn('stage', res_contacts.context['supported_filters'])
        self.assertNotIn('neighborhood', res_contacts.context['supported_filters'])
        self.assertNotContains(res_contacts, 'Em Negociação (Imóvel)')

        # Teto defensivo no exportador PDF para alto volume síncrono
        big_report = {
            'dataset_label': 'Leads Alto Volume',
            'columns': ['ID', 'Título'],
            'col_types': ['int', 'text'],
            'rows': [[str(i), f'Item {i}'] for i in range(MAX_PDF_EXPORT_ROWS + 25)],
            'total_count': MAX_PDF_EXPORT_ROWS + 25,
            'filter_summary': ['Conjunto: Leads'],
            'summary_cards': [{'label': 'Total', 'value': str(MAX_PDF_EXPORT_ROWS + 25)}],
        }
        pdf_bytes = export_report_pdf(big_report, self.manager)
        self.assertTrue(pdf_bytes.startswith(b'%PDF'))

    def test_m10_api_pagination_zero_n_plus_one_and_blind_index_contact_search(self):
        from io import BytesIO
        from PIL import Image
        from django.core.files.uploadedfile import SimpleUploadedFile
        from django.test.utils import CaptureQueriesContext
        from core.crypto import compute_blind_index
        from core.models import PropertyImage

        def _make_prop_with_images(code):
            p = Property.objects.create(
                code=code,
                title=f'Imovel API {code}',
                neighborhood='Calhau',
                sale_price=500000,
                captured_by=self.agent_a,
                status='available',
            )
            for idx in range(2):
                buf = BytesIO()
                Image.new('RGB', (32, 32), color=(20, 60, 120)).save(buf, format='JPEG')
                PropertyImage.objects.create(
                    property=p,
                    image=SimpleUploadedFile(f'{code}_{idx}.jpg', buf.getvalue(), content_type='image/jpeg'),
                    is_featured=(idx == 0),
                )
            return p

        _make_prop_with_images('NPLUS01')
        self.client.force_login(self.agent_a)
        with CaptureQueriesContext(connection) as ctx_small:
            res_small = self.client.get('/api/properties/')
        self.assertEqual(res_small.status_code, 200)
        payload_small = res_small.json()
        self.assertEqual(payload_small['count'], 1)
        self.assertEqual(len(payload_small['results']), 1)

        # Adiciona mais 7 imóveis com 14 fotos: número de queries SQL NÃO deve crescer (sem N+1)
        for n in range(2, 9):
            _make_prop_with_images(f'NPLUS0{n}')

        with CaptureQueriesContext(connection) as ctx_large:
            res_large = self.client.get('/api/properties/?page_size=25')
        self.assertEqual(res_large.status_code, 200)
        payload_large = res_large.json()
        self.assertEqual(payload_large['count'], 8)
        self.assertEqual(len(payload_large['results']), 8)
        self.assertEqual(len(ctx_small.captured_queries), len(ctx_large.captured_queries))

        # Busca documental via blind index sem decifrar a tabela inteira em Python
        p_target = Person.objects.create(
            name='Alvo Blind Index',
            phone='98981119900',
            cpf='123.456.789-00',
            assigned_agent=self.agent_a,
        )
        for i in range(10):
            Person.objects.create(
                name=f'Outro Contato {i}',
                phone=f'989822200{i:02d}',
                cpf=f'999.888.777-{i:02d}',
                assigned_agent=self.agent_a,
            )

        from core.crypto import decrypt_value as orig_decrypt
        self.assertEqual(p_target.cpf_hash, compute_blind_index('12345678900'))
        with patch('core.crypto.decrypt_value', wraps=orig_decrypt) as spy_decrypt:
            res_search = self.client.get(reverse('contact_list') + '?q=123.456.789-00')
        self.assertEqual(res_search.status_code, 200)
        self.assertContains(res_search, 'Alvo Blind Index')
        self.assertNotContains(res_search, 'Outro Contato 0')
        self.assertLessEqual(spy_decrypt.call_count, 2)

    def test_m11_unified_preferences_and_mandatory_elevator_match_elimination(self):
        from core.services.match_engine import calculate_match_score, get_matching_properties_for_lead

        person = Person.objects.create(name='Cliente Elevador M11', phone='98983334400', assigned_agent=self.agent_a)
        pref = ClientPreference.objects.create(
            person=person,
            transaction_type='buy',
            payment_method='trade_in',  # valor legado divergente deve normalizar para 'exchange'
            min_price=300000,
            max_price=700000,
            min_suites=2,
            elevator=True,
            preferred_locations=['Renascença'],
        )
        pref.refresh_from_db()
        self.assertEqual(pref.payment_method, 'exchange')

        lead = PropertyLead.objects.create(
            title='Busca Apt com Elevador',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            transaction_type='buy',
            property_type='apartment',
            budget=700000,
            preferred_location='Renascença',
        )

        # Sem elevador -> eliminado (score 0)
        prop_no_elev = Property.objects.create(
            code='M11NOEL',
            title='Apt Sem Elevador',
            property_type='apartment',
            transaction_type='sale',
            sale_price=500000,
            neighborhood='Renascença',
            bedrooms=3,
            suites=2,
            bathrooms=3,
            elevator=False,
            status='available',
            captured_by=self.agent_a,
        )
        # Abaixo de min_suites -> eliminado (score 0)
        prop_low_suites = Property.objects.create(
            code='M11SUITE',
            title='Apt 1 Suite',
            property_type='apartment',
            transaction_type='sale',
            sale_price=500000,
            neighborhood='Renascença',
            bedrooms=3,
            suites=1,
            bathrooms=2,
            elevator=True,
            status='available',
            captured_by=self.agent_a,
        )
        # Elegível com elevador + 2 suítes + dentro da faixa
        prop_ok = Property.objects.create(
            code='M11OK',
            title='Apt Perfeito Elevador',
            property_type='apartment',
            transaction_type='sale',
            sale_price=550000,
            neighborhood='Renascença',
            bedrooms=3,
            suites=2,
            bathrooms=3,
            elevator=True,
            status='available',
            captured_by=self.agent_a,
        )

        self.assertEqual(calculate_match_score(lead, prop_no_elev)[0], 0)
        self.assertEqual(calculate_match_score(lead, prop_low_suites)[0], 0)
        score_ok, reasons_ok = calculate_match_score(lead, prop_ok)
        self.assertGreaterEqual(score_ok, 80)
        self.assertTrue(any('elevador' in r.lower() for r in reasons_ok))

        matched_codes = [m['property'].code for m in get_matching_properties_for_lead(lead)]
        self.assertEqual(matched_codes, ['M11OK'])

        # Tela de detalhe usa choices unificadas sem valores divergentes
        self.client.force_login(self.agent_a)
        res_det = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}))
        self.assertNotContains(res_det, 'value="trade_in"')
        self.assertNotContains(res_det, 'value="installment"')
        self.assertContains(res_det, 'value="installments"')

    def test_m15_orphan_storage_cleanup_on_commit_and_cover_toggle_without_reprocessing(self):
        from io import BytesIO
        from PIL import Image
        from django.core.files.uploadedfile import SimpleUploadedFile
        from core.models import PropertyImage

        prop = Property.objects.create(
            code='M15IMG', title='Apt Storage M15', neighborhood='Calhau', sale_price=500000, captured_by=self.agent_a
        )
        imgs = []
        for idx in range(2):
            buf = BytesIO()
            Image.new('RGB', (48, 48), color=(30 + idx * 50, 80, 140)).save(buf, format='JPEG')
            imgs.append(
                PropertyImage.objects.create(
                    property=prop,
                    image=SimpleUploadedFile(f'm15_{idx}.jpg', buf.getvalue(), content_type='image/jpeg'),
                    is_featured=(idx == 0),
                )
            )

        img0, img1 = imgs
        storage = img0.image.storage
        name0 = img0.image.name
        name1 = img1.image.name
        self.assertTrue(storage.exists(name0))
        self.assertTrue(storage.exists(name1))

        # 1. Alterar apenas capa na edição NÃO reprocessa imagem nem regrava arquivo no storage
        self.client.force_login(self.agent_a)
        with patch('core.models.properties.validate_and_process_property_image', side_effect=AssertionError('Não deveria reprocessar imagem ao trocar capa!')):
            res_edit = self.client.post(reverse('property_edit', kwargs={'pk': prop.id}), {
                'code': prop.code,
                'title': prop.title,
                'property_type': prop.property_type,
                'transaction_type': prop.transaction_type,
                'neighborhood': prop.neighborhood,
                'featured_image': str(img1.id),
            })
        self.assertEqual(res_edit.status_code, 302)
        img1.refresh_from_db()
        self.assertTrue(img1.is_featured)

        # 2. Exclusão dentro de transação revertida NÃO apaga registro nem arquivo físico
        from django.db import transaction as db_tx
        img1_id = img1.id
        try:
            with db_tx.atomic():
                img1.delete()
                raise RuntimeError('Forçar rollback')
        except RuntimeError:
            pass
        self.assertTrue(PropertyImage.objects.filter(pk=img1_id).exists())
        self.assertTrue(storage.exists(name1))

        # 3. Exclusão confirmada (on_commit) apaga registro e arquivo físico no storage
        with self.captureOnCommitCallbacks(execute=True):
            res_del = self.client.post(reverse('property_edit', kwargs={'pk': prop.id}), {
                'code': prop.code,
                'title': prop.title,
                'property_type': prop.property_type,
                'transaction_type': prop.transaction_type,
                'neighborhood': prop.neighborhood,
                'delete_images': [str(img1_id)],
            })
        self.assertEqual(res_del.status_code, 302)
        self.assertFalse(PropertyImage.objects.filter(pk=img1_id).exists())
        self.assertFalse(storage.exists(name1))
        img0.refresh_from_db()
        self.assertTrue(img0.is_featured)


class Phase4AProductionBlockersTests(TestCase):
    """Testes de aceite da Fase 4A: bloqueadores de produção, isolamento, criptografia, rate limit e backfill."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.superuser = User.objects.create_superuser(
            username='p4a_super',
            email='p4a_super@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.superuser, role='manager', is_approved=True)

        self.manager = User.objects.create_user(
            username='p4a_manager',
            email='p4a_manager@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(
            username='p4a_agent_a',
            email='p4a_agent_a@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(
            username='p4a_agent_b',
            email='p4a_agent_b@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 4A', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open'
        )

    def tearDown(self):
        cache.clear()

    @override_settings(WEBHOOK_API_KEY='phase4a-webhook-secret')
    def test_a2_webhook_no_global_phone_lookup_isolates_person_by_assigned_agent(self):
        person_a = Person.objects.create(
            name='Cliente A Carteira A',
            phone='(98) 98888-7777',
            email='clienteA@exemplo.com',
            assigned_agent=self.agent_a,
        )
        prop_b = Property.objects.create(
            code='P4AWEB01',
            title='Apartamento Captado B',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=self.agent_b,
            status='available',
        )

        res = self.client.post(
            '/api/webhooks/leads/',
            data=json.dumps({
                'name': 'Cliente B Mesmo Telefone',
                'phone': '(98) 98888-7777',
                'email': 'clienteB@exemplo.com',
                'property_code': prop_b.code,
                'origin': 'site',
            }),
            content_type='application/json',
            HTTP_X_API_KEY='phase4a-webhook-secret',
        )
        self.assertEqual(res.status_code, 201)
        payload = res.json()
        self.assertEqual(payload['assigned_agent'], self.agent_b.username)

        person_a.refresh_from_db()
        self.assertEqual(person_a.email, 'clienteA@exemplo.com')
        self.assertEqual(person_a.assigned_agent_id, self.agent_a.id)

        lead_b = PropertyLead.objects.get(pk=payload['lead_id'])
        person_b = lead_b.client
        self.assertNotEqual(person_b.id, person_a.id)
        self.assertEqual(person_b.assigned_agent_id, self.agent_b.id)
        self.assertEqual(person_b.email, 'clienteB@exemplo.com')

        self.client.force_login(self.agent_b)
        self.assertEqual(
            self.client.get(reverse('contact_detail', kwargs={'pk': person_a.id})).status_code,
            404,
        )
        self.assertEqual(self.client.get(f'/api/persons/{person_a.id}/').status_code, 404)

    def test_a3_c5_drf_serializer_relational_querysets_commission_stage_count_and_renderer(self):
        from decimal import Decimal
        from django.test import RequestFactory
        from core.serializers import PropertyLeadSerializer, PropertySerializer, StageSerializer

        owner_a = Person.objects.create(
            name='Proprietario A Serializer',
            phone='98981110001',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        owner_b = Person.objects.create(
            name='Proprietario B Serializer',
            phone='98981110002',
            client_type='owner',
            assigned_agent=self.agent_b,
        )
        buyer_only_a = Person.objects.create(
            name='Comprador Exclusivo A',
            phone='98981110003',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )
        unassigned_owner = Person.objects.create(
            name='Proprietario Sem Dono',
            phone='98981110004',
            client_type='owner',
            assigned_agent=None,
        )

        prop_a = Property.objects.create(
            code='P4ASERA1',
            title='Imovel A Comissao Sigilosa',
            neighborhood='Renascenca',
            sale_price=800000,
            agreed_commission_rate=Decimal('6.00'),
            owner=owner_a,
            captured_by=self.agent_a,
            share_owner_contact=True,
        )
        PropertyLead.objects.create(
            title='Lead A Stage Count',
            client=buyer_only_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        PropertyLead.objects.create(
            title='Lead B Stage Count',
            client=owner_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
        )

        rf = RequestFactory()
        req_b = rf.get('/api/')
        req_b.user = self.agent_b
        req_a = rf.get('/api/')
        req_a.user = self.agent_a
        req_mgr = rf.get('/api/')
        req_mgr.user = self.manager

        # 1. Querysets dos campos relacionais isolados por usuário (e vazios sem request)
        prop_ser_b = PropertySerializer(context={'request': req_b})
        owner_qs_b = prop_ser_b.fields['owner'].queryset
        self.assertIn(owner_b, owner_qs_b)
        self.assertNotIn(owner_a, owner_qs_b)
        self.assertNotIn(unassigned_owner, owner_qs_b)
        self.assertEqual(list(prop_ser_b.fields['captured_by'].queryset), [self.agent_b])

        lead_ser_b = PropertyLeadSerializer(context={'request': req_b})
        client_qs_b = lead_ser_b.fields['client'].queryset
        self.assertIn(owner_b, client_qs_b)
        self.assertNotIn(buyer_only_a, client_qs_b)
        self.assertNotIn(unassigned_owner, client_qs_b)
        self.assertEqual(list(lead_ser_b.fields['agent'].queryset), [self.agent_b])

        prop_ser_no_req = PropertySerializer()
        self.assertEqual(prop_ser_no_req.fields['owner'].queryset.count(), 0)
        self.assertEqual(prop_ser_no_req.fields['captured_by'].queryset.count(), 0)

        lead_ser_no_req = PropertyLeadSerializer()
        self.assertEqual(lead_ser_no_req.fields['client'].queryset.count(), 0)
        self.assertEqual(lead_ser_no_req.fields['agent'].queryset.count(), 0)

        # 2. Sigilo total de proprietário e comissão para outro corretor (mesmo com share_owner_contact=True)
        data_b = PropertySerializer(prop_a, context={'request': req_b}).data
        self.assertIsNone(data_b['owner'])
        self.assertIsNone(data_b['owner_name'])
        self.assertIsNone(data_b['agreed_commission_rate'])

        data_a = PropertySerializer(prop_a, context={'request': req_a}).data
        self.assertEqual(data_a['owner_name'], owner_a.name)
        self.assertEqual(Decimal(str(data_a['agreed_commission_rate'])), Decimal('6.00'))

        data_mgr = PropertySerializer(prop_a, context={'request': req_mgr}).data
        self.assertEqual(data_mgr['owner_name'], owner_a.name)
        self.assertEqual(Decimal(str(data_mgr['agreed_commission_rate'])), Decimal('6.00'))

        # 3. StageSerializer.leads_count respeita carteira do corretor
        stage_data_b = StageSerializer(self.stage_open, context={'request': req_b}).data
        self.assertEqual(stage_data_b['leads_count'], 1)
        stage_data_mgr = StageSerializer(self.stage_open, context={'request': req_mgr}).data
        self.assertEqual(stage_data_mgr['leads_count'], 2)

        # 4. DEBUG=False remove BrowsableAPIRenderer do DEFAULT_RENDERER_CLASSES
        with patch.dict(
            os.environ,
            {
                'DEBUG': 'False',
                'SECRET_KEY': 'prod-strong-secret-key-p4a-renderer-999',
                'WEBHOOK_API_KEY': 'prod-strong-webhook-key-p4a-renderer-999',
                'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
                'ALLOW_LOCAL_MEDIA_IN_PROD': 'True',
            },
            clear=False,
        ):
            try:
                importlib.reload(project_settings)
                renderers = project_settings.REST_FRAMEWORK.get('DEFAULT_RENDERER_CLASSES', [])
                self.assertEqual(renderers, ['rest_framework.renderers.JSONRenderer'])
                self.assertNotIn('rest_framework.renderers.BrowsableAPIRenderer', renderers)
            finally:
                with patch.dict(
                    os.environ,
                    {
                        'DEBUG': 'True',
                        'DATABASE_URL': '',
                        'ALLOW_LOCAL_MEDIA_IN_PROD': 'False',
                    },
                    clear=False,
                ):
                    importlib.reload(project_settings)

    def test_c5_client_preference_write_blocked_for_readonly_shared_contact(self):
        from decimal import Decimal

        person_shared = Person.objects.create(
            name='Titular Carteira A',
            phone='98982220001',
            assigned_agent=self.agent_a,
        )
        pref = ClientPreference.objects.create(
            person=person_shared,
            transaction_type='buy',
            max_price=Decimal('500000.00'),
            notes='Preferencia Original A',
        )
        PropertyLead.objects.create(
            title='Lead Compartilhado B',
            client=person_shared,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
        )

        self.client.force_login(self.agent_b)
        res = self.client.post(
            reverse('client_preferences_save', kwargs={'person_id': person_shared.id}),
            {
                'transaction_type': 'rent',
                'max_price': '999999',
                'notes': 'Sobrescrita Indevida B',
            },
        )
        self.assertEqual(res.status_code, 403)
        pref.refresh_from_db()
        self.assertEqual(pref.max_price, Decimal('500000.00'))
        self.assertEqual(pref.notes, 'Preferencia Original A')

    def test_stage_viewset_destroy_protected_error_returns_409(self):
        client_person = Person.objects.create(
            name='Cliente Stage Protect',
            phone='98983330001',
            assigned_agent=self.agent_a,
        )
        PropertyLead.objects.create(
            title='Lead Bloqueando Stage',
            client=client_person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )

        self.client.force_login(self.manager)
        res = self.client.delete(f'/api/stages/{self.stage_open.id}/')
        self.assertEqual(res.status_code, 409)
        self.assertTrue(Stage.objects.filter(pk=self.stage_open.id).exists())

    def test_m2_m10_reencrypt_sensitive_fields_with_dedicated_blind_index_and_dry_run_failure(self):
        from io import StringIO
        from django.core.management import call_command
        from django.core.management.base import CommandError
        from core.crypto import compute_blind_index

        cpf_plain = '123.456.789-01'
        with override_settings(
            FIELD_ENCRYPTION_KEY='k1-phase4a',
            FIELD_ENCRYPTION_KEYS=['k1-phase4a'],
            FIELD_ENCRYPTION_KEY_VERSION='v1',
            FIELD_BLIND_INDEX_KEY='bidx-v1',
        ):
            person = Person.objects.create(
                name='Titular Rotacao Chave',
                phone='98984440001',
                cpf=cpf_plain,
                assigned_agent=self.agent_a,
            )
            hash_v1 = person.cpf_hash
            self.assertEqual(hash_v1, compute_blind_index(cpf_plain))

        # Rotaciona apenas FIELD_ENCRYPTION_KEY (mantendo FIELD_BLIND_INDEX_KEY='bidx-v1')
        with override_settings(
            FIELD_ENCRYPTION_KEY='k2-phase4a',
            FIELD_ENCRYPTION_KEYS=['k2-phase4a', 'k1-phase4a'],
            FIELD_ENCRYPTION_KEY_VERSION='v2',
            FIELD_BLIND_INDEX_KEY='bidx-v1',
        ):
            call_command('reencrypt_sensitive_fields', stdout=StringIO())
            person.refresh_from_db()
            self.assertEqual(person.cpf, cpf_plain)
            self.assertEqual(person.cpf_hash, hash_v1)

            self.client.force_login(self.agent_a)
            res_search_1 = self.client.get(reverse('contact_list') + f'?q={cpf_plain}')
            self.assertEqual(res_search_1.status_code, 200)
            self.assertContains(res_search_1, person.name)

        # Rotaciona também FIELD_BLIND_INDEX_KEY='bidx-v2' e recalcula hashes
        with override_settings(
            FIELD_ENCRYPTION_KEY='k2-phase4a',
            FIELD_ENCRYPTION_KEYS=['k2-phase4a', 'k1-phase4a'],
            FIELD_ENCRYPTION_KEY_VERSION='v2',
            FIELD_BLIND_INDEX_KEY='bidx-v2',
        ):
            expected_v2 = compute_blind_index(cpf_plain)
            self.assertNotEqual(expected_v2, hash_v1)
            call_command('reencrypt_sensitive_fields', stdout=StringIO())
            person.refresh_from_db()
            self.assertEqual(person.cpf_hash, expected_v2)

            res_search_2 = self.client.get(reverse('contact_list') + '?q=12345678901')
            self.assertEqual(res_search_2.status_code, 200)
            self.assertContains(res_search_2, person.name)

        # --dry-run com chave inválida falha com CommandError
        with override_settings(
            FIELD_ENCRYPTION_KEY='wrong-only-key',
            FIELD_ENCRYPTION_KEYS=['wrong-only-key'],
            FIELD_ENCRYPTION_LEGACY_KEYS=[],
            SECRET_KEY='wrong-fallback-secret',
        ):
            with self.assertRaises(CommandError):
                call_command('reencrypt_sensitive_fields', dry_run=True, stdout=StringIO(), stderr=StringIO())

    def test_healthcheck_ok_and_503_on_dependency_failure(self):
        res_ok = self.client.get('/health/')
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.json(), {'status': 'ok', 'database': 'ok', 'cache': 'ok'})
        self.assertEqual(res_ok['Cache-Control'], 'no-store')

        with patch('core.views.cache.get', side_effect=RuntimeError('cache indisponível')):
            res_cache_err = self.client.get('/health/')
        self.assertEqual(res_cache_err.status_code, 503)
        payload_cache_err = res_cache_err.json()
        self.assertEqual(payload_cache_err['status'], 'error')
        self.assertEqual(payload_cache_err['cache'], 'error')

        with patch('core.views.connection.cursor', side_effect=RuntimeError('db indisponível')):
            res_db_err = self.client.get('/health/')
        self.assertEqual(res_db_err.status_code, 503)
        payload_db_err = res_db_err.json()
        self.assertEqual(payload_db_err['status'], 'error')
        self.assertEqual(payload_db_err['database'], 'error')

    def test_m4_auth_rate_limit_middleware_and_fixed_window_ttl(self):
        import base64
        import time
        from django.test import RequestFactory
        from core.security import check_rate_limit

        valid_token = base64.b64encode(
            f'{self.agent_a.username}:StrongPassword!123'.encode('utf-8')
        ).decode('ascii')
        valid_basic = f'Basic {valid_token}'
        bad_basic = 'Basic aW52YWxpZDppbnZhbGlk'

        # 12+ requisições GET em /api/persons/ com Basic válido -> nenhuma retorna 429
        cache.clear()
        for _ in range(12):
            r_ok = self.client.get(
                '/api/persons/',
                HTTP_AUTHORIZATION=valid_basic,
                REMOTE_ADDR='198.51.100.120',
            )
            self.assertEqual(r_ok.status_code, 200)

        # 10 requisições com Basic inválido -> 401/403; 11ª -> 429
        cache.clear()
        for _ in range(10):
            r_bad = self.client.get(
                '/api/persons/',
                HTTP_AUTHORIZATION=bad_basic,
                REMOTE_ADDR='198.51.100.121',
            )
            self.assertIn(r_bad.status_code, (401, 403))
        r_blocked = self.client.get(
            '/api/persons/',
            HTTP_AUTHORIZATION=bad_basic,
            REMOTE_ADDR='198.51.100.121',
        )
        self.assertEqual(r_blocked.status_code, 429)

        # Janela fixa de check_rate_limit não reseta/aumenta TTL do bucket existente
        cache.clear()
        rf = RequestFactory()
        req = rf.get('/api/persons/', REMOTE_ADDR='198.51.100.122')
        window = 60
        base_bucket_start = (int(time.time() // window) + 1) * window
        t0 = float(base_bucket_start + 10)
        bucket = int(t0 // window)
        expected_key = f'imobicrm_rl:p4a_fixed_win:ip:198.51.100.122:{bucket}'

        with patch('core.security.cache.add', wraps=cache.add) as mock_add, \
             patch('core.security.cache.incr', wraps=cache.incr) as mock_incr:
            with patch('core.security.time.time', return_value=t0):
                self.assertIsNone(check_rate_limit(req, 'p4a_fixed_win', 5, window, scope='ip'))

            expire_info = getattr(cache, '_expire_info', None)
            full_internal_key = cache.make_key(expected_key) if hasattr(cache, 'make_key') else None
            initial_exp = expire_info.get(full_internal_key) if (expire_info is not None and full_internal_key) else None

            with patch('core.security.time.time', return_value=t0 + 25.0):
                self.assertIsNone(check_rate_limit(req, 'p4a_fixed_win', 5, window, scope='ip'))
                self.assertIsNone(check_rate_limit(req, 'p4a_fixed_win', 5, window, scope='ip'))

            self.assertEqual(mock_add.call_count, 3)
            self.assertEqual(mock_add.call_args_list[0].args[0], expected_key)
            self.assertEqual(mock_add.call_args_list[0].kwargs.get('timeout'), 50)
            self.assertEqual(mock_incr.call_count, 2)
            self.assertEqual(cache.get(expected_key), 3)
            if initial_exp is not None:
                self.assertEqual(expire_info.get(full_internal_key), initial_exp)

    def test_0021_key_custody_backfill_idempotency(self):
        from django.apps import apps as global_apps
        from core.models import PropertyKeyCustody, PropertyKeyMovement

        mig_0021 = importlib.import_module(
            'core.migrations.0021_fase4a_document_textfield_and_key_custody_backfill'
        )
        client_person = Person.objects.create(
            name='Cliente Chave Legada',
            phone='98985550001',
            assigned_agent=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead Chave Legada',
            client=client_person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='P4AKEY01',
            title='Imovel Chave Legada',
            neighborhood='Calhau',
            sale_price=650000,
            captured_by=self.agent_a,
        )
        withdrawn_dt = timezone.now() - timedelta(hours=2)
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(hours=1),
            status='confirmed',
            key_status='with_agent',
            key_withdrawn_at=withdrawn_dt,
        )
        self.assertFalse(PropertyKeyCustody.objects.filter(property=prop).exists())

        schema_editor = connection.schema_editor()
        mig_0021.backfill_documents_and_legacy_key_custody(global_apps, schema_editor)
        mig_0021.backfill_documents_and_legacy_key_custody(global_apps, schema_editor)

        custody = PropertyKeyCustody.objects.get(property=prop)
        self.assertEqual(custody.status, 'with_agent')
        self.assertEqual(custody.current_holder_id, self.agent_a.id)
        self.assertEqual(custody.current_visit_id, visit.id)
        movements = PropertyKeyMovement.objects.filter(
            property=prop,
            visit=visit,
            action='withdraw',
        )
        self.assertEqual(movements.count(), 1)

    def test_c1_c3_seed_commands_collision_safety_and_strict_guards(self):
        from io import StringIO
        from django.core.management import call_command
        from django.core.management.base import CommandError
        from core.management.commands.seed_ricardo import DEMO_TAG as SEED_RICARDO_TAG

        # C1: seed_ricardo com colisão real de email/código não adiciona marca demo nem apaga no --clear
        real_person = Person.objects.create(
            name='Cliente Real Colisao Email',
            phone='98986660001',
            email='cliente1@seed-ricardo.demo.local',
            assigned_agent=self.agent_a,
            lgpd_origin='cadastro_manual',
        )
        real_prop = Property.objects.create(
            code='SRD0001',
            title='Imovel Real Colisao Codigo',
            description='Imóvel real da imobiliária sem tag demo.',
            neighborhood='Renascenca',
            sale_price=720000,
            owner=real_person,
            captured_by=self.agent_a,
        )

        with override_settings(DEBUG=True):
            call_command('seed_ricardo', stdout=StringIO(), stderr=StringIO())
            real_person.refresh_from_db()
            real_prop.refresh_from_db()
            self.assertEqual(real_person.lgpd_origin, 'cadastro_manual')
            self.assertNotIn(SEED_RICARDO_TAG, real_prop.description)

            call_command('seed_ricardo', clear=True, stdout=StringIO(), stderr=StringIO())
            self.assertTrue(Person.objects.filter(pk=real_person.pk).exists())
            self.assertTrue(Property.objects.filter(pk=real_prop.pk).exists())
            real_prop.refresh_from_db()
            self.assertNotIn(SEED_RICARDO_TAG, real_prop.description)

        # C3: seed_demo_ricardo bloqueia DEBUG=False, usuário inativo e --clear sem usuário
        with override_settings(DEBUG=False):
            with self.assertRaises(CommandError):
                call_command('seed_demo_ricardo', stdout=StringIO())

        with override_settings(DEBUG=True):
            inactive_ricardo = User.objects.create_user(
                username='ricardo_inativo_c3',
                email='ricardoqsantiago20@gmail.com',
                password='StrongPassword!123',
                is_active=False,
            )
            with self.assertRaises(CommandError):
                call_command('seed_demo_ricardo', stdout=StringIO())
            inactive_ricardo.refresh_from_db()
            self.assertFalse(inactive_ricardo.is_active)

            inactive_ricardo.delete()
            call_command('seed_demo_ricardo', clear=True, stdout=StringIO())
            self.assertFalse(User.objects.filter(email__iexact='ricardoqsantiago20@gmail.com').exists())

    @override_settings(GOOGLE_CLIENT_ID='p4a-google-cid', GOOGLE_CLIENT_SECRET='p4a-google-secret')
    def test_c4_a10_unverified_google_email_and_unapproved_user_rejected(self):
        from unittest.mock import MagicMock

        # 1. google_login_callback sem email_verified=True rejeita
        session = self.client.session
        session['google_oauth_state'] = 'p4a-state-xyz'
        session.save()

        token_resp = MagicMock()
        token_resp.read.return_value = json.dumps({'access_token': 'tok-123'}).encode('utf-8')
        token_resp.__enter__.return_value = token_resp
        token_resp.__exit__.return_value = False

        userinfo_resp = MagicMock()
        userinfo_resp.read.return_value = json.dumps({
            'sub': 'sub-unverified-01',
            'email': 'unverified@exemplo.com',
            'email_verified': False,
        }).encode('utf-8')
        userinfo_resp.__enter__.return_value = userinfo_resp
        userinfo_resp.__exit__.return_value = False

        with patch('core.views.urllib.request.urlopen', side_effect=[token_resp, userinfo_resp]):
            res_google = self.client.get('/login/google/callback/?state=p4a-state-xyz&code=code-123')
        self.assertEqual(res_google.status_code, 302)
        self.assertIn('/login/', res_google['Location'])
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertFalse(User.objects.filter(email__iexact='unverified@exemplo.com').exists())
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='unauthorized_access',
                target='unverified@exemplo.com',
            ).exists()
        )

        # 2. crm_login_view e visit_ical_feed_view rejeitam usuário com is_approved=False
        pending_user = User.objects.create_user(
            username='p4a_pending_user',
            email='p4a_pending@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=pending_user, role='agent', is_approved=False)

        res_login = self.client.post(
            reverse('crm_login'),
            {'email': pending_user.username, 'password': 'StrongPassword!123'},
        )
        self.assertEqual(res_login.status_code, 200)
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='login_failed',
                target=pending_user.username,
            ).exists()
        )

        integration = CalendarIntegration.objects.create(user=pending_user)
        res_ical = self.client.get(
            reverse('visit_ical_feed', kwargs={'token': integration.ical_token})
        )
        self.assertEqual(res_ical.status_code, 403)
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='unauthorized_access',
                target=f'visit_ical_feed ({pending_user.username})',
            ).exists()
        )

    def test_a1_a7_person_admin_reveal_audit_and_calendar_integration_admin_user_immutable(self):
        from django.contrib import admin
        from django.test import RequestFactory
        from core.admin import CalendarIntegrationAdmin

        # 1. PersonAdmin com superuser oculta CPF/documento por padrão e audita ?reveal_document=1
        person_doc = Person.objects.create(
            name='Titular Documento Admin',
            phone='(98) 98777-1122',
            document='123.456.789-01',
            cpf='123.456.789-01',
            assigned_agent=self.agent_a,
        )
        self.client.force_login(self.superuser)
        change_url = f'/admin/core/person/{person_doc.id}/change/'

        res_masked = self.client.get(change_url)
        self.assertEqual(res_masked.status_code, 200)
        self.assertNotContains(res_masked, '123.456.789-01')
        self.assertNotContains(res_masked, 'name="document"')
        self.assertNotContains(res_masked, 'name="cpf"')
        self.assertContains(res_masked, '***.456.789-**')
        self.assertFalse(
            SecurityAuditLog.objects.filter(
                action='sensitive_document_reveal',
                target=f'Admin Person #{person_doc.id}',
            ).exists()
        )

        res_reveal = self.client.get(f'{change_url}?reveal_document=1')
        self.assertEqual(res_reveal.status_code, 200)
        self.assertContains(res_reveal, 'name="document"')
        self.assertContains(res_reveal, 'name="cpf"')
        self.assertContains(res_reveal, '123.456.789-01')
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='sensitive_document_reveal',
                target=f'Admin Person #{person_doc.id}',
            ).exists()
        )

        # 2. CalendarIntegrationAdmin torna 'user' readonly e imutável para não-gestor
        cal_b = CalendarIntegration.objects.create(user=self.agent_b)
        self.agent_b.is_staff = True
        self.agent_b.save(update_fields=['is_staff'])

        rf = RequestFactory()
        req_b = rf.get('/admin/core/calendarintegration/')
        req_b.user = self.agent_b
        req_mgr = rf.get('/admin/core/calendarintegration/')
        req_mgr.user = self.manager

        cal_admin = CalendarIntegrationAdmin(CalendarIntegration, admin.site)
        self.assertIn('user', cal_admin.get_readonly_fields(req_b, cal_b))
        self.assertNotIn('user', cal_admin.get_readonly_fields(req_mgr, cal_b))

        user_field = cal_admin.formfield_for_foreignkey(
            CalendarIntegration._meta.get_field('user'), req_b
        )
        self.assertEqual(list(user_field.queryset), [self.agent_b])

        cal_b.user = self.agent_a
        cal_admin.save_model(req_b, cal_b, form=None, change=True)
        cal_b.refresh_from_db()
        self.assertEqual(cal_b.user_id, self.agent_b.id)


class Phase4BIntegrityAndConcurrencyTests(TestCase):
    """Testes de aceite da Fase 4B (A8-A9, A13, A18-A23, M3, M5-M6, M8, M11-M12, M14-M15, M18)."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.superuser = User.objects.create_superuser(
            username='p4b_super',
            email='p4b_super@exemplo.com',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.superuser, role='manager', is_approved=True)

        self.manager = User.objects.create_user(
            username='p4b_manager',
            password='StrongPassword!123',
            first_name='Gestor',
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(
            username='p4b_agent_a',
            password='StrongPassword!123',
            first_name='Corretor A',
        )
        UserProfile.objects.create(
            user=self.agent_a,
            role='agent',
            is_approved=True,
            phone='(98) 98888-1111',
        )

        self.agent_b = User.objects.create_user(
            username='p4b_agent_b',
            password='StrongPassword!123',
            first_name='Corretor B',
        )
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 4B', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_visit = Stage.objects.create(pipeline=self.pipeline, name='2. Visita', order=2, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado (Ganho)', order=5, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido', order=6, stage_type='lost')

    def tearDown(self):
        cache.clear()

    @override_settings(WEBHOOK_API_KEY='fase4b-webhook-secret')
    def test_a20_webhook_terminal_replay_after_lead_deletion_and_409_conflict(self):
        from core.models import WebhookDelivery

        payload_1 = {
            'name': 'Lead Terminal A20',
            'phone': '98981119900',
            'origin': 'portal_zap',
            'notes': 'Interesse apartamento Calhau',
        }
        res_1 = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps(payload_1),
            content_type='application/json',
            HTTP_X_API_KEY='fase4b-webhook-secret',
            HTTP_IDEMPOTENCY_KEY='k-term-1',
        )
        self.assertEqual(res_1.status_code, 201)
        data_1 = res_1.json()
        self.assertTrue(data_1['success'])
        created_lead_id = data_1['lead_id']
        self.assertTrue(PropertyLead.objects.filter(pk=created_lead_id).exists())

        # Exclui o PropertyLead criado, preservando estado terminal em WebhookDelivery
        PropertyLead.objects.filter(pk=created_lead_id).delete()
        self.assertFalse(PropertyLead.objects.filter(pk=created_lead_id).exists())
        delivery = WebhookDelivery.objects.get(external_event_id='k-term-1')
        self.assertEqual(delivery.status, 'processed')
        self.assertEqual(delivery.lead_id_snapshot, created_lead_id)

        # Reenvia mesma chave + mesmo payload -> HTTP 200 idempotente sem recriar lead
        res_replay = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps(payload_1),
            content_type='application/json',
            HTTP_X_API_KEY='fase4b-webhook-secret',
            HTTP_IDEMPOTENCY_KEY='k-term-1',
        )
        self.assertEqual(res_replay.status_code, 200)
        data_replay = res_replay.json()
        self.assertTrue(data_replay['duplicate'])
        self.assertTrue(data_replay['idempotent_replay'])
        self.assertTrue(data_replay['lead_deleted'])
        self.assertEqual(data_replay['lead_id'], created_lead_id)
        self.assertEqual(PropertyLead.objects.filter(title__icontains='Lead Terminal A20').count(), 0)

        # Mesma chave com payload diferente -> HTTP 409 Conflict
        payload_conflict = {
            'name': 'Outro Cliente Conflito',
            'phone': '98989998877',
            'origin': 'portal_zap',
        }
        res_conflict = self.client.post(
            reverse('webhook_lead_ingest'),
            data=json.dumps(payload_conflict),
            content_type='application/json',
            HTTP_X_API_KEY='fase4b-webhook-secret',
            HTTP_IDEMPOTENCY_KEY='k-term-1',
        )
        self.assertEqual(res_conflict.status_code, 409)

    def test_a19_drf_atomic_lead_creation_and_stage_status_transitions(self):
        from core.models import InteractionLog

        person = Person.objects.create(
            name='Cliente DRF A19',
            phone='98982221100',
            assigned_agent=self.agent_a,
        )
        self.client.force_login(self.agent_a)

        # 1. POST /api/leads/ já na etapa 'won' cria lead sincronizado
        res_create_won = self.client.post(
            '/api/leads/',
            data=json.dumps({
                'title': 'Lead Criado Ganho DRF',
                'client': person.id,
                'pipeline': self.pipeline.id,
                'stage': self.stage_won.id,
                'closed_value': '750000.00',
                'commission_rate': '5.00',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_create_won.status_code, 201)
        lead_won_created = PropertyLead.objects.get(pk=res_create_won.json()['id'])
        self.assertEqual(lead_won_created.status, 'won')
        self.assertIsNotNone(lead_won_created.closed_at)

        # 2. Cria lead aberto e move etapa via PATCH /api/leads/<id>/
        lead = PropertyLead.objects.create(
            title='Lead Transicoes DRF',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            status='open',
        )
        res_move_open = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'stage': self.stage_visit.id}),
            content_type='application/json',
        )
        self.assertEqual(res_move_open.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_visit.id)
        self.assertEqual(lead.status, 'open')
        self.assertIsNone(lead.closed_at)

        stage_logs = InteractionLog.objects.filter(lead=lead, action_type='stage_change')
        self.assertEqual(stage_logs.count(), 1)
        self.assertIn(f"Movido de '{self.stage_open.name}' para '{self.stage_visit.name}'", stage_logs.first().content)

        # 3. PATCH para etapa 'won' preenche status='won' e closed_at; reabrir zera closed_at e lost_reason
        res_patch_won = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'stage': self.stage_won.id}),
            content_type='application/json',
        )
        self.assertEqual(res_patch_won.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.status, 'won')
        self.assertIsNotNone(lead.closed_at)

        res_reopen = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'stage': self.stage_open.id}),
            content_type='application/json',
        )
        self.assertEqual(res_reopen.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.status, 'open')
        self.assertIsNone(lead.closed_at)
        self.assertEqual(lead.lost_reason, '')

        # 4. PATCH mudando apenas status='lost' com lost_reason resolve etapa 'lost', sincroniza stage e registra log
        res_only_status = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'status': 'lost', 'lost_reason': 'Desistiu da compra'}),
            content_type='application/json',
        )
        self.assertEqual(res_only_status.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.status, 'lost')
        self.assertEqual(lead.stage_id, self.stage_lost.id)
        self.assertIsNotNone(lead.closed_at)
        self.assertEqual(lead.lost_reason, 'Desistiu da compra')

        last_stage_log = InteractionLog.objects.filter(lead=lead, action_type='stage_change').order_by('-id').first()
        self.assertIsNotNone(last_stage_log)
        self.assertIn(f"Movido de '{self.stage_open.name}' para '{self.stage_lost.name}'", last_stage_log.content)

    def test_a23_vrsync_strict_integer_money_and_required_contact_email(self):
        import re
        import xml.etree.ElementTree as ET
        from decimal import Decimal

        Property.objects.create(
            code='VRS4B-SALE',
            title='Casa Venda VRSync',
            transaction_type='sale',
            sale_price=Decimal('500000.40'),
            condo_fee=Decimal('650.25'),
            iptu=Decimal('1200.75'),
            neighborhood='Calhau',
            status='available',
            captured_by=self.agent_a,
        )
        Property.objects.create(
            code='VRS4B-RENT',
            title='Apto Locacao VRSync',
            transaction_type='rent',
            rental_price=Decimal('2500.60'),
            condo_fee=Decimal('650.25'),
            iptu=Decimal('1200.75'),
            neighborhood='Renascenca',
            status='available',
            captured_by=self.agent_a,
        )
        Property.objects.create(
            code='VRS4B-BOTH',
            title='Sala Mista VRSync',
            transaction_type='both',
            sale_price=Decimal('500000.40'),
            rental_price=Decimal('2500.60'),
            condo_fee=Decimal('650.25'),
            iptu=Decimal('1200.75'),
            neighborhood='Centro',
            status='available',
            captured_by=self.agent_a,
        )

        res = self.client.get(reverse('portal_xml_feed') + '?format=xml')
        self.assertEqual(res.status_code, 200)
        root = ET.fromstring(res.content.decode('utf-8'))
        ns = {'vr': 'http://www.vivareal.com/schemas/1.0/VRSync'}
        listings = root.findall('vr:Listings/vr:Listing', ns)
        self.assertEqual(len(listings), 3)

        by_id = {item.findtext('vr:ListingID', default='', namespaces=ns): item for item in listings}
        for listing_id, listing in by_id.items():
            email = listing.findtext('vr:ContactInfo/vr:Email', default='', namespaces=ns)
            self.assertTrue(email.strip(), f'<Email> ausente em <ContactInfo> para {listing_id}')

            for tag in ('ListPrice', 'RentalPrice', 'PropertyAdministrationFee', 'YearlyTax'):
                val_text = listing.findtext(f'vr:Details/vr:{tag}', default=None, namespaces=ns)
                if val_text is not None:
                    self.assertRegex(val_text, r'^\d+$', f'Tag {tag} não é inteiro estrito: {val_text}')
                    self.assertNotIn('.', val_text)
                    self.assertNotIn(',', val_text)

        self.assertEqual(by_id['VRS4B-SALE'].findtext('vr:Details/vr:ListPrice', '', ns), '500000')
        self.assertEqual(by_id['VRS4B-SALE'].findtext('vr:Details/vr:PropertyAdministrationFee', '', ns), '650')
        self.assertEqual(by_id['VRS4B-SALE'].findtext('vr:Details/vr:YearlyTax', '', ns), '1201')
        self.assertEqual(by_id['VRS4B-RENT'].findtext('vr:Details/vr:RentalPrice', '', ns), '2501')
        self.assertEqual(by_id['VRS4B-BOTH'].findtext('vr:Details/vr:ListPrice', '', ns), '500000')
        self.assertEqual(by_id['VRS4B-BOTH'].findtext('vr:Details/vr:RentalPrice', '', ns), '2501')

    def test_a8_a9_m18_lgpd_portability_full_anonymization_pending_calendar_and_regrant(self):
        from django.contrib import admin, messages as django_messages
        from django.contrib.messages.storage.fallback import FallbackStorage
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.test import RequestFactory
        from core.admin import PersonAdmin, admin_anonymize_persons
        from core.models import (
            PendingCalendarDeletion,
            PropertyKeyMovement,
            withdraw_property_key,
        )
        from core.security import anonymize_person_lgpd

        person = Person.objects.create(
            name='Titular Completo LGPD',
            email='titular.p4b@exemplo.com',
            phone='98983339900',
            assigned_agent=self.agent_a,
            lgpd_consent=True,
            lgpd_consent_at=timezone.now(),
            lgpd_legal_basis='consent',
        )
        prop = Property.objects.create(
            code='LGPD4B1',
            title='Imovel LGPD 4B',
            neighborhood='Calhau',
            sale_price=700000,
            captured_by=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead LGPD 4B',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_lost,
            agent=self.agent_a,
            status='lost',
            notes='Observacao sensivel do lead',
            lost_reason='Motivo sensivel de perda',
            closed_at=timezone.now(),
        )
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
            meeting_point='Portaria bloco C',
            rejection_reason='Achou cozinha pequena',
            feedback_notes='Cliente gostou da vista',
            proposal_details='Propôs 650k à vista',
            key_notes='Retirar com porteiro',
            google_event_id='lgpd-gcal-evt-4b-1',
        )
        withdraw_property_key(
            prop,
            holder=self.agent_a,
            actor=self.agent_a,
            visit=visit,
            notes='Movimentacao chave titular especifico',
        )

        # 1. Portabilidade antes da anonimização
        self.client.force_login(self.manager)
        res_export = self.client.get(reverse('contact_export_lgpd', kwargs={'pk': person.id}))
        self.assertEqual(res_export.status_code, 200)
        export_json = res_export.json()
        self.assertEqual(export_json['leads'][0]['notes'], 'Observacao sensivel do lead')
        self.assertEqual(export_json['leads'][0]['lost_reason'], 'Motivo sensivel de perda')
        self.assertEqual(export_json['leads'][0]['loss_reason'], 'Motivo sensivel de perda')
        self.assertEqual(export_json['visits'][0]['meeting_point'], 'Portaria bloco C')
        self.assertEqual(export_json['visits'][0]['rejection_reason'], 'Achou cozinha pequena')
        self.assertEqual(len(export_json['visits'][0]['key_movements']), 1)
        self.assertEqual(export_json['visits'][0]['key_movements'][0]['notes'], 'Movimentacao chave titular especifico')
        self.assertEqual(len(export_json['key_movements']), 1)
        self.assertEqual(export_json['key_movements'][0]['notes'], 'Movimentacao chave titular especifico')

        # 2. Anonimização com Google Calendar indisponível limpa campos locais + cria PendingCalendarDeletion
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(None, None)):
            anonymize_person_lgpd(person, actor=self.manager)

        visit.refresh_from_db()
        self.assertIsNone(visit.meeting_point)
        self.assertIsNone(visit.rejection_reason)
        self.assertIsNone(visit.feedback_notes)
        self.assertIsNone(visit.proposal_details)
        self.assertIsNone(visit.key_notes)
        self.assertFalse(
            PropertyKeyMovement.objects.filter(visit=visit).exclude(notes='').exists()
        )
        self.assertTrue(
            PendingCalendarDeletion.objects.filter(
                user=self.agent_a,
                visit=visit,
                google_event_id='lgpd-gcal-evt-4b-1',
                reason='lgpd_anonymization',
                resolved=False,
            ).exists()
        )

        # 3. Admin action admin_anonymize_persons emite WARNING quando há pendência no Google Calendar
        person_adm = Person.objects.create(
            name='Titular Admin Warning',
            phone='98983339911',
            assigned_agent=self.agent_a,
        )
        lead_adm = PropertyLead.objects.create(
            title='Lead Admin Warning',
            client=person_adm,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        PropertyVisit.objects.create(
            lead=lead_adm,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=2),
            status='confirmed',
            google_event_id='lgpd-gcal-admin-warn',
        )
        rf = RequestFactory()
        req = rf.post('/admin/core/person/')
        req.user = self.manager
        SessionMiddleware(lambda r: None).process_request(req)
        req.session.save()
        msg_storage = FallbackStorage(req)
        setattr(req, '_messages', msg_storage)

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(None, None)):
            admin_anonymize_persons(
                PersonAdmin(Person, admin.site),
                req,
                Person.objects.filter(pk=person_adm.pk),
            )

        emitted = list(msg_storage)
        self.assertTrue(any(m.level == django_messages.WARNING for m in emitted))
        self.assertFalse(any(m.level == django_messages.SUCCESS for m in emitted))

        # 4. [A9] Reconcessão de consentimento via PATCH /api/persons/<id>/
        t_grant = timezone.now() - timedelta(days=5)
        t_revoke = timezone.now() - timedelta(days=2)
        t_regrant = timezone.now()

        person_consent = Person.objects.create(
            name='Titular Reconcessao A9',
            phone='98983339922',
            assigned_agent=self.agent_a,
            lgpd_consent=False,
        )
        self.client.force_login(self.agent_a)

        with patch('core.views.timezone.now', return_value=t_grant):
            res_grant = self.client.patch(
                f'/api/persons/{person_consent.id}/',
                data=json.dumps({'lgpd_consent': True}),
                content_type='application/json',
            )
        self.assertEqual(res_grant.status_code, 200)
        person_consent.refresh_from_db()
        self.assertTrue(person_consent.lgpd_consent)
        self.assertEqual(person_consent.lgpd_consent_at, t_grant)
        self.assertIsNone(person_consent.lgpd_revoked_at)

        with patch('core.views.timezone.now', return_value=t_revoke):
            res_revoke = self.client.patch(
                f'/api/persons/{person_consent.id}/',
                data=json.dumps({'lgpd_consent': False}),
                content_type='application/json',
            )
        self.assertEqual(res_revoke.status_code, 200)
        person_consent.refresh_from_db()
        self.assertFalse(person_consent.lgpd_consent)
        self.assertEqual(person_consent.lgpd_consent_at, t_grant)
        self.assertEqual(person_consent.lgpd_revoked_at, t_revoke)

        with patch('core.views.timezone.now', return_value=t_regrant):
            res_regrant = self.client.patch(
                f'/api/persons/{person_consent.id}/',
                data=json.dumps({'lgpd_consent': True}),
                content_type='application/json',
            )
        self.assertEqual(res_regrant.status_code, 200)
        person_consent.refresh_from_db()
        self.assertTrue(person_consent.lgpd_consent)
        self.assertGreater(person_consent.lgpd_consent_at, t_grant)
        self.assertEqual(person_consent.lgpd_consent_at, t_regrant)
        self.assertIsNone(person_consent.lgpd_revoked_at)
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='lgpd_consent_regranted',
                target=f'Person #{person_consent.id}',
            ).exists()
        )

    def test_m6_activity_is_today_uses_local_timezone(self):
        from datetime import datetime, timezone as dt_timezone
        from zoneinfo import ZoneInfo

        sp_tz = ZoneInfo('America/Sao_Paulo')
        fake_now_utc = datetime(2026, 12, 2, 1, 30, 0, tzinfo=dt_timezone.utc)  # 2026-12-01 22:30-03:00

        task_today = Activity.objects.create(
            title='Tarefa Fim da Noite SP',
            due_date=datetime(2026, 12, 1, 23, 0, 0, tzinfo=sp_tz),  # 2026-12-02 02:00Z
            assigned_to=self.agent_a,
        )
        task_tomorrow = Activity.objects.create(
            title='Tarefa Dia Seguinte SP',
            due_date=datetime(2026, 12, 2, 10, 0, 0, tzinfo=sp_tz),
            assigned_to=self.agent_a,
        )

        with timezone.override(sp_tz), patch('django.utils.timezone.now', return_value=fake_now_utc):
            self.assertTrue(task_today.is_today)
            self.assertFalse(task_tomorrow.is_today)

    def test_a22_key_custody_bound_to_active_visit(self):
        from core.models import (
            KeyCustodyConflictError,
            return_property_key,
            withdraw_property_key,
        )

        person = Person.objects.create(name='Cliente Chaves A22', phone='98984440011', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Chaves A22',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='KEYA22',
            title='Casa Chaves A22',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        visit_1 = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(hours=2),
            status='confirmed',
        )
        visit_2 = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='scheduled',
        )

        withdraw_property_key(prop, holder=self.agent_a, actor=self.agent_a, visit=visit_1)

        with self.assertRaises(KeyCustodyConflictError):
            return_property_key(prop, actor=self.agent_a, visit=visit_2)

        # Devolução sem passar visita dá baixa em visit_1 automaticamente
        return_property_key(prop, actor=self.agent_a, visit=None)
        visit_1.refresh_from_db()
        visit_2.refresh_from_db()
        self.assertEqual(visit_1.key_status, 'returned')
        self.assertNotEqual(visit_2.key_status, 'returned')

        # Nova retirada em visit_1 e devolução informando visit=visit_1
        withdraw_property_key(prop, holder=self.agent_a, actor=self.agent_a, visit=visit_1)
        return_property_key(prop, actor=self.agent_a, visit=visit_1)
        visit_1.refresh_from_db()
        self.assertEqual(visit_1.key_status, 'returned')

    def test_a13_m15_image_upload_guards_and_storage_rollback(self):
        from io import BytesIO
        from PIL import Image
        from django.core.exceptions import ValidationError
        from django.core.files.storage import default_storage
        from django.core.files.uploadedfile import SimpleUploadedFile
        from core.models import PropertyImage
        from core.models.properties import validate_and_process_property_image

        # 1. Arquivo > 10MB rejeita pelo atributo size sem ler stream
        class OversizedStream:
            name = 'gigante.jpg'
            size = 11 * 1024 * 1024

            def read(self, *args, **kwargs):
                raise AssertionError('Stream > 10MB não deveria ser lido em memória.')

            def chunks(self, *args, **kwargs):
                raise AssertionError('Chunks de stream > 10MB não deveriam ser lidos em memória.')

        with self.assertRaises(ValidationError):
            validate_and_process_property_image(OversizedStream())

        # 2. Cabeçalho acima de MAX_IMAGE_DIMENSION é rejeitado antes de Image.load()
        png_buf = BytesIO()
        Image.new('RGB', (120, 120), color=(20, 60, 180)).save(png_buf, format='PNG')
        png_file = SimpleUploadedFile('grande_header.png', png_buf.getvalue(), content_type='image/png')
        with (
            patch('core.models.properties.MAX_IMAGE_DIMENSION', 100),
            patch.object(Image.Image, 'load', side_effect=AssertionError('load() não deve ser chamado após rejeição no cabeçalho')),
        ):
            with self.assertRaises(ValidationError):
                validate_and_process_property_image(png_file)

        # 3. property_create_view com 1a foto válida + 2a inválida faz rollback e remove 1a foto do storage
        jpg_buf = BytesIO()
        Image.new('RGB', (64, 64), color=(15, 120, 90)).save(jpg_buf, format='JPEG')
        valid_jpg = SimpleUploadedFile('foto1_valida.jpg', jpg_buf.getvalue(), content_type='image/jpeg')
        invalid_file = SimpleUploadedFile('foto2_invalida.jpg', b'not-an-image', content_type='image/jpeg')

        saved_paths = []
        orig_save = default_storage.save

        def _spy_save(name, content, max_length=None):
            res_name = orig_save(name, content, max_length=max_length)
            saved_paths.append(res_name)
            return res_name

        self.client.force_login(self.agent_a)
        with patch.object(default_storage, 'save', side_effect=_spy_save):
            res_create = self.client.post(
                reverse('property_create'),
                {
                    'code': 'RBKIMG1',
                    'title': 'Imovel Rollback Foto',
                    'neighborhood': 'Calhau',
                    'images': [valid_jpg, invalid_file],
                },
            )
        self.assertEqual(res_create.status_code, 400)
        self.assertFalse(Property.objects.filter(code='RBKIMG1').exists())
        self.assertEqual(PropertyImage.objects.count(), 0)
        self.assertEqual(len(saved_paths), 1)
        self.assertFalse(default_storage.exists(saved_paths[0]))

        # 4. Substituir imagem em PropertyImage existente remove o arquivo antigo no commit
        prop_ok = Property.objects.create(
            code='REPLIMG1',
            title='Imovel Troca Foto',
            neighborhood='Renascenca',
            captured_by=self.agent_a,
        )
        buf_a = BytesIO()
        Image.new('RGB', (50, 50), color=(200, 30, 30)).save(buf_a, format='JPEG')
        pimg = PropertyImage.objects.create(
            property=prop_ok,
            image=SimpleUploadedFile('orig_a.jpg', buf_a.getvalue(), content_type='image/jpeg'),
            is_featured=True,
        )
        old_name = pimg.image.name
        self.assertTrue(pimg.image.storage.exists(old_name))

        buf_b = BytesIO()
        Image.new('RGB', (50, 50), color=(30, 200, 30)).save(buf_b, format='JPEG')
        with self.captureOnCommitCallbacks(execute=True):
            pimg.image = SimpleUploadedFile('nova_b.jpg', buf_b.getvalue(), content_type='image/jpeg')
            pimg.save()

        pimg.refresh_from_db()
        self.assertNotEqual(pimg.image.name, old_name)
        self.assertFalse(pimg.image.storage.exists(old_name))
        self.assertTrue(pimg.image.storage.exists(pimg.image.name))

    def test_m3_m5_m8_m11_m12_m14_a18_phase4b_ui_and_endpoint_hardening(self):
        from datetime import datetime
        from decimal import Decimal
        from core.models import InteractionLog

        person = Person.objects.create(
            name='Cliente Integracao 4B',
            phone='+55 98 98123-4567',
            assigned_agent=self.agent_a,
        )
        person_intl = Person.objects.create(
            name='Cliente Internacional 4B',
            phone='+351 912 345 678',
            assigned_agent=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead Integracao 4B',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='INT4B01',
            title='Apto Integracao 4B',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=self.agent_a,
        )
        tpl = WhatsAppTemplate.objects.create(
            title='Template 4B',
            category='welcome',
            content='Olá {nome_cliente}, contato {telefone_corretor}',
            created_by=self.agent_a,
        )

        self.client.force_login(self.agent_a)

        # [M3] GET em google_calendar_sync_now e lead_template_message -> 405
        self.assertEqual(self.client.get(reverse('google_calendar_sync_now')).status_code, 405)
        self.assertEqual(
            self.client.get(reverse('lead_template_message', kwargs={'lead_id': lead.id, 'template_id': tpl.id})).status_code,
            405,
        )

        # [M5] property_quick_create_view: falha de geração de código faz rollback do Person proprietário
        with patch('core.models.properties.PropertyCodeSequence.allocate_next_code', return_value='INT4B01'):
            res_quick = self.client.post(
                reverse('property_quick_create'),
                {
                    'title': 'Imovel Quick Rollback',
                    'transaction_type': 'sale',
                    'property_type': 'apartment',
                    'neighborhood': 'Calhau',
                    'owner_name': 'Proprietario Rollback 4B',
                    'owner_phone': '98987770099',
                },
            )
        self.assertEqual(res_quick.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Proprietario Rollback 4B').exists())
        self.assertFalse(Property.objects.filter(title='Imovel Quick Rollback').exists())

        # [M5] IDs não numéricos retornam HTTP 400 (nunca 500)
        self.client.force_login(self.manager)
        self.assertEqual(self.client.get(reverse('visit_schedule') + '?agent=abc').status_code, 400)
        self.assertEqual(
            self.client.post(
                reverse('visit_schedule_create'),
                {
                    'lead_id': 'abc',
                    'property_id': str(prop.id),
                    'scheduled_date_date': '2026-12-20',
                    'scheduled_date_time': '10:00',
                },
            ).status_code,
            400,
        )
        self.assertEqual(self.client.get(reverse('dashboard') + '?agent=abc').status_code, 400)
        self.assertEqual(self.client.get(reverse('kanban') + '?agent_id=abc').status_code, 400)

        # [M8] visit_update_status_view bloqueia segunda transição em visita finalizada e card expõe no_show
        self.client.force_login(self.agent_a)
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='scheduled',
        )
        res_visits_html = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_visits_html.status_code, 200)
        self.assertContains(res_visits_html, 'name="action" value="no_show"')

        res_complete = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit.id}),
            {'action': 'complete', 'client_rating': '5', 'feedback_notes': 'Excelente'},
        )
        self.assertEqual(res_complete.status_code, 302)
        visit.refresh_from_db()
        self.assertEqual(visit.status, 'completed')
        self.assertEqual(InteractionLog.objects.filter(lead=lead).count(), 1)

        res_cancel_after = self.client.post(
            reverse('visit_update_status', kwargs={'visit_id': visit.id}),
            {'action': 'cancel'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_cancel_after.status_code, 400)
        visit.refresh_from_db()
        self.assertEqual(visit.status, 'completed')
        self.assertEqual(InteractionLog.objects.filter(lead=lead).count(), 1)

        # [M11] lead_drawer.html e client_preferences_save com min_bathrooms e opções unificadas
        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead.id}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertContains(res_drawer, 'value="exchange"')
        self.assertContains(res_drawer, 'value="installments"')
        self.assertContains(res_drawer, 'value="invest"')
        self.assertContains(res_drawer, 'name="min_bathrooms"')

        res_pref = self.client.post(
            reverse('client_preferences_save', kwargs={'person_id': person.id}),
            {
                'transaction_type': 'invest',
                'payment_method': 'exchange',
                'min_bedrooms': '2',
                'min_suites': '1',
                'min_bathrooms': '3',
                'min_parking_spaces': '2',
            },
        )
        self.assertEqual(res_pref.status_code, 302)
        pref = ClientPreference.objects.get(person=person)
        self.assertEqual(pref.transaction_type, 'invest')
        self.assertEqual(pref.payment_method, 'exchange')
        self.assertEqual(pref.min_bathrooms, 3)

        # [M12] contacts/detail.html preserva DDI sem prefixar 5555... e templates_whatsapp expõe telefone do corretor
        res_det_br = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}))
        self.assertEqual(res_det_br.status_code, 200)
        self.assertContains(res_det_br, 'https://wa.me/5598981234567')
        self.assertNotContains(res_det_br, 'https://wa.me/555598981234567')

        res_det_intl = self.client.get(reverse('contact_detail', kwargs={'pk': person_intl.id}))
        self.assertEqual(res_det_intl.status_code, 200)
        self.assertContains(res_det_intl, 'https://wa.me/351912345678')
        self.assertNotContains(res_det_intl, 'https://wa.me/55351912345678')

        res_tpl_list = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_tpl_list.status_code, 200)
        self.assertContains(res_tpl_list, 'agentPhone')
        self.assertContains(res_tpl_list, '{telefone_corretor}')

        # [M14] reports_index dataset=contacts&transaction_type=both filtra corretamente contatos 'both'
        person_both = Person.objects.create(
            name='Contato Filtro Ambos 4B',
            phone='98985550101',
            assigned_agent=self.agent_a,
        )
        ClientPreference.objects.create(person=person_both, transaction_type='both')
        person_buy = Person.objects.create(
            name='Contato Filtro Compra 4B',
            phone='98985550202',
            assigned_agent=self.agent_a,
        )
        ClientPreference.objects.create(person=person_buy, transaction_type='buy')

        res_rep = self.client.get(reverse('reports_index') + '?dataset=contacts&transaction_type=both')
        self.assertEqual(res_rep.status_code, 200)
        self.assertContains(res_rep, 'Contato Filtro Ambos 4B')
        self.assertNotContains(res_rep, 'Contato Filtro Compra 4B')

        # [A18] dashboard_view usa created_at (e não updated_at) para ganhos sem closed_at
        now = timezone.now()
        first_day_curr_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        prev_month_dt = first_day_curr_month - timedelta(days=5)
        old_won_lead = PropertyLead.objects.create(
            title='Ganho Mes Passado Sem ClosedAt',
            client=person,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent_a,
            budget=Decimal('400000.00'),
            closed_value=Decimal('400000.00'),
            commission_rate=Decimal('5.00'),
            status='won',
            closed_at=None,
        )
        PropertyLead.objects.filter(pk=old_won_lead.pk).update(created_at=prev_month_dt, updated_at=now)

        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        self.assertEqual(res_dash.context['vgv_fechado_mes'], Decimal('0.00'))
        self.assertEqual(res_dash.context['comissao_realizada'], Decimal('0.00'))

        # [A18] kanban.html expõe modal wonModalOpen com closed_value e commission_rate
        res_kanban = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban.status_code, 200)
        self.assertContains(res_kanban, 'wonModalOpen')
        self.assertContains(res_kanban, 'won-closed-value')
        self.assertContains(res_kanban, 'won-commission-rate')
        self.assertContains(res_kanban, 'closed_value')
        self.assertContains(res_kanban, 'commission_rate')


class Phase5ReleaseReadinessTests(TestCase):
    """Testes de aceite da Fase 5: prontidão de release, SQL PG, migrações, locks, fail-closed e rate limit em DB."""

    def test_postgresql_for_update_of_self_sql_compilation(self):
        import ast
        from pathlib import Path
        from django.conf import settings as active_settings
        from django.db.backends.postgresql.base import DatabaseWrapper as PostgresDatabaseWrapper
        from core.models import WebhookDelivery

        pg_conn = PostgresDatabaseWrapper({'ENGINE': 'django.db.backends.postgresql', 'NAME': 'test'})
        pg_conn.get_autocommit = lambda: False

        expected_clauses = [
            (
                WebhookDelivery.objects.select_for_update(of=('self',)).select_related(
                    'lead', 'lead__agent', 'lead__stage'
                ),
                'FOR UPDATE OF "core_webhookdelivery"',
            ),
            (
                PropertyVisit.objects.select_for_update(of=('self',)).select_related(
                    'agent', 'visit_property', 'lead', 'lead__client'
                ),
                'FOR UPDATE OF "core_propertyvisit"',
            ),
            (
                PropertyLead.objects.select_for_update(of=('self',)).select_related('stage', 'pipeline'),
                'FOR UPDATE OF "core_propertylead"',
            ),
        ]
        for qs, expected_sql in expected_clauses:
            compiled_sql, _ = qs.query.get_compiler(connection=pg_conn).as_sql()
            self.assertIn(expected_sql, compiled_sql)

        def _collect_chain_calls(node):
            calls = []
            cur = node
            while isinstance(cur, ast.Call):
                if isinstance(cur.func, ast.Attribute):
                    calls.append((cur.func.attr, cur))
                    cur = cur.func.value
                else:
                    break
            return calls

        base_dir = Path(active_settings.BASE_DIR)
        for rel_path in (
            'core/views.py',
            'core/calendar_sync.py',
            'core/services/lead_transitions.py',
        ):
            src = (base_dir / rel_path).read_text(encoding='utf-8')
            tree = ast.parse(src, filename=rel_path)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                chain = _collect_chain_calls(node)
                attr_names = [name for name, _ in chain]
                if 'select_for_update' in attr_names and 'select_related' in attr_names:
                    for name, call_node in chain:
                        if name == 'select_for_update':
                            has_of = any(kw.arg == 'of' for kw in call_node.keywords)
                            self.assertTrue(
                                has_of,
                                f'{rel_path}:{call_node.lineno} usa select_for_update() sem of= encadeado com select_related()',
                            )

    def test_migration_0021_reconciliation_no_reopen_and_0022_backfill_and_rollback_doc(self):
        from pathlib import Path
        from django.apps import apps as django_apps
        from django.conf import settings as active_settings
        from core.models import PropertyKeyCustody, WebhookDelivery

        mod_0021 = importlib.import_module('core.migrations.0021_fase4a_document_textfield_and_key_custody_backfill')
        mod_0022 = importlib.import_module('core.migrations.0022_fase4b_pending_calendar_and_webhook_terminal')

        agent = User.objects.create_user(username='p5_mig_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        person = Person.objects.create(name='Cliente Mig 0021', phone='98981112233', assigned_agent=agent)
        pipeline = Pipeline.objects.create(name='Funil P5 Mig', is_default=True)
        stage_open = Stage.objects.create(pipeline=pipeline, name='Novo P5', order=1, stage_type='open')
        lead = PropertyLead.objects.create(
            title='Lead Mig P5',
            client=person,
            pipeline=pipeline,
            stage=stage_open,
            agent=agent,
        )

        now = timezone.now()
        prop_a = Property.objects.create(
            code='P5M01',
            title='Imóvel Sem Custódia',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=agent,
        )
        visit_old = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_a,
            agent=agent,
            scheduled_date=now - timedelta(days=3),
            status='scheduled',
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(days=3),
        )
        visit_new = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_a,
            agent=agent,
            scheduled_date=now - timedelta(days=1),
            status='scheduled',
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(days=1),
        )

        prop_b = Property.objects.create(
            code='P5M02',
            title='Imóvel Custódia Available',
            neighborhood='Renascença',
            sale_price=600000,
            captured_by=agent,
        )
        custody_b = PropertyKeyCustody.objects.create(property=prop_b, status='available')
        visit_b_stale = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_b,
            agent=agent,
            scheduled_date=now - timedelta(days=2),
            status='scheduled',
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(days=2),
        )

        from types import SimpleNamespace
        fake_schema_editor = SimpleNamespace(
            connection=connection,
            quote_name=connection.ops.quote_name,
        )
        mod_0021.backfill_documents_and_legacy_key_custody(django_apps, fake_schema_editor)

        custody_a = PropertyKeyCustody.objects.get(property=prop_a)
        self.assertEqual(custody_a.status, 'with_agent')
        self.assertEqual(custody_a.current_visit_id, visit_new.id)
        self.assertEqual(custody_a.current_holder_id, agent.id)

        visit_old.refresh_from_db()
        visit_new.refresh_from_db()
        self.assertEqual(visit_old.key_status, 'returned')
        self.assertIsNotNone(visit_old.key_returned_at)
        self.assertIn('Reconciliação automática 0021', visit_old.key_notes)
        self.assertEqual(visit_new.key_status, 'with_agent')

        custody_b.refresh_from_db()
        visit_b_stale.refresh_from_db()
        self.assertEqual(custody_b.status, 'available')
        self.assertEqual(visit_b_stale.key_status, 'returned')
        self.assertIsNotNone(visit_b_stale.key_returned_at)
        self.assertIn('Reconciliação automática 0021', visit_b_stale.key_notes)

        wd_with_lead = WebhookDelivery.objects.create(
            source='portal_test',
            external_event_id='legacy-1',
            status='processing',
            lead=lead,
            lead_id_snapshot=None,
        )
        wd_without_lead = WebhookDelivery.objects.create(
            source='portal_test',
            external_event_id='legacy-2',
            status='processing',
            lead=None,
            lead_id_snapshot=None,
        )
        mod_0022.backfill_legacy_webhook_deliveries(django_apps, None)

        wd_with_lead.refresh_from_db()
        wd_without_lead.refresh_from_db()
        self.assertEqual(wd_with_lead.status, 'processed')
        self.assertEqual(wd_with_lead.lead_id_snapshot, lead.id)
        self.assertEqual(wd_without_lead.status, 'processed')
        self.assertIsNone(wd_without_lead.lead_id_snapshot)

        status_field = WebhookDelivery._meta.get_field('status')
        self.assertEqual(status_field.db_default, 'processed')
        self.assertEqual(status_field.default, 'processing')

        safe_deploy_text = (Path(active_settings.BASE_DIR) / 'scripts' / 'safe_deploy.sh').read_text(
            encoding='utf-8'
        )
        self.assertIn('MIGRATIONS_APPLIED', safe_deploy_text)
        self.assertIn('/health/', safe_deploy_text)
        self.assertIn('check_health 10', safe_deploy_text)
        self.assertIn('restaure o snapshot', safe_deploy_text.lower())
        self.assertIn('RDS', safe_deploy_text)

    def test_api_lead_patch_lock_prevents_stale_status_reversion(self):
        from decimal import Decimal
        from core.services.lead_transitions import transition_lead_stage

        agent = User.objects.create_user(username='p5_patch_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        person = Person.objects.create(name='Cliente Patch P5', phone='98981113344', assigned_agent=agent)
        pipeline = Pipeline.objects.create(name='Funil Patch P5', is_default=True)
        stage_open = Stage.objects.create(pipeline=pipeline, name='1. Novo P5', order=1, stage_type='open')
        stage_won = Stage.objects.create(pipeline=pipeline, name='5. Ganho P5', order=5, stage_type='won')

        lead = PropertyLead.objects.create(
            title='Lead Patch Concorrente',
            client=person,
            pipeline=pipeline,
            stage=stage_open,
            agent=agent,
            status='open',
            budget=Decimal('500000.00'),
        )
        stale_lead = PropertyLead.objects.get(pk=lead.pk)

        transition_lead_stage(
            lead,
            stage_won,
            user=agent,
            closed_value=Decimal('500000.00'),
        )

        self.client.force_login(agent)
        with patch('core.views.PropertyLeadViewSet.get_object', return_value=stale_lead):
            res = self.client.patch(
                f'/api/leads/{lead.id}/',
                data=json.dumps({'notes': 'Anotação concorrente pós-ganho'}),
                content_type='application/json',
            )

        self.assertEqual(res.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.status, 'won')
        self.assertEqual(lead.stage_id, stage_won.id)
        self.assertEqual(lead.closed_value, Decimal('500000.00'))
        self.assertEqual(lead.notes, 'Anotação concorrente pós-ganho')

    def test_fail_closed_user_approval_across_security_drf_and_web_middleware(self):
        import base64
        from core.security import is_user_approved

        user_sem_perfil = User.objects.create_user(
            username='p5_no_profile',
            password='StrongPassword!123',
            is_active=True,
        )
        user_pendente = User.objects.create_user(
            username='p5_pending',
            password='StrongPassword!123',
            is_active=True,
        )
        UserProfile.objects.create(user=user_pendente, role='agent', is_approved=False)

        user_aprovado = User.objects.create_user(
            username='p5_approved',
            password='StrongPassword!123',
            is_active=True,
        )
        approved_profile = UserProfile.objects.create(user=user_aprovado, role='agent', is_approved=True)

        superuser_sem_perfil = User.objects.create_superuser(
            username='p5_super_no_prof',
            email='super_p5@crm.local',
            password='StrongPassword!123',
        )

        self.assertFalse(is_user_approved(user_sem_perfil))
        self.assertFalse(is_user_approved(user_pendente))
        self.assertTrue(is_user_approved(user_aprovado))
        self.assertTrue(is_user_approved(superuser_sem_perfil))

        drf_endpoints = ['/api/leads/', '/api/persons/', '/api/properties/', '/api/stages/']
        for target_user in (user_sem_perfil, user_pendente):
            cache.clear()
            creds = base64.b64encode(f'{target_user.username}:StrongPassword!123'.encode('utf-8')).decode('ascii')
            basic_client = Client()
            for ep in drf_endpoints:
                res_basic = basic_client.get(ep, HTTP_AUTHORIZATION=f'Basic {creds}')
                self.assertEqual(res_basic.status_code, 403, f'Basic Auth deveria retornar 403 em {ep}')

            sess_client = Client()
            sess_client.force_login(target_user)
            for ep in drf_endpoints:
                res_sess = sess_client.get(ep)
                self.assertEqual(res_sess.status_code, 403, f'Session Auth deveria retornar 403 em {ep}')

        web_client = Client()
        web_client.force_login(user_aprovado)
        res_ok = web_client.get(reverse('kanban'))
        self.assertEqual(res_ok.status_code, 200)

        approved_profile.is_approved = False
        approved_profile.save(update_fields=['is_approved'])

        res_revoked = web_client.get(reverse('kanban'))
        self.assertEqual(res_revoked.status_code, 302)
        self.assertIn('/login/', res_revoked['Location'])
        self.assertNotIn('_auth_user_id', web_client.session)
        self.assertEqual(web_client.get(reverse('crm_login')).status_code, 200)

        hx_client = Client()
        hx_client.force_login(user_sem_perfil)
        res_hx = hx_client.get(reverse('kanban'), HTTP_HX_REQUEST='true')
        self.assertEqual(res_hx.status_code, 403)
        self.assertNotIn('_auth_user_id', hx_client.session)

        pending_exempt_client = Client()
        pending_exempt_client.force_login(user_pendente)
        self.assertEqual(pending_exempt_client.get(reverse('healthcheck')).status_code, 200)
        self.assertEqual(pending_exempt_client.get(reverse('privacy_policy')).status_code, 200)

        anon_client = Client()
        self.assertEqual(anon_client.get(reverse('crm_login')).status_code, 200)
        self.assertEqual(anon_client.get(reverse('healthcheck')).status_code, 200)
        self.assertEqual(anon_client.get(reverse('privacy_policy')).status_code, 200)
        self.assertEqual(anon_client.get(reverse('portal_xml_feed') + '?raw=1').status_code, 200)

    def test_secondary_calendar_id_preserved_across_pending_deletions_and_retry(self):
        from unittest.mock import MagicMock
        from core.calendar_sync import (
            anonymize_person_google_calendar_events,
            delete_visit_from_google,
            resolve_pending_calendar_deletions,
        )
        from core.models import PendingCalendarDeletion

        secondary_cal = 'work-secondary@group.calendar.google.com'
        agent = User.objects.create_user(username='p5_cal_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        integration = CalendarIntegration.objects.create(
            user=agent,
            google_calendar_id=secondary_cal,
            google_connected=True,
            google_access_token='tok',
            google_refresh_token='ref',
        )

        person = Person.objects.create(name='Cliente Cal P5', phone='98981114455', assigned_agent=agent)
        pipeline = Pipeline.objects.create(name='Funil Cal P5', is_default=True)
        stage = Stage.objects.create(pipeline=pipeline, name='Visita P5', order=1, stage_type='open')
        prop = Property.objects.create(
            code='P5C01',
            title='Imóvel Cal P5',
            neighborhood='Calhau',
            sale_price=700000,
            captured_by=agent,
        )
        lead = PropertyLead.objects.create(
            title='Lead Cal P5',
            client=person,
            pipeline=pipeline,
            stage=stage,
            agent=agent,
        )
        visit_del = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=agent,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
            google_event_id='evt-p5-503',
        )

        mock_503_svc = MagicMock()
        mock_503_svc.events.return_value.delete.return_value.execute.side_effect = RuntimeError('API 503')
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_503_svc, integration)):
            ok_503 = delete_visit_from_google(agent, 'evt-p5-503', visit=visit_del, reason='visit_canceled')
        self.assertFalse(ok_503)

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(None, None)):
            ok_off = delete_visit_from_google(agent, 'evt-p5-offline', visit=visit_del, reason='agent_reassignment')
        self.assertFalse(ok_off)

        visit_lgpd_off = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=agent,
            scheduled_date=timezone.now() + timedelta(days=2),
            status='confirmed',
            google_event_id='evt-p5-lgpd-off',
        )
        visit_del.google_event_id = ''
        visit_del.save(update_fields=['google_event_id'])

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(None, None)):
            anonymize_person_google_calendar_events(person)

        visit_lgpd_off.google_event_id = ''
        visit_lgpd_off.save(update_fields=['google_event_id'])
        PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=agent,
            scheduled_date=timezone.now() + timedelta(days=3),
            status='confirmed',
            google_event_id='evt-p5-lgpd-503',
        )
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_503_svc, integration)):
            anonymize_person_google_calendar_events(person)

        pendings = PendingCalendarDeletion.objects.filter(user=agent, resolved=False)
        self.assertEqual(pendings.count(), 4)
        self.assertEqual(
            set(pendings.values_list('google_event_id', flat=True)),
            {'evt-p5-503', 'evt-p5-offline', 'evt-p5-lgpd-off', 'evt-p5-lgpd-503'},
        )
        for p in pendings:
            self.assertEqual(p.calendar_id, secondary_cal)

        mock_ok_svc = MagicMock()
        mock_ok_svc.events.return_value.delete.return_value.execute.return_value = {}
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_ok_svc, integration)):
            resolved_count = resolve_pending_calendar_deletions(agent)

        self.assertEqual(resolved_count, 4)
        self.assertEqual(PendingCalendarDeletion.objects.filter(user=agent, resolved=False).count(), 0)
        self.assertEqual(PendingCalendarDeletion.objects.filter(user=agent, resolved=True).count(), 4)
        for call in mock_ok_svc.events.return_value.delete.call_args_list:
            self.assertEqual(call.kwargs['calendarId'], secondary_cal)

    @override_settings(PORTAL_CONTACT_EMAIL='comercial@imobiliaria.com.br')
    def test_vrsync_portal_contact_email_and_realized_only_vgv_fechado(self):
        from decimal import Decimal

        agent = User.objects.create_user(username='p5_vgv_agent', password='StrongPassword!123')
        UserProfile.objects.create(
            user=agent,
            role='agent',
            is_approved=True,
            monthly_goal=Decimal('1000000.00'),
        )
        Property.objects.create(
            code='P5FEED01',
            title='Apartamento Feed Email P5',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('550000.00'),
            neighborhood='Renascença',
            captured_by=agent,
            status='available',
        )

        res_xml = self.client.get(reverse('portal_xml_feed') + '?raw=1')
        self.assertEqual(res_xml.status_code, 200)
        xml_body = res_xml.content.decode('utf-8')
        self.assertGreaterEqual(xml_body.count('<Email>comercial@imobiliaria.com.br</Email>'), 2)

        person = Person.objects.create(name='Cliente VGV P5', phone='98981115566', assigned_agent=agent)
        pipeline = Pipeline.objects.create(name='Funil VGV P5', is_default=True)
        stage_won = Stage.objects.create(pipeline=pipeline, name='Ganho VGV P5', order=5, stage_type='won')

        PropertyLead.objects.create(
            title='Ganho Realizado P5',
            client=person,
            pipeline=pipeline,
            stage=stage_won,
            agent=agent,
            status='won',
            budget=Decimal('250000.00'),
            closed_value=Decimal('250000.00'),
            closed_at=timezone.now(),
        )
        PropertyLead.objects.create(
            title='Ganho Estimado P5',
            client=person,
            pipeline=pipeline,
            stage=stage_won,
            agent=agent,
            status='won',
            budget=Decimal('400000.00'),
            closed_value=None,
            closed_at=timezone.now(),
        )

        self.client.force_login(agent)
        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        self.assertEqual(res_dash.context['vgv_fechado_mes'], Decimal('250000.00'))
        self.assertEqual(res_dash.context['vgv_estimado_ganhos_mes'], Decimal('400000.00'))
        self.assertEqual(res_dash.context['meta_progress_percent'], 25.0)

    def test_database_cache_atomic_rate_limit(self):
        from django.core.cache import caches
        from django.core.management import call_command
        from django.test import RequestFactory
        from core.security import _increment_database_cache_counter, check_rate_limit

        table_name = 'test_p5_rl_cache'
        with override_settings(
            CACHES={
                'default': {
                    'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                    'LOCATION': table_name,
                }
            }
        ):
            caches.close_all()
            call_command('createcachetable', table_name)
            try:
                rf = RequestFactory()
                req = rf.get('/', REMOTE_ADDR='198.51.100.77')
                q_table = connection.ops.quote_name(table_name)

                res1 = check_rate_limit(req, 'p5_db_rl', max_requests=3, window_seconds=60, scope='ip')
                self.assertIsNone(res1)
                with connection.cursor() as cur:
                    cur.execute(f'SELECT expires FROM {q_table}')
                    row1 = cur.fetchone()
                self.assertIsNotNone(row1)
                expires_1 = row1[0]

                res2 = check_rate_limit(req, 'p5_db_rl', max_requests=3, window_seconds=60, scope='ip')
                res3 = check_rate_limit(req, 'p5_db_rl', max_requests=3, window_seconds=60, scope='ip')
                self.assertIsNone(res2)
                self.assertIsNone(res3)

                res4 = check_rate_limit(req, 'p5_db_rl', max_requests=3, window_seconds=60, scope='ip')
                self.assertIsNotNone(res4)
                self.assertEqual(res4.status_code, 429)

                with connection.cursor() as cur:
                    cur.execute(f'SELECT expires FROM {q_table}')
                    row4 = cur.fetchone()
                self.assertIsNotNone(row4)
                self.assertEqual(row4[0], expires_1)

                # Simula corrida IntegrityError na inserção inicial do bucket em DatabaseCache
                backend = caches['default']
                race_key = 'p5_race_rl_key'
                first_count = _increment_database_cache_counter(backend, race_key, 60)
                self.assertEqual(first_count, 1)

                full_race_key = backend.make_and_validate_key(race_key)
                with connection.cursor() as cur:
                    cur.execute(
                        f"SELECT expires FROM {q_table} WHERE cache_key = %s",
                        [full_race_key],
                    )
                    race_expires_before = cur.fetchone()[0]

                orig_cursor_fn = connection.cursor

                class _RaceCursorProxy:
                    def __init__(self, inner):
                        self._inner = inner
                        self._first_fetchone_done = False

                    def __enter__(self):
                        self._inner.__enter__()
                        return self

                    def __exit__(self, exc_type, exc_val, exc_tb):
                        return self._inner.__exit__(exc_type, exc_val, exc_tb)

                    def execute(self, sql, params=None):
                        return self._inner.execute(sql, params)

                    def fetchone(self):
                        if not self._first_fetchone_done:
                            self._first_fetchone_done = True
                            return None
                        return self._inner.fetchone()

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                with patch.object(connection, 'cursor', side_effect=lambda: _RaceCursorProxy(orig_cursor_fn())):
                    race_count = _increment_database_cache_counter(backend, race_key, 60)

                self.assertEqual(race_count, 2)
                with connection.cursor() as cur:
                    cur.execute(
                        f"SELECT expires FROM {q_table} WHERE cache_key = %s",
                        [full_race_key],
                    )
                    race_expires_after = cur.fetchone()[0]
                self.assertEqual(race_expires_after, race_expires_before)
            finally:
                caches.close_all()
                with connection.cursor() as cur:
                    cur.execute(f'DROP TABLE IF EXISTS {connection.ops.quote_name(table_name)}')


class Phase6FinalReleaseTests(TestCase):
    """Testes de aceite da Fase 6: lock de carteira na API, 0021/0023 idempotentes, middleware, calendar_id e cache TTL."""

    def test_lead_patch_revalidates_ownership_under_lock_and_preserves_agent(self):
        agent_a = User.objects.create_user(username='p6_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=agent_a, role='agent', is_approved=True)
        agent_b = User.objects.create_user(username='p6_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=agent_b, role='agent', is_approved=True)

        person = Person.objects.create(name='Cliente Carteira P6', phone='(98) 98111-6001', assigned_agent=agent_a)
        pipeline = Pipeline.objects.create(name='Funil Carteira P6', is_default=True)
        stage_open = Stage.objects.create(pipeline=pipeline, name='Novo P6', order=1, stage_type='open')

        lead = PropertyLead.objects.create(
            title='Lead Disputado P6',
            client=person,
            pipeline=pipeline,
            stage=stage_open,
            agent=agent_a,
            status='open',
            notes='Nota original',
        )

        # Snapshot em memória antes de o gestor transferir o lead para agent_b
        stale_lead_snapshot = PropertyLead.objects.get(pk=lead.pk)

        # Gestor transfere o lead no banco para agent_b enquanto requisição do agent_a está em voo
        PropertyLead.objects.filter(pk=lead.pk).update(agent=agent_b)

        self.client.force_login(agent_a)
        with patch('core.views.PropertyLeadViewSet.get_object', return_value=stale_lead_snapshot):
            res_stolen = self.client.patch(
                f'/api/leads/{lead.id}/',
                data=json.dumps({'notes': 'Tentativa concorrente agent_a'}),
                content_type='application/json',
            )
        self.assertEqual(res_stolen.status_code, 403)
        lead.refresh_from_db()
        self.assertEqual(lead.agent_id, agent_b.id)
        self.assertEqual(lead.notes, 'Nota original')

        # Dono atual edita notes sem enviar agent -> agent_b é preservado
        self.client.force_login(agent_b)
        res_owner = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'notes': 'Atualizado pelo dono'}),
            content_type='application/json',
        )
        self.assertEqual(res_owner.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.agent_id, agent_b.id)
        self.assertEqual(lead.notes, 'Atualizado pelo dono')

        # Tentativa de reatribuir agente por não-gestor é bloqueada (400/403) preservando agent_b
        res_reassign = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'agent': agent_a.id}),
            content_type='application/json',
        )
        self.assertIn(res_reassign.status_code, (400, 403))
        lead.refresh_from_db()
        self.assertEqual(lead.agent_id, agent_b.id)

    def test_migration_0021_preserves_custody_visit_and_0023_backfill_idempotency(self):
        import importlib
        from datetime import timedelta
        from types import SimpleNamespace
        from django.apps import apps as django_apps
        from core.models import PropertyKeyCustody, WebhookDelivery

        mod_0021 = importlib.import_module('core.migrations.0021_fase4a_document_textfield_and_key_custody_backfill')
        mod_0023 = importlib.import_module('core.migrations.0023_fase6_pending_calendar_unique_and_idempotent_backfill')

        agent = User.objects.create_user(username='p6_mig_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        client_obj = Person.objects.create(name='Cliente Mig P6', phone='(98) 98222-6002', assigned_agent=agent)
        pipeline = Pipeline.objects.create(name='Funil Mig P6', is_default=True)
        stage_open = Stage.objects.create(pipeline=pipeline, name='Novo Mig P6', order=1, stage_type='open')
        lead = PropertyLead.objects.create(
            title='Lead Mig P6',
            client=client_obj,
            pipeline=pipeline,
            stage=stage_open,
            agent=agent,
        )
        prop = Property.objects.create(
            code='P6M01',
            title='Imóvel Custódia Visita Antiga',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=agent,
        )

        now = timezone.now()
        visit_old = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=agent,
            scheduled_date=now - timedelta(days=5),
            status='scheduled',
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(days=5),
        )
        visit_new = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=agent,
            scheduled_date=now - timedelta(days=1),
            status='scheduled',
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(days=1),
        )
        # Custódia ativa aponta especificamente para a visita mais antiga (visit_old)
        custody = PropertyKeyCustody.objects.create(
            property=prop,
            status='with_agent',
            current_holder=agent,
            current_visit=visit_old,
            withdrawn_at=now - timedelta(days=5),
        )

        fake_sqlite_editor = SimpleNamespace(connection=connection, quote_name=connection.ops.quote_name)
        mod_0021.backfill_documents_and_legacy_key_custody(django_apps, fake_sqlite_editor)

        visit_old.refresh_from_db()
        visit_new.refresh_from_db()
        custody.refresh_from_db()
        self.assertEqual(visit_old.key_status, 'with_agent')
        self.assertEqual(visit_new.key_status, 'returned')
        self.assertEqual(custody.current_visit_id, visit_old.id)

        # Simula base vinda da 0021/0022 antiga: visit_old marcada erroneamente como returned e visit_new with_agent,
        # mais WebhookDelivery legado ainda em status='processing' sem lead_id_snapshot
        PropertyVisit.objects.filter(pk=visit_old.pk).update(key_status='returned', key_returned_at=now)
        PropertyVisit.objects.filter(pk=visit_new.pk).update(key_status='with_agent', key_returned_at=None, key_notes='')
        wd_legacy = WebhookDelivery.objects.create(
            source='portal_p6',
            external_event_id='p6-legacy-1',
            status='processing',
            lead=lead,
            lead_id_snapshot=None,
        )

        executed_pg_sql = []

        class _FakePgCursor:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_val, exc_tb):
                return False

            def execute(self, sql, params=None):
                executed_pg_sql.append(sql)

        class _FakePgConn:
            vendor = 'postgresql'

            def cursor(self):
                return _FakePgCursor()

        fake_pg_editor = SimpleNamespace(
            connection=_FakePgConn(),
            quote_name=lambda identifier: f'"{identifier}"',
        )
        mod_0023.ensure_webhook_default_and_reconcile_custody(django_apps, fake_pg_editor)
        # Reexecução garante idempotência total
        mod_0023.ensure_webhook_default_and_reconcile_custody(django_apps, fake_pg_editor)

        self.assertTrue(any("SET DEFAULT 'processed'" in sql for sql in executed_pg_sql))
        self.assertTrue(any("SET NOT NULL" in sql for sql in executed_pg_sql))

        wd_legacy.refresh_from_db()
        self.assertEqual(wd_legacy.status, 'processed')
        self.assertEqual(wd_legacy.lead_id_snapshot, lead.id)

        visit_old.refresh_from_db()
        visit_new.refresh_from_db()
        self.assertEqual(visit_old.key_status, 'with_agent')
        self.assertIsNone(visit_old.key_returned_at)
        self.assertEqual(visit_new.key_status, 'returned')
        self.assertIn('Reconciliação automática 0023', visit_new.key_notes)

    @override_settings(WEBHOOK_API_KEY='secret-webhook-p6')
    def test_approved_user_middleware_allows_revoked_session_on_public_tokenized_routes(self):
        revoked_user = User.objects.create_user(username='p6_revoked', password='StrongPassword!123')
        UserProfile.objects.create(user=revoked_user, role='agent', is_approved=True)

        approved_agent = User.objects.create_user(username='p6_approved_ical', password='StrongPassword!123')
        UserProfile.objects.create(user=approved_agent, role='agent', is_approved=True)
        integration = CalendarIntegration.objects.create(user=approved_agent)

        Pipeline.objects.create(name='Funil Webhook P6', is_default=True)
        pipeline = Pipeline.objects.get(name='Funil Webhook P6')
        Stage.objects.create(pipeline=pipeline, name='Novo Webhook P6', order=1, stage_type='open')

        self.client.force_login(revoked_user)
        # Revoga aprovação mantendo o cookie de sessão ativo
        UserProfile.objects.filter(user=revoked_user).update(is_approved=False)

        payload_plural = {
            'name': 'Lead Webhook Plural P6',
            'phone': '(98) 98333-6003',
            'source': 'portal_p6',
            'external_event_id': 'evt-p6-plural',
        }
        res_plural = self.client.post(
            '/api/webhooks/leads/',
            data=json.dumps(payload_plural),
            content_type='application/json',
            HTTP_X_API_KEY='secret-webhook-p6',
        )
        self.assertIn(res_plural.status_code, (200, 201))

        payload_singular = {
            'name': 'Lead Webhook Singular P6',
            'phone': '(98) 98333-6004',
            'source': 'portal_p6',
            'external_event_id': 'evt-p6-singular',
        }
        res_singular = self.client.post(
            '/api/webhook/leads/',
            data=json.dumps(payload_singular),
            content_type='application/json',
            HTTP_X_API_KEY='secret-webhook-p6',
        )
        self.assertIn(res_singular.status_code, (200, 201))

        res_xml = self.client.get('/integrations/feed-portais.xml?raw=1')
        self.assertEqual(res_xml.status_code, 200)

        res_ical = self.client.get(reverse('visit_ical_feed', kwargs={'token': integration.ical_token}))
        self.assertEqual(res_ical.status_code, 200)

        # Rota protegida de rotação NÃO deve ser isentada pelo middleware
        res_rotate = self.client.post(reverse('visit_ical_rotate_token'))
        self.assertEqual(res_rotate.status_code, 302)
        self.assertIn(reverse('crm_login'), res_rotate.url)

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_pending_calendar_deletion_uniqueness_includes_calendar_id(self, mock_get_service):
        from unittest.mock import MagicMock
        from core.models import PendingCalendarDeletion
        from core.calendar_sync import (
            _record_pending_calendar_deletion,
            resolve_pending_calendar_deletions,
        )

        agent = User.objects.create_user(username='p6_cal_multi', password='StrongPassword!123')
        UserProfile.objects.create(user=agent, role='agent', is_approved=True)
        integration = CalendarIntegration.objects.create(
            user=agent,
            google_calendar_id='cal-a@group.calendar.google.com',
            google_connected=True,
            google_access_token='tok',
            google_refresh_token='ref',
        )

        constraint_names_and_fields = [
            (c.name, tuple(c.fields))
            for c in PendingCalendarDeletion._meta.constraints
            if hasattr(c, 'fields')
        ]
        self.assertIn(
            ('uniq_pending_calendar_deletion_user_event_cal', ('user', 'google_event_id', 'calendar_id')),
            constraint_names_and_fields,
        )

        p1 = _record_pending_calendar_deletion(
            agent,
            'evt-shared-id-999',
            calendar_id='cal-a@group.calendar.google.com',
            reason='visit_canceled',
            error='err-a',
        )
        p2 = _record_pending_calendar_deletion(
            agent,
            'evt-shared-id-999',
            calendar_id='cal-b@group.calendar.google.com',
            reason='visit_canceled',
            error='err-b',
        )
        self.assertNotEqual(p1.pk, p2.pk)
        self.assertEqual(
            PendingCalendarDeletion.objects.filter(user=agent, google_event_id='evt-shared-id-999', resolved=False).count(),
            2,
        )

        mock_service = MagicMock()
        mock_events = MagicMock()
        mock_service.events.return_value = mock_events
        mock_events.delete.return_value.execute.return_value = {}
        mock_get_service.return_value = (mock_service, integration)

        resolved_count = resolve_pending_calendar_deletions(agent)
        self.assertEqual(resolved_count, 2)
        deleted_cals = {call.kwargs['calendarId'] for call in mock_events.delete.call_args_list}
        self.assertEqual(
            deleted_cals,
            {'cal-a@group.calendar.google.com', 'cal-b@group.calendar.google.com'},
        )
        self.assertFalse(
            PendingCalendarDeletion.objects.filter(user=agent, google_event_id='evt-shared-id-999', resolved=False).exists()
        )

    def test_database_cache_retry_after_integrity_error_and_exact_window_expiry(self):
        from datetime import datetime, timezone as dt_timezone
        from django.conf import settings as active_settings
        from django.core.cache import caches
        from django.core.management import call_command
        from django.db import IntegrityError
        from django.test import RequestFactory
        from pathlib import Path
        from core.security import _increment_database_cache_counter, check_rate_limit

        table_name = 'test_p6_rl_cache'
        with override_settings(
            CACHES={
                'default': {
                    'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                    'LOCATION': table_name,
                }
            }
        ):
            caches.close_all()
            call_command('createcachetable', table_name)
            try:
                backend = caches['default']
                q_table = connection.ops.quote_name(table_name)
                race_key = 'p6_evict_race_key'
                full_race_key = backend.make_and_validate_key(race_key)
                orig_cursor_fn = connection.cursor

                class _EvictRaceCursorProxy:
                    def __init__(self, inner, state):
                        self._inner = inner
                        self._state = state

                    def __enter__(self):
                        self._inner.__enter__()
                        return self

                    def __exit__(self, exc_type, exc_val, exc_tb):
                        return self._inner.__exit__(exc_type, exc_val, exc_tb)

                    def execute(self, sql, params=None):
                        if 'INSERT INTO' in sql and self._state['attempt'] == 0:
                            self._state['attempt'] += 1
                            raise IntegrityError('simulação de corrida no insert')
                        return self._inner.execute(sql, params)

                    def fetchone(self):
                        return self._inner.fetchone()

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                state = {'attempt': 0}
                with patch.object(
                    connection,
                    'cursor',
                    side_effect=lambda: _EvictRaceCursorProxy(orig_cursor_fn(), state),
                ):
                    persisted_count = _increment_database_cache_counter(backend, race_key, 60)

                self.assertEqual(state['attempt'], 1)
                self.assertEqual(persisted_count, 1)
                with connection.cursor() as cur:
                    cur.execute(f'SELECT value FROM {q_table} WHERE cache_key = %s', [full_race_key])
                    persisted_row = cur.fetchone()
                self.assertIsNotNone(persisted_row)
                self.assertEqual(backend.get(race_key), 1)

                # Valida alinhamento exato do expires no fim da janela fixa sem encurtar 1 segundo
                rf = RequestFactory()
                req = rf.get('/', REMOTE_ADDR='203.0.113.66')
                # bucket para t=1000.7 com window=60: floor(1000.7/60)=16 -> window_end=17*60=1020.0
                with patch('core.security.time.time', return_value=1000.7):
                    limited = check_rate_limit(req, 'p6_win_align', max_requests=5, window_seconds=60, scope='ip')
                self.assertIsNone(limited)

                expected_bucket_key = 'imobicrm_rl:p6_win_align:ip:203.0.113.66:16'
                full_win_key = backend.make_and_validate_key(expected_bucket_key)
                with connection.cursor() as cur:
                    cur.execute(f'SELECT expires FROM {q_table} WHERE cache_key = %s', [full_win_key])
                    win_row = cur.fetchone()
                self.assertIsNotNone(win_row)
                raw_exp = win_row[0]
                if isinstance(raw_exp, str):
                    parsed_exp = datetime.fromisoformat(raw_exp)
                else:
                    parsed_exp = raw_exp
                expected_end_dt = datetime.fromtimestamp(1020, tz=dt_timezone.utc if active_settings.USE_TZ else None)
                if active_settings.USE_TZ and parsed_exp.tzinfo is None:
                    parsed_exp = parsed_exp.replace(tzinfo=dt_timezone.utc)
                self.assertGreaterEqual(parsed_exp, expected_end_dt)
            finally:
                caches.close_all()
                with connection.cursor() as cur:
                    cur.execute(f'DROP TABLE IF EXISTS {connection.ops.quote_name(table_name)}')

        safe_deploy_text = (Path(active_settings.BASE_DIR) / 'scripts' / 'safe_deploy.sh').read_text(encoding='utf-8')
        self.assertNotIn('curl -fsS', safe_deploy_text)
        self.assertIn('%{http_code}', safe_deploy_text)
        self.assertIn('"$http_code" = "200"', safe_deploy_text)


class Phase8ReleaseHardeningTests(TestCase):
    """Testes de aceite da Fase 8: isolamento por equipe em leads/API, CNPJ alfanumérico, DDL 0023/0024, custódia, calendar_id e storage/cache."""

    def setUp(self):
        self.client = Client()
        self.team_alpha = Team.objects.create(name='Equipe Alfa P8', is_active=True)
        self.team_beta = Team.objects.create(name='Equipe Beta P8', is_active=True)

        self.manager = User.objects.create_user(username='p8_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True, team=self.team_alpha)

        self.agent_a = User.objects.create_user(username='p8_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_colleague = User.objects.create_user(username='p8_colleague_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_colleague, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_outsider = User.objects.create_user(username='p8_outsider_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_outsider, role='agent', is_approved=True, team=self.team_beta)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 8', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo P8', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_1_lead_visibility_drawer_match_selector_and_toggle_link_isolate_teams(self):
        from core.services.match_engine import get_matching_properties_for_lead

        owner = Person.objects.create(
            name='Proprietário P8 Leads',
            phone='(98) 99100-1000',
            client_type='owner',
            assigned_agent=self.agent_colleague,
        )
        prop_mine = Property.objects.create(
            code='P8MINE1',
            title='Apt Próprio P8',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            status='available',
            captured_by=self.agent_a,
            share_with_team=False,
        )
        prop_team_shared = Property.objects.create(
            code='P8TEAM1',
            title='Apt Compartilhado Equipe P8',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            status='available',
            owner=owner,
            captured_by=self.agent_colleague,
            share_with_team=True,
        )
        prop_team_priv = Property.objects.create(
            code='P8TPRIV1',
            title='Apt Privado Colega P8',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            status='available',
            captured_by=self.agent_colleague,
            share_with_team=False,
        )
        prop_other_team = Property.objects.create(
            code='P8OTHER1',
            title='Apt Outra Equipe P8',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            status='available',
            captured_by=self.agent_outsider,
            share_with_team=True,
        )

        buyer = Person.objects.create(
            name='Comprador P8',
            phone='(98) 99200-2000',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead P8 Visibilidade',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            transaction_type='buy',
            property_type='apartment',
            preferred_location='Renascença',
            budget=Decimal('520000.00'),
            agent=self.agent_a,
        )

        # Match engine direto respeita usuário/equipe
        match_codes = {m['property'].code for m in get_matching_properties_for_lead(lead, user=self.agent_a)}
        self.assertEqual(match_codes, {'P8MINE1', 'P8TEAM1'})

        self.client.force_login(self.agent_a)

        # Gaveta do lead: all_properties e matching_properties restritos
        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead.id}))
        self.assertEqual(res_drawer.status_code, 200)
        drawer_codes = {p.code for p in res_drawer.context['all_properties']}
        self.assertEqual(drawer_codes, {'P8MINE1', 'P8TEAM1'})
        self.assertNotContains(res_drawer, 'P8TPRIV1')
        self.assertNotContains(res_drawer, 'P8OTHER1')

        # Seletor remoto /api/selectors/properties/
        res_sel = self.client.get(reverse('selector_properties_search'), {'q': 'P8'})
        self.assertEqual(res_sel.status_code, 200)
        sel_codes = {item['code'] for item in res_sel.json()['results']}
        self.assertEqual(sel_codes, {'P8MINE1', 'P8TEAM1'})

        # POST vincular imóvel privado do colega e imóvel de outra equipe -> bloqueado (404)
        for forbidden_prop in (prop_team_priv, prop_other_team):
            res_forb = self.client.post(
                reverse('lead_toggle_property_link', kwargs={'lead_id': lead.id, 'property_id': forbidden_prop.id}),
                {'action': 'link'},
            )
            self.assertEqual(res_forb.status_code, 404)
            self.assertFalse(lead.interested_properties.filter(pk=forbidden_prop.pk).exists())

        # POST vincular imóvel compartilhado da mesma equipe -> permitido
        res_ok = self.client.post(
            reverse('lead_toggle_property_link', kwargs={'lead_id': lead.id, 'property_id': prop_team_shared.id}),
            {'action': 'link'},
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertTrue(lead.interested_properties.filter(pk=prop_team_shared.pk).exists())

    def test_2_owner_secrecy_with_share_owner_contact_api_default_mine_and_concurrent_lock(self):
        from core.views import PropertyViewSet

        owner_a = Person.objects.create(
            name='Proprietário Secreto P8',
            phone='(98) 98765-4321',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        prop_a = Property.objects.create(
            code='P8SEC01',
            title='Imóvel Compartilhado com Flag Legada',
            neighborhood='Calhau',
            sale_price=Decimal('900000.00'),
            owner=owner_a,
            captured_by=self.agent_a,
            share_with_team=True,
            share_owner_contact=True,
        )
        prop_col = Property.objects.create(
            code='P8COL01',
            title='Imóvel Próprio Colega',
            neighborhood='Turu',
            sale_price=Decimal('400000.00'),
            captured_by=self.agent_colleague,
            share_with_team=False,
        )

        # Colega da mesma equipe NÃO vê proprietário/telefone/WhatsApp mesmo com share_owner_contact=True
        self.assertFalse(prop_a.can_view_owner(self.agent_colleague))
        self.assertTrue(prop_a.can_view_owner(self.agent_a))
        self.assertTrue(prop_a.can_view_owner(self.manager))

        self.client.force_login(self.agent_colleague)
        res_det = self.client.get(reverse('property_detail', kwargs={'pk': prop_a.id}))
        self.assertEqual(res_det.status_code, 200)
        self.assertFalse(res_det.context['can_view_owner'])
        self.assertNotContains(res_det, owner_a.name)
        self.assertNotContains(res_det, '98765-4321')
        self.assertNotContains(res_det, 'wa.me/5598987654321')

        # Listagem REST padrão retorna apenas 'mine'; ?scope=mine_and_team libera compartilhados
        res_list_default = self.client.get('/api/properties/')
        self.assertEqual(res_list_default.status_code, 200)
        self.assertEqual([item['code'] for item in res_list_default.json()['results']], ['P8COL01'])

        res_list_team = self.client.get('/api/properties/?scope=mine_and_team')
        self.assertEqual(res_list_team.status_code, 200)
        self.assertEqual({item['code'] for item in res_list_team.json()['results']}, {'P8COL01', 'P8SEC01'})

        # Retrieve por PK de imóvel compartilhado oculta owner e owner_name mesmo com share_owner_contact=True
        res_api_det = self.client.get(f'/api/properties/{prop_a.id}/')
        self.assertEqual(res_api_det.status_code, 200)
        payload = res_api_det.json()
        self.assertIsNone(payload['owner'])
        self.assertIsNone(payload['owner_name'])

        # Lock concorrente em perform_update / perform_destroy após transferência de carteira
        self.client.force_login(self.agent_a)
        orig_update = PropertyViewSet.perform_update

        def transfer_before_update(view_self, serializer):
            Property.objects.filter(pk=prop_a.pk).update(captured_by=self.agent_outsider)
            return orig_update(view_self, serializer)

        with patch.object(PropertyViewSet, 'perform_update', new=transfer_before_update):
            res_patch_raced = self.client.patch(
                f'/api/properties/{prop_a.id}/',
                data=json.dumps({'title': 'Tentativa Após Transferência'}),
                content_type='application/json',
            )
        self.assertEqual(res_patch_raced.status_code, 403)
        prop_a.refresh_from_db()
        self.assertEqual(prop_a.title, 'Imóvel Compartilhado com Flag Legada')

        # Devolvemos para agent_a e simulamos transferência concorrente antes de perform_destroy
        Property.objects.filter(pk=prop_a.pk).update(captured_by=self.agent_a)
        orig_destroy = PropertyViewSet.perform_destroy

        def transfer_before_destroy(view_self, instance):
            Property.objects.filter(pk=prop_a.pk).update(captured_by=self.agent_outsider)
            return orig_destroy(view_self, instance)

        with patch.object(PropertyViewSet, 'perform_destroy', new=transfer_before_destroy):
            res_del_raced = self.client.delete(f'/api/properties/{prop_a.id}/')
        self.assertEqual(res_del_raced.status_code, 403)
        self.assertTrue(Property.objects.filter(pk=prop_a.pk).exists())

    def test_3_alphanumeric_cnpj_jul2026_crypto_mask_blind_index_and_ui_form(self):
        from core.crypto import compute_blind_index, decrypt_value as orig_decrypt, is_valid_cnpj_alphanumeric, mask_document

        # Validador módulo-11 RFB jul/2026
        self.assertTrue(is_valid_cnpj_alphanumeric('12ABC34501DE35'))
        self.assertFalse(is_valid_cnpj_alphanumeric('12ABC34501DE99'))
        self.assertFalse(is_valid_cnpj_alphanumeric('00000000000000'))
        self.assertEqual(mask_document('12.ABC.345/01DE-35'), '**.ABC.345/01DE-**')

        self.client.force_login(self.agent_a)

        # Formulário aceita caracteres alfanuméricos
        res_form = self.client.get(reverse('contact_create'))
        self.assertEqual(res_form.status_code, 200)
        form_html = res_form.content.decode('utf-8')
        self.assertIn('autocapitalize="characters"', form_html)
        self.assertIn('replace(/[^0-9A-Z]/g', form_html)

        # Rejeita CNPJ alfanumérico com DV inválido
        res_bad = self.client.post(reverse('contact_create'), {
            'name': 'Empresa DV Errado',
            'phone': '(98) 99100-0001',
            'document': '12.ABC.345/01DE-99',
        })
        self.assertEqual(res_bad.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Empresa DV Errado').exists())

        # Aceita CNPJ alfanumérico válido em minúsculas/sem máscara -> normaliza, cifra e gera blind index
        res_ok = self.client.post(reverse('contact_create'), {
            'name': 'Construtora Alfa 2026',
            'phone': '(98) 99100-0002',
            'document': '12abc34501de35',
        })
        self.assertEqual(res_ok.status_code, 302)
        empresa = Person.objects.get(name='Construtora Alfa 2026')
        self.assertEqual(empresa.document, '12.ABC.345/01DE-35')
        self.assertIsNone(empresa.cpf)
        self.assertEqual(empresa.document_hash, compute_blind_index('12.ABC.345/01DE-35'))

        with connection.cursor() as cur:
            cur.execute('SELECT document FROM core_person WHERE id = %s', [empresa.id])
            raw_cipher = cur.fetchone()[0]
        self.assertTrue(raw_cipher.startswith('enc::'))
        self.assertNotIn('12.ABC.345/01DE-35', raw_cipher)

        # Ficha exibe mascaramento alfanumérico
        res_detail = self.client.get(reverse('contact_detail', kwargs={'pk': empresa.id}))
        self.assertEqual(res_detail.status_code, 200)
        self.assertContains(res_detail, '**.ABC.345/01DE-**')
        self.assertNotContains(res_detail, '12.ABC.345/01DE-35')

        # Busca via blind index HMAC sem decifrar demais contatos
        for i in range(4):
            Person.objects.create(
                name=f'Outro Contato P8 {i}',
                phone=f'(98) 99999-10{i:02d}',
                document=f'123.456.789-0{i}',
                assigned_agent=self.agent_a,
            )

        with patch('core.crypto.decrypt_value', wraps=orig_decrypt) as spy_dec:
            res_search = self.client.get(reverse('contact_list'), {'q': '12abc34501de35'})
        self.assertEqual(res_search.status_code, 200)
        self.assertContains(res_search, 'Construtora Alfa 2026')
        self.assertNotContains(res_search, 'Outro Contato P8 0')
        self.assertLessEqual(spy_dec.call_count, 2)

    def test_4_postgres_ddl_0023_0024_and_custody_convergence(self):
        import importlib
        from types import SimpleNamespace
        from django.apps import apps as django_apps
        from django.db import connections
        from django.db.backends.base.schema import BaseDatabaseSchemaEditor
        from django.db.migrations.state import ProjectState

        mod_0021 = importlib.import_module('core.migrations.0021_fase4a_document_textfield_and_key_custody_backfill')
        mod_0023 = importlib.import_module('core.migrations.0023_fase6_pending_calendar_unique_and_idempotent_backfill')
        mod_0024 = importlib.import_module('core.migrations.0024_fase7_properties_teams_features_and_cep')

        # 1. 0023 atomic=False e DDL real de 0024 no backend PostgreSQL (DEFAULT ... NOT NULL sem DROP DEFAULT)
        self.assertFalse(getattr(mod_0023.Migration, 'atomic', True))
        from django.db.backends.postgresql.base import DatabaseWrapper as PgDatabaseWrapper
        from django.db.migrations.loader import MigrationLoader

        pg_fake_wrapper = PgDatabaseWrapper(
            {
                'ENGINE': 'django.db.backends.postgresql',
                'NAME': 'imobicrm',
                'USER': 'postgres',
                'PASSWORD': '',
                'HOST': 'localhost',
                'PORT': '5432',
                'TIME_ZONE': active_settings.TIME_ZONE,
                'CONN_HEALTH_CHECKS': False,
                'CONN_MAX_AGE': 0,
                'AUTOCOMMIT': True,
                'ATOMIC_REQUESTS': False,
                'OPTIONS': {},
            },
            alias='default',
        )
        pg_fake_wrapper.ops.compose_sql = (
            lambda sql, params: f'{sql} -- params={params}' if params else str(sql)
        )
        loader = MigrationLoader(None, ignore_no_migrations=True)
        proj_state = loader.project_state(
            ('core', '0023_fase6_pending_calendar_unique_and_idempotent_backfill')
        )
        with pg_fake_wrapper.schema_editor(collect_sql=True, atomic=False) as pg_editor:
            for op in mod_0024.Migration.operations:
                if op.__class__.__name__ == 'RunPython':
                    continue
                next_state = proj_state.clone()
                op.state_forwards('core', next_state)
                op.database_forwards('core', pg_editor, proj_state, next_state)
                proj_state = next_state

            collected_sql = '\n'.join(str(s) for s in pg_editor.collected_sql)
            self.assertIn('DEFAULT', collected_sql)
            self.assertNotIn('DROP DEFAULT', collected_sql)
            for col in ('cep', 'external_features', 'observations', 'share_with_team', 'sun_position'):
                self.assertRegex(
                    collected_sql,
                    rf'ADD COLUMN "{col}" .*DEFAULT .* NOT NULL',
                )

        # 2. Backfill idempotente da 0024 (zip_code -> cep e morning_sun -> sun_position)
        prop_legacy_bf = Property.objects.create(
            code='P8BF01',
            title='Imóvel Legado Backfill 0024',
            neighborhood='Renascença',
            captured_by=self.agent_a,
            zip_code='65075441',
            cep='',
            morning_sun=True,
            sun_position='',
        )
        prop_already_set = Property.objects.create(
            code='P8BF02',
            title='Imóvel Já Preenchido 0024',
            neighborhood='Calhau',
            captured_by=self.agent_a,
            zip_code='65075999',
            cep='65075-000',
            morning_sun=True,
            sun_position='afternoon_sun',
        )
        Property.objects.filter(pk=prop_legacy_bf.pk).update(cep='', sun_position='')
        mod_0024.backfill_property_cep_and_sun_position(django_apps, None)
        mod_0024.backfill_property_cep_and_sun_position(django_apps, None)

        prop_legacy_bf.refresh_from_db()
        prop_already_set.refresh_from_db()
        self.assertEqual(prop_legacy_bf.cep, '65075-441')
        self.assertEqual(prop_legacy_bf.sun_position, 'morning_sun')
        self.assertEqual(prop_already_set.cep, '65075-000')
        self.assertEqual(prop_already_set.sun_position, 'afternoon_sun')

        # 3. Custódia sem visita (holder != visita) e histórico com devolução não reabre
        now = timezone.now()
        buyer = Person.objects.create(name='Cliente Custódia P8', phone='98991003000', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Custódia P8',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )

        # Caso A: custódia ativa com holder agent_a e current_visit=None, com visita de agent_outsider vs agent_a
        prop_c1 = Property.objects.create(code='P8CUST1', title='Custódia Sem Visita', neighborhood='Calhau', captured_by=self.agent_a)
        v_outsider = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_c1,
            agent=self.agent_outsider,
            scheduled_date=now,
            key_status='with_agent',
            key_withdrawn_at=now,
        )
        v_holder = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_c1,
            agent=self.agent_a,
            scheduled_date=now - timedelta(hours=1),
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(hours=1),
        )
        custody_c1 = PropertyKeyCustody.objects.create(
            property=prop_c1,
            status='with_agent',
            current_holder=self.agent_a,
            current_visit=None,
            withdrawn_at=now,
        )
        fake_sqlite_editor = SimpleNamespace(connection=connection, quote_name=connection.ops.quote_name)
        mod_0021._backfill_legacy_key_custody(django_apps)
        custody_c1.refresh_from_db()
        v_outsider.refresh_from_db()
        v_holder.refresh_from_db()
        self.assertEqual(custody_c1.current_visit_id, v_holder.id)
        self.assertEqual(v_outsider.key_status, 'returned')

        # Caso B: histórico de devolução já registrado -> 0023 NÃO reabre visita para with_agent
        prop_c2 = Property.objects.create(code='P8CUST2', title='Custódia Já Devolvida', neighborhood='Turu', captured_by=self.agent_a)
        v_returned_hist = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop_c2,
            agent=self.agent_a,
            scheduled_date=now,
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(hours=2),
        )
        custody_c2 = PropertyKeyCustody.objects.create(
            property=prop_c2,
            status='with_agent',
            current_holder=self.agent_a,
            current_visit=v_returned_hist,
            withdrawn_at=now - timedelta(hours=2),
        )
        PropertyKeyMovement.objects.create(
            custody=custody_c2,
            property=prop_c2,
            visit=v_returned_hist,
            action='return',
            actor=self.agent_a,
            holder=self.agent_a,
            notes='Devolução prévia registrada',
        )
        mod_0023.ensure_webhook_default_and_reconcile_custody(django_apps, fake_sqlite_editor)
        custody_c2.refresh_from_db()
        v_returned_hist.refresh_from_db()
        self.assertEqual(custody_c2.status, 'available')
        self.assertIsNone(custody_c2.current_visit_id)
        self.assertEqual(v_returned_hist.key_status, 'returned')

    def test_5_resolve_pending_calendar_deletions_checks_active_calendar_id_and_agent(self):
        from core.calendar_sync import resolve_pending_calendar_deletions

        buyer = Person.objects.create(name='Cliente Cal P8', phone='98991004000', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Cal P8',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(code='P8CAL01', title='Imóvel Cal P8', neighborhood='Calhau', captured_by=self.agent_a)

        CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='tok-a',
            google_refresh_token='ref-a',
            google_calendar_id='cal-B',
        )
        visit_b = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            google_event_id='shared-evt-id-123',
        )
        pend_cal_a = PendingCalendarDeletion.objects.create(
            user=self.agent_a,
            visit=visit_b,
            google_event_id='shared-evt-id-123',
            calendar_id='cal-A',
            reason='calendar_switch',
            resolved=False,
        )

        mock_events = MagicMock()
        mock_events.delete.return_value.execute.return_value = None
        mock_service = MagicMock()
        mock_service.events.return_value = mock_events

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service, CalendarIntegration.objects.get(user=self.agent_a))):
            resolved = resolve_pending_calendar_deletions(user=self.agent_a)

        self.assertEqual(resolved, 1)
        pend_cal_a.refresh_from_db()
        visit_b.refresh_from_db()
        self.assertTrue(pend_cal_a.resolved)
        # Visita ativa no calendário B preserva google_event_id!
        self.assertEqual(visit_b.google_event_id, 'shared-evt-id-123')

    def test_6_property_image_insert_failure_cleans_storage_and_auto_code_collision_retries(self):
        from io import BytesIO
        from PIL import Image
        from django.core.files.uploadedfile import SimpleUploadedFile

        def make_valid_png(name='foto_p8.png'):
            buf = BytesIO()
            Image.new('RGB', (640, 360), color=(30, 80, 140)).save(buf, format='PNG')
            buf.seek(0)
            return SimpleUploadedFile(name, buf.read(), content_type='image/png')

        prop_existing = Property.objects.create(
            code='AP0001',
            title='Existente Colisão Auto',
            neighborhood='Renascença',
            captured_by=self.agent_a,
        )

        # 1. Falha simulada no INSERT de PropertyImage remove arquivo recém-escrito do storage
        pimg = PropertyImage(property=prop_existing, image=make_valid_png('orphan_insert.png'), is_featured=True)
        orig_model_save = models.Model.save
        deleted_paths = []

        def fail_only_property_image_insert(self_obj, *args, **kwargs):
            if isinstance(self_obj, PropertyImage):
                raise IntegrityError('Erro simulado no INSERT da foto')
            return orig_model_save(self_obj, *args, **kwargs)

        with patch('core.models.properties._safe_delete_storage_file', side_effect=lambda st, fn: deleted_paths.append(fn) or (st.delete(fn) if st and fn else None)):
            with patch.object(models.Model, 'save', new=fail_only_property_image_insert):
                with self.assertRaises(IntegrityError):
                    pimg.save()

        self.assertEqual(len(deleted_paths), 1)
        self.assertTrue(deleted_paths[0].endswith('.jpg'))

        # 2. Colisão de código automático no form cria segundo imóvel com próximo código livre
        self.client.force_login(self.agent_a)
        res_create_auto = self.client.post(reverse('property_create'), {
            'code': 'AP0001',
            'code_mode': 'auto',
            'code_prefix': 'AP',
            'title': 'Segundo Imóvel Auto Colisão',
            'property_type': 'apartment',
            'transaction_type': 'sale',
            'status': 'available',
            'neighborhood': 'Calhau',
            'sale_price': '450000',
        })
        self.assertEqual(res_create_auto.status_code, 302)
        prop_second = Property.objects.get(title='Segundo Imóvel Auto Colisão')
        self.assertEqual(prop_second.code, 'AP0002')

        # 3. API POST /api/properties/ gera código sequencial ignorando entrada manual
        res_api_auto = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'title': 'API Auto Code P8',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'neighborhood': 'Ponta d Areia',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_api_auto.status_code, 201)
        self.assertEqual(res_api_auto.json()['code'], 'AP0003')

        res_api_manual_ignored = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'code': 'AP0001',
                'title': 'API Manual Ignorado P8',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'neighborhood': 'Calhau',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_api_manual_ignored.status_code, 201)
        self.assertEqual(res_api_manual_ignored.json()['code'], 'AP0004')

        # 4. Verificação dos guards do cropper JS (tamanho/MIME antes de objectURL e fallback sem DataTransfer)
        cropper_js = (Path(active_settings.BASE_DIR) / 'static' / 'js' / 'property_image_cropper.js').read_text(encoding='utf-8')
        self.assertIn('MAX_IMAGE_FILE_SIZE = 10 * 1024 * 1024', cropper_js)
        self.assertIn('ALLOWED_MIME_TYPES', cropper_js)
        self.assertIn('new FormData(form)', cropper_js)

    def test_7_database_cache_contention_preserves_counter_and_middleware_regexes(self):
        import uuid
        from datetime import datetime, timezone as dt_timezone
        from django.core.management import call_command
        from django.test import RequestFactory
        from core.security import _increment_database_cache_counter

        # 1. DatabaseCache sob contenção não sobrescreve contador maior com '1' nem muda expires
        table_name = f'test_p8_cache_{uuid.uuid4().hex[:8]}'
        with override_settings(
            CACHES={
                'default': {
                    'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                    'LOCATION': table_name,
                }
            }
        ):
            caches.close_all()
            call_command('createcachetable', table_name)
            try:
                backend = caches['default']
                q_table = connection.ops.quote_name(table_name)
                key = 'p8_contention_key'
                full_key = backend.make_and_validate_key(key)
                fixed_end_ts = 2_000_000_000.0
                expected_exp = datetime.fromtimestamp(int(fixed_end_ts), tz=dt_timezone.utc if active_settings.USE_TZ else None)
                encoded_existing = __import__('base64').b64encode(__import__('pickle').dumps(4, backend.pickle_protocol)).decode('latin1')

                with connection.cursor() as cur:
                    cur.execute(
                        f"INSERT INTO {q_table} ({connection.ops.quote_name('cache_key')}, {connection.ops.quote_name('value')}, {connection.ops.quote_name('expires')}) "
                        f'VALUES (%s, %s, %s)',
                        [full_key, encoded_existing, connection.ops.adapt_datetimefield_value(expected_exp)],
                    )

                orig_cursor_fn = connection.cursor

                class _ContentionCursorProxy:
                    def __init__(self, inner, state):
                        self._inner = inner
                        self._state = state

                    def __enter__(self):
                        self._inner.__enter__()
                        return self

                    def __exit__(self, exc_type, exc_val, exc_tb):
                        return self._inner.__exit__(exc_type, exc_val, exc_tb)

                    def execute(self, sql, params=None):
                        if 'UPDATE' in sql:
                            self._state['updates'] += 1
                            raise IntegrityError('simulação de contenção extrema')
                        return self._inner.execute(sql, params)

                    def fetchone(self):
                        return self._inner.fetchone()

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                state = {'updates': 0}
                with patch.object(
                    connection,
                    'cursor',
                    side_effect=lambda: _ContentionCursorProxy(orig_cursor_fn(), state),
                ):
                    result = _increment_database_cache_counter(backend, key, 60, window_end_ts=fixed_end_ts)

                self.assertEqual(result, 4)
                self.assertEqual(backend.get(key), 4)
                with connection.cursor() as cur:
                    cur.execute(f"SELECT expires FROM {q_table} WHERE cache_key = %s", [full_key])
                    raw_exp = cur.fetchone()[0]
                parsed_exp = datetime.fromisoformat(raw_exp) if isinstance(raw_exp, str) else raw_exp
                if active_settings.USE_TZ and parsed_exp.tzinfo is None:
                    parsed_exp = parsed_exp.replace(tzinfo=dt_timezone.utc)
                self.assertEqual(parsed_exp, expected_exp)
            finally:
                caches.close_all()
                with connection.cursor() as cur:
                    cur.execute(f'DROP TABLE IF EXISTS {connection.ops.quote_name(table_name)}')

        # 2. Regex estrita do ApprovedUserMiddleware (UUID no feed e inteiro exato em portal-media)
        unapproved = User.objects.create_user(username='p8_unapproved', password='StrongPassword!123')
        UserProfile.objects.create(user=unapproved, role='agent', is_approved=False)
        self.client.force_login(unapproved)

        # Caminhos malformados devem acionar o middleware e revogar a sessão (302 para /login/)
        self.assertEqual(self.client.get('/visits/feed/not-a-uuid.ics').status_code, 302)
        self.client.force_login(unapproved)
        self.assertEqual(self.client.get('/integrations/portal-media/abc/').status_code, 302)

        # Caminhos no formato oficial (UUID válido e ID numérico) permanecem isentos
        from core.middleware import ApprovedUserMiddleware
        valid_uuid = str(uuid.uuid4())
        self.assertTrue(ApprovedUserMiddleware._is_exempt_path(f'/visits/feed/{valid_uuid}.ics'))
        self.assertTrue(ApprovedUserMiddleware._is_exempt_path('/integrations/portal-media/123/'))
        self.assertFalse(ApprovedUserMiddleware._is_exempt_path('/integrations/portal-media/extra/123/'))
        self.assertFalse(ApprovedUserMiddleware._is_exempt_path('/visits/feed/1234.ics'))


class Phase9ReleaseHardeningTests(TestCase):
    """Testes de aceite da Fase 9: vinculados em leads, 404 sob lock, CNPJ na API, 0023/0025, calendar_id atômico, fallback code e DB cache."""

    def setUp(self):
        self.client = Client()
        self.team_alpha = Team.objects.create(name='Equipe Alfa P9', is_active=True)
        self.team_beta = Team.objects.create(name='Equipe Beta P9', is_active=True)

        self.manager = User.objects.create_user(username='p9_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True, team=self.team_alpha)

        self.agent_a = User.objects.create_user(username='p9_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_colleague = User.objects.create_user(username='p9_colleague_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_colleague, role='agent', is_approved=True, team=self.team_alpha)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 9', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo P9', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_1_lead_linked_properties_revoke_team_share_hides_from_drawer_htmx_and_api(self):
        prop_mine = Property.objects.create(
            code='P9MINE1',
            title='Apt Próprio P9',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            status='available',
            captured_by=self.agent_a,
        )
        prop_colleague = Property.objects.create(
            code='P9REVOK1',
            title='Cobertura Colega Revogável',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('650000.00'),
            neighborhood='Calhau',
            bedrooms=3,
            status='available',
            captured_by=self.agent_colleague,
            share_with_team=True,
        )
        buyer = Person.objects.create(name='Comprador P9', phone='98991112200', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead P9 Revogação',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            transaction_type='buy',
            property_type='apartment',
            budget=Decimal('700000.00'),
            agent=self.agent_a,
        )
        lead.interested_properties.add(prop_mine, prop_colleague)

        self.client.force_login(self.agent_a)

        # Enquanto compartilhado na equipe, aparece na gaveta e na API
        res_drawer_before = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead.id}))
        self.assertEqual(res_drawer_before.status_code, 200)
        self.assertContains(res_drawer_before, 'P9REVOK1')
        res_api_before = self.client.get(f'/api/leads/{lead.id}/')
        self.assertEqual(res_api_before.status_code, 200)
        self.assertIn(prop_colleague.id, res_api_before.json()['interested_properties'])

        # Revoga compartilhamento com a equipe (sem alterar M2M no banco)
        prop_colleague.share_with_team = False
        prop_colleague.save(update_fields=['share_with_team'])

        # Gaveta omite completamente código/título do imóvel revogado
        res_drawer_after = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead.id}))
        self.assertEqual(res_drawer_after.status_code, 200)
        self.assertContains(res_drawer_after, 'P9MINE1')
        self.assertNotContains(res_drawer_after, 'P9REVOK1')
        self.assertNotContains(res_drawer_after, 'Cobertura Colega Revogável')

        # POST de vínculo (ex.: alternando P9MINE1) também omite P9REVOK1 na resposta OOB
        res_post_after = self.client.post(
            reverse('lead_toggle_property_link', kwargs={'lead_id': lead.id, 'property_id': prop_mine.id}),
            {'action': 'link'},
        )
        self.assertEqual(res_post_after.status_code, 200)
        self.assertContains(res_post_after, 'P9MINE1')
        self.assertNotContains(res_post_after, 'P9REVOK1')
        self.assertNotContains(res_post_after, 'Cobertura Colega Revogável')

        # API REST de Lead também filtra interested_properties e interested_properties_details
        res_api_after = self.client.get(f'/api/leads/{lead.id}/')
        self.assertEqual(res_api_after.status_code, 200)
        api_payload = res_api_after.json()
        self.assertEqual(api_payload['interested_properties'], [prop_mine.id])
        self.assertEqual([d['code'] for d in api_payload['interested_properties_details']], ['P9MINE1'])

        # Agora transfere colega para Beta mantendo share_with_team=True -> também oculto
        prop_colleague.share_with_team = True
        prop_colleague.save(update_fields=['share_with_team'])
        self.agent_colleague.profile.team = self.team_beta
        self.agent_colleague.profile.save(update_fields=['team'])

        res_drawer_other_team = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead.id}))
        self.assertNotContains(res_drawer_other_team, 'P9REVOK1')

    def test_2_concurrent_delete_under_lock_returns_404_not_500(self):
        from core.views import PropertyLeadViewSet, PropertyViewSet

        prop = Property.objects.create(code='P9RACE01', title='Imóvel Race 404', neighborhood='Turu', captured_by=self.agent_a)
        buyer = Person.objects.create(name='Cliente Race P9', phone='98991112201', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Race 404',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )

        self.client.force_login(self.agent_a)

        # PropertyViewSet perform_update após deleção concorrente -> 404
        orig_prop_update = PropertyViewSet.perform_update

        def delete_prop_before_update(view_self, serializer):
            Property.objects.filter(pk=prop.pk).delete()
            return orig_prop_update(view_self, serializer)

        with patch.object(PropertyViewSet, 'perform_update', new=delete_prop_before_update):
            res_p_upd = self.client.patch(
                f'/api/properties/{prop.id}/',
                data=json.dumps({'title': 'Novo Título'}),
                content_type='application/json',
            )
        self.assertEqual(res_p_upd.status_code, 404)

        # PropertyViewSet perform_destroy após deleção concorrente -> 404
        prop2 = Property.objects.create(code='P9RACE02', title='Imóvel Race Del', neighborhood='Turu', captured_by=self.agent_a)
        orig_prop_destroy = PropertyViewSet.perform_destroy

        def delete_prop_before_destroy(view_self, instance):
            Property.objects.filter(pk=prop2.pk).delete()
            return orig_prop_destroy(view_self, instance)

        with patch.object(PropertyViewSet, 'perform_destroy', new=delete_prop_before_destroy):
            res_p_del = self.client.delete(f'/api/properties/{prop2.id}/')
        self.assertEqual(res_p_del.status_code, 404)

        # PropertyLeadViewSet perform_update e perform_destroy após deleção concorrente -> 404
        orig_lead_update = PropertyLeadViewSet.perform_update

        def delete_lead_before_update(view_self, serializer):
            PropertyLead.objects.filter(pk=lead.pk).delete()
            return orig_lead_update(view_self, serializer)

        with patch.object(PropertyLeadViewSet, 'perform_update', new=delete_lead_before_update):
            res_l_upd = self.client.patch(
                f'/api/leads/{lead.id}/',
                data=json.dumps({'title': 'Novo Título Lead'}),
                content_type='application/json',
            )
        self.assertEqual(res_l_upd.status_code, 404)

        lead2 = PropertyLead.objects.create(
            title='Lead Race Del 404',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        orig_lead_destroy = PropertyLeadViewSet.perform_destroy

        def delete_lead_before_destroy(view_self, instance):
            PropertyLead.objects.filter(pk=lead2.pk).delete()
            return orig_lead_destroy(view_self, instance)

        with patch.object(PropertyLeadViewSet, 'perform_destroy', new=delete_lead_before_destroy):
            res_l_del = self.client.delete(f'/api/leads/{lead2.id}/')
        self.assertEqual(res_l_del.status_code, 404)

    def test_3_api_persons_validates_alphanumeric_cnpj_check_digits_and_blind_index(self):
        from core.crypto import compute_blind_index

        self.client.force_login(self.agent_a)

        # CNPJ alfanumérico com DV inválido -> 400
        res_bad = self.client.post(
            '/api/persons/',
            data=json.dumps({
                'name': 'API Empresa DV Inválido',
                'phone': '(98) 99111-3300',
                'document': '12.ABC.345/01DE-99',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_bad.status_code, 400)
        self.assertFalse(Person.objects.filter(name='API Empresa DV Inválido').exists())

        # CPF com tamanho inválido -> 400
        res_bad_cpf = self.client.post(
            '/api/persons/',
            data=json.dumps({
                'name': 'API CPF Inválido',
                'phone': '(98) 99111-3301',
                'cpf': '12345',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_bad_cpf.status_code, 400)

        # CNPJ alfanumérico válido -> 201, normalizado, cifrado e pesquisável via HMAC
        res_ok = self.client.post(
            '/api/persons/',
            data=json.dumps({
                'name': 'API Construtora Alfa',
                'phone': '(98) 99111-3302',
                'document': '12abc34501de35',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 201)
        person = Person.objects.get(name='API Construtora Alfa')
        self.assertEqual(person.document, '12.ABC.345/01DE-35')
        self.assertIsNone(person.cpf)
        self.assertEqual(person.document_hash, compute_blind_index('12ABC34501DE35'))

        res_search = self.client.get(reverse('contact_list'), {'q': '12.ABC.345/01DE-35'})
        self.assertEqual(res_search.status_code, 200)
        self.assertContains(res_search, 'API Construtora Alfa')

    def test_4_0023_resumable_and_0025_convergent_migration_from_0b68df9(self):
        from types import SimpleNamespace
        from django.apps import apps as django_apps

        mod_0023 = importlib.import_module('core.migrations.0023_fase6_pending_calendar_unique_and_idempotent_backfill')
        mod_0025 = importlib.import_module('core.migrations.0025_fase9_visit_calendar_id_and_convergent_hardening')

        # 1. Reexecução da criação do índice da 0023 não falha quando já existe no banco
        sqlite_editor = SimpleNamespace(
            connection=connection,
            quote_name=connection.ops.quote_name,
        )
        mod_0023._ensure_pending_calendar_unique_index(django_apps, sqlite_editor)
        mod_0023._ensure_pending_calendar_unique_index(django_apps, sqlite_editor)

        # 2. 0025 garante defaults PostgreSQL + backfill + custódia divergente + reindexação HMAC em lotes
        executed_pg_sql = []

        class _FakePgCursor:
            def __init__(self):
                self._last_sql = ''

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_val, exc_tb):
                return False

            def execute(self, sql, params=None):
                self._last_sql = sql
                executed_pg_sql.append(sql)

            def fetchall(self):
                return []

        class _FakePgConn:
            vendor = 'postgresql'

            def cursor(self):
                return _FakePgCursor()

        fake_pg_editor = SimpleNamespace(
            connection=_FakePgConn(),
            quote_name=lambda ident: f'"{ident}"',
        )
        mod_0025._ensure_postgres_property_defaults(fake_pg_editor)
        for col in ('cep', 'external_features', 'observations', 'share_with_team', 'sun_position'):
            self.assertTrue(any(f'ALTER COLUMN "{col}" SET DEFAULT' in s for s in executed_pg_sql))
            self.assertTrue(any(f'ALTER COLUMN "{col}" SET NOT NULL' in s for s in executed_pg_sql))

        # Simula estado legado vindo de 0b68df9:
        # - custódia com current_holder=agent_a e current_visit apontando para visita do agent_colleague
        # - Property com zip_code e morning_sun sem cep/sun_position
        # - Person com document alfanumérico e document_hash vazio/desatualizado
        now = timezone.now()
        prop_leg = Property.objects.create(
            code='P9MIG01',
            title='Legado 0025',
            neighborhood='Calhau',
            captured_by=self.agent_a,
            zip_code='65075300',
            morning_sun=True,
        )
        Property.objects.filter(pk=prop_leg.pk).update(cep='', sun_position='')

        person_leg = Person.objects.create(
            name='Alfanumérico Legado 0025',
            phone='98991114400',
            document='12.ABC.345/01DE-35',
            assigned_agent=self.agent_a,
        )
        Person.objects.filter(pk=person_leg.pk).update(document_hash='stale_hash_0b68df9')

        lead_leg = PropertyLead.objects.create(
            title='Lead Mig 0025',
            client=person_leg,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        v_colleague = PropertyVisit.objects.create(
            lead=lead_leg,
            visit_property=prop_leg,
            agent=self.agent_colleague,
            scheduled_date=now,
            key_status='with_agent',
            key_withdrawn_at=now,
        )
        v_holder = PropertyVisit.objects.create(
            lead=lead_leg,
            visit_property=prop_leg,
            agent=self.agent_a,
            scheduled_date=now - timedelta(hours=1),
            key_status='with_agent',
            key_withdrawn_at=now - timedelta(hours=1),
        )
        custody_div = PropertyKeyCustody.objects.create(
            property=prop_leg,
            status='with_agent',
            current_holder=self.agent_a,
            current_visit=v_colleague,
            withdrawn_at=now,
        )

        # Executa 0025 completa (e reexecuta para confirmar idempotência)
        mod_0025.convergent_hardening_0025(django_apps, sqlite_editor)
        mod_0025.convergent_hardening_0025(django_apps, sqlite_editor)

        prop_leg.refresh_from_db()
        self.assertEqual(prop_leg.cep, '65075-300')
        self.assertEqual(prop_leg.sun_position, 'morning_sun')

        custody_div.refresh_from_db()
        v_colleague.refresh_from_db()
        v_holder.refresh_from_db()
        self.assertEqual(custody_div.current_visit_id, v_holder.id)
        self.assertEqual(v_holder.key_status, 'with_agent')
        self.assertEqual(v_colleague.key_status, 'returned')

        person_leg.refresh_from_db()
        from core.crypto import compute_blind_index
        self.assertEqual(person_leg.document_hash, compute_blind_index('12ABC34501DE35'))

    def test_5_concurrent_calendar_switch_a_to_b_preserves_visit_references(self):
        from core.calendar_sync import resolve_pending_calendar_deletions

        buyer = Person.objects.create(name='Cliente Cal P9', phone='98991115500', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Cal P9',
            client=buyer,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(code='P9CAL01', title='Imóvel Cal P9', neighborhood='Calhau', captured_by=self.agent_a)
        integration = CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='tok-p9',
            google_refresh_token='ref-p9',
            google_calendar_id='cal-B',
        )
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            google_event_id='evt-p9-1',
            google_calendar_id='cal-A',
        )
        pend = PendingCalendarDeletion.objects.create(
            user=self.agent_a,
            visit=visit,
            google_event_id='evt-p9-1',
            calendar_id='cal-A',
            reason='calendar_switch',
            resolved=False,
        )

        # Simula troca concorrente de calendário A -> B na visita entre exclusão remota e atualização local
        def switch_visit_to_cal_b():
            PropertyVisit.objects.filter(pk=visit.pk).update(google_calendar_id='cal-B')
            return None

        mock_delete_call = MagicMock()
        mock_delete_call.execute.side_effect = switch_visit_to_cal_b
        mock_events = MagicMock()
        mock_events.delete.return_value = mock_delete_call
        mock_service = MagicMock()
        mock_service.events.return_value = mock_events

        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service, integration)):
            resolved = resolve_pending_calendar_deletions(user=self.agent_a)

        self.assertEqual(resolved, 1)
        pend.refresh_from_db()
        visit.refresh_from_db()
        self.assertTrue(pend.resolved)
        self.assertEqual(visit.google_event_id, 'evt-p9-1')
        self.assertEqual(visit.google_calendar_id, 'cal-B')

        # Quando a pendência corresponde exatamente ao calendário B ainda gravado na visita, ambos são limpos
        pend_b = PendingCalendarDeletion.objects.create(
            user=self.agent_a,
            visit=visit,
            google_event_id='evt-p9-1',
            calendar_id='cal-B',
            reason='visit_canceled',
            resolved=False,
        )
        mock_delete_ok = MagicMock()
        mock_delete_ok.execute.return_value = None
        mock_events.delete.return_value = mock_delete_ok
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_service, integration)):
            resolved_b = resolve_pending_calendar_deletions(user=self.agent_a)

        self.assertEqual(resolved_b, 1)
        pend_b.refresh_from_db()
        visit.refresh_from_db()
        self.assertTrue(pend_b.resolved)
        self.assertIsNone(visit.google_event_id)
        self.assertEqual(visit.google_calendar_id, '')

    def test_6_patch_code_ignored_immutable_and_fallback_code_preserves_numeric_sequence(self):
        prop1 = Property.objects.create(code='AP0001', title='AP 1', neighborhood='Calhau', captured_by=self.agent_a)
        Property.objects.create(code='AP0002', title='AP 2', neighborhood='Calhau', captured_by=self.agent_a)

        self.client.force_login(self.agent_a)

        # PATCH tentando limpar/forjar code ignora o campo mantendo AP0001 imutável
        res_empty_patch = self.client.patch(
            f'/api/properties/{prop1.id}/',
            data=json.dumps({'code': '   ', 'title': 'AP 1 Atualizado'}),
            content_type='application/json',
        )
        self.assertEqual(res_empty_patch.status_code, 200)
        prop1.refresh_from_db()
        self.assertEqual(prop1.code, 'AP0001')
        self.assertEqual(prop1.title, 'AP 1 Atualizado')

        # Colisão extrema repetida aciona _generate_unique_property_code sem poluir sequência (próximo continua AP0003)
        with patch('core.models.properties.PropertyCodeSequence.allocate_next_code', return_value='AP0001'):
            res_fallback = self.client.post(
                '/api/properties/',
                data=json.dumps({
                    'title': 'Fallback Colisão Extrema',
                    'property_type': 'apartment',
                    'transaction_type': 'sale',
                    'neighborhood': 'Renascença',
                }),
                content_type='application/json',
            )
        self.assertEqual(res_fallback.status_code, 201)
        fallback_code = res_fallback.json()['code']
        self.assertRegex(fallback_code, r'^AP-R[0-9A-F]{6,}$')

        # Próxima sugestão sequencial real não salta para AP123457: continua AP0003!
        self.assertEqual(Property.get_next_code_for_prefix('AP', organization=prop1.organization_id), 'AP0003')

    def test_7_middleware_rejects_unicode_digits_database_cache_no_undercount_and_cropper_guards(self):
        import uuid
        from datetime import datetime, timezone as dt_timezone
        from django.core.management import call_command
        from core.middleware import ApprovedUserMiddleware
        from core.security import _increment_database_cache_counter

        # 1. Middleware aceita apenas dígitos ASCII (rejeita dígitos Árabe-Índicos / Unicode)
        self.assertTrue(ApprovedUserMiddleware._is_exempt_path('/integrations/portal-media/123/'))
        self.assertFalse(ApprovedUserMiddleware._is_exempt_path('/integrations/portal-media/١٢٣/'))

        unapproved = User.objects.create_user(username='p9_unapproved', password='StrongPassword!123')
        UserProfile.objects.create(user=unapproved, role='agent', is_approved=False)
        self.client.force_login(unapproved)
        self.assertEqual(self.client.get('/integrations/portal-media/١٢٣/').status_code, 302)

        # 2. Fallback do DatabaseCache após 5 falhas no loop executa o último UPDATE incrementando (sem subcontar nem deslocar expires)
        table_name = f'test_p9_cache_{uuid.uuid4().hex[:8]}'
        with override_settings(
            CACHES={
                'default': {
                    'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                    'LOCATION': table_name,
                }
            }
        ):
            caches.close_all()
            call_command('createcachetable', table_name)
            try:
                backend = caches['default']
                q_table = connection.ops.quote_name(table_name)
                key = 'p9_fallback_inc_key'
                full_key = backend.make_and_validate_key(key)
                fixed_end_ts = 2_000_000_000.0
                expected_exp = datetime.fromtimestamp(int(fixed_end_ts), tz=dt_timezone.utc if active_settings.USE_TZ else None)
                encoded_existing = __import__('base64').b64encode(__import__('pickle').dumps(4, backend.pickle_protocol)).decode('latin1')

                with connection.cursor() as cur:
                    cur.execute(
                        f"INSERT INTO {q_table} ({connection.ops.quote_name('cache_key')}, {connection.ops.quote_name('value')}, {connection.ops.quote_name('expires')}) "
                        f'VALUES (%s, %s, %s)',
                        [full_key, encoded_existing, connection.ops.adapt_datetimefield_value(expected_exp)],
                    )

                orig_cursor_fn = connection.cursor

                class _LoopFailFallbackPassCursorProxy:
                    def __init__(self, inner, state):
                        self._inner = inner
                        self._state = state

                    def __enter__(self):
                        self._inner.__enter__()
                        return self

                    def __exit__(self, exc_type, exc_val, exc_tb):
                        return self._inner.__exit__(exc_type, exc_val, exc_tb)

                    def execute(self, sql, params=None):
                        if 'UPDATE' in sql and self._state['updates'] < 5:
                            self._state['updates'] += 1
                            raise IntegrityError('simulação de contenção nas 5 tentativas do loop')
                        return self._inner.execute(sql, params)

                    def fetchone(self):
                        return self._inner.fetchone()

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                state = {'updates': 0}
                with patch.object(
                    connection,
                    'cursor',
                    side_effect=lambda: _LoopFailFallbackPassCursorProxy(orig_cursor_fn(), state),
                ):
                    result = _increment_database_cache_counter(backend, key, 60, window_end_ts=fixed_end_ts)

                self.assertEqual(state['updates'], 5)
                self.assertEqual(result, 5)
                self.assertEqual(backend.get(key), 5)
                with connection.cursor() as cur:
                    cur.execute(f"SELECT expires FROM {q_table} WHERE cache_key = %s", [full_key])
                    raw_exp = cur.fetchone()[0]
                parsed_exp = datetime.fromisoformat(raw_exp) if isinstance(raw_exp, str) else raw_exp
                if active_settings.USE_TZ and parsed_exp.tzinfo is None:
                    parsed_exp = parsed_exp.replace(tzinfo=dt_timezone.utc)
                self.assertEqual(parsed_exp, expected_exp)
            finally:
                caches.close_all()
                with connection.cursor() as cur:
                    cur.execute(f'DROP TABLE IF EXISTS {connection.ops.quote_name(table_name)}')

        # 3. Cropper JS valida dimensões/pixels (8000x8000 / 25 MP) e bloqueia duplo submit
        cropper_js = (Path(active_settings.BASE_DIR) / 'static' / 'js' / 'property_image_cropper.js').read_text(encoding='utf-8')
        self.assertIn('MAX_IMAGE_DIMENSION = 8000', cropper_js)
        self.assertIn('MAX_IMAGE_PIXELS = 25000000', cropper_js)
        self.assertIn('if (isSubmittingFallback) {\n                event.preventDefault();\n                return;\n            }', cropper_js)


class SecurityAuditA1A2A3Tests(TestCase):
    """Testes de aceitação para A1 (carteira em Agenda/Chaves/Tarefas), A2 (exclusão segura/arquivamento) e A3 (Google Calendar origem/404)."""

    def setUp(self):
        self.client = Client()
        self.team_alpha = Team.objects.create(name='Equipe Alfa Aud', is_active=True)
        self.team_beta = Team.objects.create(name='Equipe Beta Aud', is_active=True)

        self.manager = User.objects.create_user(username='aud_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True, team=self.team_alpha)

        self.agent_a = User.objects.create_user(username='aud_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_colleague = User.objects.create_user(username='aud_colleague', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_colleague, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_outsider = User.objects.create_user(username='aud_outsider', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_outsider, role='agent', is_approved=True, team=self.team_beta)

        self.pipeline = Pipeline.objects.create(name='Funil Aud A123', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo Aud', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_a1_agenda_key_withdrawal_and_tasks_enforce_property_scope(self):
        prop_own = Property.objects.create(
            code='A1OWN1',
            title='Imóvel Próprio A',
            neighborhood='Calhau',
            sale_price=500000,
            captured_by=self.agent_a,
            share_with_team=False,
        )
        prop_shared = Property.objects.create(
            code='A1SHR1',
            title='Imóvel Compartilhado Equipe Alfa',
            neighborhood='Ponta dAreia',
            sale_price=750000,
            captured_by=self.agent_colleague,
            share_with_team=True,
        )
        prop_outsider = Property.objects.create(
            code='A1OUT1',
            title='Imóvel Equipe Beta Privado',
            neighborhood='Turu',
            sale_price=420000,
            captured_by=self.agent_outsider,
            share_with_team=True,
        )
        person_a = Person.objects.create(name='Cliente A1', phone='98981110011', assigned_agent=self.agent_a)
        lead_a = PropertyLead.objects.create(
            title='Lead A1',
            client=person_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )

        self.client.force_login(self.agent_a)

        # 1. Seletores da Agenda e Tarefas exibem próprio e compartilhado da equipe, ocultando outra equipe
        for list_url in (reverse('visit_schedule'), reverse('task_list')):
            res = self.client.get(list_url)
            self.assertEqual(res.status_code, 200)
            available_ids = set(res.context['available_properties'].values_list('id', flat=True))
            self.assertIn(prop_own.id, available_ids)
            self.assertIn(prop_shared.id, available_ids)
            self.assertNotIn(prop_outsider.id, available_ids)

        visit_date = (timezone.localdate() + timedelta(days=2)).isoformat()

        # 2. Bloqueia agendamento pela Agenda para imóvel de outra equipe (com e sem retirada de chave)
        res_sched_out = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead_a.id,
            'property_id': prop_outsider.id,
            'scheduled_date_date': visit_date,
            'scheduled_date_time': '10:00',
            'key_status': 'concierge',
        })
        self.assertEqual(res_sched_out.status_code, 403)
        res_sched_out_key = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead_a.id,
            'property_id': prop_outsider.id,
            'scheduled_date_date': visit_date,
            'scheduled_date_time': '11:00',
            'key_status': 'with_agent',
        })
        self.assertEqual(res_sched_out_key.status_code, 403)
        self.assertFalse(PropertyVisit.objects.filter(visit_property=prop_outsider).exists())
        self.assertFalse(PropertyKeyCustody.objects.filter(property=prop_outsider, status='with_agent').exists())

        # 3. Bloqueia agendamento pela Gaveta e gravação de Tarefa para imóvel de outra equipe
        res_drawer_out = self.client.post(
            reverse('visit_create_from_lead', kwargs={'lead_id': lead_a.id}),
            {
                'property_id': prop_outsider.id,
                'scheduled_date_date': visit_date,
                'scheduled_date_time': '14:00',
            },
        )
        self.assertEqual(res_drawer_out.status_code, 403)

        res_task_out = self.client.post(reverse('task_create'), {
            'title': 'Tarefa indevida outra equipe',
            'due_date_date': visit_date,
            'due_date_time': '15:00',
            'lead_id': lead_a.id,
            'property_id': prop_outsider.id,
        })
        self.assertEqual(res_task_out.status_code, 403)
        self.assertFalse(Activity.objects.filter(title='Tarefa indevida outra equipe').exists())

        res_task_missing = self.client.post(reverse('task_create'), {
            'title': 'Tarefa imóvel inexistente',
            'due_date_date': visit_date,
            'due_date_time': '15:30',
            'lead_id': lead_a.id,
            'property_id': 999999,
        })
        self.assertEqual(res_task_missing.status_code, 400)

        # 4. Bloqueia retirada de chave em visita existente caso o compartilhamento tenha sido revogado posteriormente
        stale_visit = PropertyVisit.objects.create(
            lead=lead_a,
            visit_property=prop_shared,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=3),
            status='scheduled',
        )
        prop_shared.share_with_team = False
        prop_shared.save(update_fields=['share_with_team'])

        res_key_revoked = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': stale_visit.id}),
            {'action_type': 'withdraw'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_key_revoked.status_code, 403)
        self.assertFalse(PropertyKeyCustody.objects.filter(property=prop_shared, status='with_agent').exists())

        # Restaura compartilhamento -> imóvel próprio e compartilhado autorizados permitem visita, chave e tarefa
        prop_shared.share_with_team = True
        prop_shared.save(update_fields=['share_with_team'])

        res_sched_shared = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead_a.id,
            'property_id': prop_shared.id,
            'scheduled_date_date': visit_date,
            'scheduled_date_time': '16:00',
            'key_status': 'with_agent',
        })
        self.assertEqual(res_sched_shared.status_code, 302)
        self.assertTrue(PropertyKeyCustody.objects.filter(property=prop_shared, status='with_agent').exists())

        res_own_drawer = self.client.post(
            reverse('visit_create_from_lead', kwargs={'lead_id': lead_a.id}),
            {
                'property_id': prop_own.id,
                'scheduled_date_date': visit_date,
                'scheduled_date_time': '17:00',
            },
        )
        self.assertIn(res_own_drawer.status_code, (302,))
        self.assertTrue(PropertyVisit.objects.filter(visit_property=prop_own).exists())

        res_task_shared = self.client.post(reverse('task_create'), {
            'title': 'Follow-up imóvel compartilhado',
            'due_date_date': visit_date,
            'due_date_time': '18:00',
            'lead_id': lead_a.id,
            'property_id': prop_shared.id,
        })
        self.assertEqual(res_task_shared.status_code, 302)
        self.assertTrue(Activity.objects.filter(title='Follow-up imóvel compartilhado', related_property=prop_shared).exists())

    def test_a2_property_delete_protects_active_custody_and_archives_history_in_api_and_admin(self):
        from django.contrib import admin
        from django.contrib.messages.storage.fallback import FallbackStorage
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.db.models.deletion import ProtectedError
        from django.test import RequestFactory
        from core.admin import PropertyAdmin
        from core.models import return_property_key, withdraw_property_key

        person = Person.objects.create(name='Cliente A2', phone='98982220022', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead A2', client=person, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )
        prop_active_key = Property.objects.create(
            code='A2ACTV', title='Imóvel Chave Ativa', neighborhood='Calhau', captured_by=self.agent_a
        )
        prop_history = Property.objects.create(
            code='A2HIST', title='Imóvel Com Histórico', neighborhood='Renascença', captured_by=self.agent_a
        )
        prop_clean = Property.objects.create(
            code='A2CLN', title='Imóvel Limpo Sem Histórico', neighborhood='Turu', captured_by=self.agent_a
        )

        visit_active = PropertyVisit.objects.create(
            lead=lead, visit_property=prop_active_key, agent=self.agent_a, scheduled_date=timezone.now() + timedelta(days=1)
        )
        withdraw_property_key(prop_active_key, holder=self.agent_a, actor=self.agent_a, visit=visit_active)

        visit_hist = PropertyVisit.objects.create(
            lead=lead, visit_property=prop_history, agent=self.agent_a, scheduled_date=timezone.now() + timedelta(days=2)
        )
        withdraw_property_key(prop_history, holder=self.agent_a, actor=self.agent_a, visit=visit_hist)
        return_property_key(prop_history, actor=self.agent_a, visit=visit_hist)

        # 1. Proteção PROTECT no ORM impede deleção física silenciosa em cascata
        with self.assertRaises(ProtectedError):
            prop_active_key.delete()

        # 2. API bloqueia exclusão enquanto houver custódia ativa (409 Conflict)
        self.client.force_login(self.agent_a)
        res_api_blocked = self.client.delete(f'/api/properties/{prop_active_key.id}/')
        self.assertEqual(res_api_blocked.status_code, 409)
        self.assertTrue(Property.objects.filter(pk=prop_active_key.pk).exists())
        self.assertTrue(PropertyVisit.objects.filter(pk=visit_active.pk).exists())
        self.assertTrue(PropertyKeyCustody.objects.filter(property=prop_active_key, status='with_agent').exists())
        self.assertEqual(PropertyKeyMovement.objects.filter(property=prop_active_key).count(), 1)

        # 3. API arquiva/inativa imóvel com histórico operacional sem custódia ativa, preservando registros
        res_api_archive = self.client.delete(f'/api/properties/{prop_history.id}/')
        self.assertEqual(res_api_archive.status_code, 200)
        self.assertTrue(res_api_archive.json()['archived'])
        prop_history.refresh_from_db()
        self.assertEqual(prop_history.status, 'inactive')
        self.assertTrue(PropertyVisit.objects.filter(pk=visit_hist.pk).exists())
        self.assertEqual(PropertyKeyMovement.objects.filter(property=prop_history).count(), 2)

        # 4. API exclui fisicamente imóvel limpo (sem visitas nem movimentações)
        res_api_clean = self.client.delete(f'/api/properties/{prop_clean.id}/')
        self.assertEqual(res_api_clean.status_code, 204)
        self.assertFalse(Property.objects.filter(pk=prop_clean.pk).exists())

        # 5. Admin individual e ação em massa respeitam exatamente as mesmas regras
        prop_admin_hist = Property.objects.create(
            code='A2ADMH', title='Imóvel Admin Histórico', neighborhood='Cohajap', captured_by=self.agent_a
        )
        PropertyVisit.objects.create(
            lead=lead, visit_property=prop_admin_hist, agent=self.agent_a, scheduled_date=timezone.now() + timedelta(days=3)
        )

        prop_admin = PropertyAdmin(Property, admin.site)
        rf = RequestFactory()

        def _make_admin_req(path='/admin/core/property/'):
            req = rf.post(path)
            req.user = self.manager
            SessionMiddleware(lambda r: None).process_request(req)
            req.session.save()
            req._messages = FallbackStorage(req)
            return req

        req_ind_block = _make_admin_req()
        prop_admin.delete_model(req_ind_block, prop_active_key)
        self.assertTrue(Property.objects.filter(pk=prop_active_key.pk).exists())
        msgs_block = [m.message for m in req_ind_block._messages]
        self.assertTrue(any('custódia ativa' in m.lower() for m in msgs_block))

        req_bulk = _make_admin_req()
        qs_bulk = Property.objects.filter(pk__in=[prop_active_key.pk, prop_admin_hist.pk])
        prop_admin.delete_queryset(req_bulk, qs_bulk)
        prop_admin_hist.refresh_from_db()
        self.assertEqual(prop_admin_hist.status, 'inactive')
        self.assertTrue(Property.objects.filter(pk=prop_active_key.pk).exists())
        self.assertTrue(PropertyVisit.objects.filter(visit_property=prop_admin_hist).exists())
        bulk_msgs = [m.message for m in req_bulk._messages]
        self.assertTrue(any('custódia ativa' in m.lower() for m in bulk_msgs))
        self.assertTrue(any('arquivado' in m.lower() for m in bulk_msgs))

    def test_a3_calendar_preserves_origin_calendar_across_switch_signal_and_legacy_404(self):
        from unittest.mock import MagicMock
        from core.calendar_sync import (
            anonymize_person_google_calendar_events,
            delete_visit_from_google,
            resolve_pending_calendar_deletions,
        )

        integration = CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='tok-a3',
            google_refresh_token='ref-a3',
            google_calendar_id='cal-B',  # Usuário trocou de cal-A -> cal-B
        )
        prop = Property.objects.create(code='A3GCAL', title='Casa A3 Calendar', neighborhood='Calhau', captured_by=self.agent_a)
        person = Person.objects.create(name='Titular A3 Calendar', phone='98983330033', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead A3', client=person, pipeline=self.pipeline, stage=self.stage_open, agent=self.agent_a
        )

        # Caso 1: Visita criada originalmente no cal-A após troca da integração para cal-B
        visit_cal_a = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            google_event_id='evt-origin-a',
            google_calendar_id='cal-A',
        )

        mock_svc = MagicMock()
        mock_svc.events.return_value.delete.return_value.execute.return_value = {}
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_svc, integration)):
            res_anon = anonymize_person_google_calendar_events(person)

        self.assertEqual(res_anon['status'], 'completed')
        self.assertEqual(res_anon['removed'], 1)
        mock_svc.events.return_value.delete.assert_called_once_with(calendarId='cal-A', eventId='evt-origin-a')
        visit_cal_a.refresh_from_db()
        self.assertIsNone(visit_cal_a.google_event_id)
        self.assertEqual(visit_cal_a.google_calendar_id, '')

        # Caso 2: Registro legado (google_calendar_id='') recebendo 404 NÃO marca completed e mantém pendência
        visit_legacy = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=2),
            google_event_id='evt-legacy-404',
            google_calendar_id='',
        )
        err_404 = RuntimeError('Not Found')
        err_404.resp = type('Resp', (), {'status': 404})()

        mock_svc_404 = MagicMock()
        mock_svc_404.events.return_value.delete.return_value.execute.side_effect = err_404
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_svc_404, integration)):
            res_legacy = anonymize_person_google_calendar_events(person)

        self.assertEqual(res_legacy['status'], 'pending_external_cleanup')
        self.assertEqual(res_legacy['removed'], 0)
        visit_legacy.refresh_from_db()
        self.assertEqual(visit_legacy.google_event_id, 'evt-legacy-404')
        pending_legacy = PendingCalendarDeletion.objects.get(
            user=self.agent_a,
            google_event_id='evt-legacy-404',
            resolved=False,
        )
        self.assertFalse(pending_legacy.origin_calendar_confirmed)
        self.assertEqual(pending_legacy.calendar_id, 'cal-B')

        # Retentativa com novo 404 em pendência legada também mantém resolved=False
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_svc_404, integration)):
            resolved_cnt = resolve_pending_calendar_deletions(self.agent_a)
        self.assertEqual(resolved_cnt, 0)
        pending_legacy.refresh_from_db()
        self.assertFalse(pending_legacy.resolved)

        # Limpa pendência legada para o próximo subcaso
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_svc, integration)):
            ok_direct = delete_visit_from_google(
                self.agent_a,
                'evt-legacy-direct-404',
                visit=visit_legacy,
                origin_calendar_confirmed=False,
            )
            self.assertTrue(ok_direct)

        # Caso 3: Signal post_delete de visita criada em cal-A (com integração em cal-B) preserva trio e deleta em cal-A
        visit_to_delete = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=3),
            google_event_id='evt-signal-del-a',
            google_calendar_id='cal-A',
        )
        mock_svc.events.return_value.delete.reset_mock()
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_svc, integration)):
            with self.captureOnCommitCallbacks(execute=True):
                visit_to_delete.delete()

        mock_svc.events.return_value.delete.assert_called_once_with(
            calendarId='cal-A',
            eventId='evt-signal-del-a',
        )


class SecurityAuditA4A5Tests(TestCase):
    """Testes de aceitação para A4 (isolamento WhatsApp, Ficha de Contato e Admin de Leads) e A5 (sigilo de comissão no Dashboard)."""

    def setUp(self):
        self.client = Client()
        self.team_alpha = Team.objects.create(name='Equipe Alfa A45', is_active=True)
        self.team_beta = Team.objects.create(name='Equipe Beta A45', is_active=True)

        self.manager = User.objects.create_user(username='a45_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True, team=self.team_alpha)

        self.agent_a = User.objects.create_user(
            username='a45_agent_a',
            password='StrongPassword!123',
            is_staff=True,
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_colleague = User.objects.create_user(username='a45_colleague', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_colleague, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_outsider = User.objects.create_user(username='a45_outsider', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_outsider, role='agent', is_approved=True, team=self.team_beta)

        self.pipeline = Pipeline.objects.create(name='Funil A45', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Em Negociação', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_a4_whatsapp_contact_detail_and_lead_admin_hide_cross_team_properties(self):
        from django.contrib import admin
        from django.test import RequestFactory
        from core.admin import PropertyLeadAdmin

        owner_a = Person.objects.create(
            name='Proprietário Misto A4',
            phone='98987770011',
            assigned_agent=self.agent_a,
        )
        prop_own = Property.objects.create(
            code='A4OWN01',
            title='Cobertura Própria A',
            neighborhood='Calhau',
            sale_price=950000,
            owner=owner_a,
            captured_by=self.agent_a,
            share_with_team=False,
        )
        prop_shared = Property.objects.create(
            code='A4SHR01',
            title='Apt Compartilhado Equipe Alfa',
            neighborhood='Ponta dAreia',
            sale_price=650000,
            owner=owner_a,
            captured_by=self.agent_colleague,
            share_with_team=True,
        )
        prop_outsider = Property.objects.create(
            code='A4OUT99',
            title='Mansão Secreta Equipe Beta',
            neighborhood='Bairro Restrito Beta',
            sale_price=3456000,
            owner=owner_a,
            captured_by=self.agent_outsider,
            share_with_team=True,
            share_owner_contact=True,
        )

        # 1. Tela de templates WhatsApp não expõe imóveis de outra equipe no HTML
        self.client.force_login(self.agent_a)
        res_wa = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_wa.status_code, 200)
        wa_html = res_wa.content.decode('utf-8')
        self.assertIn('A4OWN01', wa_html)
        self.assertIn('A4SHR01', wa_html)
        self.assertNotIn('A4OUT99', wa_html)
        self.assertNotIn('Mansão Secreta Equipe Beta', wa_html)
        self.assertNotIn('Bairro Restrito Beta', wa_html)

        # 2. Ficha de Contato não lista imóvel de outra equipe mesmo com share_owner_contact=True
        res_contact = self.client.get(reverse('contact_detail', kwargs={'pk': owner_a.id}))
        self.assertEqual(res_contact.status_code, 200)
        contact_html = res_contact.content.decode('utf-8')
        self.assertIn('A4OWN01', contact_html)
        self.assertIn('A4SHR01', contact_html)
        self.assertNotIn('A4OUT99', contact_html)
        self.assertNotIn('Mansão Secreta Equipe Beta', contact_html)

        # 3. Admin de Leads filtra seletor, rejeita ID forjado e preserva vínculo legado oculto
        from django.contrib.auth.models import Permission

        lead_perms = Permission.objects.filter(
            codename__in=['view_propertylead', 'add_propertylead', 'change_propertylead', 'view_property']
        )
        self.agent_a.user_permissions.add(*lead_perms)
        self.agent_a = User.objects.get(pk=self.agent_a.pk)

        lead_a = PropertyLead.objects.create(
            title='Lead Admin A4',
            client=owner_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=800000,
        )
        lead_a.interested_properties.add(prop_own, prop_outsider)

        lead_admin = PropertyLeadAdmin(PropertyLead, admin.site)
        rf = RequestFactory()
        req_get = rf.get(f'/admin/core/propertylead/{lead_a.id}/change/')
        req_get.user = self.agent_a
        form_cls = lead_admin.get_form(req_get, obj=lead_a, change=True)
        form_get = form_cls(instance=lead_a)

        m2m_qs_ids = set(form_get.fields['interested_properties'].queryset.values_list('id', flat=True))
        self.assertIn(prop_own.id, m2m_qs_ids)
        self.assertIn(prop_shared.id, m2m_qs_ids)
        self.assertNotIn(prop_outsider.id, m2m_qs_ids)
        self.assertEqual(form_get.initial.get('interested_properties'), [prop_own.id])

        # Tentativa forjada de submeter prop_outsider no Admin é rejeitada na validação do servidor
        post_forged = {
            'title': lead_a.title,
            'client': str(owner_a.id),
            'pipeline': str(self.pipeline.id),
            'stage': str(self.stage_open.id),
            'agent': str(self.agent_a.id),
            'transaction_type': lead_a.transaction_type,
            'property_type': lead_a.property_type,
            'preferred_location': '',
            'budget': '800000.00',
            'origin': lead_a.origin,
            'status': lead_a.status,
            'last_contact_at_0': timezone.localdate().isoformat(),
            'last_contact_at_1': '12:00:00',
            'notes': '',
            'loss_reason': '',
            'lost_reason': '',
            'interested_properties': [str(prop_own.id), str(prop_outsider.id)],
        }
        req_post = rf.post(f'/admin/core/propertylead/{lead_a.id}/change/', data=post_forged)
        req_post.user = self.agent_a
        form_forged = lead_admin.get_form(req_post, obj=lead_a, change=True)(data=post_forged, instance=lead_a)
        self.assertFalse(form_forged.is_valid())
        self.assertIn('interested_properties', form_forged.errors)

        # Submissão legítima sem prop_outsider preserva vínculo legado oculto sem vazamento
        post_valid = {**post_forged, 'interested_properties': [str(prop_shared.id)]}
        form_valid = lead_admin.get_form(req_post, obj=lead_a, change=True)(data=post_valid, instance=lead_a)
        self.assertTrue(form_valid.is_valid(), form_valid.errors)
        saved_obj = form_valid.save(commit=False)
        lead_admin.save_model(req_post, saved_obj, form_valid, change=True)
        form_valid.save_m2m()
        lead_admin.save_related(req_post, form_valid, [], change=True)
        lead_a.refresh_from_db()
        self.assertTrue(lead_a.interested_properties.filter(pk=prop_shared.pk).exists())
        self.assertTrue(lead_a.interested_properties.filter(pk=prop_outsider.pk).exists())

        # 4. Renderização de mensagem WhatsApp (modelo + view) ignora imóvel não visível ao usuário atual
        lead_only_hidden = PropertyLead.objects.create(
            title='Lead Vínculo Revogado',
            client=owner_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=900000,
        )
        lead_only_hidden.interested_properties.add(prop_outsider)

        tpl = WhatsAppTemplate.objects.create(
            title='Tpl A4 Render',
            category='match',
            content='Código={codigo_imovel} Título={titulo_imovel} Bairro={bairro}',
            is_global=True,
            is_active=True,
        )
        rendered_hidden = tpl.render_text(lead_only_hidden, user=self.agent_a)
        self.assertNotIn('A4OUT99', rendered_hidden)
        self.assertNotIn('Mansão Secreta Equipe Beta', rendered_hidden)
        self.assertNotIn('Bairro Restrito Beta', rendered_hidden)
        self.assertIn('imóvel selecionado', rendered_hidden)

        rendered_explicit_hidden = tpl.render_text(lead_only_hidden, property_obj=prop_outsider, user=self.agent_a)
        self.assertNotIn('A4OUT99', rendered_explicit_hidden)
        self.assertNotIn('Mansão Secreta Equipe Beta', rendered_explicit_hidden)

        res_wa_redirect = self.client.post(
            reverse('lead_template_message', kwargs={'lead_id': lead_only_hidden.id, 'template_id': tpl.id})
        )
        self.assertEqual(res_wa_redirect.status_code, 302)
        self.assertNotIn('A4OUT99', res_wa_redirect['Location'])

    def test_a5_dashboard_protects_private_property_commission_and_allows_authorized_views(self):
        client_a5 = Person.objects.create(
            name='Cliente A5 Dashboard',
            phone='98988880044',
            assigned_agent=self.agent_a,
        )
        # Imóvel de outro captador (colega) compartilhado com a equipe, porém comissão 6% privada
        prop_private_comm = Property.objects.create(
            code='A5PRIV1',
            title='Imóvel Comissão Privada Colega',
            neighborhood='Calhau',
            sale_price=Decimal('1000000.00'),
            agreed_commission_rate=Decimal('6.00'),
            captured_by=self.agent_colleague,
            share_with_team=True,
        )
        lead_no_own_rate = PropertyLead.objects.create(
            title='Lead Sem Taxa Própria',
            client=client_a5,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('1000000.00'),
            commission_rate=None,
            status='open',
        )
        lead_no_own_rate.interested_properties.add(prop_private_comm)

        # 1. Corretor A NÃO recebe R$ 60.000,00 nem vaza a taxa privada do colega no Dashboard
        self.client.force_login(self.agent_a)
        res_agent = self.client.get(reverse('dashboard'))
        self.assertEqual(res_agent.status_code, 200)
        self.assertEqual(res_agent.context['comissao_prevista'], Decimal('0.00'))
        self.assertTrue(res_agent.context['comissao_prevista_unavailable'])
        self.assertFalse(res_agent.context['comissao_prevista_partial'])
        self.assertContains(res_agent, 'Estimativa indisponível')
        self.assertNotContains(res_agent, '60.000')

        # 2. Captador autorizado (agent_colleague) com lead próprio vinculado ao imóvel vê o cálculo normal
        lead_colleague = PropertyLead.objects.create(
            title='Lead Captador Autorizado',
            client=client_a5,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_colleague,
            budget=Decimal('1000000.00'),
            commission_rate=None,
            status='open',
        )
        lead_colleague.interested_properties.add(prop_private_comm)

        self.client.force_login(self.agent_colleague)
        res_capturer = self.client.get(reverse('dashboard'))
        self.assertEqual(res_capturer.status_code, 200)
        self.assertEqual(res_capturer.context['comissao_prevista'], Decimal('60000.00'))
        self.assertFalse(res_capturer.context['comissao_prevista_unavailable'])
        self.assertContains(res_capturer, '60.000')

        # 3. Gestor autorizado enxerga soma completa (dois leads x 60.000 = 120.000)
        self.client.force_login(self.manager)
        res_mgr = self.client.get(reverse('dashboard'))
        self.assertEqual(res_mgr.status_code, 200)
        self.assertEqual(res_mgr.context['comissao_prevista'], Decimal('120000.00'))
        self.assertFalse(res_mgr.context['comissao_prevista_unavailable'])

        # 4. Lead com taxa própria (5%) na carteira do Corretor A calcula normalmente sem incluir taxa sigilosa do colega
        lead_own_rate = PropertyLead.objects.create(
            title='Lead Taxa Própria A',
            client=client_a5,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('400000.00'),
            commission_rate=Decimal('5.00'),
            status='open',
        )
        self.client.force_login(self.agent_a)
        res_partial = self.client.get(reverse('dashboard'))
        self.assertEqual(res_partial.status_code, 200)
        self.assertEqual(res_partial.context['comissao_prevista'], Decimal('20000.00'))
        self.assertFalse(res_partial.context['comissao_prevista_unavailable'])
        self.assertTrue(res_partial.context['comissao_prevista_partial'])
        self.assertContains(res_partial, '20.000')
        self.assertContains(res_partial, '(parcial)')

        # Removendo o lead sigiloso e deixando apenas o lead com taxa própria: cálculo integral sem marcador parcial
        lead_no_own_rate.delete()
        res_full_own = self.client.get(reverse('dashboard'))
        self.assertEqual(res_full_own.status_code, 200)
        self.assertEqual(res_full_own.context['comissao_prevista'], Decimal('20000.00'))
        self.assertFalse(res_full_own.context['comissao_prevista_unavailable'])
        self.assertFalse(res_full_own.context['comissao_prevista_partial'])


class SecurityAuditA9A10Tests(TestCase):
    """Testes de aceitação para A10 (orçamento de locação no webhook) e A9 (paginação e O(1) queries em /api/leads/)."""

    def setUp(self):
        self.client = Client()
        self.team_alpha = Team.objects.create(name='Equipe Alfa A910', is_active=True)
        self.team_beta = Team.objects.create(name='Equipe Beta A910', is_active=True)

        self.agent_a = User.objects.create_user(
            username='a910_agent_a',
            first_name='Alice',
            last_name='Corretora',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True, team=self.team_alpha)

        self.agent_outsider = User.objects.create_user(
            username='a910_outsider',
            first_name='Bruno',
            last_name='Externo',
            password='StrongPassword!123',
        )
        UserProfile.objects.create(user=self.agent_outsider, role='agent', is_approved=True, team=self.team_beta)

        self.pipeline = Pipeline.objects.create(name='Funil A910', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo A910', order=1, stage_type='open')

    def tearDown(self):
        cache.clear()

    @override_settings(WEBHOOK_API_KEY='a10-webhook-secret')
    def test_a10_portal_webhook_uses_rental_price_for_rent_leads_without_budget(self):
        prop_both = Property.objects.create(
            code='A10DUAL1',
            title='Apartamento Venda e Locação',
            neighborhood='Calhau',
            transaction_type='both',
            sale_price=Decimal('480000.00'),
            rental_price=Decimal('2000.00'),
            captured_by=self.agent_a,
        )
        prop_sale_only = Property.objects.create(
            code='A10SALE1',
            title='Apartamento Somente Venda',
            neighborhood='Renascença',
            transaction_type='sale',
            sale_price=Decimal('480000.00'),
            rental_price=Decimal('0.00'),
            captured_by=self.agent_a,
        )

        webhook_url = reverse('webhook_lead_ingest')
        headers = {'HTTP_X_API_KEY': 'a10-webhook-secret'}

        # 1. Lead de locação sem orçamento usa rental_price (2000), nunca sale_price (480000)
        res_rent = self.client.post(
            webhook_url,
            data=json.dumps({
                'name': 'Locatário Sem Orçamento',
                'phone': '98981110001',
                'property_code': prop_both.code,
                'transaction_type': 'rent',
                'origin': 'portal_zap',
                'external_event_id': 'a10-evt-rent-no-budget',
            }),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res_rent.status_code, 201)
        lead_rent = PropertyLead.objects.get(pk=res_rent.json()['lead_id'])
        self.assertEqual(lead_rent.transaction_type, 'rent')
        self.assertEqual(lead_rent.budget, Decimal('2000.00'))

        # 2. Lead de venda sem orçamento usa sale_price (480000)
        res_sale = self.client.post(
            webhook_url,
            data=json.dumps({
                'name': 'Comprador Sem Orçamento',
                'phone': '98981110002',
                'property_code': prop_both.code,
                'transaction_type': 'sale',
                'origin': 'portal_zap',
                'external_event_id': 'a10-evt-sale-no-budget',
            }),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res_sale.status_code, 201)
        lead_sale = PropertyLead.objects.get(pk=res_sale.json()['lead_id'])
        self.assertEqual(lead_sale.transaction_type, 'buy')
        self.assertEqual(lead_sale.budget, Decimal('480000.00'))

        # 3. Lead de locação com orçamento explícito enviado pelo portal preserva o valor explícito
        res_rent_explicit = self.client.post(
            webhook_url,
            data=json.dumps({
                'name': 'Locatário Orçamento Explícito',
                'phone': '98981110003',
                'property_code': prop_both.code,
                'transaction_type': 'rent',
                'budget': '2750.00',
                'origin': 'portal_zap',
                'external_event_id': 'a10-evt-rent-explicit',
            }),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res_rent_explicit.status_code, 201)
        lead_rent_exp = PropertyLead.objects.get(pk=res_rent_explicit.json()['lead_id'])
        self.assertEqual(lead_rent_exp.budget, Decimal('2750.00'))

        # 4. Lead de locação em imóvel só com sale_price=480000 não herda o preço de venda
        res_rent_sale_only = self.client.post(
            webhook_url,
            data=json.dumps({
                'name': 'Locatário Imóvel Só Venda',
                'phone': '98981110004',
                'property_code': prop_sale_only.code,
                'transaction_type': 'rent',
                'origin': 'portal_zap',
                'external_event_id': 'a10-evt-rent-sale-only',
            }),
            content_type='application/json',
            **headers,
        )
        self.assertEqual(res_rent_sale_only.status_code, 201)
        lead_rent_zero = PropertyLead.objects.get(pk=res_rent_sale_only.json()['lead_id'])
        self.assertEqual(lead_rent_zero.budget, Decimal('0.00'))

    def test_a9_leads_api_pagination_visibility_and_constant_queries(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from io import BytesIO
        from PIL import Image

        img_buf = BytesIO()
        Image.new('RGB', (40, 30), color=(10, 40, 120)).save(img_buf, format='JPEG')
        img_bytes = img_buf.getvalue()

        owner = Person.objects.create(name='Proprietário A9', phone='98983331100', assigned_agent=self.agent_a)
        prop_visible = Property.objects.create(
            code='A9VIS01',
            title='Apt Visível A9',
            neighborhood='Calhau',
            sale_price=Decimal('550000.00'),
            owner=owner,
            captured_by=self.agent_a,
        )
        PropertyImage.objects.create(
            property=prop_visible,
            image=SimpleUploadedFile('a9_vis.jpg', img_bytes, content_type='image/jpeg'),
            is_featured=True,
        )
        prop_hidden = Property.objects.create(
            code='A9HID99',
            title='Casa Oculta Outra Equipe',
            neighborhood='Turu',
            sale_price=Decimal('900000.00'),
            captured_by=self.agent_outsider,
            share_with_team=True,
        )

        # Estoque adicional fora da página para confirmar que não há materialização global desnecessária
        for idx in range(10):
            Property.objects.create(
                code=f'A9STK{idx:02d}',
                title=f'Estoque Extra {idx}',
                neighborhood='Cohajap',
                sale_price=Decimal('300000.00'),
                captured_by=self.agent_a,
            )

        def _create_leads(count, start_idx=0):
            for idx in range(start_idx, start_idx + count):
                cli = Person.objects.create(
                    name=f'Cliente A9 #{idx}',
                    phone=f'9898444{idx:04d}',
                    assigned_agent=self.agent_a,
                )
                lead = PropertyLead.objects.create(
                    title=f'Lead A9 #{idx}',
                    client=cli,
                    pipeline=self.pipeline,
                    stage=self.stage_open,
                    agent=self.agent_a,
                    budget=Decimal('550000.00'),
                )
                lead.interested_properties.add(prop_visible, prop_hidden)

        self.client.force_login(self.agent_a)

        # 1. Mede queries com 2 leads
        _create_leads(2, start_idx=0)
        # Warm-up de sessão/rate-limit antes de comparar
        res_warmup = self.client.get('/api/leads/?page_size=25')
        self.assertEqual(res_warmup.status_code, 200)

        with CaptureQueriesContext(connection) as ctx_2:
            res_2 = self.client.get('/api/leads/?page_size=25')
        self.assertEqual(res_2.status_code, 200)
        body_2 = res_2.json()
        self.assertEqual(body_2['count'], 2)
        self.assertEqual(len(body_2['results']), 2)
        self.assertEqual(body_2['results'][0]['interested_properties'], [prop_visible.id])
        self.assertEqual(len(body_2['results'][0]['interested_properties_details']), 1)
        self.assertEqual(body_2['results'][0]['interested_properties_details'][0]['code'], 'A9VIS01')
        self.assertEqual(len(body_2['results'][0]['interested_properties_details'][0]['images']), 1)

        # 2. Adiciona mais 18 leads (total 20 na mesma página) e comprova O(1) queries (sem N+1)
        _create_leads(18, start_idx=2)
        with CaptureQueriesContext(connection) as ctx_20:
            res_20 = self.client.get('/api/leads/?page_size=25')
        self.assertEqual(res_20.status_code, 200)
        body_20 = res_20.json()
        self.assertEqual(body_20['count'], 20)
        self.assertEqual(len(body_20['results']), 20)
        self.assertEqual(
            len(ctx_20),
            len(ctx_2),
            f'Esperado número constante de queries (2 leads={len(ctx_2)}, 20 leads={len(ctx_20)}).',
        )

        # 3. Paginação explícita funciona (page=1 e page=2) e isola imóveis não visíveis
        res_page_1 = self.client.get('/api/leads/?page=1&page_size=5')
        self.assertEqual(res_page_1.status_code, 200)
        p1 = res_page_1.json()
        self.assertEqual(p1['count'], 20)
        self.assertEqual(len(p1['results']), 5)
        self.assertIsNotNone(p1['next'])
        self.assertIsNone(p1['previous'])
        for item in p1['results']:
            self.assertNotIn(prop_hidden.id, item['interested_properties'])
            self.assertEqual([d['id'] for d in item['interested_properties_details']], [prop_visible.id])

        res_page_2 = self.client.get('/api/leads/?page=2&page_size=5')
        self.assertEqual(res_page_2.status_code, 200)
        p2 = res_page_2.json()
        self.assertEqual(len(p2['results']), 5)
        self.assertIsNotNone(p2['previous'])


class SecurityAuditA6ConcurrencyTests(TestCase):
    """Testes de concorrência A6: revalidação sob lock select_for_update e preservação de titularidade transferida."""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='a6_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='a6_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='a6_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil A6', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo A6', order=1, stage_type='open')
        self.stage_next = Stage.objects.create(pipeline=self.pipeline, name='Em Atendimento A6', order=2, stage_type='open')

    def tearDown(self):
        cache.clear()

    def test_a6_property_edit_view_concurrent_transfer_blocks_agent_and_preserves_new_capturer(self):
        import core.views as core_views

        prop = Property.objects.create(
            code='A6PROP1',
            title='Título Original Imóvel',
            neighborhood='Calhau',
            city='São Luís',
            state='MA',
            sale_price=Decimal('500000.00'),
            captured_by=self.agent_a,
        )

        # 1. Transferência concorrente agent_a -> agent_b entre parse e select_for_update bloqueia agent_a (403)
        orig_parse = core_views._parse_property_form

        def _parse_and_transfer_to_b(*args, **kwargs):
            res = orig_parse(*args, **kwargs)
            Property.objects.filter(pk=prop.pk).update(captured_by=self.agent_b)
            return res

        self.client.force_login(self.agent_a)
        with patch('core.views._parse_property_form', side_effect=_parse_and_transfer_to_b):
            res_blocked = self.client.post(reverse('property_edit', kwargs={'pk': prop.pk}), {
                'code': 'A6PROP1',
                'title': 'Sobrescrita Indevida',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'status': 'available',
                'neighborhood': 'Calhau',
                'city': 'São Luís',
                'state': 'MA',
                'sale_price': '500000,00',
            })
        self.assertEqual(res_blocked.status_code, 403)
        prop.refresh_from_db()
        self.assertEqual(prop.captured_by_id, self.agent_b.id)
        self.assertEqual(prop.title, 'Título Original Imóvel')

        # 2. Gestor editando concorrentemente após transferência agent_b -> agent_a NÃO reverte captured_by
        def _parse_and_transfer_to_a(*args, **kwargs):
            res = orig_parse(*args, **kwargs)
            Property.objects.filter(pk=prop.pk).update(captured_by=self.agent_a)
            return res

        self.client.force_login(self.manager)
        with patch('core.views._parse_property_form', side_effect=_parse_and_transfer_to_a):
            res_mgr = self.client.post(reverse('property_edit', kwargs={'pk': prop.pk}), {
                'code': 'A6PROP1',
                'title': 'Título Atualizado Gestor',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'status': 'available',
                'neighborhood': 'Calhau',
                'city': 'São Luís',
                'state': 'MA',
                'sale_price': '520000,00',
            })
        self.assertEqual(res_mgr.status_code, 302)
        prop.refresh_from_db()
        self.assertEqual(prop.title, 'Título Atualizado Gestor')
        self.assertEqual(prop.captured_by_id, self.agent_a.id)

    def test_a6_person_api_and_contact_edit_form_concurrent_transfer(self):
        import core.views as core_views
        from core.views import PersonViewSet

        person = Person.objects.create(
            name='Contato Original A6',
            phone='98981119900',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )

        # 1. API DRF: transferência concorrente antes de perform_update bloqueia agent_a (403)
        orig_perform_update = PersonViewSet.perform_update

        def _transfer_api_to_b(view_self, serializer):
            Person.objects.filter(pk=person.pk).update(assigned_agent=self.agent_b)
            return orig_perform_update(view_self, serializer)

        self.client.force_login(self.agent_a)
        with patch.object(PersonViewSet, 'perform_update', new=_transfer_api_to_b):
            res_api_blocked = self.client.patch(
                f'/api/persons/{person.pk}/',
                data=json.dumps({'name': 'Nome Invasor API'}),
                content_type='application/json',
            )
        self.assertEqual(res_api_blocked.status_code, 403)
        person.refresh_from_db()
        self.assertEqual(person.assigned_agent_id, self.agent_b.id)
        self.assertEqual(person.name, 'Contato Original A6')

        # 2. API DRF: gestor atualizando nome após transferência agent_b -> agent_a preserva assigned_agent=agent_a
        def _transfer_api_to_a(view_self, serializer):
            Person.objects.filter(pk=person.pk).update(assigned_agent=self.agent_a)
            return orig_perform_update(view_self, serializer)

        self.client.force_login(self.manager)
        with patch.object(PersonViewSet, 'perform_update', new=_transfer_api_to_a):
            res_api_mgr = self.client.patch(
                f'/api/persons/{person.pk}/',
                data=json.dumps({'name': 'Nome Gestor API'}),
                content_type='application/json',
            )
        self.assertEqual(res_api_mgr.status_code, 200)
        person.refresh_from_db()
        self.assertEqual(person.name, 'Nome Gestor API')
        self.assertEqual(person.assigned_agent_id, self.agent_a.id)

        # 3. Formulário Web (contact_edit_view): transferência concorrente antes do lock bloqueia agent_a (403)
        orig_parse_date = core_views._parse_optional_date

        def _parse_date_and_transfer_to_b(val):
            Person.objects.filter(pk=person.pk).update(assigned_agent=self.agent_b)
            return orig_parse_date(val)

        self.client.force_login(self.agent_a)
        with patch('core.views._parse_optional_date', side_effect=_parse_date_and_transfer_to_b):
            res_form_blocked = self.client.post(reverse('contact_edit', kwargs={'pk': person.pk}), {
                'name': 'Nome Invasor Form',
                'phone': '98981119900',
                'birth_date': '',
            })
        self.assertEqual(res_form_blocked.status_code, 403)
        person.refresh_from_db()
        self.assertEqual(person.assigned_agent_id, self.agent_b.id)
        self.assertEqual(person.name, 'Nome Gestor API')

        # 4. Formulário Web: gestor editando após transferência agent_b -> agent_a sem enviar assigned_agent preserva agent_a
        def _parse_date_and_transfer_to_a(val):
            Person.objects.filter(pk=person.pk).update(assigned_agent=self.agent_a)
            return orig_parse_date(val)

        self.client.force_login(self.manager)
        with patch('core.views._parse_optional_date', side_effect=_parse_date_and_transfer_to_a):
            res_form_mgr = self.client.post(reverse('contact_edit', kwargs={'pk': person.pk}), {
                'name': 'Nome Gestor Form',
                'phone': '98981119900',
                'birth_date': '',
            })
        self.assertEqual(res_form_mgr.status_code, 302)
        person.refresh_from_db()
        self.assertEqual(person.name, 'Nome Gestor Form')
        self.assertEqual(person.assigned_agent_id, self.agent_a.id)

    def test_a6_lead_move_and_transition_service_concurrent_transfer_blocks_agent(self):
        from core.services.lead_transitions import LeadTransitionError, transition_lead_stage as orig_transition

        client = Person.objects.create(name='Cliente Lead A6', phone='98982228800', assigned_agent=self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Concorrente A6',
            client=client,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('400000.00'),
        )

        # 1. Chamada direta a transition_lead_stage com instância stale após transferência no banco -> 403
        stale_lead = PropertyLead.objects.get(pk=lead.pk)
        PropertyLead.objects.filter(pk=lead.pk).update(agent=self.agent_b)
        with self.assertRaises(LeadTransitionError) as ctx:
            orig_transition(stale_lead, self.stage_next, user=self.agent_a)
        self.assertEqual(ctx.exception.status_code, 403)
        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_open.id)
        self.assertEqual(lead.agent_id, self.agent_b.id)

        # 2. View lead_move_stage_view: transferência concorrente entre get_object_or_404 e lock bloqueia agent_a (403)
        PropertyLead.objects.filter(pk=lead.pk).update(agent=self.agent_a)

        def _transfer_before_transition(target_lead, target_stage, **kwargs):
            PropertyLead.objects.filter(pk=lead.pk).update(agent=self.agent_b)
            return orig_transition(target_lead, target_stage, **kwargs)

        self.client.force_login(self.agent_a)
        with patch('core.views.transition_lead_stage', side_effect=_transfer_before_transition):
            res_view_blocked = self.client.post(
                reverse('lead_move_stage', kwargs={'pk': lead.pk}),
                data=json.dumps({'stage_id': self.stage_next.id}),
                content_type='application/json',
            )
        self.assertEqual(res_view_blocked.status_code, 403)
        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_open.id)
        self.assertEqual(lead.agent_id, self.agent_b.id)

        # 3. API DRF move_stage pelo gestor após transferência concorrente agent_b -> agent_a move mantendo agent_a
        def _transfer_to_a_before_transition(target_lead, target_stage, **kwargs):
            PropertyLead.objects.filter(pk=lead.pk).update(agent=self.agent_a)
            return orig_transition(target_lead, target_stage, **kwargs)

        self.client.force_login(self.manager)
        with patch('core.views.transition_lead_stage', side_effect=_transfer_to_a_before_transition):
            res_api_mgr = self.client.post(
                f'/api/leads/{lead.pk}/move_stage/',
                data=json.dumps({'stage_id': self.stage_next.id}),
                content_type='application/json',
            )
        self.assertEqual(res_api_mgr.status_code, 200)
        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_next.id)
        self.assertEqual(lead.agent_id, self.agent_a.id)


class SecurityAuditA7A8Tests(TestCase):
    """Testes da Auditoria A7 (CAS em lotes na recifragem) e A8 (regras/permissões no Django Admin)."""

    def setUp(self):
        cache.clear()
        self.manager = User.objects.create_user(
            username='a78_mgr',
            password='StrongPassword!123',
            is_staff=True,
            is_superuser=True,
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(
            username='a78_agent_a',
            password='StrongPassword!123',
            is_staff=True,
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil A8 Principal', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='Novo A8', order=1, stage_type='open'
        )
        self.stage_won = Stage.objects.create(
            pipeline=self.pipeline, name='Ganho A8', order=2, stage_type='won'
        )
        self.stage_lost = Stage.objects.create(
            pipeline=self.pipeline, name='Perdido A8', order=3, stage_type='lost'
        )

        self.other_pipeline = Pipeline.objects.create(name='Funil A8 Secundário', is_default=False)
        self.other_stage_open = Stage.objects.create(
            pipeline=self.other_pipeline, name='Outro Funil', order=1, stage_type='open'
        )

    def tearDown(self):
        cache.clear()

    def test_a7_reencrypt_cas_preserves_concurrent_anonymization_and_edits(self):
        from io import StringIO
        from django.core.management import call_command
        from core.crypto import compute_blind_index
        from core.management.commands.reencrypt_sensitive_fields import Command as ReencryptCommand

        with override_settings(
            FIELD_ENCRYPTION_KEY='k1-a7-test',
            FIELD_ENCRYPTION_KEYS=['k1-a7-test'],
            FIELD_ENCRYPTION_KEY_VERSION='v1',
            FIELD_BLIND_INDEX_KEY='bidx-v1-a7',
        ):
            p_anon = Person.objects.create(
                name='Titular Anonimizacao Concorrente',
                phone='98981110001',
                document='111.222.333-44',
                cpf='111.222.333-44',
                assigned_agent=self.agent_a,
            )
            p_edited = Person.objects.create(
                name='Titular Edicao Concorrente',
                phone='98981110002',
                document='555.666.777-88',
                cpf='555.666.777-88',
                assigned_agent=self.agent_a,
            )
            cal_int = CalendarIntegration.objects.create(
                user=self.agent_a,
                google_connected=True,
                google_access_token='old-oauth-token-v1',
            )
            with override_settings(
                FIELD_ENCRYPTION_KEY='k1-a7-test',
                FIELD_ENCRYPTION_KEYS=['k1-a7-test'],
                FIELD_ENCRYPTION_KEY_VERSION='v1',
                FIELD_BLIND_INDEX_KEY='bidx-v2-a7',
            ):
                edited_v1_cipher = encrypt_value('999.888.777-66')
                edited_new_hash = compute_blind_index('999.888.777-66')

        with override_settings(
            FIELD_ENCRYPTION_KEY='k2-a7-test',
            FIELD_ENCRYPTION_KEYS=['k2-a7-test', 'k1-a7-test'],
            FIELD_ENCRYPTION_KEY_VERSION='v2',
            FIELD_BLIND_INDEX_KEY='bidx-v2-a7',
        ):
            fresh_token_v2_cipher = encrypt_value('fresh-oauth-token-v2')
            seen_conflicts = set()

            def _simulate_concurrent_writes(cmd_self, table, column, row_id):
                key = (table, column, row_id)
                if key in seen_conflicts:
                    return
                if key == ('core_person', 'document', p_anon.id):
                    seen_conflicts.add(key)
                    with connection.cursor() as cur:
                        cur.execute(
                            'UPDATE core_person SET document = NULL, cpf = NULL, '
                            "document_hash = '', cpf_hash = '' WHERE id = %s",
                            [p_anon.id],
                        )
                elif key == ('core_person', 'document', p_edited.id):
                    seen_conflicts.add(key)
                    with connection.cursor() as cur:
                        cur.execute(
                            'UPDATE core_person SET document = %s, document_hash = %s WHERE id = %s',
                            [edited_v1_cipher, edited_new_hash, p_edited.id],
                        )
                elif key == ('core_calendarintegration', 'google_access_token', cal_int.id):
                    seen_conflicts.add(key)
                    with connection.cursor() as cur:
                        cur.execute(
                            'UPDATE core_calendarintegration SET google_access_token = %s WHERE id = %s',
                            [fresh_token_v2_cipher, cal_int.id],
                        )

            out = StringIO()
            with patch.object(ReencryptCommand, '_before_cas_update', new=_simulate_concurrent_writes):
                call_command('reencrypt_sensitive_fields', batch_size=1, stdout=out)

            output_text = out.getvalue()
            self.assertIn('[APLICADO]', output_text)
            self.assertIn('ConflitosRecarregados=', output_text)
            self.assertIn('0 falhas', output_text)

            p_anon.refresh_from_db()
            self.assertIsNone(p_anon.document)
            self.assertIsNone(p_anon.cpf)
            self.assertEqual(p_anon.document_hash, '')
            self.assertEqual(p_anon.cpf_hash, '')

            p_edited.refresh_from_db()
            self.assertEqual(p_edited.document, '999.888.777-66')
            self.assertEqual(p_edited.document_hash, compute_blind_index('999.888.777-66'))
            with connection.cursor() as cur:
                cur.execute('SELECT document, cpf FROM core_person WHERE id = %s', [p_edited.id])
                raw_edited_doc, raw_edited_cpf = cur.fetchone()
            self.assertTrue(raw_edited_doc.startswith('enc::v2::'))
            self.assertTrue(raw_edited_cpf.startswith('enc::v2::'))
            self.assertEqual(p_edited.cpf, '555.666.777-88')

            cal_int.refresh_from_db()
            self.assertEqual(cal_int.google_access_token, 'fresh-oauth-token-v2')

    def test_a8_property_lead_admin_validates_consistency_and_uses_transition_service(self):
        from django.contrib import admin
        from django.core.exceptions import ValidationError
        from django.test import RequestFactory
        from core.admin import PropertyLeadAdmin
        from core.models import InteractionLog

        client = Person.objects.create(
            name='Cliente Admin Lead A8',
            phone='98982220001',
            assigned_agent=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead A8 Inicial',
            client=client,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('450000.00'),
        )

        lead_admin = PropertyLeadAdmin(PropertyLead, admin.site)
        rf = RequestFactory()
        req = rf.post(f'/admin/core/propertylead/{lead.id}/change/')
        req.user = self.manager

        base_post = {
            'title': lead.title,
            'client': str(client.id),
            'pipeline': str(self.pipeline.id),
            'stage': str(self.stage_open.id),
            'agent': str(self.agent_a.id),
            'transaction_type': 'buy',
            'property_type': 'apartment',
            'preferred_location': '',
            'budget': '450000.00',
            'closed_value': '',
            'commission_rate': '',
            'origin': 'manual',
            'status': 'open',
            'lost_reason': '',
            'notes': '',
            'last_contact_at_0': timezone.localdate().isoformat(),
            'last_contact_at_1': '12:00:00',
            'closed_at_0': '',
            'closed_at_1': '',
        }

        form_cls = lead_admin.get_form(req, obj=lead, change=True)

        # 1. Rejeita status=open em etapa lost (mesmo para gestor)
        f_mismatch = form_cls(
            data={**base_post, 'stage': str(self.stage_lost.id), 'status': 'open', 'lost_reason': 'Preço'},
            instance=PropertyLead.objects.get(pk=lead.pk),
        )
        self.assertFalse(f_mismatch.is_valid())
        self.assertIn('status', f_mismatch.errors)

        # 2. Rejeita etapa de outro funil
        f_wrong_pipeline = form_cls(
            data={**base_post, 'pipeline': str(self.other_pipeline.id), 'stage': str(self.stage_open.id)},
            instance=PropertyLead.objects.get(pk=lead.pk),
        )
        self.assertFalse(f_wrong_pipeline.is_valid())
        self.assertIn('stage', f_wrong_pipeline.errors)

        # 3. Rejeita etapa lost sem motivo da perda
        f_no_reason = form_cls(
            data={**base_post, 'stage': str(self.stage_lost.id), 'status': 'lost', 'lost_reason': '   '},
            instance=PropertyLead.objects.get(pk=lead.pk),
        )
        self.assertFalse(f_no_reason.is_valid())
        self.assertIn('lost_reason', f_no_reason.errors)

        # 4. Transição válida open -> won passa por transition_lead_stage (preenche closed_at e cria log)
        f_win = form_cls(
            data={
                **base_post,
                'stage': str(self.stage_won.id),
                'status': 'won',
                'closed_value': '440000.00',
                'commission_rate': '5.00',
            },
            instance=PropertyLead.objects.get(pk=lead.pk),
        )
        self.assertTrue(f_win.is_valid(), f_win.errors)
        won_obj = f_win.save(commit=False)
        lead_admin.save_model(req, won_obj, f_win, change=True)
        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_won.id)
        self.assertEqual(lead.status, 'won')
        self.assertIsNotNone(lead.closed_at)
        self.assertEqual(lead.closed_value, Decimal('440000.00'))
        self.assertTrue(
            InteractionLog.objects.filter(lead=lead, action_type='stage_change').exists()
        )

        # 5. Criação inicial já na etapa won sincroniza closed_at via sync_lead_initial_stage_state
        create_form_cls = lead_admin.get_form(req, obj=None, change=False)
        f_create = create_form_cls(
            data={**base_post, 'title': 'Lead Criado Ganho', 'stage': str(self.stage_won.id), 'status': 'won'}
        )
        self.assertTrue(f_create.is_valid(), f_create.errors)
        created_obj = f_create.save(commit=False)
        lead_admin.save_model(req, created_obj, f_create, change=False)
        created_obj.refresh_from_db()
        self.assertEqual(created_obj.status, 'won')
        self.assertIsNotNone(created_obj.closed_at)

        # 6. Chamada direta a save_model com inconsistência também lança ValidationError
        bad_direct = PropertyLead.objects.get(pk=lead.pk)
        bad_direct.stage = self.stage_open
        bad_direct.status = 'won'
        with self.assertRaises(ValidationError):
            lead_admin.save_model(req, bad_direct, f_win, change=True)

    def test_a8_property_visit_admin_blocks_direct_key_custody_mutation(self):
        from django.contrib import admin
        from django.contrib.auth.models import Permission
        from django.core.exceptions import ValidationError
        from django.test import RequestFactory
        from core.admin import PropertyVisitAdmin

        perms = Permission.objects.filter(
            codename__in=['view_propertyvisit', 'add_propertyvisit', 'change_propertyvisit', 'view_property', 'view_propertylead']
        )
        self.agent_a.user_permissions.add(*perms)
        self.agent_a = User.objects.get(pk=self.agent_a.pk)

        client = Person.objects.create(name='Cliente Visita A8', phone='98982220002', assigned_agent=self.agent_a)
        prop = Property.objects.create(
            code='A8VIS01',
            title='Imóvel Visita A8',
            neighborhood='Calhau',
            city='São Luís',
            state='MA',
            sale_price=Decimal('500000.00'),
            captured_by=self.agent_a,
        )
        lead = PropertyLead.objects.create(
            title='Lead Visita A8',
            client=client,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('500000.00'),
        )
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='scheduled',
            key_status='at_agency',
        )

        visit_admin = PropertyVisitAdmin(PropertyVisit, admin.site)
        rf = RequestFactory()
        req = rf.post(f'/admin/core/propertyvisit/{visit.id}/change/')
        req.user = self.agent_a

        # Readonly fields protegem timestamps e key_status em edição
        self.assertIn('key_withdrawn_at', visit_admin.get_readonly_fields(req, obj=None))
        self.assertIn('key_returned_at', visit_admin.get_readonly_fields(req, obj=None))
        edit_readonly = visit_admin.get_readonly_fields(req, obj=visit)
        self.assertIn('key_status', edit_readonly)
        self.assertIn('key_withdrawn_at', edit_readonly)
        self.assertIn('key_returned_at', edit_readonly)

        dt_local = timezone.localtime(visit.scheduled_date)
        base_visit_post = {
            'lead': str(lead.id),
            'visit_property': str(prop.id),
            'agent': str(self.agent_a.id),
            'scheduled_date_0': dt_local.date().isoformat(),
            'scheduled_date_1': dt_local.strftime('%H:%M:%S'),
            'status': 'scheduled',
            'meeting_point': 'Portaria',
            'key_notes': '',
            'will_make_proposal': '',
        }

        # Criação rejeita key_status controlada por custódia (with_agent / returned)
        create_form_cls = visit_admin.get_form(req, obj=None, change=False)
        for bad_ks in ('with_agent', 'returned'):
            f_bad_create = create_form_cls(data={**base_visit_post, 'key_status': bad_ks})
            self.assertFalse(f_bad_create.is_valid())

        # Edição rejeita POST forjado tentando mudar key_status
        edit_form_cls = visit_admin.get_form(req, obj=visit, change=True)
        f_forged_edit = edit_form_cls(
            data={**base_visit_post, 'key_status': 'with_agent'},
            instance=PropertyVisit.objects.get(pk=visit.pk),
        )
        self.assertFalse(f_forged_edit.is_valid())

        # save_model direto com alteração manual de key_status lança ValidationError e não cria custódia
        mutated_visit = PropertyVisit.objects.get(pk=visit.pk)
        mutated_visit.key_status = 'with_agent'
        mutated_visit.key_withdrawn_at = timezone.now()
        with self.assertRaises(ValidationError):
            visit_admin.save_model(req, mutated_visit, f_forged_edit, change=True)

        visit.refresh_from_db()
        self.assertEqual(visit.key_status, 'at_agency')
        self.assertIsNone(visit.key_withdrawn_at)
        self.assertEqual(PropertyKeyCustody.objects.filter(property=prop).count(), 0)
        self.assertEqual(PropertyKeyMovement.objects.filter(property=prop).count(), 0)

    def test_a8_whatsapp_template_admin_restricts_is_global_to_managers(self):
        from django.contrib import admin
        from django.contrib.auth.models import Permission
        from django.core.exceptions import PermissionDenied
        from django.test import RequestFactory
        from core.admin import WhatsAppTemplateAdmin

        perms = Permission.objects.filter(
            codename__in=['view_whatsapptemplate', 'add_whatsapptemplate', 'change_whatsapptemplate']
        )
        self.agent_a.user_permissions.add(*perms)
        self.agent_a = User.objects.get(pk=self.agent_a.pk)

        tpl_admin = WhatsAppTemplateAdmin(WhatsAppTemplate, admin.site)
        rf = RequestFactory()
        req_agent = rf.post('/admin/core/whatsapptemplate/add/')
        req_agent.user = self.agent_a
        req_mgr = rf.post('/admin/core/whatsapptemplate/add/')
        req_mgr.user = self.manager

        agent_readonly = tpl_admin.get_readonly_fields(req_agent, obj=None)
        self.assertIn('is_global', agent_readonly)
        self.assertIn('created_by', agent_readonly)
        self.assertNotIn('is_global', tpl_admin.get_readonly_fields(req_mgr, obj=None))

        base_tpl_post = {
            'title': 'Boas vindas A8',
            'category': 'welcome',
            'content': 'Olá {nome_cliente}!',
            'is_active': 'on',
        }

        # Corretor tentando forjar is_global=on na criação é bloqueado no form e no save_model
        agent_create_form_cls = tpl_admin.get_form(req_agent, obj=None, change=False)
        f_forged_create = agent_create_form_cls(data={**base_tpl_post, 'is_global': 'on'})
        self.assertFalse(f_forged_create.is_valid())

        tpl_forged = WhatsAppTemplate(
            title='Global Forjado',
            category='welcome',
            content='Teste',
            is_global=True,
            created_by=self.agent_a,
        )
        with self.assertRaises(PermissionDenied):
            tpl_admin.save_model(req_agent, tpl_forged, f_forged_create, change=False)

        # Corretor cria template pessoal normalmente (is_global=False, created_by=agent_a)
        f_personal = agent_create_form_cls(data=base_tpl_post)
        self.assertTrue(f_personal.is_valid(), f_personal.errors)
        personal_obj = f_personal.save(commit=False)
        tpl_admin.save_model(req_agent, personal_obj, f_personal, change=False)
        personal_obj.refresh_from_db()
        self.assertFalse(personal_obj.is_global)
        self.assertEqual(personal_obj.created_by_id, self.agent_a.id)

        # Corretor tentando promover seu template existente para is_global=True via POST forjado é bloqueado
        agent_edit_form_cls = tpl_admin.get_form(req_agent, obj=personal_obj, change=True)
        f_forged_promote = agent_edit_form_cls(
            data={**base_tpl_post, 'is_global': 'true'},
            instance=WhatsAppTemplate.objects.get(pk=personal_obj.pk),
        )
        self.assertFalse(f_forged_promote.is_valid())

        # Gestor cria template global normalmente
        mgr_create_form_cls = tpl_admin.get_form(req_mgr, obj=None, change=False)
        f_mgr_global = mgr_create_form_cls(
            data={**base_tpl_post, 'title': 'Global Gestor A8', 'created_by': str(self.manager.id), 'is_global': 'on'}
        )
        self.assertTrue(f_mgr_global.is_valid(), f_mgr_global.errors)
        global_obj = f_mgr_global.save(commit=False)
        tpl_admin.save_model(req_mgr, global_obj, f_mgr_global, change=False)
        global_obj.refresh_from_db()
        self.assertTrue(global_obj.is_global)


class SecurityAuditM2M10Tests(TestCase):
    """Testes da Auditoria M2 (sanitização XML/XLSX) e M10 (validação de entrada em Tarefas e Contatos)."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.manager = User.objects.create_user(username='m210_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='m210_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='m210_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

    def tearDown(self):
        cache.clear()

    def test_m2_xlsx_sanitizes_control_chars_preserving_native_types_and_formula_guard(self):
        from datetime import date, datetime
        from io import BytesIO
        from openpyxl import load_workbook
        from core.services.report_exporter import export_report_xlsx

        sample_dt = timezone.make_aware(datetime(2026, 12, 2, 14, 30, 0), timezone.get_current_timezone())
        sample_date = date(2026, 12, 2)

        report_data = {
            'dataset_label': 'Leads\x0bCom\x0cControle\x00',
            'columns': ['Nome', 'Observações', 'Valor', 'Qtd', 'Data', 'Criado em'],
            'col_types': ['text', 'text', 'currency', 'int', 'date', 'datetime'],
            'excel_rows': [
                [
                    'Cliente\x00\x0b\x0c\x1f\x7f Limpo',
                    '\x0b=SUM(A1:A2)\nLinha 2',
                    Decimal('550000.00'),
                    4,
                    sample_date,
                    sample_dt,
                ],
                [
                    '=CMD()',
                    'Texto\tcom\x0b tab e quebra\r\nfim',
                    Decimal('120000.50'),
                    2,
                    sample_date,
                    sample_dt,
                ],
            ],
            'rows': [
                [
                    'Cliente Limpo',
                    '=SUM(A1:A2)\nLinha 2',
                    'R$ 550.000,00',
                    '4',
                    '02/12/2026',
                    '02/12/2026 14:30',
                ],
                [
                    '=CMD()',
                    'Texto\tcom tab e quebra\r\nfim',
                    'R$ 120.000,50',
                    '2',
                    '02/12/2026',
                    '02/12/2026 14:30',
                ],
            ],
            'total_count': 2,
            'filter_summary': ['Filtro\x0bSeguro'],
            'summary_cards': [{'label': 'KPI\x0cTotal', 'value': '2\x00'}],
        }

        xlsx_bytes = export_report_xlsx(report_data, generated_by=self.manager)
        wb = load_workbook(BytesIO(xlsx_bytes), data_only=False)
        ws = wb.active

        # Encontra a linha do cabeçalho de dados
        header_row_idx = None
        for r_idx in range(1, ws.max_row + 1):
            if ws.cell(row=r_idx, column=1).value == 'Nome':
                header_row_idx = r_idx
                break
        self.assertIsNotNone(header_row_idx)

        r1 = header_row_idx + 1
        self.assertEqual(ws.cell(row=r1, column=1).value, 'Cliente Limpo')
        self.assertEqual(ws.cell(row=r1, column=2).value, "'=SUM(A1:A2)\nLinha 2")
        self.assertEqual(ws.cell(row=r1, column=2).data_type, 's')
        self.assertAlmostEqual(float(ws.cell(row=r1, column=3).value), 550000.00)
        self.assertEqual(ws.cell(row=r1, column=4).value, 4)
        self.assertIsInstance(ws.cell(row=r1, column=5).value, (date, datetime))
        self.assertIsInstance(ws.cell(row=r1, column=6).value, datetime)

        r2 = header_row_idx + 2
        self.assertEqual(ws.cell(row=r2, column=1).value, "'=CMD()")
        self.assertEqual(ws.cell(row=r2, column=1).data_type, 's')
        self.assertNotIn('\x0b', ws.cell(row=r2, column=2).value)
        self.assertIn('\t', ws.cell(row=r2, column=2).value)

    def test_m2_portal_xml_feed_sanitizes_control_chars_and_cdata_breakout(self):
        import xml.etree.ElementTree as ET

        prop = Property.objects.create(
            code='M2XML\x0b01',
            title='Apartamento\x0b Luxo\x0c ]]><Hack/> Fim\x00',
            description='Descrição\x0b limpa\x1f ]]>\nCom quebra válida\x7f.',
            property_type='apartment',
            transaction_type='sale',
            status='available',
            neighborhood='Calhau\x0b Norte]]>',
            city='São Luís\x0c]]>',
            state='M\x00A',
            sale_price=Decimal('680000.00'),
            captured_by=self.agent_a,
        )

        res = self.client.get(reverse('portal_xml_feed') + '?format=xml')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res['Content-Type'], 'application/xml; charset=utf-8')

        # Parser XML estrito deve aceitar integralmente sem XMLSyntaxError / ParseError
        root = ET.fromstring(res.content)
        ns = {'vr': 'http://www.vivareal.com/schemas/1.0/VRSync'}
        listings = root.findall('.//vr:Listing', ns)
        self.assertEqual(len(listings), 1)
        listing = listings[0]
        self.assertEqual(listing.findtext('vr:ListingID', default='', namespaces=ns), 'M2XML01')
        title_text = listing.findtext('vr:Title', default='', namespaces=ns)
        self.assertIn(']]><Hack/>', title_text)
        self.assertNotIn('\x0b', title_text)
        self.assertNotIn('\x0c', title_text)
        self.assertNotIn('\x00', title_text)
        desc_text = listing.findtext('.//vr:Description', default='', namespaces=ns)
        self.assertIn('\nCom quebra válida.', desc_text)
        self.assertNotIn('\x1f', desc_text)
        self.assertNotIn('\x7f', desc_text)
        self.assertIsNotNone(prop.id)

    def test_m10_task_create_rejects_missing_title_and_invalid_choices_without_500(self):
        self.client.force_login(self.agent_a)
        base_payload = {
            'due_date_date': '2026-12-20',
            'due_date_time': '15:00',
            'task_type': 'call',
            'priority': 'medium',
        }

        # 1. Título ausente ou somente espaços (POST normal e AJAX/JSON) -> sem HTTP 500 e sem criar registro
        for bad_title in ('', '   '):
            res_form = self.client.post(reverse('task_create'), {**base_payload, 'title': bad_title})
            self.assertEqual(res_form.status_code, 302)

            res_htmx = self.client.post(
                reverse('task_create'),
                {**base_payload, 'title': bad_title},
                HTTP_HX_REQUEST='true',
            )
            self.assertEqual(res_htmx.status_code, 400)

            res_json = self.client.post(
                reverse('task_create'),
                {**base_payload, 'title': bad_title},
                HTTP_ACCEPT='application/json',
            )
            self.assertEqual(res_json.status_code, 400)

        # 2. Categoria inválida (task_type / category) -> 400 / 302 sem 500
        res_bad_type = self.client.post(
            reverse('task_create'),
            {**base_payload, 'title': 'Tarefa Categoria Ruim', 'task_type': 'categoria_inexistente'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_bad_type.status_code, 400)

        res_bad_cat = self.client.post(
            reverse('task_create'),
            {'title': 'Tarefa Category Ruim', 'category': 'invalida', 'due_date_date': '2026-12-20', 'due_date_time': '15:00'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_bad_cat.status_code, 400)

        # 3. Prioridade inválida -> 400 / 302 sem 500
        res_bad_prio = self.client.post(
            reverse('task_create'),
            {**base_payload, 'title': 'Tarefa Prioridade Ruim', 'priority': 'super_critica'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_bad_prio.status_code, 400)

        self.assertEqual(Activity.objects.count(), 0)

        # 4. Entrada válida cria normalmente
        res_ok = self.client.post(
            reverse('task_create'),
            {**base_payload, 'title': '  Ligar Cliente Válido  ', 'task_type': 'call', 'priority': 'high'},
        )
        self.assertEqual(res_ok.status_code, 302)
        task = Activity.objects.get()
        self.assertEqual(task.title, 'Ligar Cliente Válido')
        self.assertEqual(task.task_type, 'call')
        self.assertEqual(task.priority, 'high')

    def test_m10_contact_list_rejects_non_numeric_agent_filter_without_500(self):
        p_a = Person.objects.create(name='Contato M10 A', phone='98987770001', assigned_agent=self.agent_a)
        p_b = Person.objects.create(name='Contato M10 B', phone='98987770002', assigned_agent=self.agent_b)

        self.client.force_login(self.manager)

        for bad_agent in ('abc', '-1', '0', '1.5'):
            res_bad = self.client.get(reverse('contact_list'), {'agent': bad_agent})
            self.assertEqual(res_bad.status_code, 400, f'agent={bad_agent} deveria retornar 400')

            res_bad_hx = self.client.get(
                reverse('contact_list'),
                {'agent': bad_agent},
                HTTP_HX_REQUEST='true',
            )
            self.assertEqual(res_bad_hx.status_code, 400)

        # Filtro numérico válido funciona normalmente
        res_ok = self.client.get(reverse('contact_list'), {'agent': str(self.agent_a.id)})
        self.assertEqual(res_ok.status_code, 200)
        self.assertContains(res_ok, p_a.name)
        self.assertNotContains(res_ok, p_b.name)


class SecurityAuditM3M4Tests(TestCase):
    """Testes da Auditoria M3 (minimização no log de exportações) e M4 (timestamps LGPD pelo servidor na API)."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.manager = User.objects.create_user(username='m34_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='m34_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

    def tearDown(self):
        cache.clear()

    def test_m3_report_exports_audit_log_omits_free_text_search_pii(self):
        secret_email = 'maria.sigilosa.m3@example.com'
        Person.objects.create(
            name='Maria Sigilosa M3',
            email=secret_email,
            phone='98988880001',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )
        self.client.force_login(self.manager)

        res_xlsx = self.client.get(
            reverse('reports_export_excel'),
            {'dataset': 'contacts', 'q': secret_email, 'status': 'buyer'},
        )
        self.assertEqual(res_xlsx.status_code, 200)

        res_pdf = self.client.get(
            reverse('reports_export_pdf'),
            {'dataset': 'contacts', 'q': secret_email, 'status': 'buyer'},
        )
        self.assertEqual(res_pdf.status_code, 200)

        logs = list(
            SecurityAuditLog.objects.filter(
                user=self.manager,
                action='data_export',
            ).order_by('id')
        )
        self.assertEqual(len(logs), 2)

        formats_seen = set()
        for log in logs:
            self.assertNotIn(secret_email, log.details)
            self.assertNotIn(secret_email, log.target)
            payload = json.loads(log.details)
            self.assertEqual(payload['actor'], self.manager.username)
            self.assertEqual(payload['dataset'], 'contacts')
            self.assertEqual(payload['exported_count'], 1)
            self.assertEqual(payload['total_count'], 1)
            self.assertTrue(payload['search_applied'])
            self.assertIn('q', payload['filters_applied'])
            self.assertIn('status', payload['filters_applied'])
            formats_seen.add(payload['format'])

        self.assertEqual(formats_seen, {'XLSX', 'PDF'})

    def test_m4_person_api_lgpd_timestamps_are_strictly_server_controlled(self):
        t_create = timezone.now() - timedelta(days=10)
        t_revoke = timezone.now() - timedelta(days=5)
        t_regrant = timezone.now() - timedelta(days=1)

        forged_consent_str = '2018-01-01T10:00:00Z'
        forged_revoked_str = '2018-02-01T10:00:00Z'

        self.client.force_login(self.agent_a)

        # 1. POST com lgpd_consent=False e datas forjadas -> ignora datas forjadas e mantém None
        res_post_false = self.client.post(
            '/api/persons/',
            data=json.dumps({
                'name': 'Titular M4 Sem Consentimento',
                'phone': '98988881111',
                'lgpd_consent': False,
                'lgpd_consent_at': forged_consent_str,
                'lgpd_revoked_at': forged_revoked_str,
            }),
            content_type='application/json',
        )
        self.assertEqual(res_post_false.status_code, 201)
        p_false = Person.objects.get(pk=res_post_false.json()['id'])
        self.assertFalse(p_false.lgpd_consent)
        self.assertIsNone(p_false.lgpd_consent_at)
        self.assertIsNone(p_false.lgpd_revoked_at)

        # 2. POST com lgpd_consent=True e datas forjadas -> servidor aplica timezone.now() e ignora payload
        with patch('core.views.timezone.now', return_value=t_create):
            res_post_true = self.client.post(
                '/api/persons/',
                data=json.dumps({
                    'name': 'Titular M4 Com Consentimento',
                    'phone': '98988882222',
                    'lgpd_consent': True,
                    'lgpd_consent_at': forged_consent_str,
                    'lgpd_revoked_at': forged_revoked_str,
                }),
                content_type='application/json',
            )
        self.assertEqual(res_post_true.status_code, 201)
        p_true = Person.objects.get(pk=res_post_true.json()['id'])
        self.assertTrue(p_true.lgpd_consent)
        self.assertEqual(p_true.lgpd_consent_at, t_create)
        self.assertIsNone(p_true.lgpd_revoked_at)

        # 3. PATCH editando apenas metadados enquanto tenta adulterar/zerar timestamps -> preserva histórico
        res_patch_meta = self.client.patch(
            f'/api/persons/{p_true.id}/',
            data=json.dumps({
                'notes': 'Observação atualizada M4',
                'lgpd_consent_at': None,
                'lgpd_revoked_at': forged_revoked_str,
            }),
            content_type='application/json',
        )
        self.assertEqual(res_patch_meta.status_code, 200)
        p_true.refresh_from_db()
        self.assertEqual(p_true.notes, 'Observação atualizada M4')
        self.assertTrue(p_true.lgpd_consent)
        self.assertEqual(p_true.lgpd_consent_at, t_create)
        self.assertIsNone(p_true.lgpd_revoked_at)

        # 4. PUT sem mudança em lgpd_consent tentando falsificar timestamps -> preserva histórico
        res_put_same = self.client.put(
            f'/api/persons/{p_true.id}/',
            data=json.dumps({
                'name': 'Titular M4 Com Consentimento PUT',
                'phone': '98988882222',
                'lgpd_consent': True,
                'lgpd_consent_at': forged_consent_str,
                'lgpd_revoked_at': forged_revoked_str,
            }),
            content_type='application/json',
        )
        self.assertEqual(res_put_same.status_code, 200)
        p_true.refresh_from_db()
        self.assertEqual(p_true.name, 'Titular M4 Com Consentimento PUT')
        self.assertEqual(p_true.lgpd_consent_at, t_create)
        self.assertIsNone(p_true.lgpd_revoked_at)

        # 5. Transição real True -> False registra lgpd_revoked_at do servidor
        with patch('core.views.timezone.now', return_value=t_revoke):
            res_revoke = self.client.patch(
                f'/api/persons/{p_true.id}/',
                data=json.dumps({
                    'lgpd_consent': False,
                    'lgpd_revoked_at': forged_revoked_str,
                }),
                content_type='application/json',
            )
        self.assertEqual(res_revoke.status_code, 200)
        p_true.refresh_from_db()
        self.assertFalse(p_true.lgpd_consent)
        self.assertEqual(p_true.lgpd_consent_at, t_create)
        self.assertEqual(p_true.lgpd_revoked_at, t_revoke)

        # 6. PATCH posterior tentando limpar lgpd_revoked_at sem alterar lgpd_consent preserva revogação
        res_patch_keep_revoke = self.client.patch(
            f'/api/persons/{p_true.id}/',
            data=json.dumps({
                'profession': 'Arquiteta',
                'lgpd_revoked_at': None,
            }),
            content_type='application/json',
        )
        self.assertEqual(res_patch_keep_revoke.status_code, 200)
        p_true.refresh_from_db()
        self.assertEqual(p_true.profession, 'Arquiteta')
        self.assertEqual(p_true.lgpd_revoked_at, t_revoke)

        # 7. Transição real False -> True (reconcessão) atualiza lgpd_consent_at no servidor e limpa lgpd_revoked_at
        with patch('core.views.timezone.now', return_value=t_regrant):
            res_regrant = self.client.patch(
                f'/api/persons/{p_true.id}/',
                data=json.dumps({
                    'lgpd_consent': True,
                    'lgpd_consent_at': forged_consent_str,
                }),
                content_type='application/json',
            )
        self.assertEqual(res_regrant.status_code, 200)
        p_true.refresh_from_db()
        self.assertTrue(p_true.lgpd_consent)
        self.assertEqual(p_true.lgpd_consent_at, t_regrant)
        self.assertIsNone(p_true.lgpd_revoked_at)


class SecurityAuditM8M9Tests(TestCase):
    """Testes da Auditoria M8 (phone_normalized indexado) e M9 (Kanban sem SUM extra e paginado por coluna)."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.manager = User.objects.create_user(username='m89_mgr', password='StrongPassword!123')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='m89_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='m89_agent_b', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

    def tearDown(self):
        cache.clear()

    def test_m8_phone_normalized_indexed_lookup_sync_and_anonymization(self):
        from django.test.utils import CaptureQueriesContext
        from core.security import anonymize_person_lgpd, find_person_by_phone

        for idx in range(15):
            Person.objects.create(
                name=f'Carteira M8 #{idx}',
                phone=f'(98) 98100-{idx:04d}',
                assigned_agent=self.agent_a,
            )

        target_person = Person.objects.create(
            name='Alvo Telefone Formatado',
            phone='(98) 99999-1234',
            assigned_agent=self.agent_a,
        )
        self.assertEqual(target_person.phone_normalized, '98999991234')

        outsider_person = Person.objects.create(
            name='Contato Outra Carteira',
            phone='(98) 97777-5678',
            assigned_agent=self.agent_b,
        )
        self.assertEqual(outsider_person.phone_normalized, '98977775678')

        scoped_qs = Person.objects.filter(assigned_agent=self.agent_a)

        # 1. Telefone inexistente -> apenas 1 query indexada em phone_normalized (zero varredura em Python)
        with CaptureQueriesContext(connection) as ctx_miss:
            miss = find_person_by_phone('(98) 96666-0000', queryset=scoped_qs)
        self.assertIsNone(miss)
        self.assertEqual(len(ctx_miss), 1)
        self.assertIn('phone_normalized', ctx_miss[0]['sql'])

        # 2. Formatos distintos encontram target_person em 1 query e isolam outsider_person
        for variant in (
            '(98) 99999-1234',
            '5598999991234',
            '+55 (98) 99999-1234',
            '098999991234',
            '98999991234',
        ):
            with CaptureQueriesContext(connection) as ctx_hit:
                found = find_person_by_phone(variant, queryset=scoped_qs)
            self.assertEqual(found.id, target_person.id, f'Falhou para formato {variant}')
            self.assertEqual(len(ctx_hit), 1)

        self.assertIsNone(find_person_by_phone('(98) 97777-5678', queryset=scoped_qs))
        self.assertEqual(
            find_person_by_phone('5598977775678', queryset=Person.objects.filter(assigned_agent=self.agent_b)).id,
            outsider_person.id,
        )

        # 3. Sincronia via save(update_fields=['phone']), API PATCH e formulário Web
        target_person.phone = '(98) 98888-7777'
        target_person.save(update_fields=['phone'])
        target_person.refresh_from_db()
        self.assertEqual(target_person.phone_normalized, '98988887777')

        self.client.force_login(self.agent_a)
        res_patch = self.client.patch(
            f'/api/persons/{target_person.id}/',
            data=json.dumps({'phone': '+55 (98) 98888-6666'}),
            content_type='application/json',
        )
        self.assertEqual(res_patch.status_code, 200)
        target_person.refresh_from_db()
        self.assertEqual(target_person.phone_normalized, '98988886666')

        res_form = self.client.post(
            reverse('contact_edit', kwargs={'pk': target_person.id}),
            {'name': target_person.name, 'phone': '(98) 98888-5555', 'birth_date': ''},
        )
        self.assertEqual(res_form.status_code, 302)
        target_person.refresh_from_db()
        self.assertEqual(target_person.phone_normalized, '98988885555')

        # 4. Anonimização LGPD limpa phone e phone_normalized
        anonymize_person_lgpd(target_person, actor=self.manager)
        target_person.refresh_from_db()
        self.assertEqual(target_person.phone, '')
        self.assertEqual(target_person.phone_normalized, '')

    def test_m9_kanban_avoids_stage_total_budget_n_plus_1_and_paginates_columns(self):
        import re
        from django.test.utils import CaptureQueriesContext
        from core.models.leads import Stage

        pipeline = Pipeline.objects.create(name='Funil M9 Kanban', is_default=True)
        stage_empty_1 = Stage.objects.create(pipeline=pipeline, name='Vazia 1', order=1, stage_type='open')
        stage_populated = Stage.objects.create(pipeline=pipeline, name='Populada M9', order=2, stage_type='open')
        stage_empty_other = Stage.objects.create(pipeline=pipeline, name='Outro Corretor', order=3, stage_type='open')
        stage_won = Stage.objects.create(pipeline=pipeline, name='Ganho M9', order=4, stage_type='won')

        client_a = Person.objects.create(name='Cliente M9 A', phone='98985550001', assigned_agent=self.agent_a)
        client_b = Person.objects.create(name='Cliente M9 B', phone='98985550002', assigned_agent=self.agent_b)

        created_ids = []
        for idx in range(7):
            lead = PropertyLead.objects.create(
                title=f'Lead M9 #{idx}',
                client=client_a,
                pipeline=pipeline,
                stage=stage_populated,
                agent=self.agent_a,
                budget=Decimal('100000.00'),
            )
            created_ids.append(lead.id)

        # Lead de outro corretor em etapa que deve aparecer zerada (R$ 0,00 / 0) para agent_a
        PropertyLead.objects.create(
            title='Lead Sigiloso B',
            client=client_b,
            pipeline=pipeline,
            stage=stage_empty_other,
            agent=self.agent_b,
            budget=Decimal('950000.00'),
        )

        self.client.force_login(self.agent_a)

        # 1. Board completo: Stage.total_budget nunca deve ser chamado e há no máximo 1 agregação SUM
        with patch.object(
            Stage,
            'total_budget',
            new_callable=lambda: property(lambda s: self.fail('Stage.total_budget não deve ser avaliado no template!')),
        ):
            with CaptureQueriesContext(connection) as ctx_board:
                res_board = self.client.get(reverse('kanban'))

        self.assertEqual(res_board.status_code, 200)
        sum_queries = [q['sql'] for q in ctx_board if 'SUM(' in q['sql'].upper()]
        self.assertEqual(len(sum_queries), 1, f'Queries SUM inesperadas: {sum_queries}')

        html_board = res_board.content.decode('utf-8')
        self.assertIn('id="stage-vgv-%d"' % stage_empty_1.id, html_board)
        self.assertIn('id="stage-vgv-%d"' % stage_empty_other.id, html_board)
        self.assertNotIn('950.000', html_board)
        self.assertRegex(
            html_board,
            rf'id="stage-vgv-{stage_empty_1.id}"[^>]*>\s*R\$ 0\s*</span>',
        )
        self.assertRegex(
            html_board,
            rf'id="stage-vgv-{stage_empty_other.id}"[^>]*>\s*R\$ 0\s*</span>',
        )
        self.assertContains(res_board, 'R$ 700.000')

        # 2. Paginação por coluna: per_stage=3 renderiza apenas 3 cards mas preserva total=7 e VGV=700.000
        res_p1 = self.client.get(reverse('kanban'), {'per_stage': '3', 'page': '1'})
        self.assertEqual(res_p1.status_code, 200)
        p1_html = res_p1.content.decode('utf-8')
        p1_cards = re.findall(r'id="lead-card-(\d+)"', p1_html)
        self.assertEqual(len(p1_cards), 3)
        self.assertRegex(
            p1_html,
            rf'id="stage-count-{stage_populated.id}"[^>]*>\s*7\s*</span>',
        )
        self.assertRegex(
            p1_html,
            rf'id="stage-vgv-{stage_populated.id}"[^>]*>\s*R\$ 700\.000\s*</span>',
        )
        self.assertIn('Carregar mais (4)', p1_html)

        # 3. Carregamento incremental HTMX da página 2 e página 3 da coluna
        res_p2 = self.client.get(
            reverse('kanban'),
            {'stage_id': str(stage_populated.id), 'page': '2', 'per_stage': '3'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_p2.status_code, 200)
        p2_html = res_p2.content.decode('utf-8')
        p2_cards = re.findall(r'id="lead-card-(\d+)"', p2_html)
        self.assertEqual(len(p2_cards), 3)
        self.assertEqual(set(p1_cards).intersection(p2_cards), set())
        self.assertIn('Carregar mais (1)', p2_html)

        res_p3 = self.client.get(
            reverse('kanban'),
            {'stage_id': str(stage_populated.id), 'page': '3', 'per_stage': '3'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_p3.status_code, 200)
        p3_html = res_p3.content.decode('utf-8')
        p3_cards = re.findall(r'id="lead-card-(\d+)"', p3_html)
        self.assertEqual(len(p3_cards), 1)
        self.assertNotIn('Carregar mais', p3_html)
        self.assertEqual(set(p1_cards + p2_cards + p3_cards), {str(i) for i in created_ids})
        self.assertIsNotNone(stage_won.id)


class SecurityAuditM5M7Tests(TestCase):
    """Testes da Auditoria M5 (órfãos em rollback de múltiplas fotos no Admin) e M7 (isolamento de 401 do webhook)."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.manager = User.objects.create_user(
            username='m57_mgr',
            password='StrongPassword!123',
            is_staff=True,
            is_superuser=True,
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='m57_agent_a', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil M7 Webhook', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='Novo M7', order=1, stage_type='open'
        )

    def tearDown(self):
        cache.clear()

    def test_m5_admin_multi_photo_rollback_cleans_orphan_files_and_preserves_existing(self):
        import tempfile
        from io import BytesIO
        from PIL import Image
        from django.core.files.storage import FileSystemStorage
        from django.core.files.uploadedfile import SimpleUploadedFile

        def make_valid_png(name: str):
            buf = BytesIO()
            Image.new('RGB', (320, 240), color=(20, 90, 160)).save(buf, format='PNG')
            buf.seek(0)
            return SimpleUploadedFile(name, buf.read(), content_type='image/png')

        def list_media_files(root_dir: str) -> set[str]:
            found = set()
            for dirpath, _dirnames, filenames in os.walk(root_dir):
                for fname in filenames:
                    found.add(os.path.relpath(os.path.join(dirpath, fname), root_dir))
            return found

        image_field = PropertyImage._meta.get_field('image')
        with tempfile.TemporaryDirectory() as tmp_media:
            tmp_storage = FileSystemStorage(location=tmp_media)
            with override_settings(MEDIA_ROOT=tmp_media), patch.object(image_field, 'storage', new=tmp_storage):
                prop = Property.objects.create(
                    code='M5ADM01',
                    title='Imóvel Multi-Foto M5',
                    neighborhood='Calhau',
                    city='São Luís',
                    state='MA',
                    sale_price=Decimal('650000.00'),
                    captured_by=self.manager,
                )
                existing_img = PropertyImage.objects.create(
                    property=prop,
                    image=make_valid_png('existing_m5.png'),
                    caption='Existente',
                    is_featured=True,
                    order=0,
                )
                existing_rel_path = existing_img.image.name.replace('/', os.sep)
                initial_files = list_media_files(tmp_media)
                self.assertEqual(len(initial_files), 1)
                self.assertIn(existing_rel_path, initial_files)

                self.client.force_login(self.manager)
                admin_url = reverse('admin:core_property_change', args=[prop.id])

                base_admin_post = {
                    'code': prop.code,
                    'title': prop.title,
                    'description': '',
                    'observations': '',
                    'property_type': prop.property_type,
                    'transaction_type': prop.transaction_type,
                    'status': prop.status,
                    'sale_price': '650000.00',
                    'rental_price': '0.00',
                    'condo_fee': '0.00',
                    'iptu': '0.00',
                    'building_name': '',
                    'street': '',
                    'number': '',
                    'complement': '',
                    'neighborhood': prop.neighborhood,
                    'city': prop.city,
                    'state': prop.state,
                    'cep': '',
                    'zip_code': '',
                    'usable_area': '0.00',
                    'total_area': '0.00',
                    'bedrooms': '0',
                    'suites': '0',
                    'bathrooms': '1',
                    'parking_spaces': '0',
                    'floor': '',
                    'sun_position': '',
                    'extra_features': '[]',
                    'external_features': '[]',
                    'captured_by': str(self.manager.id),
                    'agreed_commission_rate': '5.00',
                    'key_location': 'Portaria',
                    'images-TOTAL_FORMS': '3',
                    'images-INITIAL_FORMS': '1',
                    'images-MIN_NUM_FORMS': '0',
                    'images-MAX_NUM_FORMS': '1000',
                    'images-0-id': str(existing_img.id),
                    'images-0-property': str(prop.id),
                    'images-0-caption': 'Existente',
                    'images-0-is_featured': 'on',
                    'images-0-order': '0',
                    'images-1-id': '',
                    'images-1-property': str(prop.id),
                    'images-1-caption': 'Nova 1',
                    'images-1-order': '1',
                    'images-2-id': '',
                    'images-2-property': str(prop.id),
                    'images-2-caption': 'Nova 2',
                    'images-2-order': '2',
                }

                # Caso A: 2ª foto corrompida bloqueia o lote inteiro na validação prévia (zero gravação da 1ª foto)
                res_invalid_batch = self.client.post(
                    admin_url,
                    {
                        **base_admin_post,
                        'images-1-image': make_valid_png('lote_valido_1.png'),
                        'images-2-image': SimpleUploadedFile(
                            'lote_corrompido_2.png',
                            b'corrupted-image-payload',
                            content_type='image/png',
                        ),
                    },
                )
                self.assertEqual(res_invalid_batch.status_code, 200)
                self.assertEqual(PropertyImage.objects.filter(property=prop).count(), 1)
                self.assertEqual(list_media_files(tmp_media), initial_files)

                # Caso B: 1ª foto é gravada no storage, 2ª foto falha no INSERT -> rollback remove órfão da 1ª foto
                orig_model_save = models.Model.save
                image_insert_count = {'count': 0}

                def fail_on_second_image_save(self_obj, *args, **kwargs):
                    if isinstance(self_obj, PropertyImage) and self_obj._state.adding:
                        image_insert_count['count'] += 1
                        if image_insert_count['count'] == 2:
                            raise IntegrityError('Falha simulada na persistência da 2ª foto')
                    return orig_model_save(self_obj, *args, **kwargs)

                with patch.object(models.Model, 'save', new=fail_on_second_image_save):
                    with self.assertRaises(IntegrityError):
                        self.client.post(
                            admin_url,
                            {
                                **base_admin_post,
                                'images-1-image': make_valid_png('rollback_foto_1.png'),
                                'images-2-image': make_valid_png('rollback_foto_2.png'),
                            },
                        )

                self.assertEqual(image_insert_count['count'], 2)
                self.assertEqual(PropertyImage.objects.filter(property=prop).count(), 1)
                self.assertEqual(list_media_files(tmp_media), initial_files)
                self.assertTrue(os.path.exists(os.path.join(tmp_media, existing_rel_path)))

    @override_settings(WEBHOOK_API_KEY='m7-webhook-valid-key')
    def test_m7_webhook_401_rate_limit_isolated_from_user_auth_on_same_ip(self):
        import base64

        shared_ip = '198.51.100.205'
        valid_basic = 'Basic ' + base64.b64encode(
            f'{self.agent_a.username}:StrongPassword!123'.encode('utf-8')
        ).decode('ascii')
        bad_basic = 'Basic aW52YWxpZDppbnZhbGlk'

        # 1. Direção 1: 11 falhas 401 no webhook bloqueiam o webhook (429), sem bloquear usuários no mesmo IP
        cache.clear()
        webhook_url = reverse('webhook_lead_ingest')
        for idx in range(10):
            r_bad_wh = self.client.post(
                webhook_url,
                data=json.dumps({'name': f'Bad {idx}', 'phone': f'9899111{idx:04d}'}),
                content_type='application/json',
                HTTP_X_API_KEY='wrong-webhook-key',
                REMOTE_ADDR=shared_ip,
            )
            self.assertEqual(r_bad_wh.status_code, 401)

        r_wh_blocked = self.client.post(
            webhook_url,
            data=json.dumps({'name': 'Bad Flood', 'phone': '98991119999'}),
            content_type='application/json',
            HTTP_X_API_KEY='wrong-webhook-key',
            REMOTE_ADDR=shared_ip,
        )
        self.assertEqual(r_wh_blocked.status_code, 429)

        # Mesmo com webhook limitado em 429, usuário legítimo no mesmo IP acessa /api/ e /login/ normalmente
        r_user_api = self.client.get(
            '/api/persons/',
            HTTP_AUTHORIZATION=valid_basic,
            REMOTE_ADDR=shared_ip,
        )
        self.assertEqual(r_user_api.status_code, 200)

        r_user_login = self.client.post(
            reverse('crm_login'),
            {'email': self.agent_a.username, 'password': 'StrongPassword!123'},
            REMOTE_ADDR=shared_ip,
        )
        self.assertEqual(r_user_login.status_code, 302)

        # 2. Direção 2: falhas 401/403 na API de usuário limitam apenas /api/ do usuário, mantendo webhook válido em 201
        self.client.logout()
        cache.clear()
        for _ in range(10):
            r_bad_api = self.client.get(
                '/api/persons/',
                HTTP_AUTHORIZATION=bad_basic,
                REMOTE_ADDR=shared_ip,
            )
            self.assertIn(r_bad_api.status_code, (401, 403))

        r_api_blocked = self.client.get(
            '/api/persons/',
            HTTP_AUTHORIZATION=bad_basic,
            REMOTE_ADDR=shared_ip,
        )
        self.assertEqual(r_api_blocked.status_code, 429)

        r_valid_wh = self.client.post(
            webhook_url,
            data=json.dumps({'name': 'Lead Legitimo M7', 'phone': '98992223344'}),
            content_type='application/json',
            HTTP_X_API_KEY='m7-webhook-valid-key',
            REMOTE_ADDR=shared_ip,
        )
        self.assertEqual(r_valid_wh.status_code, 201)


class SecurityAuditM1CalendarSyncTests(TestCase):
    """Testes da Auditoria M1: Google Calendar Sync fora de transação/lock + versão otimista + retentativa idempotente."""

    def setUp(self):
        cache.clear()
        self.agent_a = User.objects.create_user(username='m1_gcal_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)
        self.integration = CalendarIntegration.objects.create(
            user=self.agent_a,
            google_connected=True,
            google_access_token='tok-m1',
            google_refresh_token='ref-m1',
            google_calendar_id='cal-m1@group.calendar.google.com',
        )
        self.pipeline = Pipeline.objects.create(name='Funil M1', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='Novo M1', order=1, stage_type='open'
        )
        self.prop = Property.objects.create(
            code='M1GCAL',
            title='Apartamento M1 Calendar',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        self.person = Person.objects.create(
            name='Cliente M1 Calendar',
            phone='98981114455',
            assigned_agent=self.agent_a,
        )
        self.lead = PropertyLead.objects.create(
            title='Lead M1 Calendar',
            client=self.person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )

    def tearDown(self):
        cache.clear()

    def test_m1_calendar_sync_runs_http_outside_db_transaction_and_lock(self):
        from contextlib import contextmanager
        from django.db import transaction as django_tx
        from core import calendar_sync

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            meeting_point='Portaria A',
        )
        self.assertEqual(visit.google_sync_status, 'pending')
        self.assertEqual(visit.google_sync_version, 1)

        baseline_savepoints = len(connection.savepoint_ids)
        active_atomic = {'depth': 0}
        orig_atomic = django_tx.atomic

        @contextmanager
        def tracking_atomic(*args, **kwargs):
            active_atomic['depth'] += 1
            try:
                with orig_atomic(*args, **kwargs):
                    yield
            finally:
                active_atomic['depth'] -= 1

        observed_http_tx_states = []
        mock_svc = MagicMock()

        def _insert_execute():
            observed_http_tx_states.append(
                ('insert', active_atomic['depth'], len(connection.savepoint_ids))
            )
            return {'id': 'evt-m1-no-lock-1'}

        def _patch_execute():
            observed_http_tx_states.append(
                ('patch', active_atomic['depth'], len(connection.savepoint_ids))
            )
            return {'id': 'evt-m1-no-lock-1'}

        mock_svc.events.return_value.insert.return_value.execute.side_effect = _insert_execute
        mock_svc.events.return_value.patch.return_value.execute.side_effect = _patch_execute

        with patch('core.calendar_sync.transaction.atomic', side_effect=tracking_atomic):
            with patch(
                'core.calendar_sync.get_calendar_service_for_user',
                return_value=(mock_svc, self.integration),
            ):
                created_id = calendar_sync.sync_visit_to_google(visit.id)
                visit.refresh_from_db()
                visit.meeting_point = 'Portaria B'
                visit.save()
                updated_id = calendar_sync.sync_visit_to_google(visit.id)

        self.assertEqual(created_id, 'evt-m1-no-lock-1')
        self.assertEqual(updated_id, 'evt-m1-no-lock-1')
        self.assertEqual(
            observed_http_tx_states,
            [
                ('insert', 0, baseline_savepoints),
                ('patch', 0, baseline_savepoints),
            ],
        )
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'synced')
        self.assertEqual(visit.google_sync_version, 2)
        self.assertEqual(visit.google_calendar_id, 'cal-m1@group.calendar.google.com')

    def test_m1_calendar_sync_version_conflict_preserves_newer_revision_pending(self):
        from core import calendar_sync

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=2),
            meeting_point='Portaria Antiga',
        )
        self.assertEqual(visit.google_sync_version, 1)

        mock_svc = MagicMock()

        def _concurrent_edit_during_insert():
            # Durante o voo HTTP de v1, outro processo salva alteração (v2)
            live_visit = PropertyVisit.objects.get(pk=visit.id)
            live_visit.meeting_point = 'Portaria Nova'
            live_visit.save()
            return {'id': 'evt-m1-concurrent-1'}

        mock_svc.events.return_value.insert.return_value.execute.side_effect = _concurrent_edit_during_insert
        mock_svc.events.return_value.patch.return_value.execute.return_value = {'id': 'evt-m1-concurrent-1'}

        with patch(
            'core.calendar_sync.get_calendar_service_for_user',
            return_value=(mock_svc, self.integration),
        ):
            calendar_sync.sync_visit_to_google(visit.id)

            visit.refresh_from_db()
            # v2 NÃO foi marcada como synced pela resposta da chamada de v1, mas event_id foi salvo para evitar duplicação
            self.assertEqual(visit.google_sync_version, 2)
            self.assertEqual(visit.google_sync_status, 'pending')
            self.assertEqual(visit.google_event_id, 'evt-m1-concurrent-1')
            self.assertEqual(visit.google_calendar_id, 'cal-m1@group.calendar.google.com')
            self.assertEqual(mock_svc.events.return_value.insert.call_count, 1)
            self.assertEqual(mock_svc.events.return_value.patch.call_count, 0)

            # Reprocessamento aplica patch da v2 sem chamar insert novamente
            summary = calendar_sync.retry_pending_calendar_syncs(user=self.agent_a, force=True)

        self.assertEqual(summary['synced'], 1)
        self.assertEqual(mock_svc.events.return_value.insert.call_count, 1)
        self.assertEqual(mock_svc.events.return_value.patch.call_count, 1)
        patch_body = mock_svc.events.return_value.patch.call_args.kwargs['body']
        self.assertIn('Portaria Nova', patch_body['description'])
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'synced')
        self.assertEqual(visit.google_sync_version, 2)

    def test_m1_calendar_sync_transient_failure_keeps_pending_and_retries_idempotently(self):
        from io import StringIO
        from django.core.management import call_command
        from core import calendar_sync

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=3),
            meeting_point='Portaria Retry',
        )

        err_503 = RuntimeError('Backend Error 503')
        err_503.resp = type('Resp', (), {'status': 503})()
        err_409 = RuntimeError('Already Exists 409')
        err_409.resp = type('Resp', (), {'status': 409})()

        mock_svc = MagicMock()
        mock_svc.events.return_value.insert.return_value.execute.side_effect = err_503

        # 1. Falha transitória na criação registra pendência ('failed') com backoff
        with patch(
            'core.calendar_sync.get_calendar_service_for_user',
            return_value=(mock_svc, self.integration),
        ):
            res_fail_1 = calendar_sync.sync_visit_to_google(visit.id)

        self.assertIsNone(res_fail_1)
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'failed')
        self.assertEqual(visit.google_sync_attempts, 1)
        self.assertIsNotNone(visit.google_sync_next_retry_at)
        self.assertIn('503', visit.google_sync_last_error)
        self.assertIsNone(visit.google_event_id)

        # 2. Retentativa via comando com 409 no insert (evento já existia no Google) converge via patch sem duplicar
        mock_svc.events.return_value.insert.return_value.execute.side_effect = err_409
        mock_svc.events.return_value.patch.return_value.execute.return_value = {
            'id': calendar_sync._build_deterministic_event_id(visit.id, self.agent_a.id)
        }

        out = StringIO()
        with patch(
            'core.calendar_sync.get_calendar_service_for_user',
            return_value=(mock_svc, self.integration),
        ):
            call_command('retry_calendar_sync', force=True, stdout=out)

        self.assertIn('sincronizadas=1', out.getvalue())
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'synced')
        self.assertEqual(visit.google_sync_attempts, 0)
        self.assertIsNone(visit.google_sync_next_retry_at)
        self.assertEqual(visit.google_sync_last_error, '')
        self.assertEqual(
            visit.google_event_id,
            calendar_sync._build_deterministic_event_id(visit.id, self.agent_a.id),
        )

        # 3. Falha transitória no patch preserva google_event_id e retentativa posterior conclui via patch
        visit.meeting_point = 'Portaria Atualizada Pós-Retry'
        visit.save()
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'pending')

        mock_svc.events.return_value.insert.reset_mock()
        mock_svc.events.return_value.patch.reset_mock()
        mock_svc.events.return_value.patch.return_value.execute.side_effect = err_503

        with patch(
            'core.calendar_sync.get_calendar_service_for_user',
            return_value=(mock_svc, self.integration),
        ):
            res_fail_patch = calendar_sync.sync_visit_to_google(visit.id)

        self.assertIsNone(res_fail_patch)
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'failed')
        self.assertEqual(visit.google_sync_attempts, 1)
        self.assertEqual(mock_svc.events.return_value.insert.call_count, 0)

        mock_svc.events.return_value.patch.return_value.execute.side_effect = None
        mock_svc.events.return_value.patch.return_value.execute.return_value = {
            'id': visit.google_event_id
        }
        with patch(
            'core.calendar_sync.get_calendar_service_for_user',
            return_value=(mock_svc, self.integration),
        ):
            summary_patch = calendar_sync.retry_pending_calendar_syncs(user=self.agent_a, force=True)

        self.assertEqual(summary_patch['synced'], 1)
        self.assertEqual(mock_svc.events.return_value.insert.call_count, 0)
        visit.refresh_from_db()
        self.assertEqual(visit.google_sync_status, 'synced')
        self.assertEqual(visit.google_sync_attempts, 0)


class SecurityAuditM6M11Tests(TestCase):
    """Testes da Auditoria M6 (assinatura S3/CloudFront + check) e M11 (Service Worker raiz /sw.js)."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.agent_a = User.objects.create_user(username='m611_agent', password='StrongPassword!123')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

    def tearDown(self):
        cache.clear()

    def test_m6_s3_cloudfront_signing_validation_and_options(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from storages.backends.s3 import S3Storage
        from core.apps import check_s3_cloudfront_signing_config

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem_str = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode('ascii')
        pem_single_line = pem_str.strip().replace('\n', '\\n')
        self.assertEqual(
            project_settings.normalize_cloudfront_key(pem_single_line),
            pem_str.strip(),
        )

        # 1. Combinação inválida: custom_domain + querystring_auth=True sem chaves CloudFront
        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_s3_cloudfront_config(
                'imobicrm-media-prod', 'cdn.imobicrm.com.br', True, None, None
            )

        with self.assertRaises(ImproperlyConfigured):
            project_settings.validate_s3_cloudfront_config(
                'imobicrm-media-prod', None, True, 'APKAEIBAERJR2EXAMPLE', None
            )

        with override_settings(
            AWS_STORAGE_BUCKET_NAME='imobicrm-media-prod',
            AWS_S3_CUSTOM_DOMAIN='cdn.imobicrm.com.br',
            AWS_QUERYSTRING_AUTH=True,
            AWS_CLOUDFRONT_KEY_ID=None,
            AWS_CLOUDFRONT_KEY=None,
        ):
            errors = check_s3_cloudfront_signing_config(None)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].id, 'core.E001')

        # 2. Combinação inválida também falha no reload de settings.py
        saved_env = dict(os.environ)
        try:
            env_invalid_cf = dict(saved_env)
            env_invalid_cf.update({
                'DEBUG': 'False',
                'SECRET_KEY': 'prod-strong-secret-key-m6-testing-999',
                'WEBHOOK_API_KEY': 'prod-strong-webhook-key-m6-testing-999',
                'DATABASE_URL': 'postgres://user:pass@rds.example.com:5432/imobicrm',
                'AWS_STORAGE_BUCKET_NAME': 'imobicrm-media-prod',
                'AWS_S3_CUSTOM_DOMAIN': 'cdn.imobicrm.com.br',
                'AWS_QUERYSTRING_AUTH': 'True',
                'AWS_CLOUDFRONT_KEY_ID': '',
                'AWS_CLOUDFRONT_KEY': '',
            })
            with patch.dict(os.environ, env_invalid_cf, clear=True):
                with patch('dotenv.load_dotenv', return_value=False):
                    with self.assertRaises(ImproperlyConfigured):
                        importlib.reload(project_settings)

            # 3. Combinação válida com chaves CloudFront (env \n escapado) configura signer funcional
            env_valid_cf = dict(env_invalid_cf)
            env_valid_cf.update({
                'AWS_CLOUDFRONT_KEY_ID': 'APKAEIBAERJR2EXAMPLE',
                'AWS_CLOUDFRONT_KEY': pem_single_line,
            })
            with patch.dict(os.environ, env_valid_cf, clear=True):
                with patch('dotenv.load_dotenv', return_value=False):
                    importlib.reload(project_settings)
                    s3_opts = dict(project_settings.STORAGES['default']['OPTIONS'])
        finally:
            restore_env = dict(saved_env)
            restore_env.setdefault('DEBUG', 'True')
            with patch.dict(os.environ, restore_env, clear=True):
                with patch('dotenv.load_dotenv', return_value=False):
                    importlib.reload(project_settings)

        self.assertEqual(s3_opts['custom_domain'], 'cdn.imobicrm.com.br')
        self.assertEqual(s3_opts['cloudfront_key_id'], 'APKAEIBAERJR2EXAMPLE')
        self.assertIn('BEGIN PRIVATE KEY', s3_opts['cloudfront_key'])

        storage = S3Storage(**s3_opts)
        signed_url = storage.url('properties/2026/12/foto.jpg')
        self.assertIn('https://cdn.imobicrm.com.br/properties/2026/12/foto.jpg', signed_url)
        self.assertIn('Signature=', signed_url)
        self.assertIn('Key-Pair-Id=APKAEIBAERJR2EXAMPLE', signed_url)

        with override_settings(
            AWS_STORAGE_BUCKET_NAME='imobicrm-media-prod',
            AWS_S3_CUSTOM_DOMAIN='cdn.imobicrm.com.br',
            AWS_QUERYSTRING_AUTH=True,
            AWS_CLOUDFRONT_KEY_ID='APKAEIBAERJR2EXAMPLE',
            AWS_CLOUDFRONT_KEY=pem_str,
        ):
            self.assertEqual(check_s3_cloudfront_signing_config(None), [])

        # 4. S3 pré-assinado padrão (sem custom_domain) passa sem exigir chaves CloudFront
        with override_settings(
            AWS_STORAGE_BUCKET_NAME='imobicrm-media-prod',
            AWS_S3_CUSTOM_DOMAIN=None,
            AWS_QUERYSTRING_AUTH=True,
            AWS_CLOUDFRONT_KEY_ID=None,
            AWS_CLOUDFRONT_KEY=None,
        ):
            self.assertEqual(check_s3_cloudfront_signing_config(None), [])

    def test_m11_root_service_worker_endpoint_scope_and_cache_policy(self):
        # 1. GET /sw.js acessível sem login com headers corretos de escopo raiz e sem cache
        res_sw = self.client.get('/sw.js')
        self.assertEqual(res_sw.status_code, 200)
        self.assertIn('javascript', res_sw.headers.get('Content-Type', '').lower())
        self.assertEqual(res_sw.headers.get('Service-Worker-Allowed'), '/')
        cache_ctrl = res_sw.headers.get('Cache-Control', '').lower()
        self.assertIn('no-cache', cache_ctrl)
        self.assertIn('no-store', cache_ctrl)

        sw_body = res_sw.content.decode('utf-8')
        self.assertIn('imobicrm-static-v2', sw_body)
        self.assertIn('CLEAR_AUTH_CACHES', sw_body)
        self.assertIn("url.pathname.startsWith('/static/')", sw_body)
        self.assertNotIn("'/'", sw_body)
        self.assertNotIn('"/"', sw_body)

        # 2. Páginas baseadas em base.html registram /sw.js com escopo '/' e limpam cache no logout
        self.client.force_login(self.agent_a)
        res_page = self.client.get(reverse('contact_list'))
        self.assertEqual(res_page.status_code, 200)
        html = res_page.content.decode('utf-8')
        self.assertIn("navigator.serviceWorker.register('/sw.js', { scope: '/' })", html)
        self.assertNotIn("navigator.serviceWorker.register('/static/js/sw.js')", html)
        self.assertIn("type: 'CLEAR_AUTH_CACHES'", html)


class MultiTenantOrganizationSecurityTests(TestCase):
    """Testes multi-tenant de fronteira estrita entre organizações, papel owner e limites de assentos."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.org_a = Organization.objects.create(
            name='Imobiliária Alpha',
            account_type='agency',
            cnpj='12.345.678/0001-90',
        )
        self.org_b = Organization.objects.create(
            name='Imobiliária Beta',
            account_type='agency',
            cnpj='98.765.432/0001-10',
        )

        self.owner_a = User.objects.create_user(
            username='mt_owner_a',
            password='StrongPassword!123',
            first_name='Titular Alpha',
        )
        self.owner_a_profile = UserProfile.objects.create(
            user=self.owner_a,
            organization=self.org_a,
            role='owner',
            is_approved=True,
        )
        self.org_a.owner = self.owner_a
        self.org_a.save(update_fields=['owner', 'updated_at'])

        self.manager_a = User.objects.create_user(
            username='mt_manager_a',
            password='StrongPassword!123',
            first_name='Gestor Alpha',
        )
        UserProfile.objects.create(
            user=self.manager_a,
            organization=self.org_a,
            role='manager',
            is_approved=True,
        )

        self.agent_a = User.objects.create_user(
            username='mt_agent_a',
            password='StrongPassword!123',
            first_name='Corretor Alpha',
        )
        UserProfile.objects.create(
            user=self.agent_a,
            organization=self.org_a,
            role='agent',
            is_approved=True,
        )

        self.owner_b = User.objects.create_user(
            username='mt_owner_b',
            password='StrongPassword!123',
            first_name='Titular Beta',
        )
        UserProfile.objects.create(
            user=self.owner_b,
            organization=self.org_b,
            role='owner',
            is_approved=True,
        )
        self.org_b.owner = self.owner_b
        self.org_b.save(update_fields=['owner', 'updated_at'])

        self.agent_b = User.objects.create_user(
            username='mt_agent_b',
            password='StrongPassword!123',
            first_name='Corretor Beta',
        )
        UserProfile.objects.create(
            user=self.agent_b,
            organization=self.org_b,
            role='agent',
            is_approved=True,
        )

        self.team_a = Team.objects.create(organization=self.org_a, name='Equipe Centro', is_active=True)
        self.team_b = Team.objects.create(organization=self.org_b, name='Equipe Centro', is_active=True)

        self.pipeline = Pipeline.objects.create(name='Funil Multi-Tenant', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open'
        )
        self.stage_won = Stage.objects.create(
            pipeline=self.pipeline, name='2. Ganho', order=2, stage_type='won'
        )

        # Dados Organização A (criados sob agent_a)
        self.person_a = Person.objects.create(
            name='Cliente Alpha Exclusivo',
            phone='98981110001',
            email='alpha@org-a.local',
            assigned_agent=self.agent_a,
        )
        self.prop_a = Property.objects.create(
            code='ORGA001',
            title='Cobertura Exclusiva Alpha',
            neighborhood='BairroAlpha',
            sale_price=Decimal('900000.00'),
            owner=self.person_a,
            captured_by=self.agent_a,
            status='available',
        )
        self.lead_a = PropertyLead.objects.create(
            title='Negócio Alpha 01',
            client=self.person_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('900000.00'),
        )
        self.visit_a = PropertyVisit.objects.create(
            lead=self.lead_a,
            visit_property=self.prop_a,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
        )
        self.task_a = Activity.objects.create(
            title='Tarefa Secreta Alpha',
            assigned_to=self.agent_a,
            lead=self.lead_a,
            related_property=self.prop_a,
            due_date=timezone.now() + timedelta(days=1),
        )
        self.tpl_a_global = WhatsAppTemplate.objects.create(
            title='Template Global Alpha',
            category='welcome',
            content='Olá Alpha {nome_cliente}',
            created_by=self.owner_a,
            is_global=True,
            is_active=True,
        )

        # Dados Organização B (criados sob agent_b / owner_b)
        self.person_b = Person.objects.create(
            name='Cliente Beta Sigiloso',
            phone='98982220002',
            email='beta@org-b.local',
            assigned_agent=self.agent_b,
        )
        self.prop_b = Property.objects.create(
            code='ORGB999',
            title='Mansão Secreta Beta',
            neighborhood='BairroBetaRestrito',
            sale_price=Decimal('2500000.00'),
            owner=self.person_b,
            captured_by=self.agent_b,
            status='available',
            share_with_team=True,
            share_owner_contact=True,
        )
        self.lead_b = PropertyLead.objects.create(
            title='Negócio Beta Sigiloso 99',
            client=self.person_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
            budget=Decimal('2500000.00'),
        )
        self.visit_b = PropertyVisit.objects.create(
            lead=self.lead_b,
            visit_property=self.prop_b,
            agent=self.agent_b,
            scheduled_date=timezone.now() + timedelta(days=1),
        )
        self.task_b = Activity.objects.create(
            title='Tarefa Sigilosa Beta',
            assigned_to=self.agent_b,
            lead=self.lead_b,
            related_property=self.prop_b,
            due_date=timezone.now() + timedelta(days=1),
        )
        self.tpl_b_global = WhatsAppTemplate.objects.create(
            title='Template Global Beta Exclusivo',
            category='welcome',
            content='Olá Beta {nome_cliente}',
            created_by=self.owner_b,
            is_global=True,
            is_active=True,
        )

    def tearDown(self):
        cache.clear()

    def test_organization_seat_limits_and_legacy_team_uniqueness(self):
        # 1. Conta individual: sempre limite 1 e distingue membros ativos vs inativos
        org_solo = Organization.objects.create(name='Corretor Autônomo João', account_type='individual')
        self.assertEqual(org_solo.max_active_users, 1)
        self.assertEqual(org_solo.get_seat_limit(), 1)
        self.assertEqual(org_solo.active_members_count(), 0)
        self.assertTrue(org_solo.has_available_seat())

        solo_user = User.objects.create_user(username='solo_joao', password='StrongPassword!123', is_active=True)
        UserProfile.objects.create(user=solo_user, organization=org_solo, role='owner')
        self.assertEqual(org_solo.active_members_count(), 1)
        self.assertFalse(org_solo.has_available_seat())

        # Usuário inativo não consome assento
        solo_user.is_active = False
        solo_user.save(update_fields=['is_active'])
        self.assertEqual(org_solo.active_members_count(), 0)
        self.assertTrue(org_solo.has_available_seat())

        # 2. Conta agency padrão inicia com 30 assentos e Enterprise custom respeita valor explícito
        self.assertEqual(self.org_a.max_active_users, 30)
        self.assertEqual(self.org_a.get_seat_limit(), 30)
        self.assertEqual(self.org_a.active_members_count(), 3)
        self.assertTrue(self.org_a.has_available_seat())

        org_enterprise = Organization.objects.create(
            name='Enterprise Imóveis',
            account_type='agency',
            max_active_users=50,
        )
        self.assertEqual(org_enterprise.get_seat_limit(), 50)
        self.assertTrue(org_enterprise.has_available_seat())

        org_small = Organization.objects.create(
            name='Boutique 2 Assentos',
            account_type='agency',
            max_active_users=2,
        )
        self.assertEqual(org_small.get_seat_limit(), 2)
        u1 = User.objects.create_user(username='small_u1', password='StrongPassword!123')
        u2 = User.objects.create_user(username='small_u2', password='StrongPassword!123')
        UserProfile.objects.create(user=u1, organization=org_small, role='owner')
        self.assertTrue(org_small.has_available_seat())
        UserProfile.objects.create(user=u2, organization=org_small, role='agent')
        self.assertFalse(org_small.has_available_seat())

        # 3. Compatibilidade legada: UserProfile sem organization vincula automaticamente à padrão
        legacy_user = User.objects.create_user(username='legacy_no_org', password='StrongPassword!123')
        legacy_profile = UserProfile.objects.create(user=legacy_user, role='agent')
        default_org = get_or_create_default_organization()
        self.assertEqual(legacy_profile.organization_id, default_org.id)
        self.assertEqual(default_org.account_type, 'agency')
        self.assertEqual(default_org.max_active_users, 30)

        # 4. Equipes aceitam o mesmo nome em organizações diferentes, mas nunca na mesma organização
        self.assertEqual(self.team_a.name, self.team_b.name)
        with self.assertRaises(IntegrityError):
            Team.objects.create(organization=self.org_a, name='Equipe Centro')

    def test_owner_role_never_grants_django_superuser_or_staff(self):
        from core.security import is_user_manager, is_user_org_owner

        self.owner_a.refresh_from_db()
        self.owner_b.refresh_from_db()
        self.assertFalse(self.owner_a.is_superuser)
        self.assertFalse(self.owner_a.is_staff)
        self.assertFalse(self.owner_b.is_superuser)
        self.assertFalse(self.owner_b.is_staff)

        self.assertTrue(is_user_org_owner(self.owner_a))
        self.assertTrue(is_user_manager(self.owner_a))
        self.assertTrue(self.owner_a.profile.is_org_owner)
        self.assertTrue(self.owner_a.profile.is_manager)

        # Owner da Org A não tem acesso ao Django Admin global (/admin/)
        self.client.force_login(self.owner_a)
        res_admin = self.client.get('/admin/')
        self.assertEqual(res_admin.status_code, 302)
        self.assertIn('/admin/login/', res_admin['Location'])

    def test_owner_and_manager_tenant_boundary_blocks_cross_org_in_views_api_kanban_whatsapp_and_reports(self):
        from rest_framework.test import APIClient
        from core.security import (
            can_access_lead,
            can_access_person,
            can_access_task,
            can_access_visit,
            can_delete_person,
            can_edit_person,
            can_edit_property,
            can_edit_whatsapp_template,
            can_view_property,
            can_view_property_commission,
            can_view_whatsapp_template,
            get_accessible_leads_qs,
            get_accessible_persons_qs,
            get_accessible_tasks_qs,
            get_accessible_visits_qs,
            get_accessible_whatsapp_templates_qs,
            get_organization_users_qs,
            get_visible_properties_for_user,
        )
        from core.services.report_exporter import build_report_data

        # 1. Helpers de segurança: owner_a enxerga toda Org A (inclusive dados de agent_a) e NADA da Org B
        for actor in (self.owner_a, self.manager_a):
            self.assertIn(self.prop_a.id, set(get_visible_properties_for_user(actor).values_list('id', flat=True)))
            self.assertNotIn(self.prop_b.id, set(get_visible_properties_for_user(actor).values_list('id', flat=True)))

            self.assertIn(self.lead_a.id, set(get_accessible_leads_qs(actor).values_list('id', flat=True)))
            self.assertNotIn(self.lead_b.id, set(get_accessible_leads_qs(actor).values_list('id', flat=True)))

            self.assertIn(self.person_a.id, set(get_accessible_persons_qs(actor).values_list('id', flat=True)))
            self.assertNotIn(self.person_b.id, set(get_accessible_persons_qs(actor).values_list('id', flat=True)))

            self.assertIn(self.visit_a.id, set(get_accessible_visits_qs(actor).values_list('id', flat=True)))
            self.assertNotIn(self.visit_b.id, set(get_accessible_visits_qs(actor).values_list('id', flat=True)))

            self.assertIn(self.task_a.id, set(get_accessible_tasks_qs(actor).values_list('id', flat=True)))
            self.assertNotIn(self.task_b.id, set(get_accessible_tasks_qs(actor).values_list('id', flat=True)))

            tpl_ids = set(get_accessible_whatsapp_templates_qs(actor).values_list('id', flat=True))
            self.assertIn(self.tpl_a_global.id, tpl_ids)
            self.assertNotIn(self.tpl_b_global.id, tpl_ids)

            org_user_ids = set(get_organization_users_qs(actor).values_list('id', flat=True))
            self.assertEqual(org_user_ids, {self.owner_a.id, self.manager_a.id, self.agent_a.id})

            self.assertTrue(can_view_property(actor, self.prop_a))
            self.assertTrue(can_edit_property(actor, self.prop_a))
            self.assertTrue(can_view_property_commission(actor, self.prop_a))
            self.assertTrue(self.prop_a.can_view_owner(actor))
            self.assertTrue(can_access_lead(actor, self.lead_a))
            self.assertTrue(can_access_person(actor, self.person_a))
            self.assertTrue(can_edit_person(actor, self.person_a))
            self.assertTrue(can_access_visit(actor, self.visit_a))
            self.assertTrue(can_access_task(actor, self.task_a))
            self.assertTrue(can_view_whatsapp_template(actor, self.tpl_a_global))
            self.assertTrue(can_edit_whatsapp_template(actor, self.tpl_a_global))

            self.assertFalse(can_view_property(actor, self.prop_b))
            self.assertFalse(can_edit_property(actor, self.prop_b))
            self.assertFalse(can_view_property_commission(actor, self.prop_b))
            self.assertFalse(self.prop_b.can_view_owner(actor))
            self.assertFalse(can_access_lead(actor, self.lead_b))
            self.assertFalse(can_access_person(actor, self.person_b))
            self.assertFalse(can_edit_person(actor, self.person_b))
            self.assertFalse(can_delete_person(actor, self.person_b))
            self.assertFalse(can_access_visit(actor, self.visit_b))
            self.assertFalse(can_access_task(actor, self.task_b))
            self.assertFalse(can_view_whatsapp_template(actor, self.tpl_b_global))
            self.assertFalse(can_edit_whatsapp_template(actor, self.tpl_b_global))

        # 2. Views HTML (owner_a acessa Org A, mas recebe 404/403 para qualquer ID de Org B)
        for actor in (self.owner_a, self.manager_a):
            self.client.force_login(actor)

            res_props = self.client.get(reverse('property_list'), {'scope': 'all'})
            self.assertEqual(res_props.status_code, 200)
            self.assertContains(res_props, 'ORGA001')
            self.assertNotContains(res_props, 'ORGB999')

            self.assertEqual(self.client.get(reverse('property_detail', kwargs={'pk': self.prop_a.id})).status_code, 200)
            self.assertEqual(self.client.get(reverse('property_detail', kwargs={'pk': self.prop_b.id})).status_code, 404)
            self.assertEqual(self.client.get(reverse('property_edit', kwargs={'pk': self.prop_b.id})).status_code, 403)

            res_contacts = self.client.get(reverse('contact_list'))
            self.assertEqual(res_contacts.status_code, 200)
            self.assertContains(res_contacts, 'Cliente Alpha Exclusivo')
            self.assertNotContains(res_contacts, 'Cliente Beta Sigiloso')
            self.assertNotContains(res_contacts, 'Corretor Beta')

            self.assertEqual(self.client.get(reverse('contact_detail', kwargs={'pk': self.person_a.id})).status_code, 200)
            self.assertEqual(self.client.get(reverse('contact_detail', kwargs={'pk': self.person_b.id})).status_code, 404)
            self.assertEqual(self.client.get(reverse('contact_edit', kwargs={'pk': self.person_b.id})).status_code, 404)
            self.assertEqual(self.client.post(reverse('contact_anonymize_lgpd', kwargs={'pk': self.person_b.id})).status_code, 404)
            self.assertEqual(self.client.get(reverse('contact_export_lgpd', kwargs={'pk': self.person_b.id})).status_code, 404)

            # Kanban & Leads
            res_kanban = self.client.get(reverse('kanban'))
            self.assertEqual(res_kanban.status_code, 200)
            self.assertContains(res_kanban, 'Negócio Alpha 01')
            self.assertNotContains(res_kanban, 'Negócio Beta Sigiloso 99')
            self.assertEqual(self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_a.id})).status_code, 200)
            self.assertEqual(self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_b.id})).status_code, 404)
            self.assertEqual(
                self.client.post(
                    reverse('lead_move_stage', kwargs={'pk': self.lead_b.id}),
                    {'stage_id': self.stage_won.id},
                ).status_code,
                404,
            )
            self.assertEqual(self.client.post(reverse('lead_anonymize_lgpd', kwargs={'pk': self.lead_b.id})).status_code, 404)

            # Visitas & Tarefas
            res_visits = self.client.get(reverse('visit_schedule'))
            self.assertEqual(res_visits.status_code, 200)
            self.assertContains(res_visits, 'ORGA001')
            self.assertNotContains(res_visits, 'ORGB999')

            res_tasks = self.client.get(reverse('task_list'))
            self.assertEqual(res_tasks.status_code, 200)
            self.assertContains(res_tasks, 'Tarefa Secreta Alpha')
            self.assertNotContains(res_tasks, 'Tarefa Sigilosa Beta')
            self.assertEqual(
                self.client.post(reverse('task_toggle_complete', kwargs={'task_id': self.task_b.id})).status_code,
                404,
            )

            # WhatsApp (inclusive template is_global=True da Org B)
            res_wa = self.client.get(reverse('whatsapp_template_list'))
            self.assertEqual(res_wa.status_code, 200)
            self.assertContains(res_wa, 'Template Global Alpha')
            self.assertNotContains(res_wa, 'Template Global Beta Exclusivo')
            self.assertEqual(
                self.client.post(
                    reverse('whatsapp_template_save'),
                    {
                        'template_id': self.tpl_b_global.id,
                        'title': 'Sequestro Beta',
                        'category': 'welcome',
                        'content': 'X',
                    },
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    reverse('whatsapp_template_delete', kwargs={'template_id': self.tpl_b_global.id})
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    reverse('lead_template_message', kwargs={'lead_id': self.lead_a.id, 'template_id': self.tpl_b_global.id})
                ).status_code,
                404,
            )
            self.assertEqual(
                self.client.post(
                    reverse('lead_template_message', kwargs={'lead_id': self.lead_b.id, 'template_id': self.tpl_a_global.id})
                ).status_code,
                404,
            )

            # Dashboard & Meta mensal de membro de outra organização
            res_dash = self.client.get(reverse('dashboard'))
            self.assertEqual(res_dash.status_code, 200)
            self.assertNotContains(res_dash, 'Corretor Beta')
            self.assertEqual(
                self.client.post(
                    reverse('update_monthly_goal'),
                    {'user_id': self.agent_b.id, 'monthly_goal': '500000'},
                ).status_code,
                404,
            )

            # Relatórios HTML + Exportações + build_report_data
            for ds, expected_in, forbidden_out in (
                ('leads', 'Negócio Alpha 01', 'Negócio Beta Sigiloso 99'),
                ('properties', 'ORGA001', 'ORGB999'),
                ('contacts', 'Cliente Alpha Exclusivo', 'Cliente Beta Sigiloso'),
                ('visits', 'ORGA001', 'ORGB999'),
                ('tasks', 'Tarefa Secreta Alpha', 'Tarefa Sigilosa Beta'),
            ):
                res_rep = self.client.get(reverse('reports_index'), {'dataset': ds})
                self.assertEqual(res_rep.status_code, 200)
                self.assertContains(res_rep, expected_in)
                self.assertNotContains(res_rep, forbidden_out)

            rep_cross_agent = build_report_data(
                actor,
                {'dataset': 'leads', 'agent_id': str(self.agent_b.id)},
            )
            self.assertEqual(rep_cross_agent['total_count'], 0)
            self.assertNotIn('Corretor Beta', ' '.join(rep_cross_agent['filter_summary']))

            res_xlsx = self.client.get(reverse('reports_export_excel'), {'dataset': 'leads'})
            self.assertEqual(res_xlsx.status_code, 200)
            res_pdf = self.client.get(reverse('reports_export_pdf'), {'dataset': 'leads'})
            self.assertEqual(res_pdf.status_code, 200)

        # 3. API REST DRF (owner_a enxerga Org A e recebe 404/400/403 tentando acessar/vincular Org B)
        api_client = APIClient()
        api_client.force_authenticate(user=self.owner_a)

        res_persons_api = api_client.get('/api/persons/')
        self.assertEqual(res_persons_api.status_code, 200)
        person_ids = {item['id'] for item in res_persons_api.data}
        self.assertIn(self.person_a.id, person_ids)
        self.assertNotIn(self.person_b.id, person_ids)
        self.assertEqual(api_client.get(f'/api/persons/{self.person_b.id}/').status_code, 404)
        self.assertEqual(api_client.patch(f'/api/persons/{self.person_b.id}/', {'name': 'Hacked'}).status_code, 404)
        self.assertEqual(api_client.delete(f'/api/persons/{self.person_b.id}/').status_code, 404)

        res_leads_api = api_client.get('/api/leads/')
        self.assertEqual(res_leads_api.status_code, 200)
        lead_items = res_leads_api.data.get('results', res_leads_api.data)
        lead_ids = {item['id'] for item in lead_items}
        self.assertIn(self.lead_a.id, lead_ids)
        self.assertNotIn(self.lead_b.id, lead_ids)
        self.assertEqual(api_client.get(f'/api/leads/{self.lead_b.id}/').status_code, 404)
        self.assertEqual(api_client.patch(f'/api/leads/{self.lead_b.id}/', {'title': 'Hacked'}).status_code, 404)
        self.assertEqual(api_client.delete(f'/api/leads/{self.lead_b.id}/').status_code, 404)

        res_cross_lead_create = api_client.post(
            '/api/leads/',
            {
                'title': 'Cross Org Lead',
                'client': self.person_b.id,
                'pipeline': self.pipeline.id,
                'stage': self.stage_open.id,
                'agent': self.agent_b.id,
                'budget': '100000.00',
            },
            format='json',
        )
        self.assertIn(res_cross_lead_create.status_code, (400, 403))

        res_props_api = api_client.get('/api/properties/?scope=all')
        self.assertEqual(res_props_api.status_code, 200)
        prop_items = res_props_api.data.get('results', res_props_api.data)
        prop_ids = {item['id'] for item in prop_items}
        self.assertIn(self.prop_a.id, prop_ids)
        self.assertNotIn(self.prop_b.id, prop_ids)
        self.assertEqual(api_client.get(f'/api/properties/{self.prop_b.id}/').status_code, 404)
        self.assertEqual(api_client.patch(f'/api/properties/{self.prop_b.id}/', {'title': 'Hacked'}).status_code, 404)
        self.assertEqual(api_client.delete(f'/api/properties/{self.prop_b.id}/').status_code, 404)

        res_stages_api = api_client.get('/api/stages/')
        self.assertEqual(res_stages_api.status_code, 200)
        open_stage_data = next(s for s in res_stages_api.data if s['id'] == self.stage_open.id)
        self.assertEqual(open_stage_data['leads_count'], 1)


class AgencyTeamPanelSecurityTests(TestCase):
    """Testes do painel /imobiliaria/equipe/, trava de assentos (30/30), troca inicial de senha e transferência."""

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.org_a = Organization.objects.create(
            name='Imobiliária Alpha Painel',
            account_type='agency',
            cnpj='11.222.333/0001-44',
        )
        self.org_b = Organization.objects.create(
            name='Imobiliária Beta Painel',
            account_type='agency',
            cnpj='55.666.777/0001-88',
        )
        self.org_ind = Organization.objects.create(
            name='Autônomo Individual',
            account_type='individual',
        )

        self.owner_a = User.objects.create_user(
            username='agp_owner_a',
            password='StrongPassword!123',
            first_name='Titular Alpha',
        )
        UserProfile.objects.create(
            user=self.owner_a,
            organization=self.org_a,
            role='owner',
            is_approved=True,
        )
        self.org_a.owner = self.owner_a
        self.org_a.save(update_fields=['owner', 'updated_at'])

        self.manager_a = User.objects.create_user(
            username='agp_manager_a',
            password='StrongPassword!123',
            first_name='Gestor Alpha',
        )
        UserProfile.objects.create(
            user=self.manager_a,
            organization=self.org_a,
            role='manager',
            is_approved=True,
        )

        self.agent_a = User.objects.create_user(
            username='agp_agent_a',
            password='StrongPassword!123',
            first_name='Corretor Alpha',
        )
        UserProfile.objects.create(
            user=self.agent_a,
            organization=self.org_a,
            role='agent',
            is_approved=True,
        )

        self.owner_b = User.objects.create_user(
            username='agp_owner_b',
            password='StrongPassword!123',
            first_name='Titular Beta',
        )
        UserProfile.objects.create(
            user=self.owner_b,
            organization=self.org_b,
            role='owner',
            is_approved=True,
        )
        self.org_b.owner = self.owner_b
        self.org_b.save(update_fields=['owner', 'updated_at'])

        self.agent_b = User.objects.create_user(
            username='agp_agent_b',
            password='StrongPassword!123',
            first_name='Corretor Beta',
        )
        UserProfile.objects.create(
            user=self.agent_b,
            organization=self.org_b,
            role='agent',
            is_approved=True,
        )

        self.owner_ind = User.objects.create_user(
            username='agp_owner_ind',
            password='StrongPassword!123',
            first_name='Autônomo',
        )
        UserProfile.objects.create(
            user=self.owner_ind,
            organization=self.org_ind,
            role='owner',
            is_approved=True,
        )
        self.org_ind.owner = self.owner_ind
        self.org_ind.save(update_fields=['owner', 'updated_at'])

        self.team_a = Team.objects.create(organization=self.org_a, name='Equipe Lançamentos A', is_active=True)
        self.team_b = Team.objects.create(organization=self.org_b, name='Equipe Secreta B', is_active=True)

        self.pipeline = Pipeline.objects.create(name='Funil Painel', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo', order=1, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='2. Ganho', order=2, stage_type='won')

    def tearDown(self):
        cache.clear()

    def test_owner_creates_updates_suspends_reactivates_and_enforces_roles(self):
        panel_url = reverse('agency_team_panel')
        add_url = reverse('agency_member_add')

        # 1. Corretor comum e conta individual são bloqueados (403)
        self.client.force_login(self.agent_a)
        self.assertEqual(self.client.get(panel_url).status_code, 403)
        self.assertEqual(
            self.client.post(add_url, {'username': 'denied_u', 'role': 'agent'}).status_code,
            403,
        )

        self.client.force_login(self.owner_ind)
        res_ind = self.client.get(panel_url)
        self.assertEqual(res_ind.status_code, 403)
        self.assertContains(res_ind, 'Plano Imobiliária', status_code=403)

        # 2. Manager enxerga em leitura, mas não pode mutar equipe/membros (403)
        self.client.force_login(self.manager_a)
        res_mgr = self.client.get(panel_url)
        self.assertEqual(res_mgr.status_code, 200)
        self.assertNotContains(res_mgr, 'Adicionar Corretor')
        self.assertEqual(
            self.client.post(add_url, {'username': 'mgr_denied', 'role': 'agent'}).status_code,
            403,
        )

        # 3. Owner acessa painel (sidebar tem link da imobiliária e oculta /admin/)
        self.client.force_login(self.owner_a)
        res_owner = self.client.get(panel_url)
        self.assertEqual(res_owner.status_code, 200)
        self.assertContains(res_owner, '3 / 30 corretores ativos')
        self.assertContains(res_owner, panel_url)
        self.assertNotContains(res_owner, 'href="/admin/"')

        # 4. Senha fraca rejeitada pela política do Django (400)
        res_weak = self.client.post(
            add_url,
            {
                'username': 'agp_new_weak',
                'first_name': 'Novo',
                'email': 'weak@alpha.local',
                'password': '123',
                'role': 'agent',
            },
        )
        self.assertEqual(res_weak.status_code, 400)
        self.assertFalse(User.objects.filter(username='agp_new_weak').exists())

        # 5. Criação válida cria corretor aprovado sem staff/superuser e com acesso direto (sem tela self-service de senha)
        res_create = self.client.post(
            add_url,
            {
                'username': 'agp_new_agent',
                'first_name': 'Carlos',
                'last_name': 'Corretor',
                'email': 'carlos@alpha.local',
                'password': '',
                'role': 'agent',
                'team_id': str(self.team_a.id),
                'creci': '12345-MA',
            },
        )
        self.assertEqual(res_create.status_code, 302)
        new_user = User.objects.get(username='agp_new_agent')
        self.assertTrue(new_user.is_active)
        self.assertFalse(new_user.is_staff)
        self.assertFalse(new_user.is_superuser)
        self.assertEqual(new_user.profile.organization_id, self.org_a.id)
        self.assertEqual(new_user.profile.role, 'agent')
        self.assertEqual(new_user.profile.team_id, self.team_a.id)
        self.assertTrue(new_user.profile.is_approved)
        self.assertFalse(new_user.profile.must_change_password)

        # Credencial temporária exibida uma única vez na sessão e não gravada em auditoria
        res_flash = self.client.get(panel_url)
        self.assertContains(res_flash, 'Credenciais temporárias geradas')
        res_after = self.client.get(panel_url)
        self.assertNotContains(res_after, 'Credenciais temporárias geradas')

        # Novo corretor faz login normalmente sem cair em 404 ou loop (mesmo com flag legada must_change_password=True)
        new_client = Client()
        new_client.force_login(new_user)
        res_kanban = new_client.get(reverse('kanban'))
        self.assertEqual(res_kanban.status_code, 200)
        self.assertNotContains(res_kanban, 'Alterar Senha')
        self.assertNotContains(res_kanban, '/conta/alterar-senha/')
        self.assertContains(res_kanban, 'solicite ao gestor da imobiliária ou ao suporte no WhatsApp')

        UserProfile.objects.filter(pk=new_user.profile.pk).update(must_change_password=True)
        self.assertEqual(new_client.get(reverse('kanban')).status_code, 200)
        self.assertEqual(new_client.get('/conta/alterar-senha/').status_code, 404)

        # Tela de login exibe link "Esqueceu a senha? Fale com o suporte" para o WhatsApp oficial
        anon_client = Client()
        login_resp = anon_client.get(reverse('crm_login'))
        self.assertEqual(login_resp.status_code, 200)
        self.assertContains(login_resp, 'Esqueceu a senha? Fale com o suporte')
        self.assertContains(login_resp, 'https://wa.me/5598992216778')

        # 6. Owner altera papel (agent <-> manager), suspende e reativa membro
        self.client.force_login(self.owner_a)
        res_promote = self.client.post(
            reverse('agency_member_update', kwargs={'user_id': new_user.id}),
            {'role': 'manager', 'team_id': str(self.team_a.id)},
        )
        self.assertEqual(res_promote.status_code, 302)
        new_user.profile.refresh_from_db()
        self.assertEqual(new_user.profile.role, 'manager')
        self.assertFalse(new_user.is_staff)
        self.assertFalse(new_user.is_superuser)

        res_demote = self.client.post(
            reverse('agency_member_update', kwargs={'user_id': new_user.id}),
            {'role': 'agent', 'team_id': ''},
        )
        self.assertEqual(res_demote.status_code, 302)
        new_user.profile.refresh_from_db()
        self.assertEqual(new_user.profile.role, 'agent')
        self.assertIsNone(new_user.profile.team_id)

        # Owner não pode rebaixar nem suspender a si mesmo
        self.assertEqual(
            self.client.post(
                reverse('agency_member_update', kwargs={'user_id': self.owner_a.id}),
                {'role': 'agent'},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse('agency_member_toggle_status', kwargs={'user_id': self.owner_a.id}),
                {'action': 'suspend'},
            ).status_code,
            403,
        )

        # Suspende e reativa membro
        self.assertEqual(
            self.client.post(
                reverse('agency_member_toggle_status', kwargs={'user_id': new_user.id}),
                {'action': 'suspend'},
            ).status_code,
            302,
        )
        new_user.refresh_from_db()
        self.assertFalse(new_user.is_active)
        self.assertEqual(self.org_a.active_members_count(), 3)

        self.assertEqual(
            self.client.post(
                reverse('agency_member_toggle_status', kwargs={'user_id': new_user.id}),
                {'action': 'activate'},
            ).status_code,
            302,
        )
        new_user.refresh_from_db()
        self.assertTrue(new_user.is_active)
        self.assertEqual(self.org_a.active_members_count(), 4)

    def test_seat_limit_blocks_31st_active_member_and_suspend_frees_slot_preserving_history(self):
        from core.services.agency_team import SeatLimitExceededError, add_organization_member

        # Preenche org_a até 30/30 membros ativos (já possui 3 no setUp: owner_a, manager_a, agent_a)
        for idx in range(4, 31):
            u = User.objects.create_user(username=f'agp_slot_{idx}', password='StrongPassword!123')
            UserProfile.objects.create(
                user=u,
                organization=self.org_a,
                role='agent',
                is_approved=True,
            )

        self.assertEqual(self.org_a.active_members_count(), 30)
        self.assertFalse(self.org_a.has_available_seat())

        # Histórico vinculado a agent_a deve sobreviver intacto após suspensão
        client_a = Person.objects.create(name='Cliente Histórico', phone='98987770001', assigned_agent=self.agent_a)
        prop_a = Property.objects.create(
            code='SLOTHIST01',
            title='Imóvel Histórico',
            neighborhood='Renascença',
            owner=client_a,
            captured_by=self.agent_a,
        )
        lead_a = PropertyLead.objects.create(
            title='Lead Histórico',
            client=client_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        visit_a = PropertyVisit.objects.create(
            lead=lead_a,
            visit_property=prop_a,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
        )
        from core.models import withdraw_property_key

        withdraw_property_key(
            prop_a,
            holder=self.agent_a,
            actor=self.agent_a,
            visit=visit_a,
        )

        # Tentativa de adicionar 31º ativo é bloqueada (409) com banner e opção Enterprise
        self.client.force_login(self.owner_a)
        res_limit = self.client.post(
            reverse('agency_member_add'),
            {'username': 'agp_slot_31', 'password': 'StrongPassword!999', 'role': 'agent'},
        )
        self.assertEqual(res_limit.status_code, 409)
        self.assertContains(res_limit, '30 / 30 corretores ativos', status_code=409)
        self.assertContains(res_limit, 'Enterprise', status_code=409)
        self.assertFalse(User.objects.filter(username='agp_slot_31').exists())

        # Suspende agent_a -> libera 1 assento (29/30) preservando leads, visitas e movimentações
        res_suspend = self.client.post(
            reverse('agency_member_toggle_status', kwargs={'user_id': self.agent_a.id}),
            {'action': 'suspend'},
        )
        self.assertEqual(res_suspend.status_code, 302)
        self.assertEqual(self.org_a.active_members_count(), 29)
        self.assertTrue(PropertyLead.objects.filter(pk=lead_a.pk).exists())
        self.assertTrue(PropertyVisit.objects.filter(pk=visit_a.pk).exists())
        self.assertTrue(PropertyKeyMovement.objects.filter(visit=visit_a).exists())

        # Com a vaga aberta, consegue cadastrar um novo corretor (30/30 novamente)
        res_add_30 = self.client.post(
            reverse('agency_member_add'),
            {'username': 'agp_slot_replacement', 'password': 'StrongPassword!999', 'role': 'agent'},
        )
        self.assertEqual(res_add_30.status_code, 302)
        self.assertEqual(self.org_a.active_members_count(), 30)

        # Agora tentar reativar agent_a no teto 30/30 é bloqueado com 409
        res_reactivate_blocked = self.client.post(
            reverse('agency_member_toggle_status', kwargs={'user_id': self.agent_a.id}),
            {'action': 'activate'},
        )
        self.assertEqual(res_reactivate_blocked.status_code, 409)
        self.agent_a.refresh_from_db()
        self.assertFalse(self.agent_a.is_active)

        # Conta individual bloqueia 2º membro ativo
        with self.assertRaises(SeatLimitExceededError):
            add_organization_member(
                self.org_ind,
                actor=self.owner_ind,
                username='ind_second_user',
                password='StrongPassword!999',
                role='agent',
            )

    def test_cross_tenant_member_team_and_portfolio_actions_return_404_and_audit(self):
        self.client.force_login(self.owner_a)

        # Painel da Org A não exibe membros nem equipes da Org B
        res_panel = self.client.get(reverse('agency_team_panel'))
        self.assertEqual(res_panel.status_code, 200)
        self.assertNotContains(res_panel, 'Corretor Beta')
        self.assertNotContains(res_panel, 'agp_agent_b')
        self.assertNotContains(res_panel, 'Equipe Secreta B')

        before_audit = SecurityAuditLog.objects.filter(action='unauthorized_access').count()

        # Alterar papel de usuário da Org B -> 404
        res_upd_cross = self.client.post(
            reverse('agency_member_update', kwargs={'user_id': self.agent_b.id}),
            {'role': 'manager'},
        )
        self.assertEqual(res_upd_cross.status_code, 404)
        self.agent_b.profile.refresh_from_db()
        self.assertEqual(self.agent_b.profile.role, 'agent')

        # Vincular equipe da Org B em membro da Org A -> 404
        res_team_cross = self.client.post(
            reverse('agency_member_update', kwargs={'user_id': self.agent_a.id}),
            {'role': 'agent', 'team_id': str(self.team_b.id)},
        )
        self.assertEqual(res_team_cross.status_code, 404)
        self.agent_a.profile.refresh_from_db()
        self.assertIsNone(self.agent_a.profile.team_id)

        # Suspender usuário da Org B -> 404
        res_susp_cross = self.client.post(
            reverse('agency_member_toggle_status', kwargs={'user_id': self.agent_b.id}),
            {'action': 'suspend'},
        )
        self.assertEqual(res_susp_cross.status_code, 404)
        self.agent_b.refresh_from_db()
        self.assertTrue(self.agent_b.is_active)

        # Transferir carteira de/para usuário da Org B -> 404
        res_tr_cross_src = self.client.post(
            reverse('agency_transfer_portfolio', kwargs={'user_id': self.agent_b.id}),
            {'target_user_id': str(self.agent_a.id)},
        )
        self.assertEqual(res_tr_cross_src.status_code, 404)

        res_tr_cross_dst = self.client.post(
            reverse('agency_transfer_portfolio', kwargs={'user_id': self.agent_a.id}),
            {'target_user_id': str(self.agent_b.id)},
        )
        self.assertEqual(res_tr_cross_dst.status_code, 404)

        after_audit = SecurityAuditLog.objects.filter(action='unauthorized_access').count()
        self.assertGreaterEqual(after_audit, before_audit + 5)

    def test_portfolio_transfer_within_same_organization_and_audit(self):
        agent_a2 = User.objects.create_user(
            username='agp_agent_a2',
            password='StrongPassword!123',
            first_name='Destino Alpha',
        )
        UserProfile.objects.create(
            user=agent_a2,
            organization=self.org_a,
            role='agent',
            is_approved=True,
        )

        person_a = Person.objects.create(name='Titular Transferência', phone='98983330001', assigned_agent=self.agent_a)
        prop_a = Property.objects.create(
            code='TRFA001',
            title='Casa Transferência',
            neighborhood='Calhau',
            owner=person_a,
            captured_by=self.agent_a,
        )
        lead_open = PropertyLead.objects.create(
            title='Lead Aberto A',
            client=person_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            status='open',
        )
        lead_won = PropertyLead.objects.create(
            title='Lead Ganho Histórico A',
            client=person_a,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent_a,
            status='won',
        )

        # Dados da Org B não podem ser tocados
        person_b = Person.objects.create(name='Titular B Intocado', phone='98984440002', assigned_agent=self.agent_b)
        lead_b = PropertyLead.objects.create(
            title='Lead B Intocado',
            client=person_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
            status='open',
        )

        self.client.force_login(self.owner_a)
        # Suspende origem e depois transfere a carteira para corretor ativo da mesma organização
        self.assertEqual(
            self.client.post(
                reverse('agency_member_toggle_status', kwargs={'user_id': self.agent_a.id}),
                {'action': 'suspend'},
            ).status_code,
            302,
        )

        # Não pode transferir para corretor suspenso/inativo
        res_invalid_target = self.client.post(
            reverse('agency_transfer_portfolio', kwargs={'user_id': self.manager_a.id}),
            {'target_user_id': str(self.agent_a.id)},
        )
        self.assertEqual(res_invalid_target.status_code, 400)

        res_transfer = self.client.post(
            reverse('agency_transfer_portfolio', kwargs={'user_id': self.agent_a.id}),
            {
                'scopes_present': '1',
                'target_user_id': str(agent_a2.id),
                'transfer_leads': 'true',
                'transfer_contacts': 'true',
                'transfer_properties': 'true',
            },
        )
        self.assertEqual(res_transfer.status_code, 302)

        lead_open.refresh_from_db()
        lead_won.refresh_from_db()
        person_a.refresh_from_db()
        prop_a.refresh_from_db()
        lead_b.refresh_from_db()

        self.assertEqual(lead_open.agent_id, agent_a2.id)
        self.assertEqual(person_a.assigned_agent_id, agent_a2.id)
        self.assertEqual(prop_a.captured_by_id, agent_a2.id)
        # Lead encerrado histórico mantém o corretor original
        self.assertEqual(lead_won.agent_id, self.agent_a.id)
        # Org B permanece 100% intacta
        self.assertEqual(lead_b.agent_id, self.agent_b.id)

        audit_log = SecurityAuditLog.objects.filter(
            action='permission_changed',
            target=f'PortfolioTransfer User #{self.agent_a.id} -> User #{agent_a2.id}',
        ).first()
        self.assertIsNotNone(audit_log)
        self.assertEqual(audit_log.user_id, self.owner_a.id)
        self.assertIn('leads_abertos=1', audit_log.details)
        self.assertIn('contatos=1', audit_log.details)
        self.assertIn('imoveis=1', audit_log.details)


@override_settings(
    MP_ACCESS_TOKEN='APP_USR-test-token',
    MP_PUBLIC_KEY='APP_USR-test-public',
    SUPPORT_WHATSAPP_NUMBER='5598992216778',
)
class OrganizationSubscriptionInheritanceAndWhatsAppTests(TestCase):
    """Valida herança de assinatura da Organization, bloqueio de não-titulares e links de WhatsApp."""

    def setUp(self):
        self.agency_org = Organization.objects.create(
            name='Imobiliária Alpha SaaS',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        self.owner = User.objects.create_user(
            username='saas_owner',
            email='owner@alpha.com.br',
            password='StrongPassword!2026',
        )
        self.agency_org.owner = self.owner
        self.agency_org.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.owner,
            organization=self.agency_org,
            role='owner',
            is_approved=True,
        )

        self.manager = User.objects.create_user(
            username='saas_manager',
            email='manager@alpha.com.br',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=self.manager,
            organization=self.agency_org,
            role='manager',
            is_approved=True,
        )

        self.agent = User.objects.create_user(
            username='saas_agent',
            email='agent@alpha.com.br',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=self.agent,
            organization=self.agency_org,
            role='agent',
            is_approved=True,
        )

        self.ind_org = Organization.objects.create(
            name='Corretor Solo Beta',
            account_type='individual',
            max_active_users=1,
            is_active=True,
        )
        self.ind_user = User.objects.create_user(
            username='saas_individual',
            email='solo@beta.com.br',
            password='StrongPassword!2026',
        )
        self.ind_org.owner = self.ind_user
        self.ind_org.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.ind_user,
            organization=self.ind_org,
            role='agent',
            is_approved=True,
        )

    def test_organization_subscription_inheritance_and_expired_routing(self):
        from datetime import timedelta
        from django.utils import timezone
        from payments.models import Subscription
        from payments.plans import PLAN_AGENCY_MONTHLY

        sub = Subscription.objects.create(
            user=self.owner,
            organization=self.agency_org,
            status=Subscription.STATUS_ACTIVE,
            plan_code=PLAN_AGENCY_MONTHLY,
            billing_cycle='monthly',
            auto_renew=True,
            current_period_end=timezone.now() + timedelta(days=15),
        )

        # Assinatura ativa da Organization libera todos os membros ativos
        for member in (self.owner, self.manager, self.agent):
            self.client.force_login(member)
            resp = self.client.get(reverse('kanban'))
            self.assertEqual(resp.status_code, 200)

        # Assinatura vencida: owner vai para checkout; agent/manager vão para tela amigável de pendência
        sub.current_period_end = timezone.now() - timedelta(days=1)
        sub.status = Subscription.STATUS_EXPIRED
        sub.save(update_fields=['current_period_end', 'status'])

        self.client.force_login(self.owner)
        owner_resp = self.client.get(reverse('kanban'))
        self.assertEqual(owner_resp.status_code, 302)
        self.assertIn('/payments/checkout/', owner_resp['Location'])

        checkout_expired_resp = self.client.get(reverse('payments:checkout') + '?expired=1')
        self.assertEqual(checkout_expired_resp.status_code, 200)
        self.assertContains(checkout_expired_resp, 'https://wa.me/5598992216778')

        for non_titular in (self.manager, self.agent):
            self.client.force_login(non_titular)
            resp = self.client.get(reverse('kanban'))
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/payments/assinatura-pendente/', resp['Location'])

            pending_resp = self.client.get(reverse('payments:subscription_pending'))
            self.assertEqual(pending_resp.status_code, 200)
            html = pending_resp.content.decode('utf-8')
            self.assertIn(
                'A assinatura da sua imobiliária está pendente. Entre em contato com o responsável pela conta.',
                html,
            )
            self.assertNotIn('mp-card-brick-container', html)

            # Não-titular também não pode iniciar ou cancelar assinatura
            create_forbidden = self.client.post(
                reverse('payments:create_subscription'),
                data=json.dumps({'plan_code': PLAN_AGENCY_MONTHLY, 'card_token_id': 'tok_x'}),
                content_type='application/json',
            )
            self.assertEqual(create_forbidden.status_code, 403)

            cancel_forbidden = self.client.post(
                reverse('payments:cancel_subscription'),
                HTTP_ACCEPT='application/json',
            )
            self.assertEqual(cancel_forbidden.status_code, 403)

    def test_require_organization_subscription_setting_blocks_org_without_record(self):
        with override_settings(REQUIRE_ORGANIZATION_SUBSCRIPTION=True):
            self.client.force_login(self.owner)
            owner_resp = self.client.get(reverse('kanban'))
            self.assertEqual(owner_resp.status_code, 302)
            self.assertIn('/payments/checkout/', owner_resp['Location'])

            self.client.force_login(self.agent)
            agent_resp = self.client.get(reverse('kanban'))
            self.assertEqual(agent_resp.status_code, 302)
            self.assertIn('/payments/assinatura-pendente/', agent_resp['Location'])

    def test_whatsapp_support_links_on_sidebar_and_login_by_role(self):
        # Individual, owner e manager exibem link direto WhatsApp no menu lateral
        for user_with_support in (self.ind_user, self.owner, self.manager):
            self.client.force_login(user_with_support)
            res = self.client.get(reverse('kanban'))
            self.assertEqual(res.status_code, 200)
            self.assertContains(res, 'https://wa.me/5598992216778')
            self.assertContains(res, 'Suporte no WhatsApp')

        # Corretor comum (agent) em imobiliária exibe orientação ao gestor sem link direto na sidebar
        self.client.force_login(self.agent)
        agent_res = self.client.get(reverse('kanban'))
        self.assertEqual(agent_res.status_code, 200)
        self.assertNotContains(agent_res, 'https://wa.me/5598992216778')
        self.assertContains(agent_res, 'Fale primeiro com o gestor ou responsável da sua imobiliária')

        # Login e conta pendente de aprovação exibem WhatsApp de suporte
        self.client.logout()
        login_res = self.client.get(reverse('crm_login'))
        self.assertEqual(login_res.status_code, 200)
        self.assertContains(login_res, 'https://wa.me/5598992216778')

        unapproved = User.objects.create_user(
            username='unapproved_wa',
            email='unapproved@wa.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=unapproved,
            organization=self.ind_org,
            role='agent',
            is_approved=False,
        )
        pending_login_res = self.client.post(
            reverse('crm_login'),
            {'email': 'unapproved@wa.com', 'password': 'StrongPassword!2026'},
        )
        self.assertEqual(pending_login_res.status_code, 200)
        self.assertContains(pending_login_res, 'aguardando aprovação')
        self.assertContains(pending_login_res, 'https://wa.me/5598992216778')


class AutomaticImmutablePropertyCodeTests(TestCase):
    """
    Valida geração 100% automática, atômica, imutável e isolada por Organization
    dos códigos de imóveis em HTML, API REST, Django Admin e Feed XML.
    """

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.org_a = Organization.objects.create(
            name='Imobiliária Alfa Códigos',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        self.agent_a = User.objects.create_user(
            username='code_agent_a',
            email='agent_a@alfa.com',
            password='StrongPassword!2026',
            is_staff=True,
        )
        self.org_a.owner = self.agent_a
        self.org_a.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.agent_a,
            organization=self.org_a,
            role='owner',
            is_approved=True,
        )

        self.org_b = Organization.objects.create(
            name='Imobiliária Beta Códigos',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        self.agent_b = User.objects.create_user(
            username='code_agent_b',
            email='agent_b@beta.com',
            password='StrongPassword!2026',
        )
        self.org_b.owner = self.agent_b
        self.org_b.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.agent_b,
            organization=self.org_b,
            role='owner',
            is_approved=True,
        )

    def tearDown(self):
        cache.clear()

    def test_html_form_has_no_manual_code_input_and_generates_sequential_codes(self):
        self.client.force_login(self.agent_a)

        # Formulário HTML de criação não expõe input manual de código
        get_create = self.client.get(reverse('property_create'))
        self.assertEqual(get_create.status_code, 200)
        create_html = get_create.content.decode('utf-8')
        self.assertNotIn('name="code"', create_html)
        self.assertNotIn('name="code_mode"', create_html)
        self.assertIn('AP0001', create_html)

        # Criação HTML sem informar código -> AP0001
        res_html_1 = self.client.post(
            reverse('property_create'),
            {
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apartamento Auto HTML 1',
                'neighborhood': 'Calhau',
            },
        )
        self.assertEqual(res_html_1.status_code, 302)
        prop_1 = Property.objects.get(title='Apartamento Auto HTML 1')
        self.assertEqual(prop_1.code, 'AP0001')

        # Formulário HTML de edição mostra código como somente leitura sem input editável
        get_edit = self.client.get(reverse('property_edit', kwargs={'pk': prop_1.pk}))
        self.assertEqual(get_edit.status_code, 200)
        edit_html = get_edit.content.decode('utf-8')
        self.assertNotIn('name="code"', edit_html)
        self.assertIn('AP0001', edit_html)
        self.assertIn('Imutável', edit_html)

        # Criação via API REST sem informar código -> AP0002
        res_api_2 = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apartamento Auto API 2',
                'neighborhood': 'Renascença',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_api_2.status_code, 201)
        self.assertEqual(res_api_2.json()['code'], 'AP0002')

        # Captação rápida -> CA0001 quando tipo='house'
        res_quick_house = self.client.post(
            reverse('property_quick_create'),
            {
                'property_type': 'house',
                'transaction_type': 'sale',
                'title': 'Casa Auto Quick 1',
                'neighborhood': 'Olho d Água',
            },
        )
        self.assertEqual(res_quick_house.status_code, 302)
        prop_house = Property.objects.get(title='Casa Auto Quick 1')
        self.assertEqual(prop_house.code, 'CA0001')

        # Django Admin: code é readonly_fields e criado automaticamente sem code
        from django.contrib import admin
        from django.test import RequestFactory
        from core.admin import PropertyAdmin

        prop_admin = PropertyAdmin(Property, admin.site)
        rf = RequestFactory()
        req_add = rf.post('/admin/core/property/add/')
        req_add.user = self.agent_a
        self.assertIn('code', prop_admin.get_readonly_fields(req_add, None))
        admin_prop = Property(
            title='Admin Auto Code',
            property_type='apartment',
            transaction_type='sale',
            neighborhood='Centro',
        )
        prop_admin.save_model(req_add, admin_prop, form=None, change=False)
        admin_prop.refresh_from_db()
        self.assertEqual(admin_prop.code, 'AP0003')

    def test_manual_code_forgery_and_edit_mutations_are_ignored(self):
        self.client.force_login(self.agent_a)

        # POST HTML tentando forjar 'FORJADO-999' é ignorado -> AP0001
        res_create = self.client.post(
            reverse('property_create'),
            {
                'code': 'FORJADO-999',
                'code_mode': 'manual',
                'auto_code': '0',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Imóvel Antiforja HTML',
                'neighborhood': 'Calhau',
            },
        )
        self.assertEqual(res_create.status_code, 302)
        prop_html = Property.objects.get(title='Imóvel Antiforja HTML')
        self.assertEqual(prop_html.code, 'AP0001')

        # Edição HTML tentando mudar code para 'HACKEADO' mantém 'AP0001'
        res_edit_html = self.client.post(
            reverse('property_edit', kwargs={'pk': prop_html.pk}),
            {
                'code': 'HACKEADO',
                'property_type': 'house',
                'transaction_type': 'sale',
                'title': 'Título Editado Seguro',
                'neighborhood': 'Calhau',
            },
        )
        self.assertEqual(res_edit_html.status_code, 302)
        prop_html.refresh_from_db()
        self.assertEqual(prop_html.code, 'AP0001')
        self.assertEqual(prop_html.title, 'Título Editado Seguro')

        # API POST tentando forjar 'AP-FAKE' é ignorado -> AP0002
        res_api_create = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'code': 'AP-FAKE',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Imóvel Antiforja API',
                'neighborhood': 'Renascença',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_api_create.status_code, 201)
        api_id = res_api_create.json()['id']
        self.assertEqual(res_api_create.json()['code'], 'AP0002')

        # API PATCH e PUT tentando alterar code mantêm 'AP0002'
        res_patch = self.client.patch(
            f'/api/properties/{api_id}/',
            data=json.dumps({'code': 'MUTATED-PATCH', 'title': 'API Patch OK'}),
            content_type='application/json',
        )
        self.assertEqual(res_patch.status_code, 200)
        self.assertEqual(res_patch.json()['code'], 'AP0002')

        res_put = self.client.put(
            f'/api/properties/{api_id}/',
            data=json.dumps({
                'code': 'MUTATED-PUT',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'API Put OK',
                'neighborhood': 'Renascença',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_put.status_code, 200)
        self.assertEqual(res_put.json()['code'], 'AP0002')

        # Mesmo em model.save() direto durante UPDATE, o código permanece imutável
        prop_html.code = 'ORM-MUTATE'
        prop_html.save()
        prop_html.refresh_from_db()
        self.assertEqual(prop_html.code, 'AP0001')

    def test_deletion_never_renumbers_existing_codes_and_next_property_increments_without_collision(self):
        self.client.force_login(self.agent_a)

        ids = []
        for idx in range(1, 4):
            res = self.client.post(
                '/api/properties/',
                data=json.dumps({
                    'property_type': 'apartment',
                    'transaction_type': 'sale',
                    'title': f'Apto Sequência {idx}',
                    'neighborhood': 'Calhau',
                }),
                content_type='application/json',
            )
            self.assertEqual(res.status_code, 201)
            ids.append((res.json()['id'], res.json()['code']))

        self.assertEqual([c for _, c in ids], ['AP0001', 'AP0002', 'AP0003'])

        # Exclui o imóvel intermediário AP0002 e depois também o AP0003
        del_mid = self.client.delete(f'/api/properties/{ids[1][0]}/')
        self.assertEqual(del_mid.status_code, 204)

        prop_1 = Property.objects.get(pk=ids[0][0])
        prop_3 = Property.objects.get(pk=ids[2][0])
        self.assertEqual(prop_1.code, 'AP0001')
        self.assertEqual(prop_3.code, 'AP0003')

        # Mesmo excluindo o último (AP0003), próximo criado NÃO reutiliza AP0002 nem AP0003 -> recebe AP0004
        del_last = self.client.delete(f'/api/properties/{ids[2][0]}/')
        self.assertEqual(del_last.status_code, 204)

        res_4 = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apto Pós-Exclusão',
                'neighborhood': 'Calhau',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_4.status_code, 201)
        self.assertEqual(res_4.json()['code'], 'AP0004')

        # Feed XML preserva <ListingID> estável e busca por código funciona
        feed_resp = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(feed_resp.status_code, 200)
        xml_text = feed_resp.content.decode('utf-8')
        self.assertIn('<ListingID>AP0001</ListingID>', xml_text)
        self.assertIn('<ListingID>AP0004</ListingID>', xml_text)

        list_search = self.client.get(reverse('property_list'), {'q': 'AP0004', 'scope': 'all'})
        self.assertEqual(list_search.status_code, 200)
        self.assertContains(list_search, 'Apto Pós-Exclusão')

    def test_multitenant_code_sequences_are_strictly_isolated_per_organization(self):
        # Organização A gera AP0001 e AP0002
        self.client.force_login(self.agent_a)
        res_a1 = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Org A 1',
                'neighborhood': 'Calhau',
            }),
            content_type='application/json',
        )
        res_a2 = self.client.post(
            '/api/properties/',
            data=json.dumps({
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Org A 2',
                'neighborhood': 'Calhau',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_a1.status_code, 201)
        self.assertEqual(res_a2.status_code, 201)
        self.assertEqual(res_a1.json()['code'], 'AP0001')
        self.assertEqual(res_a2.json()['code'], 'AP0002')

        # Organização B gera seu próprio AP0001 independente sem conflito de unicidade
        self.client.force_login(self.agent_b)
        preview_b = self.client.get(reverse('property_next_code'), {'prefix': 'AP'})
        self.assertEqual(preview_b.status_code, 200)
        self.assertEqual(preview_b.json()['code'], 'AP0001')

        res_b1 = self.client.post(
            reverse('property_create'),
            {
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Org B 1',
                'neighborhood': 'Centro',
            },
        )
        self.assertEqual(res_b1.status_code, 302)
        prop_b1 = Property.objects.get(organization=self.org_b, title='Org B 1')
        self.assertEqual(prop_b1.code, 'AP0001')
        self.assertEqual(Property.objects.filter(code='AP0001').count(), 2)


class ConfirmSaleAndActiveFunnelTests(TestCase):
    """
    Valida o fluxo explícito 'Confirmar Venda Fechada', atualização atômica do Lead + Property +
    Dashboard/Metas, remoção imediata do funil ativo, isolamento multi-tenant, idempotência e estorno gerencial.
    """

    def setUp(self):
        cache.clear()
        self.client = Client()

        self.org_a = Organization.objects.create(
            name='Imobiliária Alfa Vendas',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        self.owner_a = User.objects.create_user(
            username='sale_owner_a',
            email='owner_a@alfa.com',
            password='StrongPassword!2026',
        )
        self.org_a.owner = self.owner_a
        self.org_a.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.owner_a,
            organization=self.org_a,
            role='owner',
            is_approved=True,
            monthly_goal=Decimal('1000000.00'),
        )

        self.manager_a = User.objects.create_user(
            username='sale_manager_a',
            email='manager_a@alfa.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=self.manager_a,
            organization=self.org_a,
            role='manager',
            is_approved=True,
            monthly_goal=Decimal('0.00'),
        )

        self.agent_a = User.objects.create_user(
            username='sale_agent_a',
            email='agent_a@alfa.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=self.agent_a,
            organization=self.org_a,
            role='agent',
            is_approved=True,
            monthly_goal=Decimal('500000.00'),
        )

        self.agent_a2 = User.objects.create_user(
            username='sale_agent_a2',
            email='agent_a2@alfa.com',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(
            user=self.agent_a2,
            organization=self.org_a,
            role='agent',
            is_approved=True,
        )

        # Organização B isolada
        self.org_b = Organization.objects.create(
            name='Imobiliária Beta Vendas',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        self.owner_b = User.objects.create_user(
            username='sale_owner_b',
            email='owner_b@beta.com',
            password='StrongPassword!2026',
        )
        self.org_b.owner = self.owner_b
        self.org_b.save(update_fields=['owner'])
        UserProfile.objects.create(
            user=self.owner_b,
            organization=self.org_b,
            role='owner',
            is_approved=True,
        )

        self.pipeline = Pipeline.objects.create(name='Funil Vendas Confirmadas', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_contact = Stage.objects.create(pipeline=self.pipeline, name='2. Contato Inicial', order=2, stage_type='open')
        self.stage_visit = Stage.objects.create(pipeline=self.pipeline, name='3. Visita Agendada', order=3, stage_type='open')
        self.stage_neg = Stage.objects.create(pipeline=self.pipeline, name='4. Proposta / Negociação', order=4, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado (Ganho)', order=5, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido (Arquivado)', order=6, stage_type='lost')

        self.buyer_a = Person.objects.create(
            name='Comprador Confirmado Silva',
            phone='98991112233',
            client_type='buyer',
            organization=self.org_a,
            assigned_agent=self.agent_a,
        )
        self.prop_a = Property.objects.create(
            title='Cobertura Vista Mar Confirmada',
            property_type='penthouse',
            transaction_type='sale',
            status='available',
            sale_price=Decimal('820000.00'),
            agreed_commission_rate=Decimal('5.00'),
            neighborhood='Ponta d Areia',
            organization=self.org_a,
            captured_by=self.agent_a,
        )
        self.lead_a = PropertyLead.objects.create(
            title='Compra Cobertura Ponta d Areia',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_neg,
            agent=self.agent_a,
            transaction_type='buy',
            budget=Decimal('800000.00'),
            status='open',
        )
        self.lead_a.interested_properties.add(self.prop_a)

        self.buyer_b = Person.objects.create(
            name='Comprador Beta Isolado',
            phone='98992223344',
            client_type='buyer',
            organization=self.org_b,
            assigned_agent=self.owner_b,
        )
        self.prop_b = Property.objects.create(
            title='Apartamento Beta Exclusivo',
            property_type='apartment',
            transaction_type='sale',
            status='available',
            sale_price=Decimal('600000.00'),
            neighborhood='Centro',
            organization=self.org_b,
            captured_by=self.owner_b,
        )
        self.lead_b = PropertyLead.objects.create(
            title='Lead Beta Isolado',
            organization=self.org_b,
            client=self.buyer_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.owner_b,
            transaction_type='buy',
            budget=Decimal('600000.00'),
            status='open',
        )

    def tearDown(self):
        cache.clear()

    def test_confirm_sale_updates_lead_property_dashboard_and_hides_buyer_from_active_kanban_and_api(self):
        self.client.force_login(self.agent_a)

        # Antes do fechamento: botão Confirmar Venda visível no card/drawer e comprador no Kanban ativo
        res_kanban_before = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban_before.status_code, 200)
        self.assertContains(res_kanban_before, 'Comprador Confirmado Silva')
        self.assertContains(res_kanban_before, 'Confirmar Venda')

        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_a.pk}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertContains(res_drawer, 'Confirmar Venda Fechada')

        # Pré-carregamento do modal retorna imóvel vinculado e valores padrão
        res_close_data = self.client.get(reverse('lead_close_data', kwargs={'pk': self.lead_a.pk}))
        self.assertEqual(res_close_data.status_code, 200)
        close_payload = res_close_data.json()
        self.assertEqual(close_payload['default_property_id'], self.prop_a.id)
        self.assertEqual(close_payload['won_stage_id'], self.stage_won.id)

        # Confirma venda fechada com imóvel, valor final, data hoje, comissão e observação
        today_str = timezone.localdate().isoformat()
        res_confirm = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({
                'property_id': self.prop_a.id,
                'closed_value': '850.000,00',
                'closed_date': today_str,
                'commission_rate': '5,00',
                'closing_notes': 'Escritura assinada no 2º Ofício.',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_confirm.status_code, 200)
        confirm_json = res_confirm.json()
        self.assertTrue(confirm_json['success'])
        self.assertEqual(confirm_json['status'], 'won')
        self.assertEqual(confirm_json['closed_property_id'], self.prop_a.id)
        self.assertEqual(confirm_json['columns'][str(self.stage_won.id)]['count'], 0)

        # Lead atualizado no banco e Imóvel marcado como 'sold' (fora do feed XML)
        self.lead_a.refresh_from_db()
        self.prop_a.refresh_from_db()
        self.assertEqual(self.lead_a.status, 'won')
        self.assertEqual(self.lead_a.stage_id, self.stage_won.id)
        self.assertEqual(self.lead_a.closed_value, Decimal('850000.00'))
        self.assertEqual(self.lead_a.commission_rate, Decimal('5.00'))
        self.assertEqual(self.lead_a.closed_property_id, self.prop_a.id)
        self.assertEqual(self.lead_a.closing_notes, 'Escritura assinada no 2º Ofício.')
        self.assertEqual(self.prop_a.status, 'sold')

        xml_res = self.client.get(reverse('portal_xml_feed') + '?raw=1')
        self.assertNotIn(f'<ListingID>{self.prop_a.code}</ListingID>', xml_res.content.decode('utf-8'))

        # Dashboard e Metas refletem imediatamente a venda fechada e o VGV de R$ 850.000
        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        won_funnel_row = next(r for r in res_dash.context['funnel_data'] if r['stage'].id == self.stage_won.id)
        self.assertEqual(won_funnel_row['count'], 1)
        self.assertEqual(res_dash.context['taxa_conversao_geral'], 100.0)
        self.assertEqual(res_dash.context['vgv_fechado_mes'], Decimal('850000.00'))
        self.assertEqual(res_dash.context['vgv_vendas_mes'], Decimal('850000.00'))
        self.assertEqual(res_dash.context['comissao_realizada'], Decimal('42500.00'))
        self.assertEqual(res_dash.context['meta_progress_percent'], 100.0)

        # Comprador desaparece imediatamente da renderização ativa do Kanban e de GET /api/leads/
        res_kanban_after = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban_after.status_code, 200)
        self.assertNotContains(res_kanban_after, 'Comprador Confirmado Silva')
        self.assertNotContains(res_kanban_after, 'Compra Cobertura Ponta d Areia')

        res_api_active = self.client.get('/api/leads/')
        self.assertEqual(res_api_active.status_code, 200)
        self.assertEqual(res_api_active.json()['count'], 0)

        # Mas permanece intacto em Histórico de Vendas (?show_closed=1), Contatos e ?show_closed=1 na API
        res_history = self.client.get(reverse('kanban') + '?show_closed=1')
        self.assertEqual(res_history.status_code, 200)
        self.assertContains(res_history, 'Comprador Confirmado Silva')
        self.assertContains(res_history, '850.000')

        res_contacts = self.client.get(reverse('contact_list'))
        self.assertContains(res_contacts, 'Comprador Confirmado Silva')

        res_api_history = self.client.get('/api/leads/?show_closed=1')
        self.assertEqual(res_api_history.status_code, 200)
        self.assertEqual(res_api_history.json()['count'], 1)

    def test_cross_tenant_or_unauthorized_confirm_sale_blocked_and_duplicate_is_idempotent(self):
        # Corretor a2 sem acesso à carteira tenta confirmar venda do lead_a -> 403 + SecurityAuditLog
        self.client.force_login(self.agent_a2)
        res_unauth_agent = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'closed_value': '800000'}),
            content_type='application/json',
        )
        self.assertEqual(res_unauth_agent.status_code, 403)
        self.assertTrue(
            SecurityAuditLog.objects.filter(
                action='unauthorized_access',
                target=f'PropertyLead #{self.lead_a.pk}',
                user=self.agent_a2,
            ).exists()
        )

        # Owner da Org B tenta fechar lead da Org A -> 403 + SecurityAuditLog
        self.client.force_login(self.owner_b)
        res_cross_lead = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'closed_value': '800000'}),
            content_type='application/json',
        )
        self.assertEqual(res_cross_lead.status_code, 403)

        # Corretor A tenta vincular imóvel da Org B ao fechar lead_a -> 403 + sem alterar imóvel B nem lead A
        self.client.force_login(self.agent_a)
        res_cross_prop = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'property_id': self.prop_b.id, 'closed_value': '600000'}),
            content_type='application/json',
        )
        self.assertEqual(res_cross_prop.status_code, 403)
        self.lead_a.refresh_from_db()
        self.prop_b.refresh_from_db()
        self.assertEqual(self.lead_a.status, 'open')
        self.assertEqual(self.prop_b.status, 'available')

        # Confirmação válida seguida de duplicata -> segunda retorna 409 sem erro 500 nem duplicar VGV
        res_ok = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'property_id': self.prop_a.id, 'closed_value': '810000'}),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 200)

        res_dup = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'property_id': self.prop_a.id, 'closed_value': '810000'}),
            content_type='application/json',
        )
        self.assertEqual(res_dup.status_code, 409)

        dash_res = self.client.get(reverse('dashboard'))
        won_row = next(r for r in dash_res.context['funnel_data'] if r['stage'].id == self.stage_won.id)
        self.assertEqual(won_row['count'], 1)
        self.assertEqual(dash_res.context['vgv_fechado_mes'], Decimal('810000.00'))

    def test_reopen_closed_sale_restricted_to_same_org_owner_or_manager(self):
        # Fecha venda primeiro como corretor A
        self.client.force_login(self.agent_a)
        res_ok = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({
                'property_id': self.prop_a.id,
                'closed_value': '820000',
                'commission_rate': '5',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 200)

        # Corretor comum NÃO pode estornar venda fechada -> 403 + SecurityAuditLog
        res_agent_reopen = self.client.post(
            reverse('lead_reopen_sale', kwargs={'pk': self.lead_a.pk}),
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_agent_reopen.status_code, 403)
        self.lead_a.refresh_from_db()
        self.assertEqual(self.lead_a.status, 'won')

        # Owner de outra organização (Org B) NÃO pode estornar -> 403 + SecurityAuditLog
        self.client.force_login(self.owner_b)
        res_cross_reopen = self.client.post(
            reverse('lead_reopen_sale', kwargs={'pk': self.lead_a.pk}),
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(res_cross_reopen.status_code, 403)

        # Gestor / Owner da mesma Org A estorna com sucesso -> lead volta ao funil ativo e imóvel volta para available
        self.client.force_login(self.manager_a)
        res_mgr_reopen = self.client.post(
            reverse('lead_reopen_sale', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'reason': 'Financiamento reprovado'}),
            content_type='application/json',
        )
        self.assertEqual(res_mgr_reopen.status_code, 200)
        self.lead_a.refresh_from_db()
        self.prop_a.refresh_from_db()
        self.assertEqual(self.lead_a.status, 'open')
        self.assertEqual(self.lead_a.stage_id, self.stage_neg.id)
        self.assertIsNone(self.lead_a.closed_value)
        self.assertIsNone(self.lead_a.closed_at)
        self.assertIsNone(self.lead_a.closed_property_id)
        self.assertEqual(self.prop_a.status, 'available')

        # Dashboard zera VGV fechado e Kanban ativo volta a exibir o comprador em Proposta / Negociação
        dash_after = self.client.get(reverse('dashboard'))
        won_row_after = next(r for r in dash_after.context['funnel_data'] if r['stage'].id == self.stage_won.id)
        self.assertEqual(won_row_after['count'], 0)
        self.assertEqual(dash_after.context['vgv_fechado_mes'], Decimal('0.00'))

        kanban_after = self.client.get(reverse('kanban'))
        self.assertContains(kanban_after, 'Comprador Confirmado Silva')

    def test_kanban_omits_won_column_blocks_direct_won_move_and_shows_confirm_only_in_proposal(self):
        import re

        lead_new = PropertyLead.objects.create(
            title='Lead Etapa Novo',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('500000.00'),
            status='open',
        )
        lead_contact = PropertyLead.objects.create(
            title='Lead Etapa Contato',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_contact,
            agent=self.agent_a,
            budget=Decimal('520000.00'),
            status='open',
        )
        lead_visit = PropertyLead.objects.create(
            title='Lead Etapa Visita',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_visit,
            agent=self.agent_a,
            budget=Decimal('540000.00'),
            status='open',
        )
        lead_lost = PropertyLead.objects.create(
            title='Lead Etapa Perdido',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_lost,
            agent=self.agent_a,
            budget=Decimal('560000.00'),
            status='lost',
            lost_reason='Desistiu',
        )

        self.client.force_login(self.agent_a)
        res_kanban = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban.status_code, 200)
        html = res_kanban.content.decode('utf-8')

        # 1. A coluna Fechado (stage_won) NÃO é renderizada no Kanban
        self.assertNotIn(f'id="stage-column-{self.stage_won.id}"', html)
        self.assertNotIn(self.stage_won.name, html)
        for operational_stage in (
            self.stage_open,
            self.stage_contact,
            self.stage_visit,
            self.stage_neg,
            self.stage_lost,
        ):
            self.assertIn(f'id="stage-column-{operational_stage.id}"', html)

        # 2. Botão Confirmar Venda aparece EXCLUSIVAMENTE no card em Proposta
        def _card_block(lead_id):
            marker = f'<div id="lead-card-{lead_id}"'
            start = html.find(marker)
            self.assertNotEqual(start, -1, f'Card do lead {lead_id} não encontrado no HTML.')
            depth = 0
            for tag_m in re.finditer(r'<(/?)div\b[^>]*>', html[start:]):
                if tag_m.group(1):
                    depth -= 1
                    if depth == 0:
                        return html[start:start + tag_m.end()]
                else:
                    depth += 1
            self.fail(f'Card do lead {lead_id} não possui fechamento </div> balanceado.')

        self.assertIn(f'openWonModal({self.lead_a.id},', _card_block(self.lead_a.id))
        self.assertIn('Confirmar Venda', _card_block(self.lead_a.id))
        for non_prop_lead in (lead_new, lead_contact, lead_visit, lead_lost):
            card_html = _card_block(non_prop_lead.id)
            self.assertNotIn('Confirmar Venda', card_html)
            self.assertNotIn(f'openWonModal({non_prop_lead.id},', card_html)

        # Drawer: Confirmar Venda Fechada visível apenas em Proposta; <select name="stage_id"> exclui etapa Fechado
        for non_prop_lead in (lead_new, lead_contact, lead_visit, lead_lost):
            res_drawer_other = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': non_prop_lead.pk}))
            self.assertEqual(res_drawer_other.status_code, 200)
            drawer_html = res_drawer_other.content.decode('utf-8')
            self.assertNotIn('Confirmar Venda Fechada', drawer_html)
            stage_select_m = re.search(r'<select name="stage_id"[\s\S]*?</select>', drawer_html)
            self.assertIsNotNone(stage_select_m)
            self.assertNotIn(f'value="{self.stage_won.id}"', stage_select_m.group(0))
            self.assertNotIn(self.stage_won.name, stage_select_m.group(0))

        res_drawer_prop = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_a.pk}))
        self.assertEqual(res_drawer_prop.status_code, 200)
        prop_drawer_html = res_drawer_prop.content.decode('utf-8')
        self.assertIn('Confirmar Venda Fechada', prop_drawer_html)
        prop_stage_select_m = re.search(r'<select name="stage_id"[\s\S]*?</select>', prop_drawer_html)
        self.assertIsNotNone(prop_stage_select_m)
        self.assertNotIn(f'value="{self.stage_won.id}"', prop_stage_select_m.group(0))
        self.assertNotIn(self.stage_won.name, prop_stage_select_m.group(0))

        # Transição direta para Fechado bloqueada em lead_move_stage e DRF /api/leads/<id>/move_stage/
        res_move_web = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead_a.pk}),
            data=json.dumps({'stage_id': self.stage_won.id}),
            content_type='application/json',
        )
        self.assertEqual(res_move_web.status_code, 400)
        res_move_api = self.client.post(
            f'/api/leads/{self.lead_a.pk}/move_stage/',
            data=json.dumps({'stage_id': self.stage_won.id}),
            content_type='application/json',
        )
        self.assertEqual(res_move_api.status_code, 400)
        self.lead_a.refresh_from_db()
        self.assertEqual(self.lead_a.stage_id, self.stage_neg.id)
        self.assertEqual(self.lead_a.status, 'open')

    def test_confirm_sale_backend_requires_proposal_stage_and_moves_to_history(self):
        lead_new = PropertyLead.objects.create(
            title='Lead Sem Proposta Ainda',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('450000.00'),
            status='open',
        )
        lead_visit = PropertyLead.objects.create(
            title='Lead Em Visita Ainda',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_visit,
            agent=self.agent_a,
            budget=Decimal('480000.00'),
            status='open',
        )
        lead_lost = PropertyLead.objects.create(
            title='Lead Perdido Nao Confirma',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_lost,
            agent=self.agent_a,
            budget=Decimal('490000.00'),
            status='lost',
            lost_reason='Sem interesse',
        )

        self.client.force_login(self.agent_a)
        for blocked_lead in (lead_new, lead_visit, lead_lost):
            res_err = self.client.post(
                reverse('lead_confirm_sale', kwargs={'pk': blocked_lead.pk}),
                data=json.dumps({'closed_value': '450000.00'}),
                content_type='application/json',
            )
            self.assertEqual(res_err.status_code, 400)
            blocked_lead.refresh_from_db()
            self.assertNotEqual(blocked_lead.stage_id, self.stage_won.id)

        dash_before = self.client.get(reverse('dashboard'))
        self.assertEqual(dash_before.context['vgv_fechado_mes'], Decimal('0.00'))

        # Avança para Proposta e confirma com sucesso
        res_advance = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': lead_visit.pk}),
            data=json.dumps({'stage_id': self.stage_neg.id}),
            content_type='application/json',
        )
        self.assertEqual(res_advance.status_code, 200)

        res_ok = self.client.post(
            reverse('lead_confirm_sale', kwargs={'pk': lead_visit.pk}),
            data=json.dumps({
                'property_id': self.prop_a.id,
                'closed_value': '790.000,00',
                'closed_date': timezone.localdate().isoformat(),
                'commission_rate': '5,00',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.json()['closed_sales_count'], 1)

        dash_after = self.client.get(reverse('dashboard'))
        self.assertEqual(dash_after.context['vgv_fechado_mes'], Decimal('790000.00'))
        res_hist = self.client.get(reverse('kanban') + '?show_closed=1')
        self.assertContains(res_hist, 'Lead Em Visita Ainda')

    def test_legacy_leads_in_won_stage_appear_in_sales_history_and_migration_sync(self):
        import importlib
        from django.apps import apps as django_apps

        # Caso 1: lead legado em stage_type='won' com status='open'
        legacy_won_lead = PropertyLead.objects.create(
            title='Lead Legado Em Estagio Fechado',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent_a,
            budget=Decimal('700000.00'),
            status='open',
        )

        self.client.force_login(self.agent_a)
        res_kanban = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban.status_code, 200)
        self.assertEqual(res_kanban.context['closed_sales_count'], 1)
        self.assertContains(res_kanban, 'id="closed-sales-count-badge">1<')
        self.assertNotContains(res_kanban, 'Lead Legado Em Estagio Fechado')

        res_history = self.client.get(reverse('kanban') + '?show_closed=1')
        self.assertEqual(res_history.status_code, 200)
        self.assertContains(res_history, 'Lead Legado Em Estagio Fechado')

        # Caso 2: stage legado nomeado 'Fechado' com stage_type='open' é corrigido pela migration 0037
        legacy_pipe = Pipeline.objects.create(name='Funil Legado Migration 0037', is_default=False)
        legacy_closed_stage = Stage.objects.create(
            pipeline=legacy_pipe,
            name='Fechado',
            order=6,
            stage_type='open',
        )
        lead_pipe_legacy = PropertyLead.objects.create(
            title='Lead Stage Fechado Open Legado',
            organization=self.org_a,
            client=self.buyer_a,
            pipeline=legacy_pipe,
            stage=legacy_closed_stage,
            agent=self.agent_a,
            budget=Decimal('610000.00'),
            status='open',
        )

        mig_0037 = importlib.import_module('core.migrations.0037_sync_won_stages_and_closed_leads')
        mig_0037.sync_won_stages_and_closed_leads(django_apps, None)

        legacy_closed_stage.refresh_from_db()
        lead_pipe_legacy.refresh_from_db()
        legacy_won_lead.refresh_from_db()
        self.assertEqual(legacy_closed_stage.stage_type, 'won')
        self.assertEqual(lead_pipe_legacy.status, 'won')
        self.assertIsNotNone(lead_pipe_legacy.closed_at)
        self.assertEqual(lead_pipe_legacy.closed_value, Decimal('610000.00'))
        self.assertEqual(legacy_won_lead.status, 'won')
        self.assertEqual(legacy_won_lead.closed_value, Decimal('700000.00'))


class LandingPageSeoAndSignupFlowTests(TestCase):
    """
    Valida Landing Page pública em '/', rotas SEO (/robots.txt, /sitemap.xml), redirecionamento autenticado
    e fluxo self-serve Plano -> Cadastro (/cadastro/?plan=...) -> Checkout sem travar no ApprovedUserMiddleware.
    """

    def setUp(self):
        cache.clear()
        self.client = Client()

    def tearDown(self):
        cache.clear()

    def test_anonymous_landing_page_seo_plans_and_authenticated_redirect(self):
        import re

        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertNotIn('no-store', res.headers.get('Cache-Control', ''))
        html = res.content.decode('utf-8')
        lower_html = html.lower()

        # Planos 100% recorrentes com valores corretos e zero referência a semestral ou Pix
        for expected in (
            '249,99',
            '208,33',
            '2.499,90',
            '499,98',
            '2.499,99',
            '2.083,33',
            '24.999,90',
            '4.999,98',
            'Ganhe 2 meses grátis',
            'https://wa.me/5598992216778',
            'Assinar Individual',
            'Assinar Imobiliária',
            'Mais escolhido',
        ):
            self.assertIn(expected, html)

        self.assertNotIn('semestral', lower_html)
        self.assertIsNone(re.search(r'\bpix\b', lower_html))

        # SEO Meta tags + Open Graph + Twitter + JSON-LD SoftwareApplication em BRL
        for seo_tag in (
            '<title>',
            'name="description"',
            'rel="canonical"',
            'property="og:title"',
            'property="og:description"',
            'property="og:type"',
            'property="og:url"',
            'name="twitter:card"',
            'application/ld+json',
            '"SoftwareApplication"',
            '"BRL"',
        ):
            self.assertIn(seo_tag, html)

        # Usuário autenticado em '/' vai para /dashboard/; /funil/ permanece protegido para anônimos
        self.assertEqual(self.client.get(reverse('kanban')).status_code, 302)
        self.assertIn('/login/', self.client.get(reverse('kanban'))['Location'])

        user = User.objects.create_user(
            username='landing_auth_user',
            email='auth@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        UserProfile.objects.create(user=user, role='agent', is_approved=True)
        self.client.force_login(user)

        res_auth_root = self.client.get('/')
        self.assertEqual(res_auth_root.status_code, 302)
        self.assertEqual(res_auth_root['Location'], reverse('dashboard'))
        self.assertEqual(self.client.get(reverse('kanban')).status_code, 200)

    def test_robots_txt_and_sitemap_xml_endpoints(self):
        res_robots = self.client.get('/robots.txt')
        self.assertEqual(res_robots.status_code, 200)
        self.assertIn('text/plain', res_robots.headers.get('Content-Type', ''))
        robots_txt = res_robots.content.decode('utf-8')
        self.assertIn('Allow: /', robots_txt)
        self.assertIn('Disallow: /admin/', robots_txt)
        self.assertIn('Disallow: /api/', robots_txt)
        self.assertIn('Disallow: /payments/', robots_txt)
        self.assertIn('Disallow: /dashboard/', robots_txt)
        self.assertIn('Sitemap:', robots_txt)

        res_sitemap = self.client.get('/sitemap.xml')
        self.assertEqual(res_sitemap.status_code, 200)
        self.assertIn('application/xml', res_sitemap.headers.get('Content-Type', ''))
        sitemap_xml = res_sitemap.content.decode('utf-8')
        self.assertIn('<urlset', sitemap_xml)
        self.assertIn('<loc>http://testserver/</loc>', sitemap_xml)

    def test_signup_flow_with_agency_annual_creates_org_owner_and_redirects_to_checkout(self):
        from payments.models import Subscription

        get_reg = self.client.get('/cadastro/?plan=agency_annual')
        self.assertEqual(get_reg.status_code, 200)
        self.assertContains(get_reg, '24.999,90')

        post_reg = self.client.post(
            '/cadastro/?plan=agency_annual',
            {
                'plan': 'agency_annual',
                'full_name': 'Marcos Vinícius Diniz',
                'email': 'marcos@dinizimoveis.com.br',
                'organization_name': 'Diniz Imóveis LTDA',
                'phone': '(98) 99123-4567',
                'password': 'StrongPassword!2026',
                'password_confirm': 'StrongPassword!2026',
            },
        )
        self.assertEqual(post_reg.status_code, 302)
        self.assertEqual(post_reg['Location'], f"{reverse('payments:checkout')}?plan=agency_annual")

        user = User.objects.get(email='marcos@dinizimoveis.com.br')
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertEqual(user.first_name, 'Marcos')

        org = Organization.objects.get(owner=user)
        self.assertEqual(org.name, 'Diniz Imóveis LTDA')
        self.assertEqual(org.account_type, 'agency')
        self.assertEqual(org.max_active_users, 30)

        profile = UserProfile.objects.get(user=user)
        self.assertEqual(profile.organization_id, org.id)
        self.assertEqual(profile.role, 'owner')
        self.assertTrue(profile.is_approved)

        sub = Subscription.objects.get(organization=org)
        self.assertEqual(sub.status, Subscription.STATUS_PENDING)
        self.assertEqual(sub.plan_code, 'agency_annual')

        # Novo titular consegue abrir o checkout imediatamente sem bloqueio manual
        res_checkout = self.client.get('/payments/checkout/?plan=agency_annual')
        self.assertEqual(res_checkout.status_code, 200)
        self.assertContains(res_checkout, '24.999,90')

        # Acesso ao CRM continua estritamente bloqueado até a assinatura ser ativada
        res_dash_blocked = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash_blocked.status_code, 302)
        self.assertIn('/payments/checkout/', res_dash_blocked['Location'])

        res_kanban_blocked = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban_blocked.status_code, 302)
        self.assertIn('/payments/checkout/', res_kanban_blocked['Location'])

        # Usuário já autenticado clicando em plano vai direto para o checkout
        res_logged_reg = self.client.get('/cadastro/?plan=individual_monthly')
        self.assertEqual(res_logged_reg.status_code, 302)
        self.assertEqual(res_logged_reg['Location'], f"{reverse('payments:checkout')}?plan=individual_monthly")

    def test_payments_checkout_csp_headers_allow_mercadopago_sdk_without_weakening_security(self):
        user = User.objects.create_user(
            username='csp_checkout_owner',
            email='csp@imobicrm.com.br',
            password='StrongPassword!2026',
        )
        org = Organization.objects.create(
            name='Imobiliária CSP',
            account_type='agency',
            owner=user,
            max_active_users=30,
            is_active=True,
        )
        UserProfile.objects.create(user=user, organization=org, role='owner', is_approved=True)
        self.client.force_login(user)

        with override_settings(MP_PUBLIC_KEY='APP_USR-csp-test-key'):
            res_checkout = self.client.get(reverse('payments:checkout'))

        self.assertEqual(res_checkout.status_code, 200)
        csp = res_checkout.headers.get('Content-Security-Policy', '')
        self.assertIn('https://sdk.mercadopago.com', csp)
        self.assertIn('https://api.mercadopago.com', csp)
        self.assertIn('https://*.mercadopago.com', csp)
        self.assertIn('https://*.mlstatic.com', csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'self'", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertIn('no-store', res_checkout.headers.get('Cache-Control', ''))
        self.assertEqual(res_checkout.headers.get('X-Frame-Options'), 'DENY')

        # Rotas fora de /payments/ não expõem permissões do SDK Mercado Pago
        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        self.assertNotIn('sdk.mercadopago.com', res_dash.headers.get('Content-Security-Policy', ''))

        # Rotas /payments/assinatura/ e /payments/assinatura-pendente/ também mantêm CSP válido sem unsafe-eval
        res_sub = self.client.get(reverse('payments:subscription_detail'))
        self.assertEqual(res_sub.status_code, 200)
        sub_csp = res_sub.headers.get('Content-Security-Policy', '')
        self.assertIn("object-src 'none'", sub_csp)
        self.assertNotIn("'unsafe-eval'", sub_csp)

    def test_pending_subscription_blocks_quick_property_create_post_and_sets_csp_on_pending_page(self):
        from payments.models import Subscription

        org = Organization.objects.create(
            name='Imobiliária Bloqueio Post',
            account_type='agency',
            max_active_users=30,
            is_active=True,
        )
        owner = User.objects.create_user(username='blk_owner', email='blk_o@ag.local', password='123')
        org.owner = owner
        org.save(update_fields=['owner'])
        UserProfile.objects.create(user=owner, organization=org, role='owner', is_approved=True)
        Subscription.objects.create(
            user=owner,
            organization=org,
            status=Subscription.STATUS_PENDING,
            plan_code='agency_monthly',
            billing_cycle='monthly',
        )
        agent = User.objects.create_user(username='blk_agent', email='blk_a@ag.local', password='123')
        UserProfile.objects.create(user=agent, organization=org, role='agent', is_approved=True)

        self.client.force_login(agent)
        initial_count = Property.objects.filter(organization=org).count()
        post_resp = self.client.post(
            reverse('property_quick_create'),
            {
                'title': 'Apartamento Indevido',
                'transaction_type': 'sale',
                'property_type': 'apartment',
                'neighborhood': 'Centro',
                'price': '500000',
            },
        )
        self.assertEqual(post_resp.status_code, 302)
        self.assertIn(reverse('payments:subscription_pending'), post_resp['Location'])
        self.assertEqual(Property.objects.filter(organization=org).count(), initial_count)

        pending_resp = self.client.get(reverse('payments:subscription_pending'))
        self.assertEqual(pending_resp.status_code, 200)
        pending_csp = pending_resp.headers.get('Content-Security-Policy', '')
        self.assertIn("object-src 'none'", pending_csp)
        self.assertNotIn("'unsafe-eval'", pending_csp)






















