import json
from decimal import Decimal
from django.test.utils import override_settings
from django.test import TestCase, Client

def make_test_image(filename='test.jpg'):
    """Create an in‑memory JPEG image for testing.
    Returns a SimpleUploadedFile suitable for Django test client uploads.
    """
    from io import BytesIO
    from PIL import Image
    from django.core.files.uploadedfile import SimpleUploadedFile
    img = Image.new('RGB', (100, 100), color='blue')
    buf = BytesIO()
    img.save(buf, format='JPEG')
    buf.seek(0)
    return SimpleUploadedFile(filename, buf.read(), content_type='image/jpeg')

from django.urls import reverse
from django.contrib.auth.models import User
from django.utils import timezone
from datetime import timedelta
from django.core.files.uploadedfile import SimpleUploadedFile
from core.models import (
    Property, PropertyImage, Person, UserProfile, Pipeline, Stage, PropertyLead,
    ClientPreference, InteractionLog, Activity, PropertyVisit,
    WhatsAppTemplate
)

class RealEstateCRMTestCase(TestCase):
    def setUp(self):
        self.client = Client()
        self.manager_user = User.objects.create_user(username='admin_test', password='123')
        UserProfile.objects.create(user=self.manager_user, role='manager')

        self.agent_user = User.objects.create_user(username='agent_test', password='123')
        UserProfile.objects.create(user=self.agent_user, role='agent')

        self.other_agent = User.objects.create_user(username='other_agent', password='123')
        UserProfile.objects.create(user=self.other_agent, role='agent')

        # Pipeline & Stages
        self.pipeline = Pipeline.objects.create(name='Vendas de Imóveis', is_default=True)
        self.stage1 = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage2 = Stage.objects.create(pipeline=self.pipeline, name='2. Em Atendimento', order=2, stage_type='open')
        self.stage3 = Stage.objects.create(pipeline=self.pipeline, name='3. Visita Agendada', order=3, stage_type='open')
        self.stage6 = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido (Arquivado)', order=6, stage_type='lost')

        self.owner = Person.objects.create(
            name='Seu Silva Proprietário',
            phone='(98) 99999-0000',
            client_type='owner'
        )

        self.property = Property.objects.create(
            code='TST001',
            title='Apartamento Teste Renascença',
            property_type='apartment',
            transaction_type='sale',
            sale_price=500000.00,
            neighborhood='Renascença',
            owner=self.owner,
            captured_by=self.agent_user,
            status='available',
            is_exclusive=True,
            share_owner_contact=False
        )

        self.buyer = Person.objects.create(
            name='Lucas Cliente',
            phone='(98) 98123-4567',
            client_type='buyer'
        )
        ClientPreference.objects.create(
            person=self.buyer,
            transaction_type='buy',
            preferred_locations=['Renascença', 'Calhau'],
            min_price=400000.00,
            max_price=600000.00,
            min_bedrooms=3,
            pets_allowed=True
        )

        self.lead = PropertyLead.objects.create(
            title='Busca Apt 3 quartos Renascença',
            client=self.buyer,
            pipeline=self.pipeline,
            stage=self.stage1,
            budget=550000.00,
            transaction_type='buy',
            agent=self.agent_user,
            last_contact_at=timezone.now() - timedelta(hours=50) # Inativo há >48h
        )

    def test_kanban_view_loads(self):
        self.client.force_login(self.agent_user)
        response = self.client.get(reverse('kanban'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '1. Novo Lead')
        self.assertContains(response, 'Busca Apt 3 quartos Renascença')
        # Alerta de inatividade > 48h
        self.assertTrue(self.lead.is_followup_overdue)
        self.assertContains(response, 'Sem contato há >48h')

    def test_lead_drawer_view(self):
        self.client.force_login(self.agent_user)
        response = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead.id}))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Lucas Cliente')
        self.assertContains(response, 'wa.me/5598981234567')
        self.assertContains(response, 'Aceita Pets')

    def test_lead_add_note_resets_overdue(self):
        self.client.force_login(self.agent_user)
        self.assertTrue(self.lead.is_followup_overdue)

        response = self.client.post(reverse('lead_add_note', kwargs={'pk': self.lead.id}), {
            'action_type': 'call_logged',
            'content': 'Liguei para o Lucas e alinhamos a visita para sábado.'
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Liguei para o Lucas')

        self.lead.refresh_from_db()
        self.assertFalse(self.lead.is_followup_overdue) # Alerta 48h removido
        self.assertEqual(self.lead.interactions.count(), 1)

    def test_lead_move_stage_with_lost_reason(self):
        self.client.force_login(self.agent_user)
        payload = {
            'stage_id': self.stage6.id,
            'lost_reason': 'Comprou com Concorrente'
        }
        response = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps(payload),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)

        self.lead.refresh_from_db()
        self.assertEqual(self.lead.stage, self.stage6)
        self.assertEqual(self.lead.status, 'lost')
        self.assertEqual(self.lead.lost_reason, 'Comprou com Concorrente')

    def test_lead_quick_create(self):
        self.client.force_login(self.agent_user)
        response = self.client.post(reverse('lead_quick_create'), {
            'title': 'Interesse Casa Calhau',
            'client_name': 'Mariana Souza',
            'client_phone': '(98) 98777-6655',
            'transaction_type': 'buy',
            'property_type': 'house',
            'budget': '1200000.00',
            'origin': 'instagram_ads'
        })
        self.assertEqual(response.status_code, 302)
        created_lead = PropertyLead.objects.filter(title='Interesse Casa Calhau').first()
        self.assertIsNotNone(created_lead)
        self.assertEqual(created_lead.stage, self.stage1)
        self.assertEqual(created_lead.client.name, 'Mariana Souza')
        self.assertEqual(created_lead.origin, 'instagram_ads')

    def test_property_detail_owner_privacy(self):
        self.client.force_login(self.other_agent)
        response = self.client.get(reverse('property_detail', kwargs={'pk': self.property.id}))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.context['can_view_owner'])
        self.assertContains(response, 'Contato do Proprietário Privado')

        self.client.force_login(self.agent_user)
        response = self.client.get(reverse('property_detail', kwargs={'pk': self.property.id}))
        self.assertTrue(response.context['can_view_owner'])
        self.assertContains(response, '(98) 99999-0000')

    def test_property_create_with_owner_and_images(self):
        self.client.force_login(self.agent_user)
        
        # Testar GET: deve conter 'owners' com o proprietário presente
        get_response = self.client.get(reverse('property_create'))
        self.assertEqual(get_response.status_code, 200)
        self.assertIn('owners', get_response.context)
        self.assertIn(self.owner, get_response.context['owners'])

        # Testar POST com upload múltiplo de imagens e vínculo de owner
        image1 = make_test_image('foto1.jpg')
        image2 = SimpleUploadedFile('foto2.jpg', b'file_content_2', content_type='image/jpeg')

        post_data = {
            'code': 'AP9999',
            'title': 'Apartamento com Fotos e Proprietário',
            'property_type': 'apartment',
            'transaction_type': 'sale',
            'sale_price': '750000.00',
            'neighborhood': 'Ponta d Areia',
            'owner': self.owner.id,
            'images': [image1, image2]
        }

        response = self.client.post(reverse('property_create'), post_data)
        self.assertEqual(response.status_code, 302)

        prop = Property.objects.filter(code='AP9999').first()
        self.assertIsNotNone(prop)
        self.assertEqual(prop.owner, self.owner)
        self.assertEqual(prop.images.count(), 2)
        
        # Primeira imagem deve ser capa automaticamente
        img_featured = prop.images.filter(is_featured=True).first()
        self.assertIsNotNone(img_featured)
        self.assertEqual(img_featured.order, 0)

    def test_property_edit_owner_and_image_management(self):
        self.client.force_login(self.agent_user)

        # Adicionar 2 imagens iniciais à propriedade de teste
        img1 = PropertyImage.objects.create(
            property=self.property,
            image=SimpleUploadedFile('existente1.jpg', b'img1', content_type='image/jpeg'),
            is_featured=True
        )
        img2 = PropertyImage.objects.create(
            property=self.property,
            image=SimpleUploadedFile('existente2.jpg', b'img2', content_type='image/jpeg'),
            is_featured=False
        )

        novo_proprietario = Person.objects.create(
            name='Dona Maria Nova Proprietária',
            phone='(98) 98888-1111',
            client_type='owner',
            assigned_agent=self.agent_user,
        )

        # Nova foto a ser enviada no edit
        img3 = SimpleUploadedFile('nova_foto.jpg', b'img3', content_type='image/jpeg')

        # Editar: trocar owner para novo_proprietario, deletar img1, definir img2 como capa, subir img3
        post_data = {
            'code': self.property.code,
            'title': self.property.title,
            'property_type': self.property.property_type,
            'transaction_type': self.property.transaction_type,
            'sale_price': '900000.00',
            'neighborhood': self.property.neighborhood,
            'owner': novo_proprietario.id,
            'delete_images': [img1.id],
            'featured_image': img2.id,
            'images': [img3]
        }

        response = self.client.post(reverse('property_edit', kwargs={'pk': self.property.id}), post_data)
        self.assertEqual(response.status_code, 302)

        self.property.refresh_from_db()
        self.assertEqual(self.property.owner, novo_proprietario)
        
        # img1 foi excluída
        self.assertFalse(PropertyImage.objects.filter(id=img1.id).exists())
        
        # img2 virou capa
        img2.refresh_from_db()
        self.assertTrue(img2.is_featured)

        # Total de imagens agora é 2 (img2 e img3)
        self.assertEqual(self.property.images.count(), 2)


class MatchEngineTestCase(TestCase):
    """Testes do Motor de Cruzamento Inteligente (Fase 4)"""

    def setUp(self):
        self.agent = User.objects.create_user(username='match_agent', password='123')
        UserProfile.objects.create(user=self.agent, role='agent')

        self.pipeline = Pipeline.objects.create(name='Vendas', is_default=True)
        self.stage = Stage.objects.create(pipeline=self.pipeline, name='Novo Lead', order=1, stage_type='open')

        # Imóvel no bairro Renascença, R$ 500k, 3 quartos, aceita pets
        self.prop1 = Property.objects.create(
            code='MATCH01', title='Apt Renascença 3q',
            property_type='apartment', transaction_type='sale',
            sale_price=500000, neighborhood='Renascença',
            bedrooms=3, parking_spaces=2, usable_area=90,
            pets_allowed=True, status='available',
            captured_by=self.agent
        )

        # Imóvel caro (R$ 800k) — fora do orçamento de 15%
        self.prop_caro = Property.objects.create(
            code='MATCH02', title='Cobertura Ponta do Farol',
            property_type='apartment', transaction_type='sale',
            sale_price=800000, neighborhood='Ponta do Farol',
            bedrooms=4, parking_spaces=3, usable_area=150,
            status='available', captured_by=self.agent
        )

        # Imóvel 10% acima do orçamento (R$ 550k, max_budget = 500k)
        self.prop_margem = Property.objects.create(
            code='MATCH03', title='Apt Calhau 3q Margem',
            property_type='apartment', transaction_type='sale',
            sale_price=550000, neighborhood='Calhau',
            bedrooms=3, parking_spaces=2, usable_area=85,
            status='available', captured_by=self.agent
        )

        self.buyer = Person.objects.create(
            name='João Match', phone='(98) 98111-2222', client_type='buyer'
        )
        ClientPreference.objects.create(
            person=self.buyer,
            transaction_type='buy',
            preferred_locations=['Renascença', 'Calhau'],
            min_price=300000, max_price=500000,
            min_bedrooms=3, min_parking_spaces=1,
            pets_allowed=True
        )

        self.lead = PropertyLead.objects.create(
            title='Busca Apt 3q', client=self.buyer,
            pipeline=self.pipeline, stage=self.stage,
            budget=500000, transaction_type='buy',
            property_type='apartment', preferred_location='Renascença',
            agent=self.agent, last_contact_at=timezone.now()
        )

    def test_match_score_perfect_property(self):
        """Imóvel que bate 100% no perfil do lead deve ter score >= 85"""
        from core.services.match_engine import calculate_match_score
        score, reasons = calculate_match_score(self.lead, self.prop1)
        self.assertGreaterEqual(score, 85)
        self.assertTrue(any('orçamento' in r.lower() for r in reasons))
        self.assertTrue(any('bairro' in r.lower() for r in reasons))

    def test_match_score_price_tolerance(self):
        """Imóvel 10% acima do orçamento deve pontuar 30 pts na faixa de preço (não 0)"""
        from core.services.match_engine import calculate_match_score
        score_margem, reasons_margem = calculate_match_score(self.lead, self.prop_margem)
        score_caro, _ = calculate_match_score(self.lead, self.prop_caro)
        # Margem 10% deve ter score razoável, caro demais deve ter score muito mais baixo
        self.assertGreater(score_margem, score_caro)
        self.assertTrue(any('10%' in r for r in reasons_margem))

    def test_matching_leads_for_property(self):
        """A ficha do imóvel deve retornar o lead compatível na lista de matches"""
        from core.services.match_engine import get_matching_leads_for_property
        matches = get_matching_leads_for_property(self.prop1)
        self.assertGreaterEqual(len(matches), 1)
        lead_ids = [m['lead'].id for m in matches]
        self.assertIn(self.lead.id, lead_ids)

    def test_lead_toggle_property_link(self):
        """Vincular e desvincular um imóvel do lead via view toggle"""
        self.client_http = Client()
        self.client_http.force_login(self.agent)

        # Vincular
        response = self.client_http.post(
            reverse('lead_toggle_property_link', kwargs={
                'lead_id': self.lead.id, 'property_id': self.prop1.id
            })
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.prop1, self.lead.interested_properties.all())

        # Desvincular
        response = self.client_http.post(
            reverse('lead_toggle_property_link', kwargs={
                'lead_id': self.lead.id, 'property_id': self.prop1.id
            })
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(self.prop1, self.lead.interested_properties.all())

    def test_lead_drawer_includes_matches(self):
        """A gaveta 360° do lead deve incluir a seção de Match Automático"""
        self.client_http = Client()
        self.client_http.force_login(self.agent)
        response = self.client_http.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead.id}))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Imóveis Compatíveis no Estoque (Match)')
        self.assertContains(response, 'MATCH01')

    def test_property_detail_includes_matching_leads(self):
        """A ficha do imóvel deve incluir a seção de Leads Compatíveis"""
        self.client_http = Client()
        self.client_http.force_login(self.agent)
        response = self.client_http.get(reverse('property_detail', kwargs={'pk': self.prop1.id}))
        self.assertEqual(response.status_code, 200)
        self.assertIn('matching_leads', response.context)
        self.assertContains(response, 'Clientes da Base Compatíveis')


class VisitAndTaskTestCase(TestCase):
    """Testes Automatizados para a Fase 5: Visitas, Chaves e Tarefas"""
    def setUp(self):
        self.client = Client()
        self.agent = User.objects.create_user(username='corretor_fase5', password='123', first_name='Rodrigo')
        UserProfile.objects.create(user=self.agent, role='agent', phone='(98) 98888-0000')

        self.pipeline = Pipeline.objects.create(name='Vendas', is_default=True)
        self.stage_lead = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_atend = Stage.objects.create(pipeline=self.pipeline, name='2. Em Atendimento', order=2, stage_type='open')
        self.stage_visita = Stage.objects.create(pipeline=self.pipeline, name='3. Visita Agendada', order=3, stage_type='open')
        self.stage_proposta = Stage.objects.create(pipeline=self.pipeline, name='4. Proposta / Negociação', order=4, stage_type='open')

        self.client_buyer = Person.objects.create(
            name='Mariana Souza',
            phone='(98) 98111-2233',
            client_type='buyer'
        )

        self.prop = Property.objects.create(
            code='VIS01',
            title='Apartamento Cobertura no Renascença',
            neighborhood='Renascença',
            street='Rua dos Cravos',
            number='100',
            sale_price=800000.00,
            status='available',
            captured_by=self.agent
        )

        self.lead = PropertyLead.objects.create(
            title='Interesse em Cobertura no Renascença',
            client=self.client_buyer,
            pipeline=self.pipeline,
            stage=self.stage_atend,
            budget=850000.00,
            agent=self.agent,
            status='open'
        )

    def test_visit_creation_and_whatsapp_confirmation(self):
        """Agendamento de visita gera confirmação WhatsApp e log de interação"""
        visit_time = timezone.now() + timedelta(days=2)
        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent,
            scheduled_date=visit_time,
            status='confirmed',
            meeting_point='Portaria principal'
        )
        self.assertTrue(visit.whatsapp_confirmation_url.startswith('https://wa.me/5598981112233?text='))
        self.assertIn('Mariana', visit.whatsapp_confirmation_url)
        self.assertIn('Renascen', visit.whatsapp_confirmation_url)

    def test_key_overdue_alert_logic(self):
        """Chave retirada há mais de 4 horas deve disparar is_key_overdue == True"""
        visit_time = timezone.now() + timedelta(hours=1)
        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent,
            scheduled_date=visit_time,
            key_status='with_agent',
            key_withdrawn_at=timezone.now() - timedelta(hours=5) # 5h atrás
        )
        self.assertTrue(visit.is_key_overdue)

        # Se devolvida, não deve mais estar em atraso
        visit.key_status = 'returned'
        visit.key_returned_at = timezone.now()
        visit.save()
        self.assertFalse(visit.is_key_overdue)

    def test_visit_key_withdraw_and_return_views(self):
        """Views de retirada e devolução de chave registram horários e histórico"""
        self.client.force_login(self.agent)
        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.prop,
            agent=self.agent,
            scheduled_date=timezone.now() + timedelta(hours=2),
            key_status='concierge'
        )

        # Retirar
        response = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': visit.id}),
            {'action_type': 'withdraw'},
            HTTP_REFERER=reverse('visit_schedule')
        )
        self.assertEqual(response.status_code, 302)
        visit.refresh_from_db()
        self.assertEqual(visit.key_status, 'with_agent')
        self.assertIsNotNone(visit.key_withdrawn_at)

        # Devolver
        response = self.client.post(
            reverse('visit_key_action', kwargs={'visit_id': visit.id}),
            {'action_type': 'return'},
            HTTP_REFERER=reverse('visit_schedule')
        )
        self.assertEqual(response.status_code, 302)
        visit.refresh_from_db()
        self.assertEqual(visit.key_status, 'returned')
        self.assertIsNotNone(visit.key_returned_at)

    def test_task_create_and_toggle_complete(self):
        """Criação e conclusão interativa de tarefas via HTMX"""
        self.client.force_login(self.agent)
        task = Activity.objects.create(
            title='Ligar para o banco da cliente',
            task_type='credit_analysis',
            priority='high',
            due_date=timezone.now() + timedelta(hours=3),
            assigned_to=self.agent,
            lead=self.lead
        )
        self.assertFalse(task.is_completed)

        # Toggle via HTMX
        response = self.client.post(reverse('task_toggle_complete', kwargs={'task_id': task.id}))
        self.assertEqual(response.status_code, 200)
        task.refresh_from_db()
        self.assertTrue(task.is_completed)
        self.assertIsNotNone(task.completed_at)

    def test_calendar_and_task_list_views_load(self):
        """Telas principais de Visitas e Tarefas carregam com código HTTP 200"""
        self.client.force_login(self.agent)
        
        # Calendário de Visitas
        res_cal = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_cal.status_code, 200)
        self.assertContains(res_cal, 'Agenda de Visitas & Controle de Chaves')

        # Lista de Tarefas
        res_tasks = self.client.get(reverse('task_list'))
        self.assertEqual(res_tasks.status_code, 200)
        self.assertContains(res_tasks, 'Minhas Tarefas & Follow-ups do Dia')


class DashboardAnalyticsTestCase(TestCase):
    """Testes Automatizados para a Fase 6: Painel de Indicadores & BI"""
    def setUp(self):
        self.client = Client()

        # Gestor
        self.manager = User.objects.create_user(username='gestor_bi', password='123', first_name='Carlos Gestor')
        UserProfile.objects.create(user=self.manager, role='manager', monthly_goal=1000000.00)

        # Corretor 1
        self.agent1 = User.objects.create_user(username='corretor1', password='123', first_name='Lucas Corretor')
        UserProfile.objects.create(user=self.agent1, role='agent', monthly_goal=500000.00)

        # Corretor 2
        self.agent2 = User.objects.create_user(username='corretor2', password='123', first_name='Ana Corretora')
        UserProfile.objects.create(user=self.agent2, role='agent', monthly_goal=400000.00)

        self.pipeline = Pipeline.objects.create(name='Vendas', is_default=True)
        self.stage_lead = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado (Ganho)', order=5, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido', order=6, stage_type='lost')

        self.client1 = Person.objects.create(name='Cliente A', phone='(98) 98100-0001', client_type='buyer')
        self.client2 = Person.objects.create(name='Cliente B', phone='(98) 98100-0002', client_type='buyer')
        self.client3 = Person.objects.create(name='Cliente C', phone='(98) 98100-0003', client_type='buyer')

        # Lead Ganho do Corretor 1 (R$ 600.000)
        self.lead_won1 = PropertyLead.objects.create(
            title='Venda Apartamento Renascença',
            client=self.client1,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent1,
            transaction_type='buy',
            budget=600000.00,
            origin='instagram_ads',
            status='won',
            closed_at=timezone.now() - timedelta(days=10)
        )

        # Lead Perdido do Corretor 1
        self.lead_lost1 = PropertyLead.objects.create(
            title='Proposta Recusada',
            client=self.client2,
            pipeline=self.pipeline,
            stage=self.stage_lost,
            agent=self.agent1,
            transaction_type='buy',
            budget=350000.00,
            origin='portal_zap',
            status='lost',
            lost_reason='Preço acima do orçamento',
            closed_at=timezone.now() - timedelta(days=5)
        )

        # Lead Ganho do Corretor 2 (R$ 300.000)
        self.lead_won2 = PropertyLead.objects.create(
            title='Venda Casa Calhau',
            client=self.client3,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent2,
            transaction_type='buy',
            budget=300000.00,
            origin='referral',
            status='won',
            closed_at=timezone.now() - timedelta(days=2)
        )

    def test_dashboard_view_loads_for_manager(self):
        """Gestor acessa o dashboard com visão global e ranking de corretores"""
        self.client.force_login(self.manager)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['is_manager'])
        # Deve somar VGV de todos os corretores (600k + 300k = 900k)
        self.assertEqual(response.context['vgv_fechado_mes'], 900000.00)
        # Comissão realizada de 6% (900k * 0.06 = 54k)
        self.assertEqual(response.context['comissao_realizada'], 54000.00)
        # Ranking de corretores deve estar presente
        self.assertContains(response, 'Ranking & Produtividade da Equipe')
        self.assertContains(response, 'Lucas Corretor')
        self.assertContains(response, 'Ana Corretora')

    def test_dashboard_view_restricts_for_agent(self):
        """Corretor vê apenas seus próprios números e não vê ranking da equipe"""
        self.client.force_login(self.agent1)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.context['is_manager'])
        # Corretor 1 vê apenas os seus 600k (não os 900k globais)
        self.assertEqual(response.context['vgv_fechado_mes'], 600000.00)
        # Sua comissão pessoal de 6% (36k)
        self.assertEqual(response.context['comissao_realizada'], 36000.00)
        # Ranking da equipe não deve ser renderizado
        self.assertNotContains(response, '👑 Painel Exclusivo de Gestão')

    def test_dashboard_filter_by_transaction_type(self):
        """Filtro por Venda vs Locação funciona dinamicamente"""
        self.client.force_login(self.manager)
        response = self.client.get(reverse('dashboard') + '?trans_type=buy')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['vgv_fechado_mes'], 900000.00)

        response_rent = self.client.get(reverse('dashboard') + '?trans_type=rent')
        self.assertEqual(response_rent.status_code, 200)
        self.assertEqual(response_rent.context['vgv_fechado_mes'], 0.00)

    def test_chart_json_datasets_structure(self):
        """Os dados para Chart.js são injetados como JSON válido"""
        self.client.force_login(self.manager)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)

        origins_labels = json.loads(response.context['origins_chart_labels_json'])
        origins_data = json.loads(response.context['origins_chart_data_json'])
        self.assertTrue(len(origins_labels) > 0)
        self.assertTrue(len(origins_data) > 0)

        lost_labels = json.loads(response.context['lost_reasons_labels_json'])
        self.assertIn('Preço acima do orçamento', lost_labels)


@override_settings(WEBHOOK_API_KEY='test_webhook_key')
class IntegrationsTestCase(TestCase):
    """Testes Automatizados para a Fase 7: Webhooks, Roteamento, Templates WhatsApp e Feed XML"""
    def setUp(self):
        self.client = Client()

        # Corretores
        self.agent_captor = User.objects.create_user(username='corretor_captador', password='123', first_name='Marcos Captador')
        UserProfile.objects.create(user=self.agent_captor, role='agent', phone='(98) 98888-1111')

        self.agent_roleta = User.objects.create_user(username='corretor_roleta', password='123', first_name='Bruna Roleta')
        UserProfile.objects.create(user=self.agent_roleta, role='agent', phone='(98) 98777-2222')

        self.pipeline = Pipeline.objects.create(name='Vendas', is_default=True)
        self.stage1 = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')

        # Proprietário e Imóvel com captador
        self.owner = Person.objects.create(name='Seu Antenor Proprietário', phone='(98) 99999-8888', client_type='owner')
        self.prop_exclusive = Property.objects.create(
            code='INT001',
            title='Apartamento Exclusivo no Renascença',
            property_type='apartment',
            transaction_type='sale',
            sale_price=750000.00,
            neighborhood='Renascença',
            owner=self.owner,
            captured_by=self.agent_captor,
            status='available',
            is_exclusive=True
        )

        # Template de WhatsApp
        self.tpl_welcome = WhatsAppTemplate.objects.create(
            title='Boas-vindas Portal',
            category='welcome',
            content='Olá, {nome_cliente}! Sou o {nome_corretor}. Vi seu interesse no imóvel [{codigo_imovel}] no {bairro} ({valor}).'
        )

    def test_webhook_unauthorized_without_valid_api_key(self):
        """Webhook rejeita com 401 caso a chave X-API-KEY seja inválida ou ausente"""
        payload = {'name': 'Lead Hacker', 'phone': '98999999999'}
        
        # Sem chave
        response = self.client.post('/api/webhooks/leads/', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(response.status_code, 401)

        # Chave errada
        response_wrong = self.client.post(
            '/api/webhooks/leads/',
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_API_KEY='chave_falsa_123'
        )
        self.assertEqual(response_wrong.status_code, 401)

    def test_webhook_ingests_lead_with_captor_priority(self):
        """Webhook com código de imóvel direciona o lead diretamente para o corretor captador"""
        payload = {
            'name': 'Juliana Costa',
            'phone': '(98) 98123-9999',
            'email': 'juliana.costa@email.com',
            'property_code': 'INT001',
            'origin': 'portal_zap',
            'notes': 'Quero saber se aceita financiamento pela Caixa.',
            'budget': 750000.00
        }

        response = self.client.post(
            '/api/webhooks/leads/',
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_API_KEY='test_webhook_key'
        )
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertTrue(data['success'])
        self.assertEqual(data['assigned_agent'], self.agent_captor.username)

        # Verifica se o lead foi criado no banco
        lead = PropertyLead.objects.get(id=data['lead_id'])
        self.assertEqual(lead.client.name, 'Juliana Costa')
        self.assertEqual(lead.agent, self.agent_captor)
        self.assertEqual(lead.stage, self.stage1)
        self.assertIn(self.prop_exclusive, lead.interested_properties.all())

        # Verifica log na timeline
        log = InteractionLog.objects.filter(lead=lead).first()
        self.assertIsNotNone(log)
        self.assertIn('Webhook', log.content)
        self.assertIn('Captador do Imóvel [INT001]', log.content)

    def test_webhook_generic_lead_round_robin_distribution(self):
        """Lead genérico sem imóvel específico é distribuído via roleta circular"""
        payload = {
            'name': 'Carlos Tráfego Pago',
            'phone': '(98) 98222-3333',
            'origin': 'instagram_ads',
            'notes': 'Busco apartamento de 3 quartos até 800k.'
        }

        response = self.client.post(
            '/api/webhooks/leads/',
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_API_KEY='test_webhook_key'
        )
        self.assertEqual(response.status_code, 201)
        lead = PropertyLead.objects.get(id=response.json()['lead_id'])
        self.assertIsNotNone(lead.agent)

    def test_portal_xml_feed_structure_and_blindness(self):
        """O feed XML deve gerar XML válido de imóveis disponíveis e omitir dados do proprietário/comissão"""
        response = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/xml; charset=utf-8')

        content = response.content.decode('utf-8')
        self.assertIn('<CodigoImovel>INT001</CodigoImovel>', content)
        self.assertIn('<Bairro><![CDATA[Renascença]]></Bairro>', content)
        self.assertIn('<PrecoVenda>750000.00</PrecoVenda>', content)

        # BLINDAGEM DE PRIVACIDADE:
        self.assertNotIn('Seu Antenor', content)
        self.assertNotIn('99999-8888', content)
        self.assertNotIn('comissao', content.lower())
        self.assertNotIn('agreed_commission', content)

    def test_whatsapp_template_rendering_and_url(self):
        """Template interpola tags com perfeição e gera link wa.me/ válido"""
        lead = PropertyLead.objects.create(
            title='Busca Apt Renascença',
            client=self.owner, # Antenor
            pipeline=self.pipeline,
            stage=self.stage1,
            agent=self.agent_captor
        )
        lead.interested_properties.add(self.prop_exclusive)

        rendered = self.tpl_welcome.render_text(lead)
        self.assertIn('Olá, Seu Antenor Proprietário!', rendered)
        self.assertIn('Marcos Captador', rendered)
        self.assertIn('[INT001]', rendered)
        self.assertIn('Renascença', rendered)

        url = self.tpl_welcome.render_url(lead)
        self.assertTrue(url.startswith('https://wa.me/5598999998888?text='))

    def test_whatsapp_template_crud_views(self):
        """Telas de listagem, salvamento e exclusão de templates respondem corretamente"""
        self.client.force_login(self.agent_captor)
        
        # Listagem
        res_list = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_list.status_code, 200)
        self.assertContains(res_list, 'Boas-vindas Portal')

        # Criar novo
        res_save = self.client.post(reverse('whatsapp_template_save'), {
            'title': 'Template Criado via View',
            'category': 'match',
            'content': 'Mensagem teste para {nome_cliente}.',
            'is_active': 'true'
        })
        self.assertEqual(res_save.status_code, 302)
        self.assertTrue(WhatsAppTemplate.objects.filter(title='Template Criado via View').exists())


class MonthlyGoalAndBRLFormattingTestCase(TestCase):
    """Testes para Meta do Mês editável pelo corretor e formatação/parsing BRL com pontos."""

    def setUp(self):
        self.client = Client()
        self.agent = User.objects.create_user(username='corretor_meta', password='123', first_name='Julia')
        self.profile = UserProfile.objects.create(user=self.agent, role='agent')

    def test_monthly_goal_defaults_to_zero_and_shows_undefined_state(self):
        from decimal import Decimal
        self.assertEqual(self.profile.monthly_goal, Decimal('0.00'))

        self.client.force_login(self.agent)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['meta_mensal'], Decimal('0.00'))
        self.assertFalse(response.context['has_meta_mensal'])
        self.assertContains(response, 'Meta não definida')
        self.assertContains(response, 'Definir Meta')
        self.assertNotContains(response, 'R$ 500.000')

    def test_agent_can_update_own_monthly_goal_with_formatted_brl_string(self):
        from decimal import Decimal
        self.client.force_login(self.agent)

        res = self.client.post(reverse('update_monthly_goal'), {
            'monthly_goal': '500.000',
        })
        self.assertEqual(res.status_code, 302)

        self.profile.refresh_from_db()
        self.assertEqual(self.profile.monthly_goal, Decimal('500000.00'))

        dash = self.client.get(reverse('dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertTrue(dash.context['has_meta_mensal'])
        self.assertContains(dash, 'R$ 500.000')

    def test_brl_formatting_filters_and_parse_brl_decimal(self):
        from decimal import Decimal
        from core.templatetags.crm_filters import brl_filter, brl_int_filter
        from core.utils import parse_brl_decimal

        self.assertEqual(parse_brl_decimal('500.000'), Decimal('500000'))
        self.assertEqual(parse_brl_decimal('1.250.000'), Decimal('1250000'))
        self.assertEqual(parse_brl_decimal('500.000,50'), Decimal('500000.50'))
        self.assertEqual(parse_brl_decimal('750000.00'), Decimal('750000.00'))

        self.assertEqual(brl_filter(500000), '500.000')
        self.assertEqual(brl_filter(Decimal('500000.00')), '500.000')
        self.assertEqual(brl_filter(Decimal('500000.50')), '500.000,50')
        self.assertEqual(brl_int_filter(Decimal('1250000.75')), '1.250.001')


class PortalImporterAndEmptyFeedTestCase(TestCase):
    """Testes para o importador assistido multi-portal (Anti-SSRF) e feed XML vazio."""

    def setUp(self):
        self.client = Client()
        self.agent = User.objects.create_user(username='corretor_import', password='123')
        UserProfile.objects.create(user=self.agent, role='agent')

    def test_import_url_blocks_ssrf_targets(self):
        from unittest.mock import patch
        import socket

        self.client.force_login(self.agent)
        url = reverse('property_import_url')

        blocked_urls = [
            'http://localhost:8000/admin/',
            'http://127.0.0.1/secret',
            'http://169.254.169.254/latest/meta-data/',
            'http://10.0.0.1/internal',
            'ftp://olx.com.br/imovel',
        ]
        for bad_url in blocked_urls:
            res = self.client.post(url, data=json.dumps({'url': bad_url}), content_type='application/json')
            self.assertEqual(res.status_code, 400, f'Deveria bloquear {bad_url}')
            self.assertFalse(res.json()['success'])

        # Domínio que resolve via DNS para IP privado também deve ser bloqueado
        with patch('core.services.portal_importer.socket.getaddrinfo') as mock_dns:
            mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.50', 443))]
            res = self.client.post(
                url,
                data=json.dumps({'url': 'https://interno.exemplo.com/anuncio'}),
                content_type='application/json',
            )
            self.assertEqual(res.status_code, 400)
            self.assertFalse(res.json()['success'])

    def test_import_url_extracts_json_ld_and_open_graph(self):
        from unittest.mock import MagicMock, patch
        import socket

        sample_html = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Apartamento no Renascença</title>
            <meta property="og:title" content="Apartamento 3 quartos com 2 suítes no Renascença">
            <meta property="og:description" content="Excelente imóvel com 120 m² e 2 vagas de garagem por R$ 850.000,00.">
            <meta property="og:image" content="https://cdn.exemplo.com/foto-capa.jpg">
            <script type="application/ld+json">
            {
                "@context": "https://schema.org",
                "@type": "Apartment",
                "name": "Apartamento Luxo Renascença",
                "numberOfBedrooms": 3,
                "numberOfBathroomsTotal": 3,
                "floorSize": {"@type": "QuantitativeValue", "value": "120"},
                "address": {"@type": "PostalAddress", "addressLocality": "Renascença"},
                "offers": {"@type": "Offer", "price": "850000.00"}
            }
            </script>
        </head>
        <body></body>
        </html>
        """

        mock_resp = MagicMock()
        mock_resp.read.return_value = sample_html.encode('utf-8')
        mock_resp.headers.get_content_charset.return_value = 'utf-8'
        mock_resp.geturl.return_value = 'https://www.zapimoveis.com.br/imovel/teste-123/'
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = False

        mock_opener = MagicMock()
        mock_opener.open.return_value = mock_resp

        self.client.force_login(self.agent)
        with patch('core.services.portal_importer.socket.getaddrinfo') as mock_dns, \
             patch('core.services.portal_importer.urllib.request.build_opener', return_value=mock_opener):
            mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]
            res = self.client.post(
                reverse('property_import_url'),
                data=json.dumps({'url': 'https://www.zapimoveis.com.br/imovel/teste-123/'}),
                content_type='application/json',
            )

        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body['success'])
        self.assertEqual(body['source_domain'], 'zapimoveis.com.br')
        self.assertEqual(body['data']['title'], 'Apartamento Luxo Renascença')
        self.assertEqual(body['data']['price_formatted'], '850.000')
        self.assertEqual(body['data']['bedrooms'], 3)
        self.assertEqual(body['data']['suites'], 2)
        self.assertEqual(body['data']['bathrooms'], 3)
        self.assertEqual(body['data']['parking_spaces'], 2)
        self.assertEqual(body['data']['area_m2'], '120')
        self.assertEqual(body['data']['neighborhood'], 'Renascença')
        self.assertEqual(body['data']['image_url'], 'https://cdn.exemplo.com/foto-capa.jpg')

    def test_empty_portal_xml_feed_html_vs_raw_xml(self):
        # Garante zero imóveis disponíveis
        Property.objects.all().delete()

        # Navegador acessando diretamente recebe página HTML amigável
        res_html = self.client.get(reverse('portal_xml_feed'), HTTP_ACCEPT='text/html,application/xhtml+xml')
        self.assertEqual(res_html.status_code, 200)
        self.assertIn('text/html', res_html['Content-Type'])
        self.assertContains(res_html, 'Nenhum imóvel disponível para exportação')
        self.assertContains(res_html, 'Cadastrar Imóvel')
        self.assertNotContains(res_html, 'Visualizar XML bruto')

        # Com ?format=xml ou ?raw=1, retorna XML válido vazio
        res_xml = self.client.get(reverse('portal_xml_feed') + '?format=xml', HTTP_ACCEPT='text/html')
        self.assertEqual(res_xml.status_code, 200)
        self.assertEqual(res_xml['Content-Type'], 'application/xml; charset=utf-8')
        self.assertIn('<Carga', res_xml.content.decode('utf-8'))
        self.assertIn('<Imoveis>', res_xml.content.decode('utf-8'))

        # Acesso programático sem Accept: text/html também recebe XML válido
        res_bot = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(res_bot.status_code, 200)
        self.assertEqual(res_bot['Content-Type'], 'application/xml; charset=utf-8')

    def test_populated_portal_xml_feed_html_vs_raw_xml(self):
        prop = Property.objects.create(
            code='FEED01',
            title='Apartamento Feed Portais',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('720000.00'),
            neighborhood='Ponta do Farol',
            bedrooms=3,
            bathrooms=2,
            parking_spaces=2,
            usable_area=115,
            captured_by=self.agent,
            status='available',
        )

        # Navegador com imóveis recebe tela amigável corporativa (sem despejar XML bruto)
        res_html = self.client.get(reverse('portal_xml_feed'), HTTP_ACCEPT='text/html,application/xhtml+xml')
        self.assertEqual(res_html.status_code, 200)
        self.assertIn('text/html', res_html['Content-Type'])
        self.assertContains(res_html, 'Integração com Portais (Feed XML)')
        self.assertContains(res_html, 'Copiar Link')
        self.assertContains(res_html, '/integrations/feed-portais.xml')
        self.assertContains(res_html, prop.code)
        self.assertContains(res_html, prop.title)
        self.assertNotContains(res_html, '<Carga')
        self.assertNotContains(res_html, 'Visualizar XML bruto')

        # Com ?format=xml ou ?raw=1 mesmo em navegador retorna XML válido
        for qs in ('?format=xml', '?raw=1'):
            res_xml = self.client.get(reverse('portal_xml_feed') + qs, HTTP_ACCEPT='text/html')
            self.assertEqual(res_xml.status_code, 200)
            self.assertEqual(res_xml['Content-Type'], 'application/xml; charset=utf-8')
            xml_body = res_xml.content.decode('utf-8')
            self.assertIn('<Carga', xml_body)
            self.assertIn('FEED01', xml_body)

        # Acesso sem Accept text/html (portais ZAP/VivaReal/OLX) retorna XML válido
        res_portal = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(res_portal.status_code, 200)
        self.assertEqual(res_portal['Content-Type'], 'application/xml; charset=utf-8')
        self.assertIn('<Carga', res_portal.content.decode('utf-8'))


class NavigationRoleVisibilityTestCase(TestCase):
    """Garante que o link de Administração (/admin/) e rótulo de cargo respeitam permissões."""

    def setUp(self):
        self.client = Client()
        self.agent = User.objects.create_user(username='nav_agent', password='123')
        UserProfile.objects.create(user=self.agent, role='agent')

        self.assistant = User.objects.create_user(username='nav_assistant', password='123')
        UserProfile.objects.create(user=self.assistant, role='assistant')

        self.manager = User.objects.create_user(username='nav_manager', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')

        self.superuser = User.objects.create_superuser(username='nav_super', email='s@x.com', password='123')

    def test_admin_link_hidden_for_agent_and_assistant(self):
        for user in (self.agent, self.assistant):
            self.client.force_login(user)
            res = self.client.get(reverse('kanban'))
            self.assertEqual(res.status_code, 200)
            self.assertNotContains(res, 'href="/admin/"')
            self.assertContains(res, 'Corretor')

    def test_admin_link_visible_for_manager_and_superuser(self):
        self.client.force_login(self.manager)
        res_mgr = self.client.get(reverse('kanban'))
        self.assertEqual(res_mgr.status_code, 200)
        self.assertContains(res_mgr, 'href="/admin/"')
        self.assertContains(res_mgr, 'Gestor / Admin')

        self.client.force_login(self.superuser)
        res_sup = self.client.get(reverse('kanban'))
        self.assertEqual(res_sup.status_code, 200)
        self.assertContains(res_sup, 'href="/admin/"')
        self.assertContains(res_sup, 'Administrador')


class SeedDemoRicardoCommandTestCase(TestCase):
    """Valida criação idempotente e limpeza seletiva (--clear) do comando seed_demo_ricardo."""

    def test_seed_demo_ricardo_idempotency_and_selective_clear(self):
        from django.core.management import call_command

        user = User.objects.create_user(
            username='ricardo_real',
            email='ricardoqsantiago20@gmail.com',
            password='123',
        )
        real_person = Person.objects.create(
            name='Contato Real Preservado',
            phone='(98) 99999-1234',
            assigned_agent=user,
            lgpd_origin='cadastro_manual',
        )

        call_command('seed_demo_ricardo')
        self.assertGreaterEqual(Person.objects.filter(assigned_agent=user).count(), 26)
        self.assertGreaterEqual(Property.objects.filter(captured_by=user).count(), 20)
        self.assertGreaterEqual(PropertyLead.objects.filter(agent=user).count(), 25)
        self.assertGreaterEqual(PropertyVisit.objects.filter(agent=user).count(), 15)
        self.assertGreaterEqual(Activity.objects.filter(assigned_to=user).count(), 18)
        self.assertGreaterEqual(WhatsAppTemplate.objects.filter(created_by=user).count(), 6)

        counts_after_first = (
            Person.objects.filter(assigned_agent=user).count(),
            Property.objects.filter(captured_by=user).count(),
            PropertyLead.objects.filter(agent=user).count(),
        )

        # Reexecução não duplica registros
        call_command('seed_demo_ricardo')
        self.assertEqual(
            (
                Person.objects.filter(assigned_agent=user).count(),
                Property.objects.filter(captured_by=user).count(),
                PropertyLead.objects.filter(agent=user).count(),
            ),
            counts_after_first,
        )

        # --clear remove apenas registros demo e preserva o contato real
        call_command('seed_demo_ricardo', clear=True)
        self.assertTrue(Person.objects.filter(pk=real_person.pk).exists())
        self.assertEqual(Person.objects.filter(assigned_agent=user).count(), 1)
        self.assertEqual(Property.objects.filter(captured_by=user).count(), 0)
        self.assertEqual(PropertyLead.objects.filter(agent=user).count(), 0)


class CoreRoutesSmokeTests(TestCase):
    """Garante controle de acesso anônimo e renderização 200 das rotas principais"""

    MAIN_ROUTES = [
        '/dashboard/',
        '/',
        '/properties/',
        '/contatos/',
        '/visits/',
        '/tasks/',
        '/templates/',
    ]

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username='corretor_rotas', password='123')
        UserProfile.objects.create(user=self.user, role='agent')

    def test_anonymous_visitor_redirected_to_login(self):
        for route in self.MAIN_ROUTES:
            response = self.client.get(route)
            self.assertEqual(response.status_code, 302, f'{route} deveria redirecionar visitante anônimo')
            self.assertIn('/login/', response['Location'], f'{route} deveria redirecionar para /login/')

    def test_authenticated_user_accesses_main_routes(self):
        self.client.force_login(self.user)
        for route in self.MAIN_ROUTES:
            response = self.client.get(route)
            self.assertEqual(response.status_code, 200, f'{route} falhou para usuário autenticado')


class KanbanMoveStageAndLostReasonTests(TestCase):
    """Testa movimentação de etapas do Kanban, motivo de perda obrigatório e isolamento por carteira"""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='gestor_kanban', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')

        self.agent_a = User.objects.create_user(username='corretor_kanban_a', password='123')
        UserProfile.objects.create(user=self.agent_a, role='agent')

        self.agent_b = User.objects.create_user(username='corretor_kanban_b', password='123')
        UserProfile.objects.create(user=self.agent_b, role='agent')

        self.pipeline = Pipeline.objects.create(name='Funil Teste', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo Lead', order=1, stage_type='open')
        self.stage_prop = Stage.objects.create(pipeline=self.pipeline, name='Proposta', order=2, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='Fechado (Ganho)', order=3, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='Perdido', order=4, stage_type='lost')

        self.person = Person.objects.create(name='Cliente Kanban', phone='98999990011', assigned_agent=self.agent_a)
        self.lead = PropertyLead.objects.create(
            title='Apartamento Teste Kanban',
            client=self.person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('500000.00'),
        )

    def test_move_stage_updates_columns_status_and_reopening_clears_lost_reason(self):
        self.client.force_login(self.agent_a)

        # Mover para outra etapa aberta via POST form-encoded
        res_open = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            {'stage_id': self.stage_prop.id},
        )
        self.assertEqual(res_open.status_code, 200)
        data_open = res_open.json()
        self.assertTrue(data_open['success'])
        self.assertEqual(data_open['columns'][str(self.stage_open.id)]['count'], 0)
        self.assertEqual(data_open['columns'][str(self.stage_prop.id)]['count'], 1)
        self.assertEqual(data_open['columns'][str(self.stage_prop.id)]['total_budget'], 500000.0)

        # Mover para Perdido sem motivo retorna 400 e não altera estágio
        res_missing_reason = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_lost.id}),
            content_type='application/json',
        )
        self.assertEqual(res_missing_reason.status_code, 400)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.stage, self.stage_prop)

        # Mover para Perdido com motivo + detalhe adicional persiste no banco e InteractionLog
        res_lost = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({
                'stage_id': self.stage_lost.id,
                'lost_reason': 'Outro Motivo',
                'lost_reason_other': 'Optou por casa térrea',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_lost.status_code, 200)
        data_lost = res_lost.json()
        self.assertTrue(data_lost['success'])
        self.assertEqual(data_lost['status'], 'lost')
        self.assertEqual(data_lost['lost_reason'], 'Outro Motivo (Optou por casa térrea)')

        self.lead.refresh_from_db()
        self.assertEqual(self.lead.stage, self.stage_lost)
        self.assertEqual(self.lead.status, 'lost')
        self.assertIsNotNone(self.lead.closed_at)
        self.assertEqual(self.lead.lost_reason, 'Outro Motivo (Optou por casa térrea)')
        self.assertTrue(
            InteractionLog.objects.filter(
                lead=self.lead,
                action_type='stage_change',
                content__icontains='Outro Motivo (Optou por casa térrea)',
            ).exists()
        )

        # Reabrir lead para etapa Ganho limpa lost_reason e mantém closed_at
        res_won = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_won.id}),
            content_type='application/json',
        )
        self.assertEqual(res_won.status_code, 200)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.status, 'won')
        self.assertEqual(self.lead.lost_reason, '')

    def test_move_stage_respects_agent_isolation_and_manager_access(self):
        self.client.force_login(self.agent_b)
        res_forbidden = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_prop.id}),
            content_type='application/json',
        )
        self.assertEqual(res_forbidden.status_code, 404)

        self.client.force_login(self.manager)
        res_mgr = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_prop.id}),
            content_type='application/json',
        )
        self.assertEqual(res_mgr.status_code, 200)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.stage, self.stage_prop)

    def test_api_move_stage_validates_lost_reason_and_persists(self):
        self.client.force_login(self.agent_a)
        api_url = f'/api/leads/{self.lead.id}/move_stage/'

        res_bad = self.client.patch(
            api_url,
            data=json.dumps({'stage_id': self.stage_lost.id}),
            content_type='application/json',
        )
        self.assertEqual(res_bad.status_code, 400)

        res_ok = self.client.patch(
            api_url,
            data=json.dumps({'stage_id': self.stage_lost.id, 'lost_reason': 'Sem Retorno após múltiplos contatos'}),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 200)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.status, 'lost')
        self.assertEqual(self.lead.lost_reason, 'Sem Retorno após múltiplos contatos')


class DashboardOptionalRankingTests(TestCase):
    """Garante que o Ranking de produtividade aparece no Dashboard apenas sob demanda para gestores"""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='gestor_dash_rank', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')
        self.agent = User.objects.create_user(username='corretor_dash_rank', password='123')
        UserProfile.objects.create(user=self.agent, role='agent')

    def test_dashboard_renders_collapsed_ranking_toggle_for_manager_and_hides_for_agent(self):
        self.client.force_login(self.manager)
        res_mgr = self.client.get(reverse('dashboard'))
        self.assertEqual(res_mgr.status_code, 200)
        self.assertContains(res_mgr, 'imobicrm_show_ranking')
        self.assertContains(res_mgr, 'Ranking de produtividade da equipe oculto')
        self.assertContains(res_mgr, 'Exibir Ranking')
        self.assertContains(res_mgr, 'Ocultar Ranking')

        self.client.force_login(self.agent)
        res_agent = self.client.get(reverse('dashboard'))
        self.assertEqual(res_agent.status_code, 200)
        self.assertNotContains(res_agent, 'Ranking de produtividade da equipe oculto')
        self.assertNotContains(res_agent, 'Exibir Ranking')


class LeadAndContactOriginAlignmentTests(TestCase):
    """Garante que todas as origens de PropertyLead.ORIGIN_CHOICES sejam consistentes entre Contato, Lead/Drawer e Dashboard"""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='gestor_origem', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')

        self.agent_a = User.objects.create_user(username='corretor_origem_a', password='123')
        UserProfile.objects.create(user=self.agent_a, role='agent')

        self.agent_b = User.objects.create_user(username='corretor_origem_b', password='123')
        UserProfile.objects.create(user=self.agent_b, role='agent')

        self.pipeline = Pipeline.objects.create(name='Funil Origem', is_default=True)
        self.stage = Stage.objects.create(pipeline=self.pipeline, name='Novo Lead', order=1, stage_type='open')
        self.person = Person.objects.create(
            name='Titular Origem',
            phone='98999998877',
            assigned_agent=self.agent_a,
            lgpd_origin='portal_chaves',
        )
        self.lead = PropertyLead.objects.create(
            title='Lead Origem Teste',
            client=self.person,
            pipeline=self.pipeline,
            stage=self.stage,
            agent=self.agent_a,
            origin='whatsapp',
        )

    def test_all_origin_choices_rendered_in_contact_kanban_and_drawer_forms(self):
        self.client.force_login(self.agent_a)

        urls = [
            reverse('contact_create'),
            reverse('contact_edit', kwargs={'pk': self.person.id}),
            reverse('kanban'),
            reverse('lead_detail_drawer', kwargs={'pk': self.lead.id}),
        ]
        for url in urls:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200, f'Falha ao carregar {url}')
            html = res.content.decode('utf-8')
            for val, label in PropertyLead.ORIGIN_CHOICES:
                self.assertIn(f'value="{val}"', html, f'Option "{val}" ausente em {url}')
                self.assertIn(label, html, f'Label "{label}" ausente em {url}')

    def test_quick_create_lead_drawer_origin_update_and_contact_origin_persistence(self):
        self.client.force_login(self.agent_a)

        # 1. Cadastro rápido de lead com 'portal_chaves' persiste no Lead e no Person
        res_quick = self.client.post(reverse('lead_quick_create'), {
            'title': 'Cobertura Chaves na Mão',
            'client_name': 'Cliente Chaves',
            'client_phone': '98988887766',
            'transaction_type': 'buy',
            'property_type': 'penthouse',
            'budget': '950000',
            'origin': 'portal_chaves',
        })
        self.assertEqual(res_quick.status_code, 302)
        quick_lead = PropertyLead.objects.get(title='Cobertura Chaves na Mão')
        self.assertEqual(quick_lead.origin, 'portal_chaves')
        self.assertEqual(quick_lead.client.lgpd_origin, 'portal_chaves')

        # 2. Atualização de origem via gaveta do lead valida escolha e isolamento de carteira
        res_invalid = self.client.post(
            reverse('lead_update_origin', kwargs={'pk': self.lead.id}),
            data=json.dumps({'origin': 'origem_inexistente'}),
            content_type='application/json',
        )
        self.assertEqual(res_invalid.status_code, 400)

        res_ok = self.client.post(
            reverse('lead_update_origin', kwargs={'pk': self.lead.id}),
            data=json.dumps({'origin': 'walk_in'}),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 200)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.origin, 'walk_in')
        self.assertTrue(
            InteractionLog.objects.filter(
                lead=self.lead,
                content__icontains='Balcão / Telefone',
            ).exists()
        )

        # Corretor B não pode alterar origem de lead do Corretor A
        self.client.force_login(self.agent_b)
        res_other = self.client.post(
            reverse('lead_update_origin', kwargs={'pk': self.lead.id}),
            data=json.dumps({'origin': 'site'}),
            content_type='application/json',
        )
        self.assertEqual(res_other.status_code, 404)

        # 3. Criação e edição de contato persistem lgpd_origin padronizada e exibem label no detalhe
        self.client.force_login(self.agent_a)
        res_contact_new = self.client.post(reverse('contact_create'), {
            'name': 'Contato Balcão',
            'phone': '98977776655',
            'client_type': 'buyer',
            'lgpd_form_present': '1',
            'lgpd_consent': 'on',
            'lgpd_origin': 'walk_in',
        })
        self.assertEqual(res_contact_new.status_code, 302)
        created_person = Person.objects.get(name='Contato Balcão')
        self.assertEqual(created_person.lgpd_origin, 'walk_in')

        res_contact_detail = self.client.get(reverse('contact_detail', kwargs={'pk': created_person.id}))
        self.assertContains(res_contact_detail, 'Balcão / Telefone')

        res_contact_edit = self.client.post(
            reverse('contact_edit', kwargs={'pk': created_person.id}),
            {
                'name': 'Contato Balcão',
                'phone': '98977776655',
                'client_type': 'buyer',
                'lgpd_form_present': '1',
                'lgpd_consent': 'on',
                'lgpd_origin': 'portal_chaves',
            },
        )
        self.assertEqual(res_contact_edit.status_code, 302)
        created_person.refresh_from_db()
        self.assertEqual(created_person.lgpd_origin, 'portal_chaves')

    def test_dashboard_chart_uses_official_origin_labels(self):
        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('dashboard'))
        self.assertEqual(res.status_code, 200)
        labels = json.loads(res.context['origins_chart_labels_json'])
        self.assertIn('WhatsApp Direto', labels)

        # Fallback quando o corretor não possui leads também usa rótulos oficiais de ORIGIN_CHOICES
        self.client.force_login(self.agent_b)
        res_empty = self.client.get(reverse('dashboard'))
        self.assertEqual(res_empty.status_code, 200)
        fallback_labels = json.loads(res_empty.context['origins_chart_labels_json'])
        official_labels = set(dict(PropertyLead.ORIGIN_CHOICES).values())
        self.assertTrue(set(fallback_labels).issubset(official_labels))


class ContactExtraFieldsAndBirthdayScheduleTests(TestCase):
    """Testa cpf/profession/birth_date opcionais em Person e faixa Dia inteiro de aniversários em /visits/"""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='gestor_niver', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')
        self.agent_a = User.objects.create_user(username='corretor_niver_a', password='123')
        UserProfile.objects.create(user=self.agent_a, role='agent')
        self.agent_b = User.objects.create_user(username='corretor_niver_b', password='123')
        UserProfile.objects.create(user=self.agent_b, role='agent')

    def test_contact_create_and_edit_optional_cpf_profession_birth_date(self):
        self.client.force_login(self.agent_a)

        # Criação apenas com nome e telefone (todos os demais campos ausentes/vazios)
        res_min = self.client.post(reverse('contact_create'), {
            'name': 'Contato Simples',
            'phone': '98911112222',
        })
        self.assertEqual(res_min.status_code, 302)
        p_min = Person.objects.get(name='Contato Simples')
        self.assertEqual(p_min.phone, '98911112222')
        self.assertEqual(p_min.client_type, 'buyer')
        self.assertIsNone(p_min.cpf)
        self.assertIsNone(p_min.profession)
        self.assertIsNone(p_min.birth_date)
        self.assertEqual(p_min.lgpd_origin, '')

        # Criação sem telefone ou sem nome é rejeitada
        res_no_phone = self.client.post(reverse('contact_create'), {
            'name': 'Sem Telefone',
            'phone': '',
        })
        self.assertEqual(res_no_phone.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Sem Telefone').exists())

        # Criação com cpf, profissão e data de nascimento
        res_full = self.client.post(reverse('contact_create'), {
            'name': 'Mariana Campos',
            'phone': '98933334444',
            'client_type': 'buyer',
            'cpf': '123.456.789-00',
            'profession': 'Arquiteta',
            'birth_date': '1992-05-14',
        })
        self.assertEqual(res_full.status_code, 302)
        p_full = Person.objects.get(name='Mariana Campos')
        self.assertEqual(p_full.cpf, '123.456.789-00')
        self.assertEqual(p_full.profession, 'Arquiteta')
        self.assertEqual(p_full.birth_date.strftime('%Y-%m-%d'), '1992-05-14')

        res_detail = self.client.get(reverse('contact_detail', kwargs={'pk': p_full.id}))
        self.assertContains(res_detail, '123.456.789-00')
        self.assertContains(res_detail, 'Arquiteta')
        self.assertContains(res_detail, '14/05/1992')

        # Edição sem telefone é rejeitada sem sobrescrever o contato
        res_edit_no_phone = self.client.post(reverse('contact_edit', kwargs={'pk': p_full.id}), {
            'name': 'Mariana Campos',
            'phone': '',
        })
        self.assertEqual(res_edit_no_phone.status_code, 302)
        p_full.refresh_from_db()
        self.assertEqual(p_full.phone, '98933334444')

        # Edição atualiza e permite limpar todos os campos complementares
        res_edit = self.client.post(reverse('contact_edit', kwargs={'pk': p_full.id}), {
            'name': 'Mariana Campos',
            'phone': '98933334444',
            'client_type': '',
            'email': '',
            'secondary_phone': '',
            'document': '',
            'cpf': '',
            'profession': '',
            'birth_date': '',
            'notes': '',
            'lgpd_origin': '',
        })
        self.assertEqual(res_edit.status_code, 302)
        p_full.refresh_from_db()
        self.assertIsNone(p_full.email)
        self.assertIsNone(p_full.secondary_phone)
        self.assertIsNone(p_full.document)
        self.assertIsNone(p_full.cpf)
        self.assertIsNone(p_full.profession)
        self.assertIsNone(p_full.birth_date)
        self.assertIsNone(p_full.notes)
        self.assertEqual(p_full.lgpd_origin, '')

    def test_visits_schedule_shows_all_day_birthday_within_scope_without_blocking_slots(self):
        today = timezone.localdate()
        birth_same_md = today.replace(year=1988) if not (today.month == 2 and today.day == 29) else today.replace(year=1992)

        birthday_client_a = Person.objects.create(
            name='Carlos Aniversariante',
            phone='98955556666',
            assigned_agent=self.agent_a,
            cpf='111.222.333-44',
            profession='Médico',
            birth_date=birth_same_md,
        )
        other_month = 1 if today.month != 1 else 2
        Person.objects.create(
            name='Outro Mes Cliente',
            phone='98977778888',
            assigned_agent=self.agent_a,
            birth_date=today.replace(year=1990, month=other_month, day=10),
        )

        # Corretor A vê o bloco Dia inteiro sem alterar contagem de visitas
        self.client.force_login(self.agent_a)
        res_a = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_a.status_code, 200)
        self.assertEqual(res_a.context['total_visits_week'], 0)
        self.assertEqual(res_a.context['total_birthdays_week'], 1)
        self.assertContains(res_a, 'Dia inteiro')
        self.assertContains(res_a, 'Aniversário de Carlos Aniversariante')
        self.assertNotContains(res_a, 'Aniversário de Outro Mes Cliente')

        # Corretor B não vê aniversariante da carteira do Corretor A
        self.client.force_login(self.agent_b)
        res_b = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_b.status_code, 200)
        self.assertEqual(res_b.context['total_birthdays_week'], 0)
        self.assertNotContains(res_b, 'Aniversário de Carlos Aniversariante')

        # Gestor vê o aniversariante
        self.client.force_login(self.manager)
        res_mgr = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_mgr.status_code, 200)
        self.assertContains(res_mgr, 'Aniversário de Carlos Aniversariante')

        # Anonimização LGPD limpa cpf, profession, birth_date e remove da agenda
        from core.security import anonymize_person_lgpd
        anonymize_person_lgpd(birthday_client_a, actor=self.manager)
        birthday_client_a.refresh_from_db()
        self.assertIsNone(birthday_client_a.cpf)
        self.assertIsNone(birthday_client_a.profession)
        self.assertIsNone(birthday_client_a.birth_date)

        res_after_anon = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_after_anon.context['total_birthdays_week'], 0)
        self.assertNotContains(res_after_anon, 'Carlos Aniversariante')


class MultiAgentKanbanSplitDateAndReportsTests(TestCase):
    """Cobre Kanban compacto, Data/Hora separados, Escolher imagens, ordenação global de selects e Relatórios Excel/PDF"""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='gestor_relatorios', password='123')
        UserProfile.objects.create(user=self.manager, role='manager')

        self.agent_a = User.objects.create_user(username='corretor_rel_a', password='123')
        UserProfile.objects.create(user=self.agent_a, role='agent')

        self.agent_b = User.objects.create_user(username='corretor_rel_b', password='123')
        UserProfile.objects.create(user=self.agent_b, role='agent')

        self.pipeline = Pipeline.objects.create(name='Funil Principal', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline, name='Novo Lead', order=1, stage_type='open')
        self.stage_visit = Stage.objects.create(pipeline=self.pipeline, name='Visita Agendada', order=2, stage_type='open')

        self.person_a = Person.objects.create(
            name='Cliente Exclusivo Alpha',
            phone='98991112222',
            cpf='111.222.333-44',
            assigned_agent=self.agent_a,
        )
        self.person_b = Person.objects.create(
            name='Cliente Exclusivo Beta',
            phone='98993334444',
            cpf='555.666.777-88',
            assigned_agent=self.agent_b,
        )

        self.prop_a = Property.objects.create(
            code='REL001',
            title='Edifício Horizonte Alpha',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('650000.00'),
            neighborhood='Renascença',
            bedrooms=3,
            bathrooms=2,
            parking_spaces=2,
            usable_area=110,
            captured_by=self.agent_a,
            status='available',
        )
        self.prop_b = Property.objects.create(
            code='REL002',
            title='Casa Villa Beta',
            property_type='house',
            transaction_type='sale',
            sale_price=Decimal('850000.00'),
            neighborhood='Calhau',
            bedrooms=4,
            bathrooms=3,
            parking_spaces=3,
            usable_area=200,
            captured_by=self.agent_b,
            status='available',
        )

        self.lead_a = PropertyLead.objects.create(
            title='Busca Apto Alpha',
            client=self.person_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('650000.00'),
            origin='whatsapp',
        )
        self.lead_b = PropertyLead.objects.create(
            title='Busca Casa Beta',
            client=self.person_b,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_b,
            budget=Decimal('850000.00'),
            origin='site',
        )

    def test_compact_kanban_and_base_global_features(self):
        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('kanban'))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'openLeadDrawer(')
        self.assertContains(res, 'handleDragStart(')
        self.assertContains(res, 'handleDrop(')
        self.assertContains(res, 'lostModalOpen')
        self.assertContains(res, 'sortAllSelects(')
        self.assertContains(res, reverse('reports_index'))

        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': self.lead_a.id}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertNotContains(res_drawer, 'datetime-local')
        self.assertContains(res_drawer, 'name="scheduled_date_date"')
        self.assertContains(res_drawer, 'name="scheduled_date_time"')
        self.assertContains(res_drawer, 'name="due_date_date"')
        self.assertContains(res_drawer, 'name="due_date_time"')

    def test_property_form_uses_escolher_imagens_and_templates_have_no_ficheiro_or_datetime_local(self):
        from pathlib import Path
        self.client.force_login(self.agent_a)
        for url in [reverse('property_create'), reverse('property_edit', kwargs={'pk': self.prop_a.id})]:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200)
            self.assertContains(res, 'Escolher imagens')
            self.assertContains(res, 'Nenhuma imagem selecionada')
            self.assertNotContains(res, 'ficheiro')

        templates_dir = Path(__file__).resolve().parent / 'templates'
        for html_file in templates_dir.rglob('*.html'):
            content = html_file.read_text(encoding='utf-8').lower()
            self.assertNotIn('ficheiro', content, f'Palavra "ficheiro" encontrada em {html_file}')
            self.assertNotIn('datetime-local', content, f'Input "datetime-local" encontrado em {html_file}')

    def test_split_date_and_time_create_visit_and_task_with_legacy_fallback(self):
        self.client.force_login(self.agent_a)

        # 1. Agendamento de visita via campos separados
        res_visit = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': self.lead_a.id,
            'property_id': self.prop_a.id,
            'scheduled_date_date': '2026-12-10',
            'scheduled_date_time': '14:30',
            'meeting_point': 'Portaria',
            'key_status': 'concierge',
        })
        self.assertEqual(res_visit.status_code, 302)
        visit = PropertyVisit.objects.filter(lead=self.lead_a, visit_property=self.prop_a).order_by('-id').first()
        self.assertIsNotNone(visit)
        local_visit_dt = timezone.localtime(visit.scheduled_date)
        self.assertEqual(local_visit_dt.strftime('%Y-%m-%d %H:%M'), '2026-12-10 14:30')

        # 2. Tarefa via campos separados
        res_task = self.client.post(reverse('task_create'), {
            'title': 'Retornar ligação cliente Alpha',
            'task_type': 'call',
            'priority': 'high',
            'due_date_date': '2026-12-11',
            'due_date_time': '16:15',
            'lead_id': self.lead_a.id,
        })
        self.assertEqual(res_task.status_code, 302)
        task = Activity.objects.get(title='Retornar ligação cliente Alpha')
        local_task_dt = timezone.localtime(task.due_date)
        self.assertEqual(local_task_dt.strftime('%Y-%m-%d %H:%M'), '2026-12-11 16:15')

        # 3. Fallback legado com datetime único
        res_legacy = self.client.post(reverse('task_create'), {
            'title': 'Tarefa Fallback Legado',
            'due_date': '2026-12-12T10:45',
            'lead_id': self.lead_a.id,
        })
        self.assertEqual(res_legacy.status_code, 302)
        task_legacy = Activity.objects.get(title='Tarefa Fallback Legado')
        self.assertEqual(timezone.localtime(task_legacy.due_date).strftime('%Y-%m-%d %H:%M'), '2026-12-12 10:45')

    def test_reports_all_datasets_anti_idor_and_excel_pdf_exports(self):
        from io import BytesIO
        import openpyxl
        from core.models import SecurityAuditLog

        datasets = ['overview', 'leads', 'properties', 'contacts', 'visits', 'tasks']

        # Corretor A acessa todos os datasets e não vê dados do Corretor B nem se tentar forçar agent_id na querystring
        self.client.force_login(self.agent_a)
        for ds in datasets:
            res = self.client.get(reverse('reports_index'), {'dataset': ds, 'agent_id': self.agent_b.id})
            self.assertEqual(res.status_code, 200, f'Falha no dataset {ds}')
            self.assertNotContains(res, 'Busca Casa Beta')
            self.assertNotContains(res, 'Casa Villa Beta')
            self.assertNotContains(res, 'Cliente Exclusivo Beta')

        # Gestor vê ambos os corretores ao filtrar ou no consolidado
        self.client.force_login(self.manager)
        res_mgr = self.client.get(reverse('reports_index'), {'dataset': 'leads'})
        self.assertEqual(res_mgr.status_code, 200)
        self.assertContains(res_mgr, 'Busca Apto Alpha')
        self.assertContains(res_mgr, 'Busca Casa Beta')

        # Exportação Excel válida + isolamento Anti-IDOR + log de auditoria
        self.client.force_login(self.agent_a)
        res_xlsx = self.client.get(reverse('reports_export_excel'), {'dataset': 'leads', 'agent_id': self.agent_b.id})
        self.assertEqual(res_xlsx.status_code, 200)
        self.assertEqual(
            res_xlsx['Content-Type'],
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        )
        wb = openpyxl.load_workbook(BytesIO(res_xlsx.content))
        ws = wb.active
        sheet_text = ' '.join(
            str(cell.value)
            for row in ws.iter_rows()
            for cell in row
            if cell.value is not None
        )
        self.assertIn('Busca Apto Alpha', sheet_text)
        self.assertNotIn('Busca Casa Beta', sheet_text)

        # Exportação PDF válida (%PDF)
        res_pdf = self.client.get(reverse('reports_export_pdf'), {'dataset': 'leads'})
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf['Content-Type'], 'application/pdf')
        self.assertTrue(res_pdf.content.startswith(b'%PDF'))

        self.assertGreaterEqual(SecurityAuditLog.objects.filter(user=self.agent_a, action='data_export').count(), 2)








