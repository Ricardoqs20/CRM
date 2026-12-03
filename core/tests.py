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
from unittest.mock import patch
from core.models import (
    Property, PropertyImage, Person, UserProfile, Pipeline, Stage, PropertyLead,
    ClientPreference, InteractionLog, Activity, PropertyVisit,
    WhatsAppTemplate, Team
)
from core.utils import order_choices_other_last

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
        team = Team.objects.create(name='Equipe Privacidade Teste', is_active=True)
        self.agent_user.profile.team = team
        self.agent_user.profile.save(update_fields=['team'])
        self.other_agent.profile.team = team
        self.other_agent.profile.save(update_fields=['team'])
        self.property.share_with_team = True
        self.property.save(update_fields=['share_with_team'])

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

        # 1) Upload inválido (bytes falsos) deve ser rejeitado com HTTP 400 sem salvar imóvel/imagem
        bad_image = SimpleUploadedFile('foto_invalida.jpg', b'file_content_2', content_type='image/jpeg')
        bad_post_data = {
            'code': 'AP9999',
            'title': 'Apartamento com Upload Inválido',
            'property_type': 'apartment',
            'transaction_type': 'sale',
            'sale_price': '750000.00',
            'neighborhood': 'Ponta d Areia',
            'owner': self.owner.id,
            'images': [bad_image],
        }
        bad_response = self.client.post(reverse('property_create'), bad_post_data)
        self.assertEqual(bad_response.status_code, 400)
        self.assertIsNone(Property.objects.filter(title='Apartamento com Upload Inválido').first())

        # 2) Upload com 2 imagens válidas deve persistir imóvel e ambas as fotos (ignorando código manual)
        image1 = make_test_image('foto1.jpg')
        image2 = make_test_image('foto2.jpg')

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

        prop = Property.objects.filter(title='Apartamento com Fotos e Proprietário').first()
        self.assertIsNotNone(prop)
        self.assertNotEqual(prop.code, 'AP9999')
        self.assertRegex(prop.code, r'^AP\d{4,}$')
        self.assertEqual(prop.owner, self.owner)
        self.assertEqual(prop.images.count(), 2)
        
        # Primeira imagem deve ser capa automaticamente
        img_featured = prop.images.filter(is_featured=True).first()
        self.assertIsNotNone(img_featured)
        self.assertEqual(img_featured.order, 0)

    def test_property_edit_owner_and_image_management(self):
        self.client.force_login(self.agent_user)

        # Adicionar 2 imagens iniciais válidas à propriedade de teste
        img1 = PropertyImage.objects.create(
            property=self.property,
            image=make_test_image('existente1.jpg'),
            is_featured=True
        )
        img2 = PropertyImage.objects.create(
            property=self.property,
            image=make_test_image('existente2.jpg'),
            is_featured=False
        )

        novo_proprietario = Person.objects.create(
            name='Dona Maria Nova Proprietária',
            phone='(98) 98888-1111',
            client_type='owner',
            assigned_agent=self.agent_user,
        )

        # Nova foto válida a ser enviada no edit
        img3 = make_test_image('nova_foto.jpg')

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
        self.team = Team.objects.create(name='Equipe BI Principal', is_active=True)

        # Gestor
        self.manager = User.objects.create_user(username='gestor_bi', password='123', first_name='Carlos Gestor')
        UserProfile.objects.create(user=self.manager, role='manager', team=self.team, monthly_goal=1000000.00)

        # Corretor 1
        self.agent1 = User.objects.create_user(username='corretor1', password='123', first_name='Lucas Corretor')
        UserProfile.objects.create(user=self.agent1, role='agent', team=self.team, monthly_goal=500000.00)

        # Corretor 2
        self.agent2 = User.objects.create_user(username='corretor2', password='123', first_name='Ana Corretora')
        UserProfile.objects.create(user=self.agent2, role='agent', team=self.team, monthly_goal=400000.00)

        self.pipeline = Pipeline.objects.create(name='Vendas', is_default=True)
        self.stage_lead = Stage.objects.create(pipeline=self.pipeline, name='1. Novo Lead', order=1, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline, name='5. Fechado (Ganho)', order=5, stage_type='won')
        self.stage_lost = Stage.objects.create(pipeline=self.pipeline, name='6. Perdido', order=6, stage_type='lost')

        self.client1 = Person.objects.create(name='Cliente A', phone='(98) 98100-0001', client_type='buyer')
        self.client2 = Person.objects.create(name='Cliente B', phone='(98) 98100-0002', client_type='buyer')
        self.client3 = Person.objects.create(name='Cliente C', phone='(98) 98100-0003', client_type='buyer')

        prop_won1 = Property.objects.create(
            code='DASH01',
            title='Apto Renascenca Dash',
            neighborhood='Renascença',
            sale_price=600000.00,
            agreed_commission_rate=Decimal('5.00'),
            captured_by=self.agent1,
            status='sold',
        )

        # Lead Ganho do Corretor 1 (R$ 600.000 realizado com taxa explícita de 5% = R$ 30.000)
        self.lead_won1 = PropertyLead.objects.create(
            title='Venda Apartamento Renascença',
            client=self.client1,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent1,
            transaction_type='buy',
            budget=600000.00,
            closed_value=Decimal('600000.00'),
            commission_rate=Decimal('5.00'),
            origin='instagram_ads',
            status='won',
            closed_at=timezone.now()
        )
        self.lead_won1.interested_properties.add(prop_won1)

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
            closed_at=timezone.now()
        )

        # Lead Ganho do Corretor 2 sem closed_value explícito (estimado via budget R$ 300.000 * 4% = R$ 12.000)
        self.lead_won2 = PropertyLead.objects.create(
            title='Venda Casa Calhau',
            client=self.client3,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=self.agent2,
            transaction_type='buy',
            budget=300000.00,
            commission_rate=Decimal('4.00'),
            origin='referral',
            status='won',
            closed_at=timezone.now()
        )

    def test_dashboard_view_loads_for_manager(self):
        """Gestor acessa o dashboard com visão global e ranking de corretores"""
        self.client.force_login(self.manager)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['is_manager'])
        # VGV Fechado soma exclusivamente closed_value realizado (600k); ganhos sem closed_value ficam em vgv_estimado_ganhos_mes (300k)
        self.assertEqual(response.context['vgv_realizado_mes'], Decimal('600000.00'))
        self.assertEqual(response.context['vgv_estimado_ganhos_mes'], Decimal('300000.00'))
        self.assertEqual(response.context['vgv_fechado_mes'], Decimal('600000.00'))
        # Comissão realizada exige closed_value + commission_rate explícitos (5% de 600k = 30k);
        # ganho sem closed_value entra separado em comissao_estimada_ganhos (4% de 300k = 12k)
        self.assertEqual(response.context['comissao_realizada'], Decimal('30000.00'))
        self.assertEqual(response.context['comissao_estimada_ganhos'], Decimal('12000.00'))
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
        self.assertEqual(response.context['vgv_fechado_mes'], Decimal('600000.00'))
        # Sua comissão realizada explícita (5% de 600k = 30k)
        self.assertEqual(response.context['comissao_realizada'], Decimal('30000.00'))
        self.assertEqual(response.context['comissao_estimada_ganhos'], Decimal('0.00'))
        # Ranking da equipe não deve ser renderizado
        self.assertNotContains(response, '👑 Painel Exclusivo de Gestão')

    def test_dashboard_filter_by_transaction_type(self):
        """Filtro por Venda vs Locação funciona dinamicamente"""
        self.client.force_login(self.manager)
        response = self.client.get(reverse('dashboard') + '?trans_type=buy')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['vgv_fechado_mes'], Decimal('600000.00'))

        response_rent = self.client.get(reverse('dashboard') + '?trans_type=rent')
        self.assertEqual(response_rent.status_code, 200)
        self.assertEqual(response_rent.context['vgv_fechado_mes'], Decimal('0.00'))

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

    def test_dashboard_ranking_isolates_by_team_and_explicit_share_permission(self):
        """Ranking exibe apenas membros da mesma equipe ativa, contas com share_ranking_metrics=True e o próprio usuário."""
        other_team = Team.objects.create(name='Equipe BI Externa', is_active=True)
        inactive_team = Team.objects.create(name='Equipe BI Inativa', is_active=False)

        outsider_private = User.objects.create_user(
            username='corretor_ext_priv',
            password='123',
            first_name='Bruno Externo Privado',
        )
        UserProfile.objects.create(
            user=outsider_private,
            role='agent',
            team=other_team,
            share_ranking_metrics=False,
            monthly_goal=300000.00,
        )

        outsider_shared = User.objects.create_user(
            username='corretor_ext_shared',
            password='123',
            first_name='Paula Externa Compartilhada',
        )
        UserProfile.objects.create(
            user=outsider_shared,
            role='agent',
            team=other_team,
            share_ranking_metrics=True,
            monthly_goal=350000.00,
        )

        no_team_private = User.objects.create_user(
            username='corretor_sem_equipe',
            password='123',
            first_name='Rafael Sem Equipe',
        )
        UserProfile.objects.create(
            user=no_team_private,
            role='agent',
            team=None,
            share_ranking_metrics=False,
        )

        inactive_team_agent = User.objects.create_user(
            username='corretor_eq_inativa',
            password='123',
            first_name='Juliana Equipe Inativa',
        )
        UserProfile.objects.create(
            user=inactive_team_agent,
            role='agent',
            team=inactive_team,
            share_ranking_metrics=False,
        )

        # Manager sem equipe não deve ver membros de outras equipes sem permissão explícita
        manager_no_team = User.objects.create_user(
            username='gestor_sem_equipe',
            password='123',
            first_name='Marcos Gestor Isolado',
        )
        UserProfile.objects.create(user=manager_no_team, role='manager', team=None)

        PropertyLead.objects.create(
            title='Venda Externa Privada',
            client=self.client3,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=outsider_private,
            transaction_type='buy',
            budget=900000.00,
            closed_value=Decimal('900000.00'),
            status='won',
            closed_at=timezone.now(),
        )
        PropertyLead.objects.create(
            title='Venda Externa Compartilhada',
            client=self.client3,
            pipeline=self.pipeline,
            stage=self.stage_won,
            agent=outsider_shared,
            transaction_type='buy',
            budget=450000.00,
            closed_value=Decimal('450000.00'),
            status='won',
            closed_at=timezone.now(),
        )

        # Gestor da equipe principal vê sua equipe + outsider_shared no ranking, nunca outsider_private / no_team / inactive_team
        self.client.force_login(self.manager)
        res_team_mgr = self.client.get(reverse('dashboard'))
        self.assertEqual(res_team_mgr.status_code, 200)
        ranking_usernames = {row['agent'].username for row in res_team_mgr.context['agents_ranking']}
        self.assertEqual(
            ranking_usernames,
            {'gestor_bi', 'corretor1', 'corretor2', 'corretor_ext_shared'},
        )
        team_html = res_team_mgr.content.decode('utf-8')
        team_ranking_html = team_html[team_html.index('Ranking & Produtividade da Equipe de Vendas'):]
        self.assertIn('Lucas Corretor', team_ranking_html)
        self.assertIn('Paula Externa Compartilhada', team_ranking_html)
        self.assertNotIn('Bruno Externo Privado', team_ranking_html)
        self.assertNotIn('Rafael Sem Equipe', team_ranking_html)
        self.assertNotIn('Juliana Equipe Inativa', team_ranking_html)

        # Gestor sem equipe vê apenas a si mesmo + contas com share_ranking_metrics=True no ranking
        self.client.force_login(manager_no_team)
        res_no_team_mgr = self.client.get(reverse('dashboard'))
        self.assertEqual(res_no_team_mgr.status_code, 200)
        no_team_usernames = {row['agent'].username for row in res_no_team_mgr.context['agents_ranking']}
        self.assertEqual(no_team_usernames, {'gestor_sem_equipe', 'corretor_ext_shared'})
        no_team_html = res_no_team_mgr.content.decode('utf-8')
        no_team_ranking_html = no_team_html[no_team_html.index('Ranking & Produtividade da Equipe de Vendas'):]
        self.assertIn('Paula Externa Compartilhada', no_team_ranking_html)
        self.assertNotIn('Bruno Externo Privado', no_team_ranking_html)
        self.assertNotIn('Lucas Corretor', no_team_ranking_html)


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
            content='Olá, {nome_cliente}! Sou o {nome_corretor}. Vi seu interesse no imóvel [{codigo_imovel}] no {bairro} ({valor}).',
            is_global=True,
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
        """O feed XML deve gerar XML VRSync válido de imóveis disponíveis e omitir dados do proprietário/comissão"""
        response = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/xml; charset=utf-8')

        content = response.content.decode('utf-8')
        self.assertIn('<ListingDataFeed xmlns="http://www.vivareal.com/schemas/1.0/VRSync"', content)
        self.assertIn('<ListingID>INT001</ListingID>', content)
        self.assertIn('<Neighborhood><![CDATA[Renascença]]></Neighborhood>', content)
        self.assertIn('<ListPrice currency="BRL">750000</ListPrice>', content)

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

        # Com ?format=xml ou ?raw=1, retorna XML VRSync válido vazio
        res_xml = self.client.get(reverse('portal_xml_feed') + '?format=xml', HTTP_ACCEPT='text/html')
        self.assertEqual(res_xml.status_code, 200)
        self.assertEqual(res_xml['Content-Type'], 'application/xml; charset=utf-8')
        self.assertIn('<ListingDataFeed', res_xml.content.decode('utf-8'))
        self.assertIn('<Listings>', res_xml.content.decode('utf-8'))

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
        self.assertNotContains(res_html, '<ListingDataFeed')
        self.assertNotContains(res_html, 'Visualizar XML bruto')

        # Com ?format=xml ou ?raw=1 mesmo em navegador retorna XML VRSync válido
        for qs in ('?format=xml', '?raw=1'):
            res_xml = self.client.get(reverse('portal_xml_feed') + qs, HTTP_ACCEPT='text/html')
            self.assertEqual(res_xml.status_code, 200)
            self.assertEqual(res_xml['Content-Type'], 'application/xml; charset=utf-8')
            xml_body = res_xml.content.decode('utf-8')
            self.assertIn('<ListingDataFeed', xml_body)
            self.assertIn('FEED01', xml_body)

        # Acesso sem Accept text/html (portais ZAP/VivaReal/OLX) retorna XML VRSync válido
        res_portal = self.client.get(reverse('portal_xml_feed'))
        self.assertEqual(res_portal.status_code, 200)
        self.assertEqual(res_portal['Content-Type'], 'application/xml; charset=utf-8')
        self.assertIn('<ListingDataFeed', res_portal.content.decode('utf-8'))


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

        with override_settings(DEBUG=True):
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
        with override_settings(DEBUG=True):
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
        with override_settings(DEBUG=True):
            call_command('seed_demo_ricardo', clear=True)
        self.assertTrue(Person.objects.filter(pk=real_person.pk).exists())
        self.assertEqual(Person.objects.filter(assigned_agent=user).count(), 1)
        self.assertEqual(Property.objects.filter(captured_by=user).count(), 0)
        self.assertEqual(PropertyLead.objects.filter(agent=user).count(), 0)


class CoreRoutesSmokeTests(TestCase):
    """Garante controle de acesso anônimo e renderização 200 das rotas principais"""

    MAIN_ROUTES = [
        '/dashboard/',
        '/funil/',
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

        # Movimentação genérica para estágio Ganho é bloqueada (deve usar Confirmar Venda)
        res_won_blocked = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_won.id}),
            content_type='application/json',
        )
        self.assertEqual(res_won_blocked.status_code, 400)
        self.assertFalse(res_won_blocked.json().get('success'))

        # Reabrir lead perdido para etapa em aberto limpa lost_reason e zera closed_at
        res_reopen = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead.id}),
            data=json.dumps({'stage_id': self.stage_prop.id}),
            content_type='application/json',
        )
        self.assertEqual(res_reopen.status_code, 200)
        self.lead.refresh_from_db()
        self.assertEqual(self.lead.status, 'open')
        self.assertEqual(self.lead.stage_id, self.stage_prop.id)
        self.assertEqual(self.lead.lost_reason, '')
        self.assertIsNone(self.lead.closed_at)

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
        self.assertContains(res_detail, '***.456.789-**')
        self.assertNotContains(res_detail, '123.456.789-00')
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
        stage_lost = Stage.objects.create(
            pipeline=self.pipeline,
            name='Perdido',
            order=3,
            stage_type='lost',
        )

        res = self.client.get(reverse('kanban'))
        self.assertEqual(res.status_code, 200)
        html = res.content.decode('utf-8')

        # Card acessível e arrastável no Kanban
        self.assertIn(f'id="lead-card-{self.lead_a.id}"', html)
        self.assertIn('draggable="true"', html)
        self.assertIn('tabindex="0"', html)
        self.assertIn('role="button"', html)
        self.assertIn('@keydown.enter.prevent', html)
        self.assertIn('@keydown.space.prevent', html)

        # Modais com contratos de acessibilidade e rolagem em viewport reduzida
        self.assertIn('lostModalOpen', html)
        self.assertIn('quickLeadModal', html)
        self.assertIn('role="dialog"', html)
        self.assertIn('aria-modal="true"', html)
        self.assertIn('max-h-[92vh]', html)

        # Ordenação global opt-in de selects e navegação para Relatórios
        self.assertIn('select[data-sort="alpha"]', html)
        self.assertContains(res, reverse('reports_index'))

        # Movimentação real via POST em estágio normal
        res_move_ok = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead_a.id}),
            data=json.dumps({'stage_id': self.stage_visit.id}),
            content_type='application/json',
        )
        self.assertEqual(res_move_ok.status_code, 200)
        self.assertTrue(res_move_ok.json().get('success'))
        self.lead_a.refresh_from_db()
        self.assertEqual(self.lead_a.stage_id, self.stage_visit.id)

        # Movimentação para estágio 'lost' exige lost_reason
        res_lost_missing = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead_a.id}),
            data=json.dumps({'stage_id': stage_lost.id}),
            content_type='application/json',
        )
        self.assertEqual(res_lost_missing.status_code, 400)
        self.assertFalse(res_lost_missing.json().get('success'))
        self.lead_a.refresh_from_db()
        self.assertEqual(self.lead_a.stage_id, self.stage_visit.id)

        res_lost_ok = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': self.lead_a.id}),
            data=json.dumps({
                'stage_id': stage_lost.id,
                'lost_reason': 'Orçamento insuficiente',
            }),
            content_type='application/json',
        )
        self.assertEqual(res_lost_ok.status_code, 200)
        self.assertTrue(res_lost_ok.json().get('success'))
        self.lead_a.refresh_from_db()
        self.assertEqual(self.lead_a.stage_id, stage_lost.id)
        self.assertEqual(self.lead_a.status, 'lost')
        self.assertEqual(self.lead_a.lost_reason, 'Orçamento insuficiente')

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


class Phase1CAuditTestCase(TestCase):
    """Testes de aceite da Fase 1C: A13-A15, A18-A19, M6-M7, M12, B3."""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(username='f1c_manager', password='123', first_name='Gestor')
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(username='f1c_agent_a', password='123', first_name='Corretor A')
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(username='f1c_agent_b', password='123', first_name='Corretor B')
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline_main = Pipeline.objects.create(name='Funil Vendas 1C', is_default=True)
        self.stage_open = Stage.objects.create(pipeline=self.pipeline_main, name='Novo Lead', order=1, stage_type='open')
        self.stage_visit = Stage.objects.create(pipeline=self.pipeline_main, name='Visita Agendada', order=2, stage_type='open')
        self.stage_won = Stage.objects.create(pipeline=self.pipeline_main, name='Fechado (Ganho)', order=3, stage_type='won')

        self.pipeline_other = Pipeline.objects.create(name='Funil Locacao 1C', is_default=False)
        self.stage_other_open = Stage.objects.create(pipeline=self.pipeline_other, name='Triagem Locacao', order=1, stage_type='open')

        self.owner = Person.objects.create(
            name='Carlos Proprietario 1C',
            phone='(55) 99999-1234',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        self.client_a = Person.objects.create(
            name='Marina Cliente 1C',
            phone='(55) 99999-1234',
            client_type='buyer',
            assigned_agent=self.agent_a,
        )

    def test_a13_invalid_image_upload_rejected_and_large_image_resized_with_lanczos(self):
        from io import BytesIO
        from PIL import Image
        from django.core.exceptions import ValidationError

        prop = Property.objects.create(
            code='IMG1C01',
            title='Imovel Upload Seguro',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        bad_file = SimpleUploadedFile('malicioso.jpg', b'<script>alert(1)</script>', content_type='image/jpeg')
        with self.assertRaises(ValidationError):
            PropertyImage.objects.create(property=prop, image=bad_file)
        self.assertEqual(PropertyImage.objects.filter(property=prop).count(), 0)

        # Imagem PNG grande (> 1600px) deve ser convertida para JPEG e redimensionada com LANCZOS
        large_img = Image.new('RGBA', (2000, 1000), color=(255, 0, 0, 255))
        buf = BytesIO()
        large_img.save(buf, format='PNG')
        buf.seek(0)
        valid_png = SimpleUploadedFile('grande.png', buf.read(), content_type='image/png')
        pimg = PropertyImage.objects.create(property=prop, image=valid_png, is_featured=True)
        with Image.open(pimg.image.path) as saved_img:
            self.assertEqual(saved_img.format, 'JPEG')
            self.assertEqual(saved_img.size, (1600, 800))

    def test_a14_a15_property_edit_round_trip_preserves_reserved_cents_zeros_and_decimals(self):
        self.client.force_login(self.agent_a)
        prop = Property.objects.create(
            code='RND1C01',
            title='Apto Reservado Centavos',
            description='Descricao original',
            property_type='apartment',
            transaction_type='sale',
            status='reserved',
            sale_price=Decimal('1250.50'),
            rental_price=Decimal('0.00'),
            condo_fee=Decimal('85.50'),
            iptu=Decimal('42.75'),
            neighborhood='Calhau',
            usable_area=Decimal('74.25'),
            bedrooms=0,
            suites=0,
            bathrooms=1,
            parking_spaces=0,
            agreed_commission_rate=Decimal('4.75'),
            owner=self.owner,
            captured_by=self.agent_a,
        )

        res_get = self.client.get(reverse('property_edit', kwargs={'pk': prop.id}))
        self.assertEqual(res_get.status_code, 200)
        html = res_get.content.decode('utf-8')
        self.assertIn('<option value="reserved" selected>', html)
        self.assertIn('value="inactive"', html)
        self.assertIn('value="1.250,50"', html)
        self.assertIn('value="85,50"', html)
        self.assertIn('value="42,75"', html)
        self.assertIn('value="74.25"', html)
        self.assertIn('value="4.75"', html)

        # Round-trip exatamente com os valores exibidos no formulario, alterando somente a descricao
        res_post = self.client.post(
            reverse('property_edit', kwargs={'pk': prop.id}),
            {
                'code': prop.code,
                'title': prop.title,
                'description': 'Descricao atualizada round-trip',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'status': 'reserved',
                'sale_price': '1.250,50',
                'rental_price': '',
                'condo_fee': '85,50',
                'iptu': '42,75',
                'neighborhood': 'Calhau',
                'city': 'São Luís',
                'usable_area': '74.25',
                'bedrooms': '0',
                'suites': '0',
                'bathrooms': '1',
                'parking_spaces': '0',
                'agreed_commission_rate': '4.75',
                'key_location': 'Portaria',
                'owner': str(self.owner.id),
            },
        )
        self.assertEqual(res_post.status_code, 302)

        prop.refresh_from_db()
        self.assertEqual(prop.description, 'Descricao atualizada round-trip')
        self.assertEqual(prop.status, 'reserved')
        self.assertEqual(prop.sale_price, Decimal('1250.50'))
        self.assertEqual(prop.condo_fee, Decimal('85.50'))
        self.assertEqual(prop.iptu, Decimal('42.75'))
        self.assertEqual(prop.usable_area, Decimal('74.25'))
        self.assertEqual(prop.bedrooms, 0)
        self.assertEqual(prop.suites, 0)
        self.assertEqual(prop.bathrooms, 1)
        self.assertEqual(prop.parking_spaces, 0)
        self.assertEqual(prop.agreed_commission_rate, Decimal('4.75'))

        # Imovel 'reserved' segue fora do feed XML de portais
        res_feed = self.client.get(reverse('portal_xml_feed') + '?format=xml')
        self.assertEqual(res_feed.status_code, 200)
        self.assertNotContains(res_feed, prop.code)

    def test_a18_empty_dashboard_has_no_fabricated_data_and_effective_commission(self):
        self.client.force_login(self.manager)
        res_empty = self.client.get(reverse('dashboard'))
        self.assertEqual(res_empty.status_code, 200)
        self.assertEqual(res_empty.context['tempo_medio_ciclo'], 0)
        self.assertEqual(res_empty.context['origins_chart_data'], [])
        self.assertEqual(res_empty.context['lost_reasons_data'], [])
        self.assertEqual(res_empty.context['vgv_fechado_mes'], Decimal('0.00'))
        self.assertEqual(res_empty.context['comissao_realizada'], Decimal('0.00'))
        self.assertNotContains(res_empty, '18.5')
        self.assertNotContains(res_empty, 'Preço acima do orçamento')
        self.assertContains(res_empty, 'Nenhuma origem registrada no período.')
        self.assertContains(res_empty, 'Nenhuma perda registrada no período.')

        prop = Property.objects.create(
            code='COM1C01',
            title='Apto Comissao 4%',
            neighborhood='Calhau',
            sale_price=Decimal('500000.00'),
            agreed_commission_rate=Decimal('4.00'),
            captured_by=self.agent_a,
        )
        lead_won = PropertyLead.objects.create(
            title='Venda Com Valor Real',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_won,
            agent=self.agent_a,
            budget=Decimal('500000.00'),
            closed_value=Decimal('450000.00'),
            status='won',
            closed_at=timezone.now(),
        )
        lead_won.interested_properties.add(prop)

        res_filled = self.client.get(reverse('dashboard'))
        self.assertEqual(res_filled.status_code, 200)
        self.assertEqual(res_filled.context['vgv_fechado_mes'], Decimal('450000.00'))
        self.assertEqual(res_filled.context['comissao_realizada'], Decimal('0.00'))
        self.assertEqual(res_filled.context['comissao_estimada_ganhos'], Decimal('18000.00'))

        lead_won.commission_rate = Decimal('4.00')
        lead_won.save(update_fields=['commission_rate', 'updated_at'])

        res_realized = self.client.get(reverse('dashboard'))
        self.assertEqual(res_realized.status_code, 200)
        self.assertEqual(res_realized.context['comissao_realizada'], Decimal('18000.00'))
        self.assertEqual(res_realized.context['comissao_estimada_ganhos'], Decimal('0.00'))

    def test_a19_atomic_stage_transition_rejects_cross_pipeline_and_preserves_closed_lead_on_visit(self):
        self.client.force_login(self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Transicao Atomica',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=self.agent_a,
            status='open',
        )

        # 1. Kanban move_stage rejeita etapa de outro funil
        res_view = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': lead.id}),
            data=json.dumps({'stage_id': self.stage_other_open.id}),
            content_type='application/json',
        )
        self.assertEqual(res_view.status_code, 400)

        # 2. Action REST move_stage rejeita etapa de outro funil
        res_action = self.client.post(
            f'/api/leads/{lead.id}/move_stage/',
            data=json.dumps({'stage_id': self.stage_other_open.id}),
            content_type='application/json',
        )
        self.assertEqual(res_action.status_code, 400)

        # 3. PATCH generico na REST API rejeita etapa de outro funil
        res_patch = self.client.patch(
            f'/api/leads/{lead.id}/',
            data=json.dumps({'stage': self.stage_other_open.id}),
            content_type='application/json',
        )
        self.assertEqual(res_patch.status_code, 400)

        lead.refresh_from_db()
        self.assertEqual(lead.stage_id, self.stage_open.id)
        self.assertEqual(InteractionLog.objects.filter(lead=lead, action_type='stage_change').count(), 0)

        # 4. Agendar visita para lead fechado ('won') NAO reabre nem altera a etapa ganha
        lead.stage = self.stage_won
        lead.status = 'won'
        lead.closed_at = timezone.now()
        lead.save()

        prop = Property.objects.create(
            code='VIS1C01',
            title='Imovel Visita Lead Fechado',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        res_visit = self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead.id,
            'property_id': prop.id,
            'scheduled_date_date': '2026-12-15',
            'scheduled_date_time': '14:30',
            'meeting_point': 'Portaria',
            'key_status': 'concierge',
        })
        self.assertEqual(res_visit.status_code, 302)
        lead.refresh_from_db()
        self.assertEqual(lead.status, 'won')
        self.assertEqual(lead.stage_id, self.stage_won.id)

    def test_m6_invalid_split_datetime_rejected_and_visit_whatsapp_uses_localtime(self):
        from datetime import datetime
        from core.utils import parse_split_datetime

        for invalid_payload in (
            {'due_date_date': '2026-12-10', 'due_date_time': ''},
            {'due_date_date': '', 'due_date_time': '14:30'},
            {'due_date_date': '2026-02-31', 'due_date_time': '14:30'},
            {},
        ):
            with self.assertRaises(ValueError):
                parse_split_datetime(invalid_payload, 'due_date')

        self.client.force_login(self.agent_a)
        lead = PropertyLead.objects.create(
            title='Lead Fuso Local',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='TZ1C01',
            title='Imovel Fuso Local',
            neighborhood='Renascenca',
            captured_by=self.agent_a,
        )

        # Tentativa invalida nao cria tarefa nem visita
        self.client.post(reverse('task_create'), {'title': 'Tarefa Sem Hora', 'due_date_date': '2026-12-10'})
        self.assertFalse(Activity.objects.filter(title='Tarefa Sem Hora').exists())

        self.client.post(reverse('visit_schedule_create'), {
            'lead_id': lead.id,
            'property_id': prop.id,
            'scheduled_date_date': '2026-12-10',
            'scheduled_date_time': '',
        })
        self.assertEqual(PropertyVisit.objects.filter(lead=lead).count(), 0)

        # Visita as 14:30 em America/Sao_Paulo (17:30 UTC) deve gerar URL WhatsApp com 14:30
        local_dt = timezone.make_aware(datetime(2026, 12, 10, 14, 30, 0), timezone.get_current_timezone())
        visit = PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=local_dt,
            status='confirmed',
        )
        from urllib.parse import unquote
        wa_decoded = unquote(visit.whatsapp_confirmation_url)
        self.assertIn('14:30', wa_decoded)
        self.assertNotIn('17:30', wa_decoded)

    def test_m7_lead_and_visit_with_null_agent_render_http_200(self):
        self.client.force_login(self.manager)
        lead_null = PropertyLead.objects.create(
            title='Lead Sem Corretor',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=None,
        )
        prop = Property.objects.create(
            code='M7001',
            title='Imovel Sem Corretor',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        PropertyVisit.objects.create(
            lead=lead_null,
            visit_property=prop,
            agent=None,
            scheduled_date=timezone.now(),
            status='confirmed',
            key_status='with_agent',
            key_withdrawn_at=timezone.now() - timedelta(hours=6),
        )

        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead_null.id}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertContains(res_drawer, 'Não atribuído')

        res_visits = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_visits.status_code, 200)
        self.assertContains(res_visits, 'Não atribuído')

    def test_m12_whatsapp_renderer_rent_vs_sale_code_only_and_ddd55_phone(self):
        from core.utils import format_whatsapp_phone, normalize_phone

        self.assertEqual(normalize_phone('(55) 99999-1234'), '55999991234')
        self.assertEqual(normalize_phone('+55 (55) 99999-1234'), '55999991234')
        self.assertEqual(format_whatsapp_phone('(55) 99999-1234'), '5555999991234')
        self.assertEqual(format_whatsapp_phone('+55 (55) 99999-1234'), '5555999991234')
        self.assertEqual(format_whatsapp_phone('(55) 3222-1234'), '555532221234')

        prop = Property.objects.create(
            code='LOC55',
            title='Sala Comercial Centro',
            transaction_type='both',
            sale_price=Decimal('400000.00'),
            rental_price=Decimal('2500.00'),
            neighborhood='Centro',
            captured_by=self.agent_a,
        )
        lead_rent = PropertyLead.objects.create(
            title='Locacao Sala',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=self.agent_a,
            transaction_type='rent',
        )
        lead_rent.interested_properties.add(prop)

        lead_buy = PropertyLead.objects.create(
            title='Compra Sala',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=self.agent_a,
            transaction_type='buy',
        )
        lead_buy.interested_properties.add(prop)

        visit = PropertyVisit.objects.create(
            lead=lead_rent,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=timezone.now(),
        )
        self.assertEqual(lead_rent.clean_phone, '5555999991234')
        self.assertEqual(visit.client_clean_phone, '5555999991234')

        tpl = WhatsAppTemplate.objects.create(
            title='Modelo Codigo e Valor',
            category='match',
            content='{codigo_imovel} | {titulo_imovel} | {valor}',
            created_by=self.agent_a,
        )
        self.assertEqual(tpl.render_text(lead_rent), 'LOC55 | Sala Comercial Centro | R$ 2.500/mês')
        self.assertEqual(tpl.render_text(lead_buy), 'LOC55 | Sala Comercial Centro | R$ 400.000')
        self.assertTrue(tpl.render_url(lead_rent).startswith('https://wa.me/5555999991234?text='))

        self.client.force_login(self.agent_a)
        res_tpl = self.client.get(reverse('whatsapp_template_list'))
        self.assertEqual(res_tpl.status_code, 200)
        self.assertContains(res_tpl, 'data-code="LOC55"')
        self.assertContains(res_tpl, 'data-title="Sala Comercial Centro"')

    def test_b3_sort_opt_in_and_selectors_without_30_item_cutoff(self):
        self.client.force_login(self.agent_a)
        lead_first = PropertyLead.objects.create(
            title='Lead 01 Primeiro',
            client=self.client_a,
            pipeline=self.pipeline_main,
            stage=self.stage_open,
            agent=self.agent_a,
        )
        for idx in range(2, 36):
            PropertyLead.objects.create(
                title=f'Lead {idx:02d} Carteira',
                client=self.client_a,
                pipeline=self.pipeline_main,
                stage=self.stage_open,
                agent=self.agent_a,
            )
        for idx in range(1, 36):
            Property.objects.create(
                code=f'SEL{idx:03d}',
                title=f'Imovel Seletor {idx:03d}',
                neighborhood='Renascenca',
                status='available',
                captured_by=self.agent_a,
            )

        res_kanban = self.client.get(reverse('kanban'))
        self.assertContains(res_kanban, 'select[data-sort="alpha"]')

        res_drawer = self.client.get(reverse('lead_detail_drawer', kwargs={'pk': lead_first.id}))
        self.assertEqual(res_drawer.status_code, 200)
        self.assertNotContains(res_drawer, 'name="stage_id" data-sort="alpha"')

        res_visits = self.client.get(reverse('visit_schedule'))
        self.assertEqual(res_visits.status_code, 200)
        self.assertGreaterEqual(len(res_visits.context['active_leads']), 35)
        self.assertGreaterEqual(len(res_visits.context['available_properties']), 35)

        res_tasks = self.client.get(reverse('task_list'))
        self.assertEqual(res_tasks.status_code, 200)
        self.assertGreaterEqual(len(res_tasks.context['active_leads']), 35)
        self.assertGreaterEqual(len(res_tasks.context['available_properties']), 35)

        res_sel_leads = self.client.get(reverse('selector_leads_search'), {'q': 'Lead 01'})
        self.assertEqual(res_sel_leads.status_code, 200)
        self.assertEqual(res_sel_leads.json()['results'][0]['title'], 'Lead 01 Primeiro')

        res_sel_props = self.client.get(reverse('selector_properties_search'), {'q': 'SEL035'})
        self.assertEqual(res_sel_props.status_code, 200)
        self.assertEqual(res_sel_props.json()['results'][0]['code'], 'SEL035')


class Phase3BUXAndRegressionTests(TestCase):
    """Testes comportamentais e de regressão da Fase 3B (B1, B2, B4, B5, B6, M17)."""

    def setUp(self):
        self.client = Client()
        self.manager = User.objects.create_user(
            username='p3b_manager',
            password='123',
            first_name='Gestor',
            last_name='Fase3B',
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(
            username='p3b_agent_a',
            password='123',
            first_name='Corretor',
            last_name='Alfa',
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(
            username='p3b_agent_b',
            password='123',
            first_name='Corretor',
            last_name='Beta',
        )
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Fase 3B', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline,
            name='Novo Lead',
            order=1,
            stage_type='open',
        )
        self.stage_lost = Stage.objects.create(
            pipeline=self.pipeline,
            name='Perdido',
            order=2,
            stage_type='lost',
        )

        self.person_a = Person.objects.create(
            name='Cliente Alfa 3B',
            phone='(98) 98111-1111',
            document='111.222.333-44',
            cpf='111.222.333-44',
            assigned_agent=self.agent_a,
        )
        self.prop_a = Property.objects.create(
            code='B1PROP01',
            title='Apartamento B1 Vista Mar',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('550000.00'),
            neighborhood='Renascença',
            city='São Luís',
            state='MA',
            bedrooms=3,
            bathrooms=2,
            parking_spaces=2,
            usable_area=Decimal('95.00'),
            owner=self.person_a,
            captured_by=self.agent_a,
            status='available',
        )
        self.lead_a = PropertyLead.objects.create(
            title='Lead 3B Vista Mar',
            client=self.person_a,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('550000.00'),
            origin='whatsapp',
        )

    def test_b1_properties_view_mode_htmx_trigger_and_table_grid_response(self):
        import re

        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('property_list'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.context['current_scope'], 'mine')
        html = res.content.decode('utf-8')

        form_match = re.search(r'<form\b[^>]*id="filter-form"[^>]*>', html, re.DOTALL)
        self.assertIsNotNone(form_match, '#filter-form não encontrado em /properties/')
        form_tag = form_match.group(0)
        trigger_match = re.search(r'hx-trigger="([^"]+)"', form_tag)
        self.assertIsNotNone(trigger_match, 'hx-trigger ausente em #filter-form')
        self.assertIn('viewModeChanged', trigger_match.group(1))

        self.assertIn("htmx.trigger('#filter-form', 'viewModeChanged')", html)
        self.assertIn(":aria-pressed=\"(viewMode === 'grid').toString()\"", html)
        self.assertIn(":aria-pressed=\"(viewMode === 'table').toString()\"", html)
        self.assertIn('aria-label="Visualizar em cards"', html)
        self.assertIn('aria-label="Visualizar em tabela"', html)

        res_table = self.client.get(
            reverse('property_list'),
            {'view_mode': 'table'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_table.status_code, 200)
        table_html = res_table.content.decode('utf-8')
        self.assertIn('<table', table_html)
        self.assertIn('B1PROP01', table_html)
        self.assertIn('Apartamento B1 Vista Mar', table_html)

        res_grid = self.client.get(
            reverse('property_list'),
            {'view_mode': 'grid'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_grid.status_code, 200)
        grid_html = res_grid.content.decode('utf-8')
        self.assertNotIn('<table', grid_html)
        self.assertIn('B1PROP01', grid_html)
        self.assertIn('Apartamento B1 Vista Mar', grid_html)

    def test_b2_task_toggle_updates_counters_and_sections_oob(self):
        import re

        self.client.force_login(self.agent_a)
        now_local = timezone.localtime()
        end_of_today = now_local.replace(hour=23, minute=59, second=59, microsecond=999999)
        today_due = min(now_local + timedelta(hours=1), end_of_today - timedelta(seconds=10))
        if today_due <= now_local:
            today_due = end_of_today

        task_today = Activity.objects.create(
            title='Ligar Cliente Hoje B2',
            task_type='call',
            priority='high',
            due_date=today_due,
            assigned_to=self.agent_a,
            lead=self.lead_a,
        )
        Activity.objects.create(
            title='Ligar Cliente Atrasada B2',
            task_type='call',
            priority='medium',
            due_date=now_local - timedelta(hours=2),
            assigned_to=self.agent_a,
            lead=self.lead_a,
        )
        Activity.objects.create(
            title='Ligar Cliente Próxima B2',
            task_type='call',
            priority='low',
            due_date=now_local + timedelta(days=2),
            assigned_to=self.agent_a,
            lead=self.lead_a,
        )
        Activity.objects.create(
            title='Conferir Documento Outra Categoria B2',
            task_type='document',
            priority='medium',
            due_date=today_due,
            assigned_to=self.agent_a,
            lead=self.lead_a,
        )

        def extract_kpi(html_text, kpi_id):
            match = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', html_text)
            self.assertIsNotNone(match, f'KPI {kpi_id} não encontrado no HTML')
            return int(match.group(1))

        res_list = self.client.get(reverse('task_list'))
        self.assertEqual(res_list.status_code, 200)
        self.assertEqual(extract_kpi(res_list.content.decode('utf-8'), 'kpi-today-tasks'), 2)

        res_done = self.client.post(
            reverse('task_toggle_complete', kwargs={'task_id': task_today.id}),
            {'completed': 'true', 'category': 'call'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_done.status_code, 200)
        task_today.refresh_from_db()
        self.assertTrue(task_today.is_completed)
        self.assertIsNotNone(task_today.completed_at)

        done_html = res_done.content.decode('utf-8')
        self.assertIn('id="tasks-sections"', done_html)
        self.assertRegex(done_html, r'id="tasks-kpis"[^>]*hx-swap-oob="outerHTML"')
        self.assertEqual(extract_kpi(done_html, 'kpi-today-tasks'), 0)
        self.assertEqual(extract_kpi(done_html, 'kpi-overdue-tasks'), 1)
        self.assertEqual(extract_kpi(done_html, 'kpi-upcoming-tasks'), 1)
        self.assertEqual(extract_kpi(done_html, 'kpi-completed-today'), 1)

        res_reopen = self.client.post(
            reverse('task_toggle_complete', kwargs={'task_id': task_today.id}),
            {'completed': 'false', 'category': 'call'},
            HTTP_HX_REQUEST='true',
        )
        self.assertEqual(res_reopen.status_code, 200)
        task_today.refresh_from_db()
        self.assertFalse(task_today.is_completed)
        self.assertIsNone(task_today.completed_at)

        reopen_html = res_reopen.content.decode('utf-8')
        self.assertRegex(reopen_html, r'id="tasks-kpis"[^>]*hx-swap-oob="outerHTML"')
        self.assertEqual(extract_kpi(reopen_html, 'kpi-today-tasks'), 1)
        self.assertEqual(extract_kpi(reopen_html, 'kpi-completed-today'), 0)

    def test_b4_keyboard_and_modal_accessibility_contracts(self):
        import re

        def assert_all_labels_have_targets(html_text, label_context):
            for_targets = re.findall(r'<label\b[^>]*\bfor="([^"]+)"', html_text)
            ids_present = set(re.findall(r'\bid="([^"]+)"', html_text))
            self.assertTrue(for_targets, f'Nenhum <label for="..."> encontrado em {label_context}')
            missing = [target for target in for_targets if target not in ids_present]
            self.assertEqual(missing, [], f'Labels sem id correspondente em {label_context}: {missing}')

        self.client.force_login(self.agent_a)
        res_kanban = self.client.get(reverse('kanban'))
        self.assertEqual(res_kanban.status_code, 200)
        kanban_html = res_kanban.content.decode('utf-8')

        card_match = re.search(rf'<div id="lead-card-{self.lead_a.id}"[^>]*>', kanban_html, re.DOTALL)
        self.assertIsNotNone(card_match, 'Card do lead não encontrado no Kanban')
        card_tag = card_match.group(0)
        for attr in ('tabindex="0"', 'role="button"', 'draggable="true"', '@keydown.enter.prevent', '@keydown.space.prevent', 'focus:ring-2'):
            self.assertIn(attr, card_tag)

        for modal_var in ('lostModalOpen', 'quickLeadModal'):
            modal_match = re.search(
                rf'<div x-show="{modal_var}"[^>]*>.*?<div [^>]*class="[^"]*max-h-\[92vh\][^"]*overflow-y-auto[^"]*"',
                kanban_html,
                re.DOTALL,
            )
            self.assertIsNotNone(modal_match, f'Contrato de acessibilidade/scroll ausente no modal {modal_var}')
            modal_snippet = modal_match.group(0)
            self.assertIn('role="dialog"', modal_snippet)
            self.assertIn('aria-modal="true"', modal_snippet)

        assert_all_labels_have_targets(kanban_html, 'kanban')

        res_create = self.client.get(reverse('contact_create'))
        self.assertEqual(res_create.status_code, 200)
        assert_all_labels_have_targets(res_create.content.decode('utf-8'), 'contact_create (agent)')

        res_edit = self.client.get(reverse('contact_edit', kwargs={'pk': self.person_a.id}))
        self.assertEqual(res_edit.status_code, 200)
        assert_all_labels_have_targets(res_edit.content.decode('utf-8'), 'contact_edit (agent)')

        self.client.force_login(self.manager)
        res_mgr_create = self.client.get(reverse('contact_create'))
        self.assertEqual(res_mgr_create.status_code, 200)
        assert_all_labels_have_targets(res_mgr_create.content.decode('utf-8'), 'contact_create (manager)')

    def test_b5_contact_assigned_agent_ui_and_unassigned_creation(self):
        # 1. Corretor comum não vê o seletor e não pode atribuir outro corretor via POST
        self.client.force_login(self.agent_a)
        res_agent_get_create = self.client.get(reverse('contact_create'))
        self.assertEqual(res_agent_get_create.status_code, 200)
        self.assertNotContains(res_agent_get_create, 'name="assigned_agent"')

        res_agent_get_edit = self.client.get(reverse('contact_edit', kwargs={'pk': self.person_a.id}))
        self.assertEqual(res_agent_get_edit.status_code, 200)
        self.assertNotContains(res_agent_get_edit, 'name="assigned_agent"')

        res_agent_post = self.client.post(
            reverse('contact_create'),
            {
                'name': 'Contato Corretor Forcado',
                'phone': '98981230001',
                'assigned_agent': str(self.agent_b.id),
            },
        )
        self.assertEqual(res_agent_post.status_code, 302)
        forced_person = Person.objects.get(name='Contato Corretor Forcado')
        self.assertEqual(forced_person.assigned_agent_id, self.agent_a.id)

        # 2. Gestor vê o seletor e pode criar sem corretor (vazio explícito) ou atribuir a um corretor
        self.client.force_login(self.manager)
        res_mgr_get_create = self.client.get(reverse('contact_create'))
        self.assertEqual(res_mgr_get_create.status_code, 200)
        self.assertContains(res_mgr_get_create, 'name="assigned_agent"')

        res_mgr_unassigned = self.client.post(
            reverse('contact_create'),
            {
                'name': 'Contato Sem Corretor B5',
                'phone': '98981230002',
                'assigned_agent': '',
            },
        )
        self.assertEqual(res_mgr_unassigned.status_code, 302)
        unassigned_person = Person.objects.get(name='Contato Sem Corretor B5')
        self.assertIsNone(unassigned_person.assigned_agent)

        res_mgr_assigned = self.client.post(
            reverse('contact_create'),
            {
                'name': 'Contato Atribuido B5',
                'phone': '98981230003',
                'assigned_agent': str(self.agent_a.id),
            },
        )
        self.assertEqual(res_mgr_assigned.status_code, 302)
        assigned_person = Person.objects.get(name='Contato Atribuido B5')
        self.assertEqual(assigned_person.assigned_agent_id, self.agent_a.id)

        # 3. Gestor consegue limpar assigned_agent para None na edição
        res_mgr_clear = self.client.post(
            reverse('contact_edit', kwargs={'pk': assigned_person.id}),
            {
                'name': 'Contato Atribuido B5',
                'phone': '98981230003',
                'assigned_agent': '',
            },
        )
        self.assertEqual(res_mgr_clear.status_code, 302)
        assigned_person.refresh_from_db()
        self.assertIsNone(assigned_person.assigned_agent)

    def test_b6_xlsx_native_dates_formula_safety_and_local_chartjs(self):
        from datetime import date, datetime, time
        from io import BytesIO
        from pathlib import Path
        import openpyxl
        from django.conf import settings as django_settings
        from core.services.report_exporter import build_report_data, export_report_xlsx

        now = timezone.now()
        Person.objects.create(
            name='=SUM(A1:A2)',
            phone='98989990000',
            assigned_agent=self.agent_a,
        )
        PropertyVisit.objects.create(
            lead=self.lead_a,
            visit_property=self.prop_a,
            agent=self.agent_a,
            scheduled_date=now + timedelta(hours=3),
            status='confirmed',
        )
        Activity.objects.create(
            title='Tarefa Pendente XLSX',
            task_type='call',
            priority='high',
            due_date=now + timedelta(hours=4),
            assigned_to=self.agent_a,
            lead=self.lead_a,
            related_property=self.prop_a,
            is_completed=False,
            completed_at=None,
        )
        Activity.objects.create(
            title='Tarefa Concluida XLSX',
            task_type='document',
            priority='medium',
            due_date=now + timedelta(hours=5),
            assigned_to=self.agent_a,
            lead=self.lead_a,
            related_property=self.prop_a,
            is_completed=True,
            completed_at=now,
        )

        saw_formula_sanitized = False
        saw_empty_completed_dash = False

        for ds in ('leads', 'properties', 'contacts', 'visits', 'tasks'):
            report_data = build_report_data(self.manager, {'dataset': ds})
            xlsx_bytes = export_report_xlsx(report_data, self.manager)
            wb = openpyxl.load_workbook(BytesIO(xlsx_bytes), data_only=False)
            ws = wb.active

            columns = report_data['columns']
            col_types = report_data['col_types']
            excel_rows = report_data['excel_rows']
            self.assertGreater(len(excel_rows), 0, f'Dataset {ds} sem linhas para validar XLSX')

            # Verifica tipos nativos brutos em excel_rows antes da serialização
            for raw_row in excel_rows:
                for col_idx, ctype in enumerate(col_types):
                    raw_val = raw_row[col_idx]
                    if ctype == 'date' and raw_val is not None:
                        self.assertIs(type(raw_val), date, f'{ds}: coluna date deve ser date puro')
                    elif ctype == 'datetime' and raw_val is not None:
                        self.assertIsInstance(raw_val, datetime, f'{ds}: coluna datetime deve ser datetime')
                        self.assertIsNone(raw_val.tzinfo, f'{ds}: datetime no Excel deve ser naive')

            # Localiza cabeçalho da tabela na planilha
            header_row_idx = None
            for r_idx in range(1, ws.max_row + 1):
                row_vals = [ws.cell(row=r_idx, column=c_idx).value for c_idx in range(1, len(columns) + 1)]
                if row_vals == columns:
                    header_row_idx = r_idx
                    break
            self.assertIsNotNone(header_row_idx, f'Cabeçalho não encontrado na planilha {ds}')

            for r_offset in range(len(excel_rows)):
                excel_r = header_row_idx + 1 + r_offset
                for c_idx, (col_name, ctype) in enumerate(zip(columns, col_types), start=1):
                    cell = ws.cell(row=excel_r, column=c_idx)
                    if isinstance(cell.value, str):
                        self.assertFalse(
                            cell.value.startswith('='),
                            f'Formula injection não neutralizada em {ds} ({col_name}): {cell.value}',
                        )
                        if cell.value == "'=SUM(A1:A2)":
                            saw_formula_sanitized = True

                    if ctype == 'date' and cell.value not in (None, '-'):
                        self.assertIsInstance(cell.value, date)
                        self.assertNotIsInstance(cell.value, str)
                        self.assertEqual(cell.data_type, 'd')
                        self.assertEqual(cell.number_format, 'DD/MM/YYYY')
                        if isinstance(cell.value, datetime):
                            self.assertEqual(cell.value.time(), time(0, 0))
                    elif ctype == 'datetime':
                        if ds == 'tasks' and col_name == 'Concluída em' and excel_rows[r_offset][c_idx - 1] is None:
                            self.assertEqual(cell.value, '-')
                            self.assertEqual(cell.data_type, 's')
                            saw_empty_completed_dash = True
                        elif cell.value not in (None, '-'):
                            self.assertIsInstance(cell.value, datetime)
                            self.assertNotIsInstance(cell.value, str)
                            self.assertIsNone(cell.value.tzinfo)
                            self.assertEqual(cell.data_type, 'd')
                            self.assertEqual(cell.number_format, 'DD/MM/YYYY HH:MM')

        self.assertTrue(saw_formula_sanitized, 'Payload =SUM(A1:A2) não encontrado neutralizado no XLSX')
        self.assertTrue(saw_empty_completed_dash, 'Célula vazia de "Concluída em" não validada como "-"')

        # Dashboard carrega Chart.js local e sem CDN externo
        self.client.force_login(self.manager)
        res_dash = self.client.get(reverse('dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        self.assertContains(res_dash, '/static/js/vendor/chart.umd.min.js')
        self.assertNotContains(res_dash, 'cdn.jsdelivr.net/npm/chart.js')

        chartjs_path = Path(django_settings.BASE_DIR) / 'static' / 'js' / 'vendor' / 'chart.umd.min.js'
        self.assertTrue(chartjs_path.is_file(), f'Arquivo local Chart.js ausente: {chartjs_path}')

    @override_settings(DEBUG=True)
    def test_m17_management_commands_preserve_real_records(self):
        from io import StringIO
        from django.core.management import call_command

        custom_pipeline = Pipeline.objects.create(
            name='Funil Customizado Real M17',
            is_default=False,
            is_active=True,
        )
        custom_stage = Stage.objects.create(
            pipeline=custom_pipeline,
            name='Etapa Customizada Real M17',
            order=1,
            stage_type='open',
        )
        real_person = Person.objects.create(
            name='Cliente Real M17',
            phone='(98) 98888-7777',
            email='cliente.real.m17@empresa.com.br',
            assigned_agent=self.agent_a,
        )
        real_prop = Property.objects.create(
            code='REALM17',
            title='Imóvel Real M17',
            property_type='house',
            transaction_type='sale',
            sale_price=Decimal('920000.00'),
            neighborhood='Calhau',
            city='São Luís',
            state='MA',
            owner=real_person,
            captured_by=self.agent_a,
            status='available',
        )
        real_lead = PropertyLead.objects.create(
            title='Lead Real M17',
            client=real_person,
            pipeline=custom_pipeline,
            stage=custom_stage,
            agent=self.agent_a,
            budget=Decimal('920000.00'),
        )
        real_visit = PropertyVisit.objects.create(
            lead=real_lead,
            visit_property=real_prop,
            agent=self.agent_a,
            scheduled_date=timezone.now() + timedelta(days=1),
            meeting_point='Portaria Real M17',
        )
        real_activity = Activity.objects.create(
            title='Atividade Real M17',
            task_type='call',
            priority='high',
            due_date=timezone.now() + timedelta(hours=2),
            assigned_to=self.agent_a,
            lead=real_lead,
            related_property=real_prop,
        )
        real_tpl = WhatsAppTemplate.objects.create(
            title='Template Real M17',
            category='welcome',
            content='Olá, {primeiro_nome}!',
            created_by=self.agent_a,
        )

        call_command('setup_funnel', stdout=StringIO())
        call_command('seed_ricardo', stdout=StringIO())
        call_command('seed_demo_ricardo', stdout=StringIO())

        custom_pipeline.refresh_from_db()
        custom_stage.refresh_from_db()
        real_person.refresh_from_db()
        real_prop.refresh_from_db()
        real_lead.refresh_from_db()
        real_visit.refresh_from_db()
        real_activity.refresh_from_db()
        real_tpl.refresh_from_db()

        self.assertEqual(custom_pipeline.name, 'Funil Customizado Real M17')
        self.assertEqual(custom_stage.name, 'Etapa Customizada Real M17')
        self.assertEqual(real_person.name, 'Cliente Real M17')
        self.assertEqual(real_prop.title, 'Imóvel Real M17')
        self.assertEqual(real_lead.title, 'Lead Real M17')
        self.assertEqual(real_lead.stage_id, custom_stage.id)
        self.assertEqual(real_visit.meeting_point, 'Portaria Real M17')
        self.assertEqual(real_activity.title, 'Atividade Real M17')
        self.assertEqual(real_tpl.title, 'Template Real M17')


class PropertyProductEnhancementsTests(TestCase):
    """Testes de aceite para código sequencial, mídias, novos campos, equipes e ordenação."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.client = Client()

        self.agent_a = User.objects.create_user(
            username='ppe_agent_a', password='123', first_name='Corretor', last_name='Alfa'
        )
        self.profile_a = UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(
            username='ppe_agent_b', password='123', first_name='Corretor', last_name='Beta'
        )
        self.profile_b = UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.agent_c = User.objects.create_user(
            username='ppe_agent_c', password='123', first_name='Corretor', last_name='Gama'
        )
        self.profile_c = UserProfile.objects.create(user=self.agent_c, role='agent', is_approved=True)

    def tearDown(self):
        from django.core.cache import cache

        cache.clear()

    def test_code_prefix_sequential_generation_and_collision_safety(self):
        self.assertEqual(Property.get_next_code_for_prefix('AP'), 'AP0001')
        Property.objects.create(
            code='AP0001',
            title='Apartamento Inicial',
            property_type='apartment',
            neighborhood='Calhau',
            captured_by=self.agent_a,
        )
        self.assertEqual(Property.get_next_code_for_prefix('AP'), 'AP0002')
        self.assertEqual(Property.get_next_code_for_prefix('CA'), 'CA0001')

        self.client.force_login(self.agent_a)
        res_house = self.client.get(reverse('property_next_code'), {'property_type': 'house'})
        self.assertEqual(res_house.status_code, 200)
        self.assertEqual(res_house.json(), {'prefix': 'CA', 'code': 'CA0001'})

        res_po = self.client.get(reverse('property_next_code'), {'prefix': 'PO'})
        self.assertEqual(res_po.status_code, 200)
        self.assertEqual(res_po.json(), {'prefix': 'PO', 'code': 'PO0001'})

        # Simulação de colisão concorrente na criação automática (retenta até encontrar código livre)
        Property.objects.create(
            code='AP0002',
            title='Apartamento Concorrente',
            property_type='apartment',
            neighborhood='Renascença',
            captured_by=self.agent_b,
        )
        from core.models import PropertyCodeSequence

        with patch.object(
            PropertyCodeSequence,
            'allocate_next_code',
            side_effect=['AP0002', 'AP0003'],
        ) as mocked_next_code:
            res_create = self.client.post(
                reverse('property_create'),
                {
                    'code_prefix': 'AP',
                    'property_type': 'apartment',
                    'transaction_type': 'sale',
                    'title': 'Apartamento Pós-Colisão',
                    'neighborhood': 'Calhau',
                },
            )
        self.assertEqual(res_create.status_code, 302)
        self.assertEqual(mocked_next_code.call_count, 2)
        created_prop = Property.objects.filter(code='AP0003').first()
        self.assertIsNotNone(created_prop)
        self.assertEqual(created_prop.title, 'Apartamento Pós-Colisão')

        # Tentativa de envio manual ('auto_code': '0', 'code': 'AP0001') é ignorada e gera AP0004
        res_manual_ignored = self.client.post(
            reverse('property_create'),
            {
                'auto_code': '0',
                'code_prefix': 'AP',
                'code': 'AP0001',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Código Manual Ignorado',
                'neighborhood': 'Olho d Água',
            },
        )
        self.assertEqual(res_manual_ignored.status_code, 302)
        ignored_prop = Property.objects.get(title='Código Manual Ignorado')
        self.assertEqual(ignored_prop.code, 'AP0004')
        self.assertEqual(Property.objects.filter(code='AP0001').count(), 1)

    def test_property_create_attaches_multiple_images_and_preserves_a13_and_crop_form_structure(self):
        self.client.force_login(self.agent_a)

        # GET /properties/new/ preserva estrutura de crop, 5 abas e x-show sem x-if ocultando input
        res_get = self.client.get(reverse('property_create'))
        self.assertEqual(res_get.status_code, 200)
        html = res_get.content.decode('utf-8')
        self.assertIn('enctype="multipart/form-data"', html)
        self.assertIn('property_image_cropper.js', html)
        self.assertIn('property-crop-modal', html)
        self.assertIn('role="tablist"', html)
        for tab_id in ('basic', 'location', 'features', 'commercial', 'media'):
            self.assertIn(f'data-tab-panel="{tab_id}"', html)
            self.assertIn(f'x-show="activeTab === \'{tab_id}\'"', html)

        media_pos = html.index('id="tab-panel-media"')
        input_pos = html.index('id="property-images-input"')
        self.assertGreater(input_pos, media_pos)
        self.assertNotIn('x-if', html[media_pos:input_pos])

        # Upload com 2 imagens válidas em memória via Pillow
        img1 = make_test_image('capa_teste.jpg')
        img2 = make_test_image('sala_teste.jpg')
        res_ok = self.client.post(
            reverse('property_create'),
            {
                'auto_code': '1',
                'code_prefix': 'AP',
                'code': '',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apartamento Multi Fotos',
                'neighborhood': 'Renascença',
                'images': [img1, img2],
            },
        )
        self.assertEqual(res_ok.status_code, 302)
        prop = Property.objects.get(title='Apartamento Multi Fotos')
        imgs = list(prop.images.order_by('order', 'id'))
        self.assertEqual(len(imgs), 2)
        self.assertTrue(imgs[0].is_featured)
        self.assertFalse(imgs[1].is_featured)

        # Upload corrompido rejeitado com HTTP 400 (A13), sem criar imóvel e com active_tab == 'media'
        bad_img = SimpleUploadedFile('corrompido.jpg', b'nao-eh-uma-imagem-valida', content_type='image/jpeg')
        res_bad = self.client.post(
            reverse('property_create'),
            {
                'auto_code': '1',
                'code_prefix': 'AP',
                'code': '',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apartamento Imagem Corrompida',
                'neighborhood': 'Calhau',
                'images': [bad_img],
            },
        )
        self.assertEqual(res_bad.status_code, 400)
        self.assertFalse(Property.objects.filter(title='Apartamento Imagem Corrompida').exists())
        self.assertEqual(res_bad.context['active_tab'], 'media')

    def test_new_fields_persistence_cep_observations_sun_differentials_and_14_external_features(self):
        self.client.force_login(self.agent_a)

        new_diff_keys = [
            'pets_allowed',
            'near_beach',
            'near_public_transport',
            'near_schools',
            'near_college',
            'near_hospital',
            'near_supermarket',
            'near_gym',
        ]
        all_external_keys = [
            'churrasqueira',
            'espaco_gourmet',
            'piscina',
            'academia',
            'playground',
            'salao_de_jogos',
            'salao_de_festas',
            'quadra_poliesportiva',
            'quintal',
            'varanda_gourmet',
            'varanda',
            'terraco',
            'estacionamento',
            'estacionamento_visitante',
        ]
        observations_text = 'Documentação 100% regularizada e vista mar.'

        res_create = self.client.post(
            reverse('property_create'),
            {
                'auto_code': '1',
                'code_prefix': 'AP',
                'code': '',
                'property_type': 'apartment',
                'transaction_type': 'sale',
                'title': 'Apartamento Completo Fase 7',
                'neighborhood': 'Ponta d Areia',
                'cep': '65075100',
                'observations': observations_text,
                'sun_position': 'afternoon_sun',
                'extra_features': new_diff_keys,
                'external_features': all_external_keys,
            },
        )
        self.assertEqual(res_create.status_code, 302)

        prop = Property.objects.get(title='Apartamento Completo Fase 7')
        self.assertEqual(prop.cep, '65075-100')
        self.assertEqual(prop.zip_code, '65075-100')
        self.assertEqual(prop.observations, observations_text)
        self.assertEqual(prop.sun_position, 'afternoon_sun')
        self.assertFalse(prop.morning_sun)
        self.assertTrue(prop.pets_allowed)
        self.assertTrue(prop.pool)
        self.assertTrue(prop.gym)
        self.assertTrue(prop.gourmet_balcony)
        for key in new_diff_keys:
            self.assertIn(key, prop.extra_features)
        self.assertEqual(len(prop.external_features), 14)
        for key in all_external_keys:
            self.assertIn(key, prop.external_features)

        res_detail = self.client.get(reverse('property_detail', kwargs={'pk': prop.id}))
        self.assertEqual(res_detail.status_code, 200)
        detail_html = res_detail.content.decode('utf-8')
        self.assertIn('65075-100', detail_html)
        self.assertIn(observations_text, detail_html)
        self.assertIn('Sol da Tarde', detail_html)

        diff_map = dict(Property.DIFFERENTIAL_CHOICES)
        for key in new_diff_keys:
            self.assertIn(diff_map[key], detail_html)

        ext_map = dict(Property.EXTERNAL_FEATURE_CHOICES)
        for key in all_external_keys:
            self.assertIn(ext_map[key], detail_html)

    def test_default_my_properties_filter_team_sharing_and_readonly_security(self):
        team_1 = Team.objects.create(name='Equipe Alfa PPE', is_active=True)
        team_2 = Team.objects.create(name='Equipe Beta PPE', is_active=True)

        self.profile_a.team = team_1
        self.profile_a.save(update_fields=['team'])
        self.profile_b.team = team_1
        self.profile_b.save(update_fields=['team'])
        self.profile_c.team = team_2
        self.profile_c.save(update_fields=['team'])

        owner_a = Person.objects.create(
            name='Proprietário Privado PPE',
            phone='(98) 98888-1111',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        prop_priv = Property.objects.create(
            code='PPEPRIV1',
            title='Imóvel Privado Alfa',
            neighborhood='Calhau',
            sale_price=Decimal('600000.00'),
            agreed_commission_rate=Decimal('6.50'),
            owner=owner_a,
            captured_by=self.agent_a,
            share_with_team=False,
        )
        prop_shared = Property.objects.create(
            code='PPESHARE1',
            title='Imóvel Compartilhado Alfa',
            neighborhood='Renascença',
            sale_price=Decimal('850000.00'),
            agreed_commission_rate=Decimal('6.50'),
            owner=owner_a,
            captured_by=self.agent_a,
            share_with_team=True,
            share_owner_contact=False,
        )
        prop_b = Property.objects.create(
            code='PPEBETA1',
            title='Imóvel Próprio Beta',
            neighborhood='Turu',
            sale_price=Decimal('450000.00'),
            captured_by=self.agent_b,
            share_with_team=False,
        )

        # Listagem padrão (scope='mine') como agent_b: retorna apenas prop_b
        self.client.force_login(self.agent_b)
        res_mine = self.client.get(reverse('property_list'))
        self.assertEqual(res_mine.status_code, 200)
        self.assertEqual(res_mine.context['current_scope'], 'mine')
        self.assertEqual(list(res_mine.context['properties']), [prop_b])

        # Filtro Equipe (?scope=team) como agent_b: retorna apenas prop_shared
        res_team_b = self.client.get(reverse('property_list'), {'scope': 'team'})
        self.assertEqual(res_team_b.status_code, 200)
        self.assertEqual(list(res_team_b.context['properties']), [prop_shared])
        self.assertNotIn(prop_priv, list(res_team_b.context['properties']))
        self.assertNotIn(prop_b, list(res_team_b.context['properties']))

        # Detalhe & API somente leitura como agent_b
        res_detail_b = self.client.get(reverse('property_detail', kwargs={'pk': prop_shared.id}))
        self.assertEqual(res_detail_b.status_code, 200)
        self.assertFalse(res_detail_b.context['can_edit_property'])
        self.assertFalse(res_detail_b.context['can_view_commission'])
        self.assertFalse(res_detail_b.context['can_view_owner'])
        self.assertNotContains(res_detail_b, 'Editar Imóvel')
        self.assertNotContains(res_detail_b, '6.50')
        self.assertNotContains(res_detail_b, '6,50')
        self.assertNotContains(res_detail_b, '(98) 98888-1111')

        res_api_b = self.client.get(f'/api/properties/{prop_shared.id}/')
        self.assertEqual(res_api_b.status_code, 200)
        api_payload = res_api_b.json()
        self.assertIsNone(api_payload['owner'])
        self.assertIsNone(api_payload['owner_name'])
        self.assertIsNone(api_payload['agreed_commission_rate'])

        # Bloqueio de escrita (UI + API) para colega da mesma equipe
        self.assertEqual(
            self.client.get(reverse('property_edit', kwargs={'pk': prop_shared.id})).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse('property_edit', kwargs={'pk': prop_shared.id}),
                {'title': 'Tentativa Alteração'},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch(
                f'/api/properties/{prop_shared.id}/',
                data=json.dumps({'title': 'Tentativa Patch'}),
                content_type='application/json',
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(f'/api/properties/{prop_shared.id}/').status_code,
            403,
        )

        # Outro corretor de outra equipe (agent_c): lista de equipe vazia e 404 em detalhe/API
        self.client.force_login(self.agent_c)
        res_team_c = self.client.get(reverse('property_list'), {'scope': 'team'})
        self.assertEqual(res_team_c.status_code, 200)
        self.assertEqual(list(res_team_c.context['properties']), [])
        self.assertEqual(
            self.client.get(reverse('property_detail', kwargs={'pk': prop_shared.id})).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(f'/api/properties/{prop_shared.id}/').status_code,
            404,
        )

    def test_clean_owner_select_optional_labels_and_other_always_last(self):
        import re

        Person.objects.create(
            name='Maria Proprietária',
            phone='(98) 99123-4567',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        self.client.force_login(self.agent_a)
        res = self.client.get(reverse('property_create'))
        self.assertEqual(res.status_code, 200)
        html = res.content.decode('utf-8')

        owner_select_match = re.search(
            r'<select\b[^>]*name="owner"[^>]*>.*?</select>',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(owner_select_match, 'Select name="owner" não encontrado no formulário')
        owner_select_html = owner_select_match.group(0)
        self.assertIn('Maria Proprietária', owner_select_html)
        self.assertNotIn('(98) 99123-4567', owner_select_html)
        self.assertNotIn('(Proprietário)', owner_select_html)

        self.assertIn('(Opcional)', html)
        for _, sun_label in Property.SUN_POSITION_CHOICES:
            self.assertIn(sun_label, html)
        for _, ext_label in Property.EXTERNAL_FEATURE_CHOICES:
            self.assertIn(ext_label, html)

        # Regra global: "Outro / Outros" sempre na última posição
        self.assertEqual(Property.PROPERTY_TYPES[-1], ('other', 'Outro'))
        self.assertEqual(PropertyLead.PROPERTY_TYPES[-1][0], 'other')
        self.assertEqual(Person.CLIENT_TYPES[-1][0], 'partner')
        self.assertIn('Outro', Person.CLIENT_TYPES[-1][1])
        self.assertEqual(
            order_choices_other_last([('b', 'Outro'), ('a', 'Casa'), ('c', 'Apartamento')], alphabetical=True),
            [('c', 'Apartamento'), ('a', 'Casa'), ('b', 'Outro')],
        )


class Wave3ProductAndReportsAcceptanceTests(TestCase):
    """Testes objetivos de aceite da Onda 3: Contatos, Relatórios HTML/XLSX/PDF e Kanban/Match."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.client = Client()

        self.manager = User.objects.create_user(
            username='w3_manager', password='123', first_name='Gestor', last_name='Onda3'
        )
        UserProfile.objects.create(user=self.manager, role='manager', is_approved=True)

        self.agent_a = User.objects.create_user(
            username='w3_agent_a', password='123', first_name='Corretor', last_name='Alfa'
        )
        UserProfile.objects.create(user=self.agent_a, role='agent', is_approved=True)

        self.agent_b = User.objects.create_user(
            username='w3_agent_b', password='123', first_name='Corretor', last_name='Beta'
        )
        UserProfile.objects.create(user=self.agent_b, role='agent', is_approved=True)

        self.pipeline = Pipeline.objects.create(name='Funil Onda 3', is_default=True)
        self.stage_open = Stage.objects.create(
            pipeline=self.pipeline, name='Novo Lead', order=1, stage_type='open'
        )
        self.stage_next = Stage.objects.create(
            pipeline=self.pipeline, name='Em Atendimento', order=2, stage_type='open'
        )

    def tearDown(self):
        from django.core.cache import cache

        cache.clear()

    def test_contacts_form_fields_required_optional_labels_and_js_mask(self):
        import re

        existing = Person.objects.create(
            name='Contato Edição Form',
            phone='(98) 98888-1234',
            document='123.456.789-00',
            cpf='123.456.789-00',
            assigned_agent=self.agent_a,
        )

        def assert_form_contract(html_text, expect_manager_field=False):
            form_match = re.search(
                r'<form\b[^>]*>.*?id="contact-document".*?</form>',
                html_text,
                re.IGNORECASE | re.DOTALL,
            )
            self.assertIsNotNone(form_match, 'Formulário principal de contato não encontrado no HTML.')
            form_html = form_match.group(0)

            self.assertNotIn('name="secondary_phone"', form_html)
            self.assertNotIn('name="cpf"', form_html)
            self.assertIn('name="document"', form_html)
            self.assertIn('function formatCpfCnpj(', html_text)

            required_names = []
            for tag_match in re.finditer(r'<(?:input|select|textarea)\b[^>]*>', form_html, re.IGNORECASE):
                tag = tag_match.group(0)
                if re.search(r'\brequired\b', tag, re.IGNORECASE):
                    name_m = re.search(r'\bname="([^"]+)"', tag)
                    if name_m:
                        required_names.append(name_m.group(1))
            self.assertEqual(set(required_names), {'name', 'phone'})

            expected_optional_labels = [
                'E-mail (Opcional)',
                'CPF/CNPJ (Opcional)',
                'Profissão (Opcional)',
                'Data de nascimento (Opcional)',
                'Tipo de contato (Opcional)',
                'Observações (Opcional)',
                'Base Legal LGPD (Opcional)',
                'Origem do Contato / Canal do Consentimento (Opcional)',
            ]
            if expect_manager_field:
                expected_optional_labels.append('Corretor responsável (Opcional)')
            for lbl in expected_optional_labels:
                self.assertIn(lbl, form_html)

        self.client.force_login(self.agent_a)
        res_agent_new = self.client.get(reverse('contact_create'))
        self.assertEqual(res_agent_new.status_code, 200)
        assert_form_contract(res_agent_new.content.decode('utf-8'), expect_manager_field=False)

        res_agent_edit = self.client.get(reverse('contact_edit', kwargs={'pk': existing.id}))
        self.assertEqual(res_agent_edit.status_code, 200)
        edit_html = res_agent_edit.content.decode('utf-8')
        assert_form_contract(edit_html, expect_manager_field=False)
        self.assertIn('name="document_masked_present"', edit_html)
        self.assertNotIn('123.456.789-00', edit_html)

        self.client.force_login(self.manager)
        res_mgr_new = self.client.get(reverse('contact_create'))
        self.assertEqual(res_mgr_new.status_code, 200)
        assert_form_contract(res_mgr_new.content.decode('utf-8'), expect_manager_field=True)

        res_mgr_edit = self.client.get(reverse('contact_edit', kwargs={'pk': existing.id}))
        self.assertEqual(res_mgr_edit.status_code, 200)
        assert_form_contract(res_mgr_edit.content.decode('utf-8'), expect_manager_field=True)

    def test_contacts_minimal_creation_and_required_validation(self):
        self.client.force_login(self.agent_a)

        res_ok = self.client.post(reverse('contact_create'), {
            'name': 'Contato Somente Nome Telefone',
            'phone': '(98) 99111-2233',
        })
        self.assertEqual(res_ok.status_code, 302)
        person = Person.objects.get(name='Contato Somente Nome Telefone')
        self.assertEqual(person.phone, '(98) 99111-2233')

        res_no_name = self.client.post(reverse('contact_create'), {
            'name': '   ',
            'phone': '(98) 99111-4455',
        })
        self.assertEqual(res_no_name.status_code, 302)
        self.assertFalse(Person.objects.filter(phone='(98) 99111-4455').exists())

        res_no_phone = self.client.post(reverse('contact_create'), {
            'name': 'Contato Sem Telefone',
            'phone': '',
        })
        self.assertEqual(res_no_phone.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Contato Sem Telefone').exists())

        res_edit_no_name = self.client.post(reverse('contact_edit', kwargs={'pk': person.id}), {
            'name': '',
            'phone': '(98) 99111-9999',
        })
        self.assertEqual(res_edit_no_name.status_code, 302)
        person.refresh_from_db()
        self.assertEqual(person.name, 'Contato Somente Nome Telefone')
        self.assertEqual(person.phone, '(98) 99111-2233')

        res_edit_no_phone = self.client.post(reverse('contact_edit', kwargs={'pk': person.id}), {
            'name': 'Nome Alterado Inválido',
            'phone': '  ',
        })
        self.assertEqual(res_edit_no_phone.status_code, 302)
        person.refresh_from_db()
        self.assertEqual(person.name, 'Contato Somente Nome Telefone')
        self.assertEqual(person.phone, '(98) 99111-2233')

    def test_contacts_document_cpf_cnpj_encryption_mask_blind_index_and_secondary_phone_preservation(self):
        from django.db import connection
        from core.crypto import compute_blind_index, decrypt_value as orig_decrypt

        self.client.force_login(self.agent_a)

        # Comprimento inválido rejeitado na criação
        res_invalid = self.client.post(reverse('contact_create'), {
            'name': 'Doc Invalido',
            'phone': '98988880001',
            'document': '12345',
        })
        self.assertEqual(res_invalid.status_code, 302)
        self.assertFalse(Person.objects.filter(name='Doc Invalido').exists())

        # CPF (11 dígitos) -> normalizado, cifrado em repouso e mascarado na ficha
        res_cpf = self.client.post(reverse('contact_create'), {
            'name': 'Pessoa CPF Unico',
            'phone': '98988880002',
            'document': '12345678900',
        })
        self.assertEqual(res_cpf.status_code, 302)
        p_cpf = Person.objects.get(name='Pessoa CPF Unico')
        self.assertEqual(p_cpf.document, '123.456.789-00')
        self.assertEqual(p_cpf.cpf, '123.456.789-00')
        self.assertEqual(p_cpf.document_hash, compute_blind_index('12345678900'))

        with connection.cursor() as cur:
            cur.execute('SELECT document, cpf FROM core_person WHERE id = %s', [p_cpf.id])
            raw_doc_cpf, raw_cpf = cur.fetchone()
        self.assertTrue(raw_doc_cpf.startswith('enc::'))
        self.assertTrue(raw_cpf.startswith('enc::'))
        self.assertNotIn('123.456.789-00', raw_doc_cpf)

        res_det_cpf = self.client.get(reverse('contact_detail', kwargs={'pk': p_cpf.id}))
        self.assertEqual(res_det_cpf.status_code, 200)
        self.assertContains(res_det_cpf, '***.456.789-**')
        self.assertNotContains(res_det_cpf, '123.456.789-00')

        # CNPJ (14 dígitos válidos) -> normalizado, cifrado em repouso e mascarado na ficha
        res_cnpj = self.client.post(reverse('contact_create'), {
            'name': 'Empresa CNPJ Unico',
            'phone': '98988880003',
            'document': '12345678000195',
        })
        self.assertEqual(res_cnpj.status_code, 302)
        p_cnpj = Person.objects.get(name='Empresa CNPJ Unico')
        self.assertEqual(p_cnpj.document, '12.345.678/0001-95')
        self.assertIsNone(p_cnpj.cpf)
        self.assertEqual(p_cnpj.document_hash, compute_blind_index('12345678000195'))

        with connection.cursor() as cur:
            cur.execute('SELECT document FROM core_person WHERE id = %s', [p_cnpj.id])
            raw_doc_cnpj = cur.fetchone()[0]
        self.assertTrue(raw_doc_cnpj.startswith('enc::'))
        self.assertNotIn('12.345.678/0001-95', raw_doc_cnpj)

        res_det_cnpj = self.client.get(reverse('contact_detail', kwargs={'pk': p_cnpj.id}))
        self.assertEqual(res_det_cnpj.status_code, 200)
        self.assertContains(res_det_cnpj, '**.345.678/0001-**')
        self.assertNotContains(res_det_cnpj, '12.345.678/0001-95')

        # Comprimento inválido rejeitado na edição sem sobrescrever documento existente
        res_edit_bad = self.client.post(reverse('contact_edit', kwargs={'pk': p_cnpj.id}), {
            'name': 'Empresa CNPJ Unico',
            'phone': '98988880003',
            'document': '12345',
        })
        self.assertEqual(res_edit_bad.status_code, 302)
        p_cnpj.refresh_from_db()
        self.assertEqual(p_cnpj.document, '12.345.678/0001-95')

        # Busca via blind index HMAC para CPF e CNPJ sem decifrar registros não correspondentes
        for i in range(5):
            Person.objects.create(
                name=f'Contato Ruido {i}',
                phone=f'989877700{i:02d}',
                document=f'999.888.777-{i:02d}',
                assigned_agent=self.agent_a,
            )

        with patch('core.crypto.decrypt_value', wraps=orig_decrypt) as spy_cpf:
            res_search_cpf = self.client.get(reverse('contact_list'), {'q': '12345678900'})
        self.assertEqual(res_search_cpf.status_code, 200)
        self.assertContains(res_search_cpf, 'Pessoa CPF Unico')
        self.assertNotContains(res_search_cpf, 'Empresa CNPJ Unico')
        self.assertLessEqual(spy_cpf.call_count, 2)

        with patch('core.crypto.decrypt_value', wraps=orig_decrypt) as spy_cnpj:
            res_search_cnpj = self.client.get(reverse('contact_list'), {'q': '12.345.678/0001-95'})
        self.assertEqual(res_search_cnpj.status_code, 200)
        self.assertContains(res_search_cnpj, 'Empresa CNPJ Unico')
        self.assertNotContains(res_search_cnpj, 'Pessoa CPF Unico')
        self.assertLessEqual(spy_cnpj.call_count, 2)

        # Preserva secondary_phone histórico no banco ao editar pelo formulário
        p_legacy = Person.objects.create(
            name='Legado Telefone Secundário',
            phone='98988880004',
            secondary_phone='(98) 3222-1100',
            assigned_agent=self.agent_a,
        )
        res_edit_legacy = self.client.post(reverse('contact_edit', kwargs={'pk': p_legacy.id}), {
            'name': 'Legado Atualizado',
            'phone': '98988880099',
            'secondary_phone': '',
        })
        self.assertEqual(res_edit_legacy.status_code, 302)
        p_legacy.refresh_from_db()
        self.assertEqual(p_legacy.name, 'Legado Atualizado')
        self.assertEqual(p_legacy.secondary_phone, '(98) 3222-1100')

    def test_contacts_list_and_detail_phone_icon_and_whatsapp_button(self):
        import re

        self.client.force_login(self.agent_a)
        person = Person.objects.create(
            name='Contato Ícones UI',
            phone='(98) 99123-4567',
            assigned_agent=self.agent_a,
        )

        for res in (
            self.client.get(reverse('contact_list')),
            self.client.get(reverse('contact_list'), HTTP_HX_REQUEST='true'),
        ):
            self.assertEqual(res.status_code, 200)
            html = res.content.decode('utf-8')
            self.assertIsNotNone(
                re.search(
                    r'<i[^>]*data-lucide="phone"[^>]*>.*?</i>\s*<span>\(98\) 99123-4567</span>',
                    html,
                    re.DOTALL,
                ),
                'Listagem de contatos deve exibir ícone data-lucide="phone" ao lado do telefone',
            )
            self.assertIsNotNone(
                re.search(
                    r'<a[^>]*href="https://wa\.me/5598991234567"[^>]*>.*?<i[^>]*data-lucide="message-circle"',
                    html,
                    re.DOTALL,
                ),
                'Listagem de contatos deve exibir botão/ícone distinto para WhatsApp',
            )

        res_detail = self.client.get(reverse('contact_detail', kwargs={'pk': person.id}))
        self.assertEqual(res_detail.status_code, 200)
        detail_html = res_detail.content.decode('utf-8')
        self.assertIsNotNone(
            re.search(
                r'<i[^>]*data-lucide="phone"[^>]*>.*?</i>\s*<span>\(98\) 99123-4567</span>',
                detail_html,
                re.DOTALL,
            )
        )
        self.assertIsNotNone(
            re.search(
                r'<a[^>]*href="https://wa\.me/5598991234567"[^>]*>.*?<i[^>]*data-lucide="message-circle"',
                detail_html,
                re.DOTALL,
            )
        )

    def test_reports_properties_price_sorting_and_headers_across_html_xlsx_pdf(self):
        from io import BytesIO
        import openpyxl
        from reportlab.platypus import SimpleDocTemplate, Table
        from core.services.report_exporter import build_report_data

        owner = Person.objects.create(
            name='Proprietário Relatório W3',
            phone='98991230000',
            document='111.222.333-44',
            client_type='owner',
            assigned_agent=self.agent_a,
        )
        Property.objects.create(
            code='W3P01',
            title='Apartamento Compacto',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('300000.00'),
            rental_price=Decimal('0.00'),
            neighborhood='Calhau',
            owner=owner,
            captured_by=self.agent_a,
            status='available',
        )
        Property.objects.create(
            code='W3P02',
            title='Cobertura Alto Padrão',
            property_type='penthouse',
            transaction_type='sale',
            sale_price=Decimal('1200000.00'),
            rental_price=Decimal('0.00'),
            neighborhood='Ponta d Areia',
            owner=owner,
            captured_by=self.agent_a,
            status='available',
        )
        Property.objects.create(
            code='W3P03',
            title='Sala Comercial Locação',
            property_type='commercial',
            transaction_type='rent',
            sale_price=Decimal('0.00'),
            rental_price=Decimal('4500.00'),
            neighborhood='Renascença',
            owner=owner,
            captured_by=self.agent_a,
            status='available',
        )
        Property.objects.create(
            code='W3P04',
            title='Casa Condomínio',
            property_type='house',
            transaction_type='sale',
            sale_price=Decimal('750000.00'),
            rental_price=Decimal('0.00'),
            neighborhood='Olho d Agua',
            owner=owner,
            captured_by=self.agent_a,
            status='available',
        )

        self.client.force_login(self.manager)

        expected_orders = {
            'price_desc': ['W3P02', 'W3P04', 'W3P01', 'W3P03'],
            'price_asc': ['W3P03', 'W3P01', 'W3P04', 'W3P02'],
        }

        orig_build = SimpleDocTemplate.build

        def cell_plain_text(cell):
            if hasattr(cell, 'getPlainText'):
                return cell.getPlainText()
            if hasattr(cell, 'text'):
                return cell.text
            if isinstance(cell, (list, tuple)):
                return ' '.join(cell_plain_text(item) for item in cell).strip()
            return str(cell)

        def capture_pdf_elements(get_response_fn):
            captured = {'flowables': [], 'tables': []}

            def spy_build(doc_self, flowables, *args, **kwargs):
                for el in flowables:
                    captured['flowables'].append(el)
                    if isinstance(el, Table):
                        captured['tables'].append([
                            [cell_plain_text(cell) for cell in row]
                            for row in el._cellvalues
                        ])
                return orig_build(doc_self, flowables, *args, **kwargs)

            with patch.object(SimpleDocTemplate, 'build', autospec=True, side_effect=spy_build):
                res = get_response_fn()
            return res, captured

        for sort_key, expected_codes in expected_orders.items():
            # 1. build_report_data
            rdata = build_report_data(self.manager, {'dataset': 'properties', 'sort': sort_key})
            self.assertEqual([r[0] for r in rdata['rows']], expected_codes)
            expected_label = 'Maior valor' if sort_key == 'price_desc' else 'Menor valor'
            self.assertIn(f'Ordenação: {expected_label}', rdata['filter_summary'])

            # 2. HTML
            res_html = self.client.get(reverse('reports_index'), {'dataset': 'properties', 'sort': sort_key})
            self.assertEqual(res_html.status_code, 200)
            html = res_html.content.decode('utf-8')
            self.assertIn('Maior valor', html)
            self.assertIn('Menor valor', html)
            self.assertNotIn('Mais caro para o mais barato', html)
            self.assertNotIn('Mais barato para o mais caro', html)
            tbody_start = html.find('<tbody')
            tbody_html = html[tbody_start:] if tbody_start != -1 else html
            positions = [tbody_html.index(code) for code in expected_codes]
            self.assertEqual(positions, sorted(positions), f'Ordenação HTML incorreta para {sort_key}')

            # 3. XLSX
            res_xlsx = self.client.get(reverse('reports_export_excel'), {'dataset': 'properties', 'sort': sort_key})
            self.assertEqual(res_xlsx.status_code, 200)
            wb = openpyxl.load_workbook(BytesIO(res_xlsx.content), data_only=False)
            ws = wb.active
            header_row_idx = next(
                r_idx
                for r_idx in range(1, ws.max_row + 1)
                if [ws.cell(row=r_idx, column=c).value for c in range(1, len(rdata['columns']) + 1)] == rdata['columns']
            )
            xlsx_codes = [
                ws.cell(row=header_row_idx + 1 + idx, column=1).value
                for idx in range(len(expected_codes))
            ]
            self.assertEqual(xlsx_codes, expected_codes, f'Ordenação XLSX incorreta para {sort_key}')

            # 4. PDF
            res_pdf, pdf_captured = capture_pdf_elements(
                lambda sk=sort_key: self.client.get(reverse('reports_export_pdf'), {'dataset': 'properties', 'sort': sk})
            )
            self.assertEqual(res_pdf.status_code, 200)
            self.assertTrue(res_pdf.content.startswith(b'%PDF'))
            data_tables = [tbl for tbl in pdf_captured['tables'] if len(tbl) == len(expected_codes) + 1]
            self.assertTrue(data_tables, 'Tabela de dados não encontrada no PDF de imóveis')
            pdf_table_rows = data_tables[-1]
            pdf_codes = [row[0] for row in pdf_table_rows[1:]]
            self.assertEqual(pdf_codes, expected_codes, f'Ordenação PDF incorreta para {sort_key}')

        # Colunas LGPD removidas e cabeçalho "Cadastrado" (nunca "Cadastrado em") em imóveis e contatos
        for ds in ('properties', 'contacts'):
            rdata = build_report_data(self.manager, {'dataset': ds})
            self.assertIn('Cadastrado', rdata['columns'])
            self.assertNotIn('Cadastrado em', rdata['columns'])
            self.assertNotIn('Doc. Proprietário (LGPD)', rdata['columns'])
            self.assertNotIn('CPF / CNPJ (LGPD)', rdata['columns'])

            res_html = self.client.get(reverse('reports_index'), {'dataset': ds})
            self.assertEqual(res_html.status_code, 200)
            self.assertContains(res_html, 'Cadastrado')
            self.assertNotContains(res_html, 'Cadastrado em')
            self.assertNotContains(res_html, 'Doc. Proprietário')
            self.assertNotContains(res_html, 'CPF / CNPJ (LGPD)')

            res_xlsx = self.client.get(reverse('reports_export_excel'), {'dataset': ds})
            wb = openpyxl.load_workbook(BytesIO(res_xlsx.content), data_only=False)
            ws = wb.active
            sheet_values = [
                str(cell.value)
                for row in ws.iter_rows()
                for cell in row
                if cell.value is not None
            ]
            self.assertIn('Cadastrado', sheet_values)
            self.assertNotIn('Cadastrado em', sheet_values)
            self.assertFalse(any('Doc. Proprietário' in v or 'CPF / CNPJ (LGPD)' in v for v in sheet_values))

            res_pdf, pdf_captured = capture_pdf_elements(
                lambda d=ds: self.client.get(reverse('reports_export_pdf'), {'dataset': d})
            )
            self.assertTrue(res_pdf.content.startswith(b'%PDF'))
            data_tables = [tbl for tbl in pdf_captured['tables'] if len(tbl) >= 2]
            pdf_header = data_tables[-1][0]
            self.assertIn('Cadastrado', pdf_header)
            self.assertNotIn('Cadastrado em', pdf_header)
            self.assertNotIn('Doc. Proprietário (LGPD)', pdf_header)
            self.assertNotIn('CPF / CNPJ (LGPD)', pdf_header)

    def test_reports_xlsx_left_alignment_preserving_a12_b6_and_pdf_filter_summary(self):
        from datetime import date, datetime
        from io import BytesIO
        import openpyxl
        from reportlab.lib.enums import TA_CENTER
        from reportlab.platypus import Paragraph, SimpleDocTemplate
        from core.services.report_exporter import (
            _format_pdf_filter_summary,
            build_report_data,
            export_report_xlsx,
        )

        now = timezone.now()
        person_formula = Person.objects.create(
            name='=SUM(A1:A2)',
            phone='98991110001',
            assigned_agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='ALIGN01',
            title='Imóvel Alinhamento XLSX',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('550000.00'),
            rental_price=Decimal('2500.00'),
            usable_area=Decimal('95.50'),
            bedrooms=3,
            parking_spaces=2,
            neighborhood='Calhau',
            owner=person_formula,
            captured_by=self.agent_a,
            status='available',
        )
        lead = PropertyLead.objects.create(
            title='Lead Alinhamento XLSX',
            client=person_formula,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            budget=Decimal('550000.00'),
            status='open',
        )
        PropertyVisit.objects.create(
            lead=lead,
            visit_property=prop,
            agent=self.agent_a,
            scheduled_date=now + timedelta(days=1),
            status='scheduled',
        )
        Activity.objects.create(
            title='Tarefa Alinhamento XLSX',
            task_type='call',
            priority='high',
            due_date=now + timedelta(days=2),
            assigned_to=self.agent_a,
            lead=lead,
            related_property=prop,
            is_completed=False,
        )

        saw_formula_sanitized = False
        saw_native_date = False
        observed_col_types = set()

        for ds in ('overview', 'leads', 'properties', 'contacts', 'visits', 'tasks'):
            report_data = build_report_data(self.manager, {'dataset': ds})
            xlsx_bytes = export_report_xlsx(report_data, self.manager)
            wb = openpyxl.load_workbook(BytesIO(xlsx_bytes), data_only=False)
            ws = wb.active

            columns = report_data['columns']
            col_types = report_data['col_types']
            excel_rows = report_data['excel_rows']
            self.assertGreater(len(excel_rows), 0)

            header_row_idx = next(
                r_idx
                for r_idx in range(1, ws.max_row + 1)
                if [ws.cell(row=r_idx, column=c).value for c in range(1, len(columns) + 1)] == columns
            )

            for c_idx in range(1, len(columns) + 1):
                hcell = ws.cell(row=header_row_idx, column=c_idx)
                self.assertEqual(hcell.alignment.horizontal, 'left', f'{ds}: cabeçalho {c_idx} deve ser left')

            for r_offset in range(len(excel_rows)):
                excel_r = header_row_idx + 1 + r_offset
                for c_idx, ctype in enumerate(col_types, start=1):
                    observed_col_types.add(ctype)
                    cell = ws.cell(row=excel_r, column=c_idx)
                    self.assertEqual(
                        cell.alignment.horizontal,
                        'left',
                        f'{ds}: célula ({excel_r}, {c_idx}) tipo {ctype} deve ter alinhamento left',
                    )
                    if isinstance(cell.value, str):
                        self.assertFalse(cell.value.startswith('='))
                        if cell.value == "'=SUM(A1:A2)":
                            self.assertEqual(cell.data_type, 's')
                            saw_formula_sanitized = True
                    if ctype in ('date', 'datetime') and isinstance(cell.value, (date, datetime)):
                        self.assertEqual(cell.data_type, 'd')
                        saw_native_date = True

        self.assertEqual(observed_col_types, {'currency', 'int', 'decimal', 'date', 'datetime', 'text'})
        self.assertTrue(saw_formula_sanitized)
        self.assertTrue(saw_native_date)

        # PDF: _format_pdf_filter_summary + build_report_data + export_report_pdf para corretor
        formatted_summary = _format_pdf_filter_summary([
            'Conjunto: Imóveis',
            'Corretor: Corretor Alfa (Minha Carteira)',
            'Período: Todo o histórico',
        ])
        self.assertNotIn('Conjunto:', formatted_summary)
        self.assertNotIn('(Minha Carteira)', formatted_summary)
        self.assertNotIn('(Minha carteira)', formatted_summary)
        self.assertIn('Corretor: Corretor Alfa', formatted_summary)

        agent_report = build_report_data(self.agent_a, {'dataset': 'properties'})
        self.assertFalse(
            any('(minha carteira)' in item.lower() for item in agent_report['filter_summary'])
        )

        orig_build = SimpleDocTemplate.build
        captured_flowables = []

        def spy_build(doc_self, flowables, *args, **kwargs):
            captured_flowables.extend(flowables)
            return orig_build(doc_self, flowables, *args, **kwargs)

        self.client.force_login(self.agent_a)
        with patch.object(SimpleDocTemplate, 'build', autospec=True, side_effect=spy_build):
            res_pdf = self.client.get(reverse('reports_export_pdf'), {'dataset': 'properties'})

        self.assertEqual(res_pdf.status_code, 200)
        self.assertTrue(res_pdf.content.startswith(b'%PDF'))

        filter_paragraphs = [
            el for el in captured_flowables
            if isinstance(el, Paragraph) and 'Filtros aplicados:' in el.text
        ]
        self.assertEqual(len(filter_paragraphs), 1)
        filter_p = filter_paragraphs[0]
        self.assertEqual(filter_p.style.alignment, TA_CENTER)
        self.assertNotIn('Conjunto:', filter_p.text)
        self.assertNotIn('(Minha Carteira)', filter_p.text)
        self.assertNotIn('(Minha carteira)', filter_p.text)
        self.assertIn('Corretor Alfa', filter_p.text)

    def test_kanban_move_stage_closes_drawer_and_toggle_link_oob_sync(self):
        import re
        from pathlib import Path
        from django.conf import settings as django_settings

        client_person = Person.objects.create(
            name='Cliente Match Kanban',
            phone='98991231234',
            assigned_agent=self.agent_a,
        )
        prop = Property.objects.create(
            code='KNB99',
            title='Apartamento Vista Mar Kanban',
            property_type='apartment',
            transaction_type='sale',
            sale_price=Decimal('500000.00'),
            neighborhood='Calhau',
            bedrooms=3,
            usable_area=100,
            captured_by=self.agent_a,
            status='available',
        )
        lead = PropertyLead.objects.create(
            title='Lead Kanban Onda 3',
            client=client_person,
            pipeline=self.pipeline,
            stage=self.stage_open,
            agent=self.agent_a,
            transaction_type='buy',
            property_type='apartment',
            budget=Decimal('550000.00'),
            preferred_location='Calhau',
        )

        self.client.force_login(self.agent_a)

        # Item 11: move_stage retorna close_drawer=True e executeMoveStage fecha o drawer sem GET .../drawer/
        res_move = self.client.post(
            reverse('lead_move_stage', kwargs={'pk': lead.id}),
            data=json.dumps({'stage_id': self.stage_next.id}),
            content_type='application/json',
        )
        self.assertEqual(res_move.status_code, 200)
        move_json = res_move.json()
        self.assertIs(move_json['success'], True)
        self.assertIs(move_json['close_drawer'], True)

        kanban_tpl = (Path(django_settings.BASE_DIR) / 'core' / 'templates' / 'kanban' / 'kanban.html').read_text(
            encoding='utf-8'
        )
        fn_match = re.search(
            r'function executeMoveStage\b.*?(?=</script>)',
            kanban_tpl,
            re.DOTALL,
        )
        self.assertIsNotNone(fn_match, 'Função executeMoveStage não encontrada em kanban.html')
        fn_body = fn_match.group(0)
        self.assertIn("htmx.trigger(document.body, 'refreshKanban')", fn_body)
        self.assertIn('alpineData.leadDrawerOpen = false', fn_body)
        self.assertNotIn('/drawer/', fn_body)

        # Item 12: M3 preservado (GET -> 405) + POST link/unlink retorna #lead-matches-container e OOB #lead-linked-properties-section
        toggle_url = reverse('lead_toggle_property_link', kwargs={'lead_id': lead.id, 'property_id': prop.id})
        self.assertEqual(self.client.get(toggle_url).status_code, 405)

        res_link = self.client.post(toggle_url, {'action': 'link'})
        self.assertEqual(res_link.status_code, 200)
        self.assertTrue(lead.interested_properties.filter(pk=prop.pk).exists())
        link_html = res_link.content.decode('utf-8')
        self.assertIn('id="lead-matches-container"', link_html)
        oob_link_match = re.search(
            r'<div id="lead-linked-properties-section"[^>]*hx-swap-oob="outerHTML"[^>]*>.*$',
            link_html,
            re.DOTALL,
        )
        self.assertIsNotNone(oob_link_match, 'Bloco OOB #lead-linked-properties-section ausente ao vincular')
        oob_link_html = oob_link_match.group(0)
        self.assertIn(f'[{prop.code}]', oob_link_html)
        self.assertIn(prop.title[:20], oob_link_html)

        res_unlink = self.client.post(toggle_url, {'action': 'unlink'})
        self.assertEqual(res_unlink.status_code, 200)
        self.assertFalse(lead.interested_properties.filter(pk=prop.pk).exists())
        unlink_html = res_unlink.content.decode('utf-8')
        self.assertIn('id="lead-matches-container"', unlink_html)
        oob_unlink_match = re.search(
            r'<div id="lead-linked-properties-section"[^>]*hx-swap-oob="outerHTML"[^>]*class="hidden"[^>]*></div>',
            unlink_html,
        )
        self.assertIsNotNone(oob_unlink_match, 'Bloco OOB oculto #lead-linked-properties-section ausente ao desvincular')
        self.assertNotIn(prop.code, oob_unlink_match.group(0))












