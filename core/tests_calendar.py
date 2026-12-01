from unittest.mock import patch, MagicMock
from datetime import timedelta
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.utils import timezone
from core.models import (
    Person, Property, PropertyLead, Pipeline, Stage,
    PropertyVisit, CalendarIntegration, UserProfile
)


class CalendarSyncTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='corretor_test', email='test@example.com', password='123')
        UserProfile.objects.create(user=self.user, role='agent', is_approved=True)
        self.client_obj = Person.objects.create(name='Cliente Teste', phone='(98) 98111-2222', email='cliente@teste.com')
        self.property_obj = Property.objects.create(
            code='APT-100',
            title='Apartamento Luxo',
            neighborhood='Renascença',
            city='São Luís',
            state='MA',
            sale_price=800000.00
        )
        self.pipeline = Pipeline.objects.create(name='Padrão')
        self.stage = Stage.objects.create(pipeline=self.pipeline, name='Visita Agendada', order=1)
        self.lead = PropertyLead.objects.create(
            title='Lead Teste',
            client=self.client_obj,
            pipeline=self.pipeline,
            stage=self.stage,
            agent=self.user
        )

        # Configura integração do usuário
        self.integration = CalendarIntegration.objects.create(
            user=self.user,
            google_connected=True,
            google_access_token='fake_access_token',
            google_refresh_token='fake_refresh_token'
        )

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_post_save_signal_creates_google_event(self, mock_get_service):
        mock_service = MagicMock()
        mock_get_service.return_value = (mock_service, self.integration)
        mock_events = MagicMock()
        mock_service.events.return_value = mock_events
        mock_insert = MagicMock()
        mock_events.insert.return_value = mock_insert
        mock_insert.execute.return_value = {'id': 'google_evt_12345'}

        # Criar visita dispara o post_save signal no commit
        with self.captureOnCommitCallbacks(execute=True):
            visit = PropertyVisit.objects.create(
                lead=self.lead,
                visit_property=self.property_obj,
                agent=self.user,
                scheduled_date=timezone.now() + timedelta(days=1),
                status='confirmed'
            )

        # Recarrega visita do banco e confirma id do evento
        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'google_evt_12345')
        mock_events.insert.assert_called_once()

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_post_save_signal_updates_google_event(self, mock_get_service):
        mock_service = MagicMock()
        mock_get_service.return_value = (mock_service, self.integration)
        mock_events = MagicMock()
        mock_service.events.return_value = mock_events
        mock_patch = MagicMock()
        mock_events.patch.return_value = mock_patch
        mock_patch.execute.return_value = {'id': 'google_evt_existing'}

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.property_obj,
            agent=self.user,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
            google_event_id='google_evt_existing'
        )

        with self.captureOnCommitCallbacks(execute=True):
            visit.meeting_point = 'Portaria Torre B'
            visit.save()

        mock_events.patch.assert_called()

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_post_delete_signal_removes_google_event(self, mock_get_service):
        mock_service = MagicMock()
        mock_get_service.return_value = (mock_service, self.integration)
        mock_events = MagicMock()
        mock_service.events.return_value = mock_events
        mock_delete = MagicMock()
        mock_events.delete.return_value = mock_delete
        mock_delete.execute.return_value = {}

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.property_obj,
            agent=self.user,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
            google_event_id='evt_to_delete_999'
        )

        with self.captureOnCommitCallbacks(execute=True):
            visit.delete()
        mock_events.delete.assert_called_with(calendarId='primary', eventId='evt_to_delete_999')

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_ical_feed_endpoint(self, mock_get_service):
        mock_get_service.return_value = (None, None)
        # Cria visita para o usuário
        PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.property_obj,
            agent=self.user,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed'
        )

        client = Client()
        url = f'/visits/feed/{self.integration.ical_token}.ics'
        response = client.get(url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/calendar; charset=utf-8')
        content = response.content.decode('utf-8')
        self.assertIn('BEGIN:VCALENDAR', content)
        self.assertIn('APT-100', content)
        self.assertIn('Cliente Teste', content)
        self.assertIn('END:VCALENDAR', content)

    def test_visit_schedule_view_renders_calendar_sync_bar(self):
        client = Client()
        client.force_login(self.user)
        response = client.get('/visits/')

        self.assertEqual(response.status_code, 200)
        content = response.content.decode('utf-8')
        self.assertIn('Sincronização Automática de Agenda', content)
        self.assertIn('Google Agenda Conectado ✓', content)
        self.assertIn('Sincronizar com Apple Calendário', content)

    @patch('core.calendar_sync.get_calendar_service_for_user')
    def test_a21_deterministic_event_id_409_patch_and_select_for_update_lock(self, mock_get_service):
        from types import SimpleNamespace
        from core.calendar_sync import _build_deterministic_event_id, sync_visit_to_google

        class Dummy409Error(Exception):
            def __init__(self):
                super().__init__('Conflict 409')
                self.resp = SimpleNamespace(status=409)

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.property_obj,
            agent=self.user,
            scheduled_date=timezone.now() + timedelta(days=1),
            status='confirmed',
        )
        expected_id = _build_deterministic_event_id(visit.pk, self.user.pk)

        mock_service = MagicMock()
        mock_events = MagicMock()
        mock_service.events.return_value = mock_events
        mock_events.insert.return_value.execute.side_effect = Dummy409Error()
        mock_events.patch.return_value.execute.return_value = {'id': expected_id}
        mock_get_service.return_value = (mock_service, self.integration)

        with patch.object(
            PropertyVisit.objects,
            'select_for_update',
            wraps=PropertyVisit.objects.select_for_update,
        ) as spy_lock:
            result_id = sync_visit_to_google(visit.pk)

        self.assertGreaterEqual(spy_lock.call_count, 1)
        self.assertEqual(result_id, expected_id)
        mock_events.insert.assert_called_once()
        insert_body = mock_events.insert.call_args.kwargs['body']
        self.assertEqual(insert_body['id'], expected_id)
        mock_events.patch.assert_called_once()
        self.assertEqual(mock_events.patch.call_args.kwargs['calendarId'], 'primary')
        self.assertEqual(mock_events.patch.call_args.kwargs['eventId'], expected_id)

        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, expected_id)

    def test_a21_reassignment_deletion_failure_persists_pending_and_resolves_later(self):
        from core.calendar_sync import resolve_pending_calendar_deletions
        from core.models import PendingCalendarDeletion

        new_agent = User.objects.create_user(
            username='corretor_novo_a21',
            email='novo@example.com',
            password='123',
        )
        UserProfile.objects.create(user=new_agent, role='agent', is_approved=True)
        new_integration = CalendarIntegration.objects.create(
            user=new_agent,
            google_connected=True,
            google_access_token='new_token',
            google_refresh_token='new_refresh',
        )

        visit = PropertyVisit.objects.create(
            lead=self.lead,
            visit_property=self.property_obj,
            agent=self.user,
            scheduled_date=timezone.now() + timedelta(days=2),
            status='confirmed',
            google_event_id='evt-prev-agent-a21',
        )

        mock_prev_service = MagicMock()
        mock_prev_service.events.return_value.delete.return_value.execute.side_effect = RuntimeError('Google API 503')
        mock_new_service = MagicMock()
        mock_new_service.events.return_value.insert.return_value.execute.return_value = {'id': 'evt-new-agent-a21'}

        def _svc_for(u):
            if u.id == self.user.id:
                return (mock_prev_service, self.integration)
            if u.id == new_agent.id:
                return (mock_new_service, new_integration)
            return (None, None)

        with patch('core.calendar_sync.get_calendar_service_for_user', side_effect=_svc_for):
            with self.captureOnCommitCallbacks(execute=True):
                visit.agent = new_agent
                visit.save()

        pending = PendingCalendarDeletion.objects.filter(
            user=self.user,
            visit=visit,
            google_event_id='evt-prev-agent-a21',
            reason='agent_reassignment',
            resolved=False,
        ).first()
        self.assertIsNotNone(pending)
        self.assertIn('Google API 503', pending.last_error)

        visit.refresh_from_db()
        self.assertEqual(visit.google_event_id, 'evt-new-agent-a21')

        # Quando a API volta, resolve_pending_calendar_deletions remove o evento antigo e marca resolved=True
        mock_prev_service_ok = MagicMock()
        mock_prev_service_ok.events.return_value.delete.return_value.execute.return_value = {}
        with patch('core.calendar_sync.get_calendar_service_for_user', return_value=(mock_prev_service_ok, self.integration)):
            resolved_count = resolve_pending_calendar_deletions(self.user)

        self.assertEqual(resolved_count, 1)
        mock_prev_service_ok.events.return_value.delete.assert_called_once_with(
            calendarId='primary',
            eventId='evt-prev-agent-a21',
        )
        pending.refresh_from_db()
        self.assertTrue(pending.resolved)
        self.assertIsNotNone(pending.resolved_at)

