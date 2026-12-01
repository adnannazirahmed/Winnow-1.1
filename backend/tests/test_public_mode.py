"""Hosted auth and tenant boundaries."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import app as app_module
import public_auth
from supabase_history import SupabaseAnalysisStore
from io import BytesIO


USER_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
USER_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
GUEST = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
GUEST_HEADERS = {'Authorization': 'Bearer guest'}
UPLOAD = json.dumps({'ResourceName': 'GuestPolicy', 'Version': '2012-10-17', 'Statement': [
    {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}
]})


class PublicModeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.mode = mock.patch.object(app_module, 'PUBLIC_MODE', True)
        self.verifier = mock.patch.object(app_module, 'verified_identity', side_effect=lambda token: {
            'a': (USER_A, False), 'b': (USER_B, False), 'guest': (GUEST, True)
        }.get(token))
        self.env = mock.patch.dict(os.environ, {'WINNOW_DATA_ROOT': self.directory.name,
                                                'SUPABASE_URL': 'https://example.supabase.co',
                                                'SUPABASE_ANON_KEY': 'publishable',
                                                'WINNOW_PUBLIC_ORIGIN': 'https://winnow.example'})
        self.storage = mock.patch('supabase_history.SupabaseAnalysisStore._request', return_value=[])
        self.mode.start()
        self.verifier.start()
        self.env.start()
        self.storage.start()
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.storage.stop()
        self.env.stop()
        self.verifier.stop()
        self.mode.stop()
        self.directory.cleanup()

    def test_api_requires_verified_bearer(self):
        self.assertEqual(self.client.get('/api/history').status_code, 401)
        self.assertEqual(self.client.get('/api/history', headers={'Authorization': 'Bearer fake'}).status_code, 401)
        self.assertEqual(self.client.get('/api/history', headers={'Authorization': 'Bearer a'}).status_code, 200)

    def test_history_is_isolated_by_user(self):
        def store_for(user_id, token):
            self.assertEqual(token, 'a' if user_id == USER_A else 'b')
            store = mock.Mock()
            store.list.return_value = [{'id': 1}] if user_id == USER_A else []
            store.get.return_value = {'history': {'id': 1}} if user_id == USER_A else None
            return store
        with mock.patch.object(app_module, 'SupabaseAnalysisStore', side_effect=store_for):
            a = self.client.get('/api/history', headers={'Authorization': 'Bearer a'}).json['runs']
            b = self.client.get('/api/history', headers={'Authorization': 'Bearer b'}).json['runs']
            self.assertEqual(a, [{'id': 1}])
            self.assertEqual(b, [])
            self.assertEqual(self.client.get('/api/history/1', headers={'Authorization': 'Bearer b'}).status_code, 404)

    def test_shared_settings_and_server_aws_scan_are_disabled(self):
        for path in ('/api/settings', '/api/settings/aws', '/api/settings/ai'):
            self.assertEqual(self.client.get(path, headers={'Authorization': 'Bearer a'}).status_code, 503)
        self.assertEqual(self.client.post('/api/scan-account', headers={'Authorization': 'Bearer a'}).status_code, 503)

    def test_cors_allows_only_the_site_origin(self):
        preflight = self.client.options('/api/analyze', headers={'Origin': 'https://winnow.example',
            'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization, content-type'})
        self.assertEqual(preflight.status_code, 204)
        self.assertEqual(preflight.headers['Access-Control-Allow-Origin'], 'https://winnow.example')
        denied = self.client.get('/api/history', headers={'Origin': 'https://attacker.example',
                                                          'Authorization': 'Bearer a'})
        self.assertEqual(denied.status_code, 403)
        self.assertNotIn('Access-Control-Allow-Origin', denied.headers)

    def test_public_site_and_workspace_routes(self):
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertEqual(self.client.get('/signup.html').status_code, 404)
        self.assertEqual(self.client.get('/app/').status_code, 302)
        self.assertEqual(self.client.get('/app/script.js').status_code, 404)

    def test_ai_allowance_fails_closed_when_supabase_is_unavailable(self):
        with app_module.app.test_request_context('/api/analyze'):
            app_module.g.user_id = USER_A
            app_module.g.access_token = 'a'
            with mock.patch.object(app_module.SupabaseAnalysisStore, 'claim_ai_allowance',
                                   side_effect=OSError('offline')):
                self.assertFalse(app_module._claim_public_ai())

    def test_guest_status_does_not_load_an_example_or_allow_history(self):
        self.assertEqual(self.client.get('/api/history', headers=GUEST_HEADERS).status_code, 403)
        self.assertEqual(self.client.get('/api/history/1', headers=GUEST_HEADERS).status_code, 403)
        self.assertEqual(self.client.post('/api/remediate', headers=GUEST_HEADERS).status_code, 403)
        self.assertEqual(self.client.get('/api/guest/status', headers={'Authorization': 'Bearer a'}).status_code, 403)
        self.assertEqual(self.client.get('/api/guest/status').status_code, 401)
        with mock.patch.object(SupabaseAnalysisStore, 'guest_ai_allowance', return_value=5) as allowance:
            for path in ('/api/guest/status', '/api/guest/demo'):
                response = self.client.get(path, headers=GUEST_HEADERS)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json, {'ai_remaining': 5})
        self.assertEqual(allowance.call_args_list, [mock.call(False)] * 2)

    def test_guest_scans_own_input_without_spending_ai_or_saving_history(self):
        with mock.patch.object(SupabaseAnalysisStore, 'claim_scan_allowance',
                               side_effect=[True] * 5 + [False]) as scans, \
             mock.patch.object(SupabaseAnalysisStore, 'guest_ai_allowance', return_value=5) as ai, \
             mock.patch.object(SupabaseAnalysisStore, 'save') as save, \
             mock.patch.object(app_module.ai_detector, 'detect') as detect_ai:
            for _ in range(5):
                response = self.client.post('/api/analyze', headers=GUEST_HEADERS, json={
                    'iam_config': UPLOAD, 'source': 'demo', 'source_name': 'my-policy.json'
                })
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json['summary']['source'], 'upload')
                self.assertEqual(response.json['summary']['source_name'], 'my-policy.json')
                self.assertEqual({v['resource_name'] for v in response.json['vulnerabilities']}, {'GuestPolicy'})
                self.assertEqual(response.json['ai_remaining'], 5)
                self.assertIsNone(response.json['risk_brief'])
                self.assertNotIn('history', response.json)
            sixth = self.client.post('/api/analyze', headers=GUEST_HEADERS, json={'iam_config': UPLOAD})
            self.assertEqual(sixth.status_code, 429)
            self.assertEqual(scans.call_args_list, [mock.call(guest=True)] * 6)
            self.assertEqual(ai.call_args_list, [mock.call(False)] * 5)
            save.assert_not_called()
            detect_ai.assert_not_called()

    def test_guest_empty_input_does_not_return_findings(self):
        with mock.patch.object(SupabaseAnalysisStore, 'claim_scan_allowance', return_value=True), \
             mock.patch.object(SupabaseAnalysisStore, 'guest_ai_allowance', return_value=5):
            blank = self.client.post('/api/analyze', headers=GUEST_HEADERS, json={'iam_config': ''})
            quiet = self.client.post('/api/analyze', headers=GUEST_HEADERS, json={
                'iam_config': {'Version': '2012-10-17', 'Statement': []}
            })
        self.assertEqual(blank.status_code, 400)
        self.assertNotIn('vulnerabilities', blank.json)
        self.assertEqual(quiet.status_code, 200)
        self.assertEqual(quiet.json['vulnerabilities'], [])

    def test_guest_ai_uses_findings_from_submitted_input_and_stops_after_five(self):
        iam_data = app_module.iam_ingest.config_to_iamdata(UPLOAD, 'auto')
        _, findings = app_module._detect_findings(iam_data, 'upload', allow_ai=False)
        finding = findings[0]
        body = {'iam_config': UPLOAD, 'finding_id': finding['id'],
                'finding': {'title': 'Client-controlled title'}}
        with mock.patch.object(SupabaseAnalysisStore, 'guest_ai_allowance', side_effect=[4, 3, 2, 1, 0, -2]) as allowance, \
             mock.patch.object(app_module.remediator, 'get_remediation', return_value={'source': 'ai'}) as remediate:
            invalid = self.client.post('/api/guest/remediate', headers=GUEST_HEADERS, json={'finding_id': 'invalid'})
            self.assertEqual(invalid.status_code, 400)
            allowance.assert_not_called()
            for remaining in range(4, -1, -1):
                response = self.client.post('/api/guest/remediate', headers=GUEST_HEADERS, json=body)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json['ai_remaining'], remaining)
            spent = self.client.post('/api/guest/remediate', headers=GUEST_HEADERS, json=body)
            self.assertEqual(spent.status_code, 429)
            self.assertEqual(spent.json['ai_remaining'], 0)
            self.assertEqual(remediate.call_args_list, [mock.call(finding, repair=False, use_cache=False)] * 5)

    def test_guest_ai_fails_closed_when_supabase_is_unavailable(self):
        with mock.patch.object(SupabaseAnalysisStore, 'guest_ai_allowance', side_effect=OSError), \
             mock.patch.object(app_module.remediator, 'get_remediation') as remediate:
            response = self.client.post('/api/guest/remediate', headers=GUEST_HEADERS,
                                       json={'iam_config': UPLOAD, 'finding_id': 'VULN-0001'})
            self.assertEqual(response.status_code, 503)
            remediate.assert_not_called()


class TokenVerificationTests(unittest.TestCase):
    def test_validated_id_comes_from_auth_response(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                       'SUPABASE_ANON_KEY': 'publishable'}), \
             mock.patch.object(public_auth, 'urlopen', return_value=BytesIO(
                 ('{"id":"' + USER_A + '"}').encode('ascii'))) as send:
            self.assertEqual(public_auth.verified_identity('access-token'), (USER_A, False))
            self.assertEqual(send.call_args.args[0].get_header('Authorization'), 'Bearer access-token')

    def test_guest_identity_comes_from_supabase(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                         'SUPABASE_ANON_KEY': 'publishable'}), \
             mock.patch.object(public_auth, 'urlopen', return_value=BytesIO(
                 ('{"id":"' + GUEST + '","is_anonymous":true}').encode('ascii'))):
            self.assertEqual(public_auth.verified_identity('access-token'), (GUEST, True))

    def test_bad_user_id_and_missing_configuration_fail_closed(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                       'SUPABASE_ANON_KEY': 'publishable'}), \
             mock.patch.object(public_auth, 'urlopen', return_value=BytesIO(b'{"id":"not-a-uuid"}')):
            self.assertIsNone(public_auth.verified_identity('access-token'))
        with mock.patch.dict(os.environ, {'SUPABASE_URL': '', 'SUPABASE_ANON_KEY': ''}):
            self.assertIsNone(public_auth.verified_identity('access-token'))


class SupabaseHistoryTests(unittest.TestCase):
    def test_ai_allowance_uses_authenticated_rpc(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                       'SUPABASE_ANON_KEY': 'publishable'}), \
             mock.patch('supabase_history.urlopen', return_value=BytesIO(b'true')) as send:
            store = SupabaseAnalysisStore(USER_A, 'user-access-token')
            self.assertTrue(store.claim_ai_allowance(3))
            request = send.call_args.args[0]
            self.assertEqual(request.get_header('Authorization'), 'Bearer user-access-token')
            self.assertEqual(request.full_url, 'https://example.supabase.co/rest/v1/rpc/claim_ai_allowance')

    def test_history_request_uses_user_bearer(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                       'SUPABASE_ANON_KEY': 'publishable'}), \
             mock.patch('supabase_history.urlopen', return_value=BytesIO(b'[]')) as send:
            store = SupabaseAnalysisStore(USER_A, 'user-access-token')
            self.assertEqual(store.list(), [])
            request = send.call_args.args[0]
            self.assertEqual(request.get_header('Authorization'), 'Bearer user-access-token')
            self.assertEqual(request.get_header('Apikey'), 'publishable')
            self.assertIn('/rest/v1/analysis_runs?', request.full_url)

    def test_insert_sets_owner_and_keeps_payload(self):
        with mock.patch.dict(os.environ, {'SUPABASE_URL': 'https://example.supabase.co',
                                       'SUPABASE_ANON_KEY': 'publishable'}):
            store = SupabaseAnalysisStore(USER_A, 'user-access-token')
            with mock.patch.object(store, '_request', return_value=[{'id': 9, 'source': 'upload'}]) as send:
                metadata = store.save({'summary': {'source': 'upload', 'source_name': 'Policy'},
                                       'vulnerabilities': []})
                self.assertEqual(metadata['id'], 9)
                record = send.call_args.kwargs['body']
                self.assertEqual(record['user_id'], USER_A)
                self.assertEqual(record['payload']['summary']['source_name'], 'Policy')
