"""Tests for the local scanning agent's HTTP surface.

Covers the security-relevant behaviour that the static frontend depends on:
whitelisted static files, same-origin/token injection, the LAN access code,
CORS allowlisting and scan-range validation. No real scan is started.
"""

import http.client
import json
import threading
import unittest

import agent


class AgentHTTPTests(unittest.TestCase):
    def setUp(self):
        self._saved_auth = agent.AUTH_REQUIRED
        self._saved_token = agent.ACCESS_TOKEN
        self._saved_cidr = agent.target_cidr
        self._saved_progress = dict(agent.scan_progress)

        agent.AUTH_REQUIRED = False
        agent.ACCESS_TOKEN = ''
        agent.target_cidr = '192.168.1.0/24'
        agent.set_scan_progress(
            active=False, percent=0, phase='idle', detail='Ready to scan',
            current=0, total=0, devices=0, started_at=None)

        self.server = agent.HTTPServer(('127.0.0.1', 0), agent.AgentHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

        agent.AUTH_REQUIRED = self._saved_auth
        agent.ACCESS_TOKEN = self._saved_token
        agent.target_cidr = self._saved_cidr
        agent.scan_progress.clear()
        agent.scan_progress.update(self._saved_progress)

    def request(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        payload = response.read()
        self.addCleanup(conn.close)
        return response.status, {k.lower(): v for k, v in response.getheaders()}, payload

    # ---------- static dashboard ----------

    def test_dashboard_is_served_with_security_headers(self):
        status, headers, body = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertIn('text/html', headers['content-type'])
        self.assertEqual(headers.get('x-frame-options'), 'SAMEORIGIN')
        self.assertEqual(headers.get('cache-control'), 'no-store')
        self.assertEqual(headers.get('x-content-type-options'), 'nosniff')
        text = body.decode('utf-8')
        self.assertIn('modeLiveBtn', text)
        self.assertIn('__HNS_AGENT_ORIGIN__="http://127.0.0.1:%d"' % self.port, text)

    def test_whitelisted_assets_have_correct_types(self):
        cases = {
            '/css/style.css': 'text/css',
            '/js/script.js': 'application/javascript',
            '/images/favicon.svg': 'image/svg+xml',
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                status, headers, body = self.request('GET', path)
                self.assertEqual(status, 200)
                self.assertIn(expected, headers['content-type'])
                self.assertGreater(len(body), 0)

    def test_unknown_and_traversal_paths_are_404(self):
        for path in ('/nope', '/../agent.py', '/css/../agent.py'):
            with self.subTest(path=path):
                status, headers, body = self.request('GET', path)
                self.assertEqual(status, 404)
                self.assertIn('application/json', headers['content-type'])
                self.assertEqual(json.loads(body)['error'], 'not found')

    def test_js_string_cannot_break_out_of_script(self):
        encoded = agent.AgentHandler._js_string('</script><script>alert(1)</script>')
        self.assertTrue(encoded.startswith('"') and encoded.endswith('"'))
        self.assertNotIn('</script', encoded)
        self.assertIn('<\\/script', encoded)

    def test_status_exposes_scan_progress_snapshot(self):
        status, _, body = self.request('GET', '/status')
        self.assertEqual(status, 200)
        progress = json.loads(body)['progress']
        for key in ('active', 'percent', 'phase', 'detail', 'current', 'total', 'devices'):
            self.assertIn(key, progress)

        agent.set_scan_progress(active=True, percent=52, phase='ports',
                                detail='Checking ports', current=3, total=12,
                                devices=4)
        status, _, body = self.request('GET', '/status')
        self.assertEqual(status, 200)
        progress = json.loads(body)['progress']
        self.assertTrue(progress['active'])
        self.assertEqual(progress['percent'], 52)
        self.assertEqual(progress['phase'], 'ports')
        self.assertEqual(progress['current'], 3)
        self.assertEqual(progress['total'], 12)

        # Progress is clamped to 0-100 so a bad update can never overflow the UI.
        agent.set_scan_progress(percent=250)
        self.assertEqual(agent.scan_progress['percent'], 100)
        agent.set_scan_progress(percent=-10)
        self.assertEqual(agent.scan_progress['percent'], 0)

    # ---------- LAN access code ----------

    def test_api_requires_access_code_in_lan_mode(self):
        agent.AUTH_REQUIRED = True
        agent.ACCESS_TOKEN = 'test-token'

        status, _, _ = self.request('GET', '/status')
        self.assertEqual(status, 401)

        status, _, _ = self.request('GET', '/status', {'X-HNS-Token': 'wrong'})
        self.assertEqual(status, 401)

        status, _, body = self.request('GET', '/status', {'X-HNS-Token': 'test-token'})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['agent'], 'online')

        status, _, body = self.request('GET', '/history?token=test-token')
        self.assertEqual(status, 200)
        self.assertIn('history', json.loads(body))

    def test_dashboard_injects_lan_access_code(self):
        agent.AUTH_REQUIRED = True
        agent.ACCESS_TOKEN = 'test-token'
        status, _, body = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertIn('__HNS_AGENT_TOKEN__="test-token"', body.decode('utf-8'))

    def test_subnet_post_requires_token_and_validates_range(self):
        agent.AUTH_REQUIRED = True
        agent.ACCESS_TOKEN = 'test-token'

        status, _, _ = self.request(
            'POST', '/subnet', {'Content-Type': 'application/json'},
            json.dumps({'cidr': '192.168.1.0/24'}))
        self.assertEqual(status, 401)

        headers = {'Content-Type': 'application/json', 'X-HNS-Token': 'test-token'}

        status, _, body = self.request('POST', '/subnet', headers, '{')
        self.assertEqual(status, 400)

        status, _, body = self.request(
            'POST', '/subnet', headers, json.dumps({'cidr': '8.8.8.0/24'}))
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)['valid'])

        status, _, body = self.request(
            'POST', '/subnet', headers, json.dumps({'cidr': '10.0.0.0/24'}))
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)['valid'])
        self.assertEqual(json.loads(body)['cidr'], '10.0.0.0/24')

    # ---------- CORS ----------

    def test_cors_allows_pages_and_local_origins_only(self):
        status, headers, _ = self.request(
            'GET', '/status', {'Origin': agent.PAGES_ORIGIN})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get('access-control-allow-origin'), agent.PAGES_ORIGIN)

        status, headers, _ = self.request(
            'GET', '/status', {'Origin': 'http://192.168.1.50:8081'})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get('access-control-allow-origin'),
                         'http://192.168.1.50:8081')

        status, headers, _ = self.request(
            'GET', '/status', {'Origin': 'http://127.0.0.1:9000'})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get('access-control-allow-origin'),
                         'http://127.0.0.1:9000')

        status, headers, _ = self.request(
            'GET', '/status', {'Origin': 'https://evil.example'})
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get('access-control-allow-origin'))

    def test_preflight_headers_and_private_network_flag(self):
        status, headers, _ = self.request(
            'OPTIONS', '/status',
            {'Origin': agent.PAGES_ORIGIN,
             'Access-Control-Request-Method': 'GET',
             'Access-Control-Request-Headers': 'x-hns-token'})
        self.assertEqual(status, 204)
        self.assertEqual(headers.get('access-control-allow-origin'), agent.PAGES_ORIGIN)
        self.assertIn('X-HNS-Token', headers.get('access-control-allow-headers', ''))
        self.assertEqual(headers.get('access-control-allow-private-network'), 'true')

        status, headers, _ = self.request(
            'OPTIONS', '/status', {'Origin': 'https://evil.example'})
        self.assertEqual(status, 204)
        self.assertIsNone(headers.get('access-control-allow-origin'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
