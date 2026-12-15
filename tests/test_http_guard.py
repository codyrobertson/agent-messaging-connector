"""Synthetic HTTP boundary checks. No production requests or live grants."""
import http.client
import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from agent_connector.core import Denied
from agent_connector.server import build_server


class HttpGuard(unittest.TestCase):
    def setUp(self):
        self.relay = SimpleNamespace(config={
            'public_url': 'https://relay.example.test', 'development': False,
        })
        self.server = build_server(self.relay, ('127.0.0.1', 0), admin_enabled=False)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)

    def get(self, path, headers=None, method='GET'):
        c = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            c.request(method, path, headers=headers or {})
            r = c.getresponse()
            return r.status, r.headers, r.read()
        finally:
            c.close()

    def test_issuer_and_headers_ignore_forwarded_host(self):
        status, headers, data = self.get('/.well-known/oauth-authorization-server', {
            'X-Forwarded-Host': 'other.example.test',
            'X-Forwarded-Proto': 'http',
        })
        self.assertEqual(status, 200)
        self.assertIn(b'https://relay.example.test/oauth/authorize', data)
        self.assertNotIn(b'other.example.test', data)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        self.assertIn('max-age=', headers['Strict-Transport-Security'])
        self.assertNotIn('Python', headers['Server'])
        status, headers, data = self.get('/health', method='PRIVATE-CANARY')
        self.assertEqual(status, 501)
        self.assertNotIn(b'PRIVATE-CANARY', data)

    def test_forwarding_cannot_reset_oauth_budget(self):
        def invalid_request(_):
            raise Denied()

        self.relay.start = invalid_request
        # Use an exact whole-second step above the server's initial clock sample.
        with patch('agent_connector.server.monotonic', return_value=int(time.monotonic()) + 1) as clock:
            for i in range(60):
                self.assertEqual(self.get('/oauth/authorize?state=' + str(i),
                                          {'X-Forwarded-For': str(i)})[0], 400)
            status, headers, _ = self.get('/oauth/authorize')
            self.assertEqual(status, 429)
            self.assertEqual(headers['Retry-After'], '1')
            self.assertEqual(self.get('/health')[0], 200)
            self.assertEqual(self.get('/oauth/authorize', method='POST')[0], 400)
            clock.return_value += 1
            self.assertEqual(self.get('/oauth/authorize')[0], 400)

    def test_concurrent_discovery_leaves_other_routes_responsive(self):
        barrier = threading.Barrier(5)
        finish = threading.Event()

        def wait_for_metadata(_):
            barrier.wait(timeout=3)
            finish.wait(timeout=5)
            raise Denied()

        self.relay.start = wait_for_metadata
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(self.get, '/oauth/authorize') for _ in range(4)]
            try:
                barrier.wait(timeout=3)
                status, headers, _ = self.get('/oauth/authorize')
                self.assertEqual(status, 503)
                self.assertTrue(headers['Retry-After'])
                self.assertEqual(self.get('/health')[0], 200)
            finally:
                finish.set()
            for job in jobs:
                self.assertEqual(job.result()[0], 400)

    def test_ambiguous_and_truncated_requests_rejected(self):
        hits = []
        self.relay.revoke_token = lambda _: hits.append(True)
        self.server.input_deadline = .25
        for bad in (b'Content-Length: 3\r\nContent-Length: 3',
                    b'Transfer-Encoding: identity\r\nContent-Length: 3',
                    b'Origin: https://relay.example.test\r\nOrigin: null\r\nContent-Length: 3',
                    b'Content-Length: 4'):
            with self.subTest(bad=bad), socket.create_connection(self.server.server_address, timeout=3) as s:
                s.sendall(b'POST /oauth/revoke HTTP/1.1\r\nHost: relay.example.test\r\n'
                          b'Content-Type: application/x-www-form-urlencoded\r\n'
                          + bad + b'\r\n\r\na=b')
                self.assertIn(b'400 ', s.recv(1024))
        self.assertEqual(hits, [])

    def test_internal_errors_stay_private(self):
        def unavailable(_):
            raise RuntimeError('PRIVATE-CANARY')

        self.relay.start = unavailable
        with patch('sys.stderr') as errors:
            status, _, data = self.get('/oauth/authorize?state=PRIVATE-CANARY')
            self.assertEqual(status, 503)
            self.assertNotIn(b'PRIVATE-CANARY', data)
            errors.write.assert_not_called()

    def test_worker_not_ready(self):
        self.server.ready = lambda: False
        self.assertEqual(self.get('/health')[0], 503)
        self.server.ready = lambda: True
        self.assertEqual(self.get('/health')[0], 200)
