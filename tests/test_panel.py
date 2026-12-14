"""Exercise the host dashboard on a fresh loopback port without real rooms."""
from http.client import HTTPConnection
import json
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit

from agent_connector.panel import start_panel


class PanelTests(unittest.TestCase):
    def setUp(self):
        config = {"rooms": {}, "public_url": "https://relay.example.test"}
        self.calls = []

        def command(line):
            self.calls.append(line)
            return "No rooms yet."

        console = SimpleNamespace(selected=None, relay=SimpleNamespace(config=config),
                                  command=command)
        server, url = start_panel(console)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.assertEqual(server.server_address[0], "127.0.0.1")
        self.url = urlsplit(url)
        self.assertFalse(self.url.query)
        self.assertTrue(self.url.fragment)
        self.headers = {"Origin": "http://" + self.url.netloc,
                        "X-Panel": self.url.fragment,
                        "Content-Type": "application/json"}

    def request(self, path, command=None, headers=None):
        conn = HTTPConnection("127.0.0.1", self.url.port, timeout=4)
        try:
            if command is None:
                conn.request("GET", path)
            else:
                body = json.dumps({"command": command, "room": ""})
                conn.request("POST", path, body, headers or self.headers)
            response = conn.getresponse()
            data = response.read().decode()
            self.assertNotIn(self.url.fragment, data)
            return response.status, data
        finally:
            conn.close()

    def test_static_assets_and_status(self):
        for path in ("/", "/app.js"):
            code, data = self.request(path)
            self.assertEqual(code, 200)
            self.assertTrue(data)
        code, data = self.request("/action", "status")
        self.assertEqual(code, 200)
        result = json.loads(data)
        self.assertEqual(result["rooms"], [])
        self.assertEqual(result["join"], "https://relay.example.test/join")

    def test_deny_untrusted_actions(self):
        for key, value in [("X-Panel", None), ("X-Panel", "wrong"),
                           ("Origin", None), ("Origin", "https://other.example.test"),
                           ("Host", "other.example.test")]:
            with self.subTest(header=key, missing=value is None):
                headers = self.headers.copy()
                if value is None:
                    headers.pop(key)
                else:
                    headers[key] = value
                self.assertGreaterEqual(self.request("/action", "room", headers)[0], 400)
        self.assertNotIn("room", self.calls)

    def test_console_escape_is_rejected(self):
        for command in ("quit", "room\nrevoke party", "copy everyone"):
            with self.subTest(command=command):
                self.assertGreaterEqual(self.request("/action", command)[0], 400)
                self.assertNotIn(command, self.calls)
