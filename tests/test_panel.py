"""Exercise the host dashboard on a fresh loopback port without real rooms."""
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from agent_connector.core import Relay, digest, fresh
from agent_connector.host import Console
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
        for path in ("/", "/app.js", "/orbs.js", "/three.js", "/three.LICENSE"):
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


class LivePanelTests(unittest.TestCase):
    """A real room console served locally from a disposable SQLite database."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        config = dict(public_url="https://relay.example.test", development=False,
                      clients={"client": ["https://client.example.test/callback"]},
                      rooms={}, agents={})
        admin = fresh()
        self.relay = Relay(root / "relay.sqlite3", config, digest(admin))
        self.console = Console(root, self.relay, admin, [])
        server, url = start_panel(self.console)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = urlsplit(url)
        self.headers = {"Origin": "http://" + self.url.netloc,
                        "X-Panel": self.url.fragment, "Content-Type": "application/json"}
        self.room = ""

    def post(self, path, data, headers=None):
        conn = HTTPConnection("127.0.0.1", self.url.port, timeout=4)
        self.addCleanup(conn.close)
        conn.request("POST", path, json.dumps(data), headers or self.headers)
        response = conn.getresponse()
        self.addCleanup(response.close)
        return response

    def action(self, command, expected=200, **kwargs):
        response = self.post("/action", dict(command=command, room=self.room, **kwargs))
        self.assertEqual(response.status, expected)
        body = response.read().decode()
        self.assertNotIn(self.url.fragment, body)
        result = json.loads(body)
        if expected == 200 and command == "room":
            self.room = result["room"]
            self.assertTrue(self.room)
            for role in (0, 1):
                key = self.console.path(role).read_text().split()[-1]
                self.assertFalse(key in body, "Sensitive invitation in panel response")
        return result

    def test_authenticated_events_pause_resume_and_lock(self):
        self.action("room")
        for headers in ({"Origin": self.headers["Origin"]},
                        dict(self.headers, **{"X-Panel": "invalid"}),
                        dict(self.headers, Origin="https://other.example.test")):
            self.assertEqual(self.post("/events", {}, headers).status, 403)
        stream = self.post("/events", {})
        self.assertEqual(stream.status, 200)
        self.assertEqual(stream.getheader("Content-Type"), "text/event-stream")
        self.assertEqual(stream.getheader("Cache-Control"), "no-store")

        def revision():
            self.assertEqual(stream.readline(), f"data: {self.relay.revision}\n".encode())
            self.assertEqual(stream.readline(), b"\n")

        revision()
        initial = self.relay.revision
        self.action("status")
        self.assertEqual(initial, self.relay.revision)
        for command, paused, control in (("pause", True, "resume"), ("resume", False, "pause")):
            result = self.action(command)
            self.assertEqual(self.relay.paused(self.room), paused)
            self.assertIn(f'data-command="{control}"', result["html"])
            revision()
        self.assertTrue(self.action("lock")["locked"])
        self.action("status", expected=403)
        self.action("pause", expected=403)
        self.assertFalse(self.relay.paused(self.room))
        self.assertEqual(self.post("/events", {}).status, 403)
        self.relay.changed()
        self.assertEqual(stream.readline(), b"")

    def test_rename_escapes_and_preserves_membership(self):
        self.action("room")
        members = list(self.console.members())
        result = self.action("rename", names=[' <b>First</b> ', 'A & "B"'])
        for html in (result["html"], self.action("status")["html"]):
            self.assertNotIn("<b>First</b>", html)
            self.assertIn("&lt;b&gt;First&lt;/b&gt;", html)
            self.assertIn("A &amp; &quot;B&quot;", html)
        self.assertEqual(self.console.members(), members)
        for names in [["same", "SAME "], ["a\nb", "two"], ["", "two"], ["x"*27, "two"]]:
            self.action("rename", expected=400, names=names)
        self.assertIn("&lt;b&gt;First&lt;/b&gt;", self.action("status")["html"])

    def test_next_refresh_tracks_expiry_without_a_new_commit(self):
        start = 20000 * 86400 + 3600
        with patch("time.time", return_value=start) as clock:
            new = self.action("room")
            self.assertEqual(new["next"], 600)
            self.assertIn('data-command="copy party"', new["html"])
            revision = self.relay.revision
            clock.return_value += 599
            self.assertEqual(self.action("status")["next"], 1)
            clock.return_value += 1
            expired = self.action("status")
            self.assertGreater(expired["next"], 600)
            self.assertNotIn('data-command="copy party"', expired["html"])
            self.assertIn('data-command="rekey party"', expired["html"])
            self.assertEqual(self.relay.revision, revision)
            replaced = self.action("rekey party")
            self.assertEqual(replaced["next"], 600)
            self.assertIn('data-command="copy party"', replaced["html"])
            self.assertNotIn('data-command="copy host"', replaced["html"])
