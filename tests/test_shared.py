import json
import subprocess
import sys
import unittest
from urllib.parse import urlsplit

import test_setup
import test_system


class Shared(unittest.TestCase):
    setUp = test_setup.Setup.setUp
    stop = test_setup.Setup.stop
    panel = test_setup.Setup.panel

    def launch(self, first):
        args = (
            [
                "--origin",
                "https://relay.example.test",
                "--client-id",
                "client-example",
                "--redirect",
                "https://client.example.test/callback",
                "--events-origin",
                "https://receiver.example.test",
            ]
            if first
            else []
        )
        self.process = subprocess.Popen(
            [sys.executable, "start", "--shared", "--port", str(self.public), *args],
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        info = json.loads(self.process.stdout.readline())
        self.assertEqual(info["mcp"], "https://relay.example.test/mcp")
        self.base = info["setup"][:-6]
        self.port = urlsplit(self.base).port
        self.assertNotEqual(self.port, self.public)
        self.session = ""
        code = (self.root / info["login_file"]).read_text().strip()
        self.session = self.panel("login", code=code)[1]["session"]

    def test_split_listeners_restart_and_events(self):
        self.public = test_system.port()
        self.launch(True)
        self.assertEqual(
            self.panel("room", room="room-one", agents=["peer-one", "peer-two"])[0], 200
        )
        self.assertEqual(test_system.System.http(self, "GET", "/health")[0], 400)
        self.port = self.public
        for path in ("/setup", "/setup.js", "/admin"):
            self.assertGreaterEqual(test_system.System.http(self, "GET", path)[0], 400)
        self.assertEqual(
            test_system.System.http(
                self,
                "POST",
                "/setup",
                {"op": "status"},
                headers={
                    "X-Setup-Session": self.session,
                    "Origin": "https://relay.example.test",
                },
            )[0],
            400,
        )
        status, _, headers = test_system.System.http(
            self, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
        )
        self.assertEqual(status, 401)
        self.assertIn(
            "https://relay.example.test/.well-known/oauth-protected-resource/mcp",
            headers["WWW-Authenticate"],
        )
        meta = test_system.System.http(
            self, "GET", "/.well-known/oauth-protected-resource/mcp"
        )[1]
        self.assertEqual(meta["resource"], "https://relay.example.test/mcp")
        self.stop()
        self.launch(False)
        self.assertEqual(len(self.panel("status")[1]["membership"]), 2)
        self.assertFalse(self.data.exists())
