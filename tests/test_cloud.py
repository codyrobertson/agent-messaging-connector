"""Run the production service entry point against a disposable local volume."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
import time
import unittest

from agent_connector.core import digest
from agent_connector.host import CHATGPT_CLIENT
import test_system


# Never expose a test listener on the machine's network. Only metadata is faked.
FIXTURE = """
import json, socket, sys
from pathlib import Path
from agent_connector import cimd
original_bind = socket.socket.bind
def local_bind(sock, addr):
    if sock.family == socket.AF_UNIX:
        return original_bind(sock, addr)
    assert addr[0] in ("", "0.0.0.0", "127.0.0.1")
    return original_bind(sock, ("127.0.0.1", addr[1]))
socket.socket.bind = local_bind
cimd.fetch = lambda client: dict(client_id=client, client_name="Example",
    redirect_uris=["https://client.example.test/callback"],
    token_endpoint_auth_method="none")
from agent_connector.cloud import serve
serve(json.loads(sys.argv[1]), Path(sys.argv[2]))
"""


class Cloud(unittest.TestCase):
    http = test_system.System.http
    request = test_system.System.request

    def setUp(self):
        volume = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(volume.cleanup)
        self.root = Path(volume.name)
        (self.root / "host").mkdir(mode=0o700)
        self.env = dict(
            RAILWAY_PUBLIC_DOMAIN="relay.example.org",
            RAILWAY_VOLUME_MOUNT_PATH="/data",
            CLANKER_REDIRECT="https://client.example.test/callback",
            CLANKER_EVENTS="off",
        )

        self.base = "https://" + self.env["RAILWAY_PUBLIC_DOMAIN"]

    def launch(self, *, reject=False, **overrides):
        self.port = test_system.port()
        env = dict(self.env, PORT=str(self.port), **overrides)
        proc = subprocess.Popen(
            [sys.executable, "-c", FIXTURE, json.dumps(env), str(self.root)],
            cwd=test_system.ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True,
        )
        self.addCleanup(self.stop, proc)
        if reject:
            self.assertNotEqual(proc.wait(timeout=6), 0)
            return
        for _ in range(350):
            if proc.poll() is not None:
                self.fail("Cloud service exited before readiness")
            try:
                status, health, _ = self.http("GET", "/health")
                self.assertEqual(status, 200)
                self.assertTrue(health["ok"])
                return proc
            except ConnectionError:
                time.sleep(.03)
        self.fail("Cloud service did not become healthy")

    def stop(self, proc):
        if proc.stdout.closed:
            return ""
        if proc.poll() is None:
            proc.terminate()
        try:
            output, _ = proc.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            self.fail("Cloud service did not stop on SIGTERM")
        return output

    def test_public_routes_and_persistent_restart(self):
        proc = self.launch()
        for path in ("/setup", "/admin", "/admin.js", "/setup.js", "/app.js"):
            self.assertIn(self.http("GET", path)[0], (400, 403, 404), path)
        for path in ("/action", "/admin/invite", "/admin/revoke", "/setup"):
            self.assertIn(self.http("POST", path, {})[0], (400, 403, 404), path)
        status, page, _ = self.http("GET", "/join")
        self.assertEqual(status, 200)
        self.assertIn(self.base + "/mcp", page)
        self.assertIn("ChatGPT Plugins", page)
        self.assertNotIn("<input", page)
        self.assertIn(self.http("GET", "/join", headers={
            "Origin": "https://other.example.test"})[0], (400, 403))
        status, auth, _ = self.http("GET", "/.well-known/oauth-authorization-server")
        self.assertEqual(status, 200)
        self.assertEqual(auth["issuer"], self.base)
        self.assertTrue(auth["client_id_metadata_document_supported"])
        resource = "/.well-known/oauth-protected-resource/mcp"
        status, meta, _ = self.http("GET", resource)
        self.assertEqual(status, 200)
        self.assertEqual(meta["resource"], self.base + "/mcp")
        status, _, headers = self.http("POST", "/mcp", {"jsonrpc": "2.0", "method": "initialize", "id": 1})
        self.assertEqual(status, 401)
        self.assertIn(self.base + resource, headers["WWW-Authenticate"])

        # A real OAuth request must survive replacement of the process and port.
        status, _, req, _, _, _ = self.request(
            scopes=["messages:read"], client_id=CHATGPT_CLIENT,
            redirect_uri=self.env["CLANKER_REDIRECT"],
        )
        self.assertEqual(status, 200)
        self.assertNotIn(req, self.stop(proc))
        self.launch(reject=True, RAILWAY_PUBLIC_DOMAIN="other.example.org")
        self.launch()
        db_file = self.root / "host" / "relay.sqlite3"
        with closing(sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM requests WHERE hash=?",
                                        (digest(req),)).fetchone()[0], 1)

    def test_agent_pair_entrypoint(self):
        """Run the CLI and stdio server against the actual private control socket."""
        import os

        proc = self.launch(CLANKER_EVENTS="on")
        # Substitute only the Docker transport. Use the shipped bridge and operator.
        docker = self.root / "docker"
        docker.write_text(
            "#!" + sys.executable + "\n"
            "import sys\n"
            "assert sys.argv[1:] == ['exec', '-i', '--user', '65532:65532', "
            "'clankernet', 'python', '-B', '-u', '-m', 'agent_connector.remote']\n"
            "sys.path.insert(0, " + repr(str(test_system.ROOT)) + ")\n"
            "from agent_connector.remote import bridge\n"
            "bridge(" + repr(str(self.root / "host/control.sock")) + ")\n"
        )
        docker.chmod(0o700)
        # Never fall through to a real Docker binary.
        env = dict(os.environ, HOME=str(self.root), PATH=str(self.root))
        cmd = [sys.executable, "-m", "agent_connector.pair",
               "--domain", self.env["RAILWAY_PUBLIC_DOMAIN"],
               "--host", "Orchid", "--party", "Juniper"]

        def invoke(args, data=""):
            result = subprocess.run(cmd + args, env=env, input=data, text=True,
                                    capture_output=True, cwd=test_system.ROOT, timeout=15)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            for file in (self.root / "host").glob("*.txt"):
                self.assertNotIn(file.read_text().split()[-1], result.stdout)
            return result.stdout

        first = json.loads(invoke([]))
        self.assertEqual(first["mcp"], self.base + "/mcp")
        self.assertTrue(first["agents"]["host"]["invitation_pending"])
        self.assertTrue(first["agents"]["party"]["invitation_pending"])
        self.stop(proc)
        self.launch(CLANKER_EVENTS="on")
        dialogue = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/call", "params": {"name": "ensure_agent_pair"}},
        ]
        frames = "".join(json.dumps(dict(jsonrpc="2.0", **msg)) + "\n" for msg in dialogue)
        replies = [json.loads(x) for x in invoke(["--stdio"], frames).splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])
        self.assertEqual(json.loads(replies[1]["result"]["content"][0]["text"]), first)
        config = json.loads((self.root / "host/config.json").read_text())
        self.assertEqual(list(config["rooms"]), [first["room"]])

    def test_invalid_pinned_redirect(self):
        self.launch(reject=True, CLANKER_REDIRECT="https://other.example.test/callback")

    rpc = test_system.System.rpc
    call = test_system.System.call

    def test_operator_and_two_oauth_clients(self):
        from unittest.mock import patch
        from urllib.parse import parse_qs, urlsplit
        from agent_connector.remote import sanitized

        proc = self.launch(CLANKER_EVENTS="on")
        bridge = subprocess.Popen(
            [sys.executable, "-c", "from agent_connector.remote import bridge; import sys; bridge(sys.argv[1])",
             str(self.root / "host/control.sock")], cwd=test_system.ROOT, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(bridge.communicate, timeout=5)

        def action(command, room="", base=self.base):
            msg = dict(origin=base, command=command, room=room)
            bridge.stdin.write(json.dumps(msg) + "\n")
            bridge.stdin.flush()
            return json.loads(bridge.stdout.readline())

        self.assertIn("error", action("room", base="https://other.example.test"))
        self.assertFalse(action("status")["rooms"])
        room = action("room")["room"]
        self.assertIn("error", action("copy party", "room-unknown"))
        tokens, ids = [], []
        for role in ["host", "party"]:
            cmd = "copy " + role
            data = action(cmd, room)
            key = data["handoff"].split()[-1]
            with patch("agent_connector.remote.shutil.which", return_value="fixture"), \
                    patch("agent_connector.remote.subprocess.run") as copy:
                visible = sanitized(data, cmd, room, self.base)
                self.assertNotIn(key, json.dumps(visible))
                self.assertTrue(copy.call_args.kwargs["input"].decode().endswith(key + "\n"))
            status, _, req, cookie, p, verifier = self.request(
                client_id=CHATGPT_CLIENT, redirect_uri=self.env["CLANKER_REDIRECT"])
            self.assertEqual(status, 200)
            status, _, headers = self.http("POST", "/oauth/authorize",
                dict(request=req, invitation=key), form=True, headers={"Cookie": cookie, "Origin": self.base})
            self.assertEqual(status, 303)
            code = parse_qs(urlsplit(headers["Location"]).query)["code"][0]
            status, grant, _ = self.http("POST", "/oauth/token", dict(
                grant_type="authorization_code", client_id=CHATGPT_CLIENT,
                redirect_uri=p["redirect_uri"], resource=p["resource"],
                code=code, code_verifier=verifier), form=True)
            self.assertEqual(status, 200)
            token = grant["access_token"]
            tokens.append(token)
            membership = self.call(token, "agent_rooms")
            self.assertEqual([r["id"] for r in membership["rooms"]], [room])
            self.assertFalse(membership["rooms"][0]["broadcast_allowed"])
            ids.append(membership["agent"])
            self.assertEqual(self.rpc(token, "events/list")["result"]["events"][0]["name"], "message.created")
            self.assertIn("error", action(cmd, room))
        for i in range(2):
            self.call(tokens[i], "agent_send", room=room, recipient=ids[1-i],
                      body="Synthetic", idempotency_key="synthetic-test-id")
            self.assertEqual(len(self.call(tokens[1-i], "agent_inbox", room=room)["messages"]), 1)
        self.assertNotIn(key, self.stop(proc))
        self.launch(CLANKER_EVENTS="on")
        self.assertEqual(action("status", room)["status"].count(": connected"), 2)
        action("revoke party", room)
        self.assertEqual(self.http("POST", "/mcp", {}, tokens[1])[0], 401)
        self.assertEqual(self.call(tokens[0], "agent_rooms")["agent"], ids[0])
