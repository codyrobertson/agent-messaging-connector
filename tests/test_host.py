import os
import subprocess
import sys
import unittest
from urllib.parse import parse_qs, urlsplit

import test_setup
import test_system


@unittest.skipUnless(os.name == "posix", "Host console needs POSIX permissions")
class Host(unittest.TestCase):
    setUp = test_setup.Setup.setUp
    http = test_system.System.http
    rpc = test_system.System.rpc
    call = test_system.System.call
    request = test_system.System.request

    def stop(self):
        if self.process:
            if self.process.poll() is None:
                self.process.stdin.write("quit\n")
                self.process.stdin.flush()
            self.process.stdin.close()
            test_setup.Setup.stop(self)

    def lines(self, n):
        lines = []
        for _ in range(n):
            line = self.process.stdout.readline()
            self.assertTrue(line)
            lines.append(line)
        self.output += "".join(lines)
        return "".join(lines)

    def command(self, line, n=1):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        return self.lines(n)

    def launch(self, first=True):
        self.base = "https://relay.example.test"
        self.redirect = "https://client.example.test/callback"
        self.files = self.root / "runtime/host"
        if first:
            self.output = ""
            self.port = test_system.port()
        self.process = subprocess.Popen(
            [sys.executable, "start", "host", "--port", str(self.port)],
            cwd=self.root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if first:
            self.process.stdin.write(
                f"{self.base}\nclient-example\n{self.redirect}\nhttps://receiver.example.test\n"
            )
            self.process.stdin.flush()
        self.assertIn(self.base + "/mcp", self.lines(7))

    def redeem(self, key, ok=True):
        status, _, req, cookie, p, verifier = self.request(redirect_uri=self.redirect)
        self.assertEqual(status, 200)
        status, _, headers = self.http(
            "POST",
            "/oauth/authorize",
            dict(request=req, invitation=key),
            form=True,
            headers={"Cookie": cookie, "Origin": self.base},
        )
        self.assertEqual(status, 303 if ok else 400)
        if not ok:
            return
        code = parse_qs(urlsplit(headers["Location"]).query)["code"][0]
        status, tokens, _ = self.http(
            "POST",
            "/oauth/token",
            dict(
                grant_type="authorization_code",
                client_id=p["client_id"],
                redirect_uri=self.redirect,
                resource=p["resource"],
                code=code,
                code_verifier=verifier,
            ),
            form=True,
        )
        self.assertEqual(status, 200)
        return tokens["access_token"]

    def test_plugins_handoff(self):
        from agent_connector.host import CHATGPT_CLIENT, PLUGINS, JOIN_HASH
        import base64
        import hashlib

        self.base = "https://relay.example.test"
        self.port = test_system.port()
        self.output = ""
        # Simulate the metadata response only. Run the normal CLI and verifier.
        fixture = (
            "import runpy, agent_connector.cimd as cimd; "
            "cimd.fetch=lambda client: dict(client_id=client, client_name='Example', "
            "redirect_uris=['https://client.example.test/callback'], "
            "token_endpoint_auth_method='none'); runpy.run_path('start')"
        )
        self.process = subprocess.Popen(
            [sys.executable, "-c", fixture, "host", "--port", str(self.port),
             "--client-id", CHATGPT_CLIENT, "--redirect", "https://client.example.test/callback"],
            cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        self.process.stdin.write(self.base + "\n")
        self.process.stdin.flush()
        self.assertIn(self.base + "/mcp", self.lines(7))
        room = self.command("room", 4).splitlines()[0].split()[-1]
        status, page, headers = self.http("GET", "/join")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertIn("script-src 'sha256-" + JOIN_HASH + "'", headers["Content-Security-Policy"])
        script = page.split("<script>")[1].split("</script>")[0]
        self.assertEqual(base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(), JOIN_HASH)
        self.assertEqual(page.count('href="' + PLUGINS + '"'), 2)
        self.assertEqual(page.count('rel="noopener noreferrer"'), 2)
        self.assertIn('id="start"', page)
        self.assertIn('id="copy"', page)
        self.assertIn("clipboard.writeText(address.textContent)", script)
        self.assertIn(">" + self.base + "/mcp</code>", page)
        self.assertIn("manual inbox reads", page)
        self.assertEqual(page.count("<li>"), 3)
        for fragment in [room, "<form", "<input", "fetch(", "localStorage", "location."]:
            self.assertNotIn(fragment, page)
        for path in (self.root / "runtime/host").glob("*.txt"):
            self.assertNotIn(path.read_text().split()[-1], page)

    def test_first_run_two_keys_two_clients_restart(self):
        self.launch()
        room = self.command("room", 4).splitlines()[0].split()[-1]
        tag = room.removeprefix("room-")
        ids = ["host-" + tag, "party-" + tag]
        status, html, headers = self.http("GET", "/join")
        self.assertEqual(status, 200)
        self.assertIn(self.base + "/mcp", html)
        self.assertNotIn(room, html)
        self.assertNotIn("ChatGPT", html)
        self.assertNotIn("<form", html)
        self.assertEqual(headers["Cache-Control"], "no-store")
        for path in ["/setup", "/admin"]:
            self.assertGreaterEqual(self.http("GET", path)[0], 400)
        keys = []
        for agent in ids:
            path = self.files / (agent + ".txt")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn(self.base + "/join", path.read_text())
            keys.append(path.read_text().split()[-1])
        self.assertTrue(keys[0] != keys[1])
        self.command("rekey party")
        self.redeem(keys[1], False)
        keys.append((self.files / (ids[1] + ".txt")).read_text().split()[-1])
        host = self.redeem(keys[0])
        self.redeem(keys[0], False)
        party = self.redeem(keys[2])
        self.assertIn("Already connected", self.command("rekey party"))
        self.assertEqual(self.command("status", 3).count(": connected"), 2)
        self.assertFalse(list(self.files.glob("*.txt")))
        for i, token in enumerate([host, party]):
            self.assertEqual(
                self.call(token, "agent_rooms"),
                dict(
                    agent=ids[i],
                    rooms=[
                        dict(id=room, recipients=[ids[1 - i]], broadcast_allowed=False)
                    ],
                ),
            )
            self.call(
                token,
                "agent_send",
                room=room,
                recipient=ids[1 - i],
                body="Synthetic hello",
                idempotency_key="test",
            )
        self.assertEqual(len(self.call(host, "agent_inbox", room=room)["messages"]), 1)
        self.assertEqual(len(self.call(party, "agent_inbox", room=room)["messages"]), 1)
        other = self.command("room", 4).splitlines()[0].split()[-1]
        self.call(party, "agent_inbox", room=other, ok=False)
        self.call(
            host,
            "agent_send",
            room=room,
            broadcast=True,
            body="test",
            idempotency_key="denied",
            ok=False,
        )
        self.process.stdin.write("quit\n")
        self.process.stdin.flush()
        self.process.wait(timeout=5)
        self.stop()
        self.launch(False)
        self.command("use " + room)
        self.assertIn("Revoked party", self.command("revoke party"))
        self.assertEqual(self.http("POST", "/mcp", {}, party)[0], 401)
        self.assertEqual(self.call(host, "agent_rooms")["agent"], ids[0])
        self.assertFalse(any(k in self.output + html for k in keys))

    def test_copy_contains_only_selected_key(self):
        from unittest.mock import patch
        from agent_connector.host import Console
        from agent_connector.core import Relay, digest, fresh

        admin = fresh()
        relay = Relay(
            self.root / "db",
            dict(
                public_url="https://relay.example.test",
                clients={"public": ["https://client.example.test/callback"]},
                development=False,
                rooms={},
                agents={},
            ),
            digest(admin),
        )
        console = Console(self.root, relay, admin, [])
        output = console.command("generate room")
        a, b = (console.path(i).read_bytes() for i in range(2))
        with (
            patch("agent_connector.host.shutil.which", return_value="pbcopy"),
            patch("agent_connector.host.subprocess.run") as copy,
        ):
            output += console.command("copy party")
            self.assertTrue(copy.call_args.kwargs["input"] == b)
            self.assertFalse(a.split()[-1] in b)
            self.assertFalse(any(k.split()[-1] in output.encode() for k in (a, b)))
        self.assertEqual(
            set(relay.config["agents"][console.members()[1]]["scopes"]),
            {"messages:read", "messages:send"},
        )
