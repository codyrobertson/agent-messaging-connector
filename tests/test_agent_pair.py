import base64
import io
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from agent_connector.core import Denied, Relay, challenge, digest, fresh
from agent_connector.host import Console
from agent_connector.pair import ensure_pair, stdio, target
from agent_connector.panel import perform


ORIGIN = "https://relay.example.test"
NAMES = ["Orchid", "Juniper"]
CALLBACK = "https://receiver.example.test"
REDIRECT = "https://client.example.test/return"


class PairTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "local"
        self.admin = fresh()
        config = dict(public_url=ORIGIN, agents={}, rooms={}, development=False,
                      clients={"demo": [REDIRECT]})
        self.relay = Relay(root / "relay.sqlite3", config, digest(self.admin))
        self.console = Console(root, self.relay, self.admin, [CALLBACK])
        self.calls = []

    def control(self, data):
        self.assertEqual(data["origin"], ORIGIN)
        self.calls.append(data["command"])
        return perform(self.console, data["command"], data["room"], transfer=True,
                       names=data.get("names"))

    def run_pair(self):
        return ensure_pair(self.control, ORIGIN, NAMES, self.state)

    def authorize(self, role):
        invitation = self.console.path(role).read_text().split()[-1]
        verifier = fresh()
        client = dict(client_id="demo", redirect_uri=REDIRECT, resource=ORIGIN + "/mcp")
        auth = dict(**client, response_type="code", code_challenge_method="S256",
                    code_challenge=challenge(verifier), state=fresh(),
                    scope="messages:send messages:read events:subscribe")
        result = self.relay.approve(self.relay.start(auth), invitation)
        with self.assertRaises(Denied):
            self.relay.approve(self.relay.start(auth), invitation)
        code = parse_qs(urlsplit(result).query)["code"][0]
        return self.relay.exchange(dict(**client, grant_type="authorization_code",
                                        code_verifier=verifier, code=code))["access_token"]

    def test_separate_identities_and_event_routing(self):
        unrelated = perform(self.console, "room", "")["room"]
        result = self.run_pair()
        self.assertEqual(self.run_pair(), result)
        self.assertEqual(self.calls.count("room"), 1)
        self.assertNotIn(unrelated, json.dumps(result))
        for role in (0, 1):
            key = self.console.path(role).read_text().split()[-1]
            self.assertNotIn(key, json.dumps(result))
            self.assertNotIn(key, next(self.state.iterdir()).read_text())
        room = result["room"]
        agents = [result["agents"][r]["id"] for r in ("host", "party")]
        tokens = [self.authorize(i) for i in (0, 1)]
        deliveries = []

        def receive(url, secret, subscription, event_id, payload, development):
            if payload.get("type") == "verification":
                return 200, json.dumps({"challenge": payload["challenge"]}).encode()
            deliveries.append((url, payload))
            return 204, b""

        for i, token in enumerate(tokens):
            self.assertEqual(self.relay.rooms(token), dict(agent=agents[i], rooms=[
                dict(id=room, recipients=[agents[1-i]], broadcast_allowed=False)]))
            secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
            self.relay.subscribe(token, room, CALLBACK + "/" + str(i), secret, receive)
            with self.assertRaises(Denied):
                self.relay.subscribe(token, unrelated, CALLBACK + "/other", secret, receive)
            with self.assertRaises(Denied):
                self.relay.send(token, room, "self", "self", recipient=agents[i])
            with self.assertRaises(Denied):
                self.relay.send(token, room, "all", "all", broadcast=True)

        for i, token in enumerate(tokens):
            args = token, room, "ping", "once", agents[1-i]
            sent = self.relay.send(*args)
            self.assertEqual(sent, self.relay.send(*args))
            mid = sent["messages"][0]["message_id"]
            self.assertTrue(self.relay.dispatch_one(receive))
            self.assertFalse(self.relay.dispatch_one(receive))
            url, event = deliveries[i]
            self.assertEqual(url, CALLBACK + "/" + str(1-i))
            self.assertEqual(event["name"], "message.created")
            self.assertEqual(event["data"]["message_id"], mid)
            self.assertEqual(event["data"]["sender"], agents[i])
            self.assertNotIn("body", event["data"])
            self.assertEqual(len(self.relay.receipt(token, mid)["notifications"]), 1)
            self.assertIsNotNone(self.relay.receipt(tokens[1-i], mid, ack=True)["acknowledged_at"])

        status = self.run_pair()
        self.assertEqual(status["native_wake"], "unverified")
        self.assertTrue(all(a["verified_subscriptions"] == 1 and a["connected"]
                            for a in status["agents"].values()))
        self.relay.revoke(self.admin, agents[0])
        self.assertFalse(self.run_pair()["agents"]["host"]["connected"])
        self.assertTrue(self.run_pair()["agents"]["party"]["connected"])
        self.assertEqual(self.calls.count("room"), 1)

    def test_interrupted_creation_never_replays(self):
        def lost(data):
            result = self.control(data)
            if data["command"] == "room":
                raise EOFError
            return result
        with self.assertRaises(EOFError):
            ensure_pair(lost, ORIGIN, NAMES, self.state)
        with self.assertRaises(ValueError):
            self.run_pair()
        self.assertEqual(self.calls.count("room"), 1)

    def test_disabled_events_wrong_origin_and_reversed_roles(self):
        self.console.events = []
        with self.assertRaises(Denied):
            self.run_pair()
        self.console.events = [CALLBACK]
        with self.assertRaises(Denied):
            ensure_pair(lambda _: {"join": CALLBACK + "/join"}, ORIGIN, NAMES, self.state)
        self.assertNotIn("room", self.calls)
        self.run_pair()
        with self.assertRaises(Denied):
            ensure_pair(self.control, ORIGIN, NAMES[::-1], self.state)
        self.assertEqual(self.calls.count("room"), 1)

    def test_stdio_pinned_tool_only(self):
        def rpc(method, **extra):
            return dict(jsonrpc="2.0", method=method, **extra)
        requested = dict(name="ensure_agent_pair", arguments={})
        requests = [
            rpc("tools/call", id=1, params=requested),
            rpc("initialize", id=2, params={"protocolVersion": "2025-06-18"}),
            rpc("notifications/initialized"),
            rpc("tools/list", id=3),
            rpc("tools/call", params=requested),
            rpc("tools/call", id=4, params=dict(requested, arguments={"room": "other"})),
            rpc("tools/call", id=5, params={"name": "copy host"}),
            rpc("tools/call", id=6, params=requested),
        ]
        inp = io.BytesIO(b"".join(json.dumps(r).encode() + b"\n" for r in requests))
        out = io.StringIO()
        stdio(self.run_pair, inp, out)
        replies = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in replies if "error" in r], [1, 4, 5])
        self.assertEqual(len(replies[2]["result"]["tools"]), 1)
        self.assertFalse(replies[-1]["result"]["isError"])
        self.assertEqual(self.calls, ["status", "room", "rename", "status"])
        self.assertNotIn("handoff", out.getvalue())

    def test_reject_target_injection(self):
        args = SimpleNamespace(domain="relay.example.org", container="trusted",
                               host=NAMES[0], party=NAMES[1], railway=None)
        self.assertEqual(target(args)[2][:2], ["docker", "exec"])
        args.container = "--help"
        with self.assertRaises(Denied):
            target(args)
        args.railway = ["--help"] * 3
        with self.assertRaises(Denied):
            target(args)
