"""Room pause and commit signals, using a private database and no network."""
import base64
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit

from agent_connector.core import SCOPES, Denied, Relay, challenge, digest, fresh


class PauseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.sqlite3"
        self.admin = fresh()
        self.origin = "https://relay.example.test"
        self.callback = "https://receiver.example.test"
        self.redirect = "https://client.example.test/callback"
        self.config = dict(
            public_url=self.origin, development=False,
            clients={"client": [self.redirect]},
            agents={agent: dict(tenant="team", scopes=sorted(SCOPES),
                                callback_origins=[self.callback])
                    for agent in ("first", "second")},
            rooms={room: dict(tenant="team", members=["first", "second"],
                              broadcast_senders=["first"])
                   for room in ("one", "two")},
        )
        self.relay = self.restart()

    def restart(self):
        return Relay(self.path, self.config, digest(self.admin))

    def connect(self, agent):
        verifier = fresh()
        invite = self.relay.invite(self.admin, agent, sorted(SCOPES))
        client = dict(client_id="client", redirect_uri=self.redirect, resource=self.origin + "/mcp")
        request = self.relay.start(dict(
            client, code_challenge_method="S256", code_challenge=challenge(verifier),
            state=fresh(), scope=" ".join(sorted(SCOPES)), response_type="code",
        ))
        target = self.relay.approve(request, invite["invitation"])
        code = parse_qs(urlsplit(target).query)["code"][0]
        return self.relay.exchange(dict(
            client, grant_type="authorization_code", code=code, code_verifier=verifier,
        ))["access_token"]

    def test_pause_restart_and_resume(self):
        relay = self.relay
        first, second = self.connect("first"), self.connect("second")
        activated = []

        def receive(url, secret, subscription, event, payload, development):
            if payload.get("type") == "verification":
                return 200, json.dumps({"challenge": payload["challenge"]})
            activated.append((payload["data"]["room"], event))
            return 204, b""

        for room in self.config["rooms"]:
            signing = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
            relay.subscribe(second, room, self.callback + "/hook", signing, receive)
        membership = relay.rooms(first)
        args = (first, "one", "Synthetic", "stable", "second")
        original = relay.send(*args)
        mid = original["messages"][0]["message_id"]
        initial = relay.receipt(first, mid)["notifications"][0]
        relay.set_paused("one", True)
        relay = self.restart()
        self.assertTrue(relay.paused("one"))
        self.assertFalse(relay.paused("two"))
        self.assertEqual(relay.rooms(first), membership)
        self.assertEqual(relay.send(*args), original)
        with self.assertRaisesRegex(Denied, "conflict"):
            relay.send(first, "one", "Changed", "stable", "second")
        with self.assertRaisesRegex(Denied, "paused"):
            relay.send(second, "one", "Reverse", "reverse", "first")
        with self.assertRaisesRegex(Denied, "paused"):
            relay.send(first, "one", "Synthetic", "broadcast", broadcast=True)
        self.assertEqual(relay.inbox(second, "one")["messages"][0]["message_id"], mid)
        self.assertFalse(relay.dispatch_one(receive))
        self.assertEqual(relay.revision, 0)
        ack = relay.receipt(second, mid, ack=True)
        self.assertIsNotNone(ack["acknowledged_at"])
        self.assertEqual(relay.receipt(second, mid, ack=True), ack)
        self.assertEqual(relay.revision, 1)
        relay.send(first, "two", "Active", "other", "second")
        self.assertTrue(relay.dispatch_one(receive))
        self.assertEqual([room for room, _ in activated], ["two"])
        self.assertEqual(relay.receipt(first, mid)["notifications"], [initial])
        relay.set_paused("one", False)
        relay = self.restart()
        self.assertFalse(relay.paused("one"))
        self.assertTrue(relay.dispatch_one(receive))
        self.assertEqual(activated[1:], [("one", initial["event_id"])])
        self.assertFalse(relay.dispatch_one(receive))
        relay.send(first, "one", "Resumed", "new", "second")

    def test_commit_signal(self):
        relay = self.relay
        self.assertLessEqual(relay.started, time.time())
        self.assertEqual(relay.revision, 0)
        for room, value in (("unknown", True), ("one", 1), ("one", "false")):
            with self.assertRaises(Denied):
                relay.set_paused(room, value)
        with self.assertRaises(Denied), relay.db() as db:
            db.execute("INSERT INTO paused_rooms VALUES('one')")
            raise Denied()
        self.assertFalse(relay.paused("one"))
        relay.set_paused("one", False)
        self.assertEqual(relay.revision, 0)
        with relay.changes:
            writer = threading.Thread(target=relay.set_paused, args=("one", True))
            writer.start()
            self.assertTrue(relay.changes.wait_for(lambda: relay.revision > 0, timeout=3))
            self.assertTrue(relay.paused("one"))
        writer.join(timeout=3)
        self.assertFalse(writer.is_alive())
        relay.set_paused("one", True)
        self.assertEqual(relay.revision, 1)
        relay.set_paused("one", False)
        self.assertEqual(relay.revision, 2)
