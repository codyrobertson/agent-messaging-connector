"""Synthetic leases against the actual MCP event endpoint, with an accelerated clock."""
import base64
from datetime import datetime
import http.client
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from agent_connector.core import SCOPES, Denied, Relay, challenge, digest, fresh
from agent_connector.server import build_server
from agent_connector.webhooks import ReceiverInbox, post


def signing_key():
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()


class Lifecycle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        clock = patch("time.time", return_value=1800000000)
        self.now = clock.start()
        self.addCleanup(clock.stop)
        self.admin = fresh()
        self.config = dict(
            public_url="https://relay.example.test", development=False,
            clients={"test": ["https://client.example.test/connect"]},
            agents={agent: dict(tenant="team", scopes=sorted(SCOPES),
                                callback_origins=["https://receiver.example.test"])
                    for agent in ("first", "second")},
            rooms={"private": dict(tenant="team", members=["first", "second"], broadcast_senders=[])},
        )
        self.delivery = dict(mode="webhook", url="https://receiver.example.test/notify",
                             secret=signing_key())
        self.args = dict(name="message.created", arguments={"room":"private"},
                         cursor=None, delivery=self.delivery)
        self.challenges = []
        self.restart()
        self.sender = self.pair("first")
        self.receiver = self.pair("second")

    def restart(self):
        self.relay = Relay(self.root / "relay.sqlite3", self.config, digest(self.admin))

    def pair(self, agent):
        verifier = fresh()
        key = self.relay.invite(self.admin, agent, sorted(SCOPES))["invitation"]
        client = dict(client_id="test", redirect_uri=self.config["clients"]["test"][0],
                      resource=self.config["public_url"] + "/mcp")
        request = self.relay.start(dict(client, state=fresh(), response_type="code",
                                        code_challenge=challenge(verifier), code_challenge_method="S256",
                                        scope=" ".join(sorted(SCOPES))))
        code = parse_qs(urlsplit(self.relay.approve(request, key)).query)["code"][0]
        return self.relay.exchange(dict(client, grant_type="authorization_code", code=code,
                                        code_verifier=verifier))

    def refresh(self, credentials):
        return self.relay.exchange(dict(client_id="test", resource=self.config["public_url"] + "/mcp",
            grant_type="refresh_token", refresh_token=credentials["refresh_token"]))

    def receive(self, url, secret, sid, event, payload, development):
        self.challenges.append(payload["challenge"])
        return 200, json.dumps({"challenge":payload["challenge"]})

    def rpc(self, method="events/subscribe", params=None, transport=None):
        with build_server(self.relay, ("127.0.0.1", 0), transport=transport or self.receive) as server:
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            conn = http.client.HTTPConnection(*server.server_address, timeout=4)
            try:
                conn.request("POST", "/mcp", json.dumps(dict(jsonrpc="2.0", id=1, method=method,
                            params=params or self.args)), {"Content-Type":"application/json",
                            "Authorization":"Bearer " + self.receiver["access_token"]})
                res = conn.getresponse()
                self.assertEqual(res.status, 200)
                return json.loads(res.read())
            finally:
                conn.close()
                thread.join(timeout=2)

    def send(self):
        return self.relay.send(self.sender["access_token"], "private", "Synthetic", fresh(),
                               "second")["messages"][0]["message_id"]

    def receipts(self, mid):
        return self.relay.receipt(self.sender["access_token"], mid)["notifications"]

    def test_eight_days_of_explicit_refresh_restart_and_lapse(self):
        start = self.now.return_value
        sid = self.rpc()["result"]["id"]
        self.assertEqual(self.rpc()["result"]["id"], sid)
        self.assertEqual(len(self.challenges), 1)
        for step in range(9):
            self.now.return_value += 23*3600
            self.restart()
            self.sender = self.refresh(self.sender)
            self.receiver = self.refresh(self.receiver)
            pending = self.send()
            result = self.rpc()["result"]
            self.assertEqual(result["id"], sid)
            self.assertIsNone(result["cursor"])
            self.assertFalse(result["truncated"])
            expiry = datetime.fromisoformat(result["refreshBefore"]).timestamp()
            self.assertEqual(expiry, self.now.return_value+86400)
            self.assertTrue(self.relay.dispatch_one(lambda *a:(204,b"")))
            self.assertEqual([n["state"] for n in self.receipts(pending)], ["accepted"])
            self.assertFalse(self.relay.dispatch_one(None))
        self.assertGreater(self.now.return_value-start, 8*86400)
        self.assertEqual(len(set(self.challenges)), 10)
        pending = self.send()
        self.now.return_value = expiry
        self.restart()
        self.sender = self.refresh(self.sender)
        self.receiver = self.refresh(self.receiver)
        self.assertEqual(self.receipts(self.send()), [])
        self.assertEqual(self.rpc()["result"]["id"], sid)
        self.assertFalse(self.relay.dispatch_one(None))
        self.assertEqual(self.receipts(pending)[0]["state"], "failed")
        self.assertEqual(len(self.challenges), 11)

    def test_protocol_ttl_and_rejection(self):
        for ttl, granted in [(None,86400), (999999999,86400), (30000,60), (65123,65)]:
            result = self.rpc(params=dict(self.args, ttlMs=ttl))["result"]
            self.assertEqual(datetime.fromisoformat(result["refreshBefore"]).timestamp(),
                             self.now.return_value+granted)
        for ttl in (False,True,0,-1000,"60000"):
            self.assertEqual(self.rpc(params=dict(self.args, ttlMs=ttl))["error"]["code"], -32602)
        self.assertEqual(len(self.challenges), 1)

    def test_rotation_overlap_is_verified_bounded_and_survives_restart(self):
        sid = self.rpc()["result"]["id"]
        before = self.delivery["secret"]
        self.delivery["secret"] = signing_key()
        self.assertEqual(self.rpc(transport=lambda *args:(200,b'{}'))["error"]["code"], -32015)
        with self.relay.db() as db:
            self.assertTrue(db.execute("SELECT secret FROM subscriptions").fetchone()[0]==before)
        self.assertEqual(self.rpc()["result"]["id"], sid)
        self.restart()
        old = ReceiverInbox(self.root/"old.db", before, sid)
        new = ReceiverInbox(self.root/"new.db", self.delivery["secret"], sid)
        for overlap in (True,False):
            self.send()
            conn = Mock()
            conn.getresponse.return_value.status = 204
            with patch("agent_connector.webhooks.connection", return_value=conn):
                self.assertTrue(self.relay.dispatch_one(post))
            _, _, body, headers = conn.request.call_args.args
            self.assertTrue(new.accept(headers, body)["accepted"])
            if overlap:
                self.assertTrue(old.accept(headers, body)["accepted"])
                self.now.return_value += 300
            else:
                with self.assertRaises(Denied):
                    old.accept(headers,body)
        with self.relay.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM rotating_keys").fetchone()[0], 0)

    def test_scoped_stop_reactivation_and_in_flight_race(self):
        sid = self.rpc()["result"]["id"]
        other = self.pair("second")
        self.relay.unsubscribe(other["access_token"], sid)
        pending = self.send()
        self.assertEqual(len(self.receipts(pending)),1)
        stop = dict(self.args, delivery=dict(mode="webhook", url=self.delivery["url"]))
        def competing_stop(*args):
            self.relay.unsubscribe(self.receiver["access_token"], sid)
            return self.receive(*args)
        self.now.return_value += 601
        self.assertEqual(self.rpc(transport=competing_stop)["error"]["code"], -32602)
        self.assertEqual(self.rpc("events/unsubscribe",stop)["result"],{})
        self.restart()
        self.assertEqual(self.rpc("events/unsubscribe",stop)["result"],{})
        self.assertEqual(self.receipts(self.send()),[])
        self.delivery["secret"] = signing_key()
        self.assertEqual(self.rpc()["result"]["id"],sid)
        self.assertFalse(self.relay.dispatch_one(None))
        self.assertEqual(self.receipts(pending)[0]["state"],"failed")
        mid = self.send()
        def race(*args):
            self.relay.unsubscribe_target(self.receiver["access_token"],"private",self.delivery["url"])
            return 503,b""
        self.assertTrue(self.relay.dispatch_one(race))
        self.assertEqual(self.receipts(mid)[0]["state"],"failed")

    def test_410_and_revoked_grants_never_queue_more_callbacks(self):
        self.rpc()
        mid = self.send()
        self.assertTrue(self.relay.dispatch_one(lambda *args:(410,b"")))
        self.assertEqual(self.receipts(mid)[0]["state"],"failed")
        self.assertEqual(self.receipts(self.send()),[])
        self.rpc()
        pending = self.send()
        self.relay.revoke_token(dict(client_id="test", token=self.receiver["access_token"]))
        self.restart()
        self.assertFalse(self.relay.dispatch_one(None))
        self.assertEqual(self.receipts(pending)[0]["state"],"failed")
        self.assertEqual(self.receipts(self.send()),[])
        self.receiver = self.pair("second")
        self.rpc()
        before = self.receiver
        self.receiver = self.refresh(before)
        with self.assertRaises(Denied):
            self.refresh(before)
        self.assertEqual(self.receipts(self.send()),[])
