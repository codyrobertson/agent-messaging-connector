"""Dashboard privacy, time boundaries and state transitions with a local relay."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agent_connector.core import Relay, SCOPES, canonical, digest
from agent_connector.dashboard_data import snapshot
from agent_connector.host import Console


DAY = 20000 * 86400
NOW = DAY + 6000


class DashboardData(unittest.TestCase):
    def setUp(self):
        clock = patch("agent_connector.dashboard_data.time.time", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        config = dict(
            public_url="https://relay.example.test", development=False,
            clients={"client": ["https://client.example.test/callback"]},
            agents={}, rooms={},
        )
        self.relay = Relay(root / "fixture.sqlite3", config, digest("example"))
        self.console = Console(root, self.relay, "example", ["https://receiver.example.test"])

    def test_empty_invites_and_expiry(self):
        empty = snapshot(self.console)
        self.assertEqual(empty["agents"], [])
        self.assertEqual(empty["activity"], [])
        self.assertEqual(empty["counts"], dict(messages=0, accepted=0, acked=0, failed=0))
        self.assertEqual(empty["started"], NOW)
        self.assertEqual(empty["nextChange"], DAY + 86400)
        self.assertFalse(empty["paused"])
        self.assertTrue(empty["events"])
        self.console.create()
        self.relay.set_paused(self.console.selected, True)
        pending = snapshot(self.console)
        self.assertTrue(pending["paused"])
        self.assertEqual(pending["nextChange"], NOW + 600)
        for agent in pending["agents"]:
            self.assertEqual(agent["inviteExpires"], NOW + 600)
            self.assertFalse(agent["connected"])
            self.assertIsNone(agent["grantExpires"])
            self.assertIsNone(agent["lastAck"])
            self.assertIsNone(agent["lastSent"])
        self.clock.return_value = NOW + 600
        expired = snapshot(self.console)
        self.assertIsNone(expired["agents"][0]["inviteExpires"])
        self.assertEqual(expired["nextChange"], DAY + 86400)
        self.assertTrue(self.console.path(0).exists(), "Read-only status must not remove files")

    def pair(self):
        self.console.create()
        room = self.console.selected
        host, party = self.console.members()
        with self.relay.db() as db:
            db.execute("DELETE FROM invites WHERE agent IN (?,?)", (host, party))
            for agent in (host, party):
                db.execute("INSERT INTO grants VALUES (?,?,?,?,0)",
                           (agent, agent, canonical(sorted(SCOPES)), "client"))
                for kind, ttl in (("access", 300), ("refresh", 2000)):
                    db.execute("INSERT INTO tokens VALUES (?,?,?,?,0)",
                               (digest(agent + kind), agent, kind, NOW + ttl))
            db.execute("INSERT INTO subscriptions VALUES (?,?,?,?,?,?,?)", (
                "private-sub", party, party, room,
                "https://receiver.example.test/private-path", "private-secret", NOW + 100,
            ))
        return room, host, party

    def test_verified_grant_revocation_and_privacy(self):
        room, host, party = self.pair()
        data = snapshot(self.console)
        self.assertEqual([a["id"] for a in data["agents"]], [host, party])
        self.assertEqual([a["role"] for a in data["agents"]], ["host", "party"])
        self.assertTrue(data["agents"][1]["connected"])
        self.assertFalse(data["agents"][1]["subscribed"])
        self.assertEqual(data["agents"][0]["grantExpires"], NOW + 2000)
        self.assertEqual(data["nextChange"], NOW + 300)
        with self.relay.db() as db:
            db.execute("INSERT INTO callback_checks VALUES (?,?)", ("private-sub", NOW - 30))
        data = snapshot(self.console)
        self.assertTrue(data["agents"][1]["subscribed"])
        self.assertEqual(data["agents"][1]["subscriptionExpires"], NOW + 100)
        self.assertEqual(data["activity"], [dict(kind="verified", role="party", at=NOW - 30)])
        self.assertEqual(data["nextChange"], NOW + 100)
        self.relay.revoke("example", party)
        revoked = snapshot(self.console)["agents"][1]
        self.assertFalse(revoked["connected"])
        self.assertFalse(revoked["subscribed"])
        self.assertIsNone(revoked["subscriptionExpires"])
        self.assertIsNone(revoked["grantExpires"])

    def test_timeout_transition_does_not_publish_changes(self):
        self.pair()
        with self.relay.db() as db:
            db.execute("INSERT INTO callback_checks VALUES (?,?)", ("private-sub", NOW - 30))
        revision = self.relay.revision
        self.clock.return_value = NOW + 100
        active = snapshot(self.console)
        self.assertFalse(active["agents"][1]["subscribed"])
        self.assertEqual(active["nextChange"], NOW + 300)
        self.clock.return_value = NOW + 300
        refresh = snapshot(self.console)
        self.assertTrue(refresh["agents"][1]["connected"])
        self.assertEqual(refresh["nextChange"], NOW + 2000)
        self.clock.return_value = NOW + 2000
        expired = snapshot(self.console)
        self.assertFalse(expired["agents"][1]["connected"])
        self.assertEqual(expired["nextChange"], DAY + 86400)
        self.assertEqual(self.relay.revision, revision)

    def test_only_selected_room_today_and_no_payloads(self):
        room, host, party = self.pair()
        self.console.create()
        other = self.console.selected
        other_sender, other_guest = self.console.members()
        self.console.selected = room
        with self.relay.db() as db:
            db.executemany(
                "INSERT INTO messages(id,room,sender,recipient,body,created,ack) VALUES(?,?,?,?,?,?,?)",
                [
                    ("old", room, host, party, "private-body", DAY - 1, NOW - 50),
                    ("private-mid", room, host, party, "private-body", DAY, NOW - 20),
                    ("second", room, host, party, "private-body", NOW - 12, None),
                    ("third", room, party, host, "private-body", NOW - 1, None),
                    ("other", other, other_sender, other_guest, "hidden", NOW, NOW),
                ],
            )
            db.executemany(
                """INSERT INTO deliveries(id,subscription,message,attempts,due,state,accepted)
                   VALUES(?,'private-sub',?,?,?,?,?)""",
                [
                    ("private-id", "private-mid", 2, NOW - 36, "accepted", NOW - 40),
                    ("old-attempt", "old", 1, NOW - 58, "accepted", NOW - 60),
                    ("final", "second", 8, NOW - 3 + 256, "failed", None),
                ],
            )
        data = snapshot(self.console)
        self.assertEqual(data["counts"], dict(messages=3, accepted=1, acked=1, failed=1))
        self.assertEqual(data["agents"][0]["lastSent"], NOW - 12)
        self.assertEqual(data["agents"][1]["lastAck"], NOW - 20)
        self.assertEqual(data["activity"][0], dict(kind="sent", role="party", at=NOW - 1))
        self.assertEqual(data["activity"][1], dict(kind="failed", role="party", at=NOW - 3))
        self.assertIn(dict(kind="acked", role="party", at=NOW - 20), data["activity"])
        self.assertIn(dict(kind="accepted", role="party", at=NOW - 40), data["activity"])
        for forbidden in ("private-", "receiver.example", digest(host + "access"), other_sender, other_guest):
            self.assertNotIn(forbidden, json.dumps(data))
        self.clock.return_value = DAY + 86400
        self.assertEqual(sum(snapshot(self.console)["counts"].values()), 0)

    def test_history_limit(self):
        room, host, party = self.pair()
        with self.relay.db() as db:
            db.executemany(
                "INSERT INTO messages(id,room,sender,recipient,body,created) VALUES(?,?,?,?,?,?)",
                [(str(i), room, host, party, "private", NOW - i) for i in range(42)],
            )
        data = snapshot(self.console)
        self.assertEqual(data["counts"]["messages"], 42)
        self.assertEqual([event["at"] for event in data["activity"]], [NOW - i for i in range(35)])

    def page(self):
        from agent_connector.dashboard_view import render
        room = self.console.selected
        return render(dict(view=snapshot(self.console), labels=["First", "Second"], rooms=[room],
                           room=room, join="https://relay.example.test/join"))

    def test_expired_grant_can_be_replaced_after_revoke(self):
        self.pair()
        self.clock.return_value += 2000
        html = self.page()
        self.assertIn("Reconnect this owner", html)
        self.assertIn('data-command="revoke party"', html)
        self.assertNotIn('data-command="rekey party"', html)
        self.console.command("revoke party")
        html = self.page()
        self.assertIn('data-command="rekey party"', html)
        self.assertIn('data-command="revoke host"', html)
        self.console.command("rekey party")
        self.assertIn('data-command="copy party"', self.page())

    def test_authorization_in_progress_cannot_be_mistaken_for_expired_invite(self):
        self.console.create()
        host, _ = self.console.members()
        with self.relay.db() as db:
            db.execute("DELETE FROM invites WHERE agent=?", (host,))
            db.execute("INSERT INTO codes VALUES (?,?,?,?)", (
                "private-code", host, "private-payload", NOW + 120))
        html = self.page()
        self.assertIn("Finish connecting", html)
        self.assertIn('data-command="revoke host"', html)
        self.assertNotIn('data-command="rekey host"', html)
        self.assertNotIn("private-code", html)
        self.assertNotIn("private-payload", html)
        self.assertEqual(snapshot(self.console)["nextChange"], NOW + 120)
        self.clock.return_value += 120
        self.assertIn('data-command="rekey host"', self.page())

    def test_deadline_then_renewal_then_expiry(self):
        _, host, party = self.pair()
        with self.relay.db() as db:
            db.execute("UPDATE tokens SET expires=?", (NOW + 3 * 86400,))
            db.execute("UPDATE subscriptions SET expires=?", (NOW + 3800,))
            db.execute("INSERT INTO callback_checks VALUES (?,?)", ("private-sub", NOW))
            db.execute("UPDATE grants SET scopes=? WHERE agent=?", (canonical(["messages:send"]), host))
        self.assertEqual(snapshot(self.console)["nextChange"], NOW + 200)
        self.assertNotIn("Renewal due soon", self.page())
        self.assertIn("Manual access", self.page())
        self.assertIn("Callback verified", self.page())
        self.clock.return_value += 200
        html = self.page()
        self.assertIn("Renewal due soon", html)
        self.assertIn('data-go="access" data-owner="1"', html)
        self.assertNotIn("private-secret", html)
        self.assertNotIn("receiver.example", html)
        self.assertEqual(snapshot(self.console)["nextChange"], NOW + 3800)
        with self.relay.db() as db:
            db.execute("UPDATE subscriptions SET expires=? WHERE agent=?", (NOW + 8400, party))
        self.assertNotIn("Renewal due soon", self.page())
        self.assertEqual(snapshot(self.console)["nextChange"], NOW + 4800)
        self.clock.return_value = NOW + 8400
        self.assertIn("No active subscription", self.page())
        self.assertNotIn("Callback verified", self.page())
        self.assertNotIn("Access expires soon", self.page())
        self.clock.return_value = NOW + 2 * 86400
        self.assertIn("Access expires soon", self.page())
