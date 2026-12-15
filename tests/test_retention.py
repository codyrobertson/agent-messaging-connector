"""Isolated retention checks with synthetic records and no network access."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent_connector.core import SCOPES, Denied, Relay, canonical, digest, fresh
from agent_connector.retention import Retention, main, sweep


NOW = 25000 * 86400
OLD = NOW - 31 * 86400


class RetentionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        clock = patch("time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.path = Path(tmp.name) / "test.sqlite3"
        config = dict(
            public_url="https://relay.example.test", development=False,
            clients={"client": ["https://client.example.test/callback"]},
            agents={a: dict(tenant="team", scopes=sorted(SCOPES), callback_origins=[])
                    for a in ("first", "second")},
            rooms={"room": dict(tenant="team", members=["first", "second"],
                                broadcast_senders=[])},
        )
        self.relay = Relay(self.path, config, digest(fresh()))
        with self.relay.db() as db:
            for agent in config["agents"]:
                db.execute("INSERT INTO grants VALUES(?,?,?,?,0)",
                           (agent, agent, canonical(sorted(SCOPES)), "client"))
                db.execute("INSERT INTO tokens VALUES(?,?,?,?,0)",
                           (digest(agent), agent, "access", NOW + 60))
            db.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?)",
                       ("callback", "second", "second", "room", "private", fresh(), NOW + 10))
            db.execute("INSERT INTO callback_checks VALUES(?,?)", ("callback", NOW))

    def message(self, key="one", ack=OLD, state="accepted"):
        result = self.relay.send("first", "room", "synthetic", key, "second")
        mid = result["messages"][0]["message_id"]
        with self.relay.db() as db:
            db.execute("UPDATE messages SET created=?,ack=? WHERE id=?", (OLD, ack, mid))
            db.execute("UPDATE deliveries SET state=?,accepted=? WHERE message=?",
                       (state, OLD if state == "accepted" else None, mid))
        return result

    def test_preview_apply_idempotency_and_replay(self):
        original = self.message()
        with self.relay.db() as db:
            db.execute("UPDATE subscriptions SET expires=?", (NOW,))
            db.execute("INSERT INTO tokens VALUES(?,?,?,?,1)",
                       (digest("used"), "first", "refresh", NOW + 1))
            db.execute("INSERT INTO tokens VALUES(?,?,?,?,0)",
                       (digest("expired"), "first", "access", NOW))
            db.execute("INSERT INTO requests VALUES(?,?,?)", (fresh(), "private", OLD))
            db.execute("INSERT INTO invites VALUES(?,?,?,?)", (fresh(), "first", "[]", OLD))
            db.execute("INSERT INTO codes VALUES(?,?,?,?)", (fresh(), "first", "private", OLD))
        preview = StringIO()
        args = ["--db", str(self.path), "--days", "30"]
        with redirect_stdout(preview):
            self.assertEqual(main(args), 0)
        self.assertNotIn("private", preview.getvalue())
        report = json.loads(preview.getvalue())
        self.assertFalse(report["applied"])
        for name in ("messages", "deliveries", "subscriptions", "callback_checks",
                     "invites", "requests", "codes", "tokens"):
            self.assertEqual(report["rows"][name], 1, name)
        self.assertEqual(len(self.relay.inbox("second", "room")["messages"]), 1)
        actual = StringIO()
        with redirect_stdout(actual):
            self.assertEqual(main(args + ["--apply"]), 0)
        self.assertEqual(json.loads(actual.getvalue()), dict(report, applied=True))
        self.assertEqual(self.relay.send("first", "room", "synthetic", "one", "second"), original)
        with self.assertRaises(Denied):
            self.relay.send("first", "room", "different", "one", "second")
        self.assertEqual(self.relay.inbox("second", "room")["messages"], [])
        self.assertFalse(any(sweep(self.path, 30)["rows"].values()))
        with self.assertRaises(Denied):
            self.relay.exchange(dict(grant_type="refresh_token", refresh_token="used",
                                     resource=self.relay.config["public_url"] + "/mcp",
                                     client_id="client"))
        with self.assertRaises(Denied):
            self.relay.auth("first")
        with self.relay.db() as db:
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_unread_paused_retrying_leased_and_recent_survive(self):
        self.message("manual", ack=None)
        self.message("recent_ack", ack=NOW - 30 * 86400)
        self.message("retry", state="queued")
        self.message("failed", state="failed")
        leased = self.message("lease")["messages"][0]["message_id"]
        with self.relay.db() as db:
            db.execute("UPDATE deliveries SET leased_until=?,lease=? WHERE message=?",
                       (NOW + 2, fresh(), leased))
            db.execute("UPDATE subscriptions SET expires=?", (OLD,))
        self.relay.set_paused("room", True)
        result = sweep(self.path, 30, apply=True)
        self.assertEqual(result["rows"]["messages"], 1)
        self.assertEqual(result["rows"]["subscriptions"], 0)
        self.assertEqual(result["cleared_signing_keys"], 1)
        with self.relay.db() as db:
            self.assertEqual(db.execute("SELECT secret FROM subscriptions").fetchone()[0], "")
            self.assertEqual(db.execute("SELECT count(*) FROM deliveries").fetchone()[0], 4)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_rotation_key_and_batch_bounds(self):
        with self.relay.db() as db:
            db.execute("INSERT INTO rotating_keys VALUES(?,?,?)", ("callback", fresh(), NOW + 1))
            db.executemany("""INSERT INTO messages(id,room,sender,recipient,body,created,ack)
                              VALUES(?, 'room', 'first', 'second', 'synthetic', ?, ?)""",
                           ((fresh(), OLD, OLD) for _ in range(501)))
        self.assertEqual(sweep(self.path, 30)["rows"]["rotating_keys"], 0)
        with self.relay.db() as db:
            db.execute("UPDATE rotating_keys SET expires=?", (NOW,))
        worker = Retention(self.relay, {"CLANKER_RETENTION_DAYS": "30"})
        with patch("time.monotonic", return_value=100):
            rows = worker.tick()["rows"]
            self.assertEqual(rows["rotating_keys"], 1)
            self.assertEqual(rows["messages"], 500)
        with patch("time.monotonic", return_value=105):
            self.assertEqual(worker.tick()["rows"]["messages"], 1)
        self.assertFalse(any(sweep(self.path, 30)["rows"].values()))

    def test_disabled_invalid_worker_and_atomic_failure(self):
        self.message()
        self.assertIsNone(Retention(self.relay, {}).tick())
        for bad in ("", "0", "-1", "36501", "0.5", " 1"):
            with self.assertRaises(ValueError):
                Retention(self.relay, {"CLANKER_RETENTION_DAYS": bad})
        missing = self.path.parent / "absent"
        with self.assertRaises(ValueError):
            sweep(missing, 3, apply=True)
        self.assertFalse(missing.exists())
        with self.relay.db() as db:
            db.execute("""CREATE TRIGGER abort_delete BEFORE DELETE ON messages
                          BEGIN SELECT RAISE(ABORT, 'private'); END""")
        worker = Retention(self.relay, {"CLANKER_RETENTION_DAYS": "30"})
        with patch("time.monotonic", return_value=1), self.assertLogs(level="ERROR") as log:
            self.assertIsNone(worker.tick())
        self.assertNotIn("private", str(log.output))
        with self.relay.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM deliveries").fetchone()[0], 1)
            db.execute("DROP TRIGGER abort_delete")
        revision = self.relay.revision
        with patch("time.monotonic", return_value=61):
            self.assertEqual(worker.tick()["rows"]["messages"], 1)
            self.assertEqual(self.relay.revision, revision + 1)
            self.assertIsNone(worker.tick())
        with self.relay.db() as db:
            self.assertTrue(db.execute("SELECT secret FROM subscriptions").fetchone()[0])
