"""Synthetic, local-only tests for the read-only wake check."""

import json
from pathlib import Path
import tempfile
import time
import unittest

from agent_connector.core import Relay, canonical, digest, SCOPES
from agent_connector.host import Console
from agent_connector.proof import guide


class Proof(unittest.TestCase):
    def test_gates_and_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = dict(public_url="https://relay.example.test", development=False,
                       clients={"client": ["https://client.example.test/callback"]},
                       agents={}, rooms={})
            relay = Relay(root / "fixture.sqlite3", cfg, digest("example"))
            console = Console(root, relay, "example", ["https://receiver.example.test"])
            self.assertNotIn("agent_send", guide(console))
            console.create()
            room = console.selected
            host, guest = console.members()
            expiry = time.time() + 300
            for agent in (host, guest):
                with relay.db() as db:
                    db.execute("INSERT INTO grants VALUES(?,?,?,?,0)",
                               (agent, agent, canonical(sorted(SCOPES)), "client"))
                    db.execute("INSERT INTO tokens VALUES(?,?,?,?,0)",
                               (digest(agent), agent, "access", expiry))
                    db.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?)",
                               (agent, agent, agent, room, "", "", expiry))
                self.assertNotIn("agent_send", guide(console))
                with relay.db() as db:
                    db.execute("INSERT INTO callback_checks VALUES(?,?)", (agent, time.time()))
            prompts = guide(console)
            self.assertEqual(prompts, guide(console))
            self.assertEqual(prompts.count("agent_send"), 2)
            args = json.loads(prompts.split("once with ")[1].split(". Stop.")[0])
            self.assertEqual(args["recipient"], guest)
            msg = relay.send(host, **args)["messages"][0]
            self.assertEqual(guide(console).count("agent_send"), 1)
            self.assertIn("Callback queued · ACK pending", guide(console))
            with relay.db() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM messages").fetchone()[0], 1)
                db.execute("UPDATE deliveries SET state='accepted', accepted=?", (time.time(),))
            self.assertIn("Callback accepted · ACK pending", guide(console))
            relay.receipt(guest, msg["message_id"], ack=True)
            self.assertIn("Callback accepted · ACK yes", guide(console))
            self.assertIn("Native wake unverified", guide(console))
            relay.revoke("example", guest)
            self.assertNotIn("agent_send", guide(console))
