"""Exercise the documented CLI with a synthetic, running single-writer host."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent_connector import backup, cloud
from agent_connector.core import Denied, fresh


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.host = self.base / "host"
        self.host.mkdir(mode=0o700)
        self.archive = self.base / "relay.age"
        self.new = self.base / "restored"
        self.identity = self.base / "offline"
        self.config = ("https://relay.example.test", "https://client.example.test/callback", [])
        self.console = cloud.restore(self.host, *self.config)
        self.console.create()
        self.label = self.console.selected + ".labels"
        (self.host / self.label).write_text(json.dumps(["Amber", "Violet"]))
        self.marker = fresh()

    def cli(self, *args, ok=True):
        result = subprocess.run([sys.executable, "-m", "agent_connector.backup", *args],
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertNotIn(self.marker, result.stdout + result.stderr)
        return result.stdout.strip()

    def key(self, path):
        subprocess.run(["age-keygen", "-o", path], capture_output=True, check=True)
        return subprocess.check_output(["age-keygen", "-y", path], text=True).strip()

    def test_local_policy_and_exclusion_of_handoffs(self):
        (self.host / "policy.json").rename(self.host / "origins.json")
        backup._snapshot(self.host, self.new)
        with closing(sqlite3.connect(self.new)) as db:
            self.assertEqual(set(dict(db.execute("SELECT * FROM recovery_v1"))),
                             {"config.json", "origins.json", self.label})
        with patch.dict("os.environ", {"PATH": ""}):
            # A missing encryptor cannot publish a partial file.
            with self.assertRaises(FileNotFoundError):
                backup.create(self.host, self.archive, "age1" + "a" * 58)
            self.assertFalse(self.archive.exists())

    def test_snapshot_rejects_changed_configuration_and_symlinks(self):
        saved = backup._files(self.host)
        with patch.object(backup, "_files", side_effect=[saved, {}]), self.assertRaises(Denied):
            backup._snapshot(self.host, self.new)
        (self.host / self.label).unlink()
        (self.host / self.label).symlink_to(self.host / "config.json")
        with self.assertRaises(Denied):
            backup._files(self.host)

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "needs age CLI")
    def test_live_wal_restore_tamper_and_wrong_key(self):
        recipient = self.key(self.identity)
        room = self.console.selected
        host, party = self.console.members()
        # Keep an open writer so this commit only exists in the WAL.
        with closing(sqlite3.connect(self.host / backup.DB)) as db:
            db.execute("INSERT INTO messages(id, room, sender, recipient, body, created)"
                       " VALUES (?, ?, ?, ?, ?, 1)", (fresh(), room, host, party, self.marker))
            db.execute("INSERT INTO grants(id, agent) VALUES('g',?)", (host,))
            db.execute("INSERT INTO tokens(hash, grant_id) VALUES(?, 'g')", (fresh(),))
            db.execute("INSERT INTO subscriptions(id, grant_id, agent, room, secret, expires)"
                       " VALUES('s', 'g', ?, ?, ?, 12345678)", (host, room, fresh()))
            db.commit()
            sha = self.cli("create", self.host, self.archive, "--recipient", recipient)
            self.assertEqual(db.execute("SELECT revoked FROM grants").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM invites").fetchone(), (2,))
        raw = self.archive.read_bytes()
        self.assertNotIn(self.marker.encode(), raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), sha)
        self.cli("create", self.host, self.archive, "--recipient", recipient, ok=False)
        wrong = self.base / "other"
        self.key(wrong)
        self.cli("restore", self.archive, self.new, "--identity", wrong, "--sha256", sha, ok=False)
        self.assertFalse(self.new.exists())
        altered = self.base / "altered"
        bad = raw[:-1] + bytes([raw[-1] ^ 1])
        altered.write_bytes(bad)
        for check in (sha, hashlib.sha256(bad).hexdigest()):
            self.cli("restore", altered, self.new, "--identity", self.identity,
                     "--sha256", check, ok=False)
            self.assertFalse(self.new.exists())
        self.cli("restore", self.archive, self.new, "--identity", self.identity, "--sha256", sha)
        self.assertFalse(any(self.new.glob("*.txt")))
        self.assertEqual((self.new / self.label).read_bytes(), (self.host / self.label).read_bytes())
        self.assertFalse(any(p.stat().st_mode & 0o077 for p in [self.new, *self.new.iterdir()]))
        restored = cloud.restore(self.new, *self.config)
        with restored.relay.db() as db:
            self.assertEqual(db.execute("SELECT body FROM messages").fetchone()[0], self.marker)
            self.assertEqual(db.execute("SELECT revoked FROM grants").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM invites").fetchone()[0], 0)
            self.assertEqual(tuple(db.execute("SELECT expires, secret FROM subscriptions").fetchone()),
                             (0, ""))
        self.cli("restore", self.archive, self.new, "--identity", self.identity, "--sha256", sha, ok=False)
        restored.selected = room
        restored.issue(0)
        self.assertTrue(restored.pending(0))
