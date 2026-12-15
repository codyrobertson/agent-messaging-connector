from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agent_connector.cloud import restore
from agent_connector.operations import Operations, summary


class OperationsTest(unittest.TestCase):
    def test_redacted_transitions_and_stalled_worker(self):
        with tempfile.TemporaryDirectory() as path:
            relay = restore(Path(path), 'https://relay.example.test',
                            'https://client.example.test/return', []).relay
            ops = Operations(relay)
            output = io.StringIO()
            now = time.time()
            with relay.db() as d:
                d.execute("INSERT INTO grants VALUES ('g','owner','[]','client',0)")
                d.execute("INSERT INTO subscriptions VALUES ('s','g','owner','room','private','private',?)", (now+60,))
                d.execute("INSERT INTO messages (id,room,body) VALUES ('m','room','private')")
                for state in ['queued','failed']:
                    d.execute("INSERT INTO deliveries (id,subscription,message,state,due) VALUES (?,'s','m',?,?)",
                              (state,state,now-90))
                self.assertEqual(summary(d, now), dict(failed_recent=1, overdue=1, renew_within_hour=1, expired=0))
                self.assertEqual(summary(d, now+61)["expired"], 1)
                d.execute("INSERT INTO paused_rooms VALUES ('room')")
                self.assertEqual(summary(d, now)['overdue'], 0)
            with redirect_stderr(output):
                ops.tick()
                ops.next_check = 0
                ops.tick()
                with relay.db() as d:
                    d.execute("UPDATE subscriptions SET expires=0")
                    d.execute("UPDATE deliveries SET state='accepted'")
                ops.next_check = 0
                ops.tick()
            self.assertNotIn('private',output.getvalue())
            self.assertEqual([json.loads(line)['level'] for line in output.getvalue().splitlines()], ['warn','info'])
            with patch('time.monotonic',return_value=ops.last_ok + 91):
                self.assertFalse(ops.healthy())

    def test_boot_retries_only_network_loss(self):
        from agent_connector import cimd
        from agent_connector.core import Denied
        with patch.object(cimd, "fetch", side_effect=[TimeoutError, ConnectionResetError, "ok"]), patch('time.sleep'):
            self.assertEqual(cimd.startup_fetch("test"), "ok")
        with patch.object(cimd, "fetch", side_effect=Denied) as read, patch('time.sleep'):
            with self.assertRaises(Denied):
                cimd.startup_fetch("test")
            self.assertEqual(read.call_count, 1)
