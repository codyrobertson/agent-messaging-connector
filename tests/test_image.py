import json
import unittest
from unittest.mock import patch

from agent_connector.image_check import check
from agent_connector.image_ops import run


class ImageTests(unittest.TestCase):
    def test_isolated_proof(self):
        proof = check()
        self.assertEqual(proof["agents"], 2)
        self.assertEqual(proof["messages"], 2)
        self.assertEqual(proof["acknowledged"], 2)
        self.assertEqual(proof["revoked"], 2)
        for field in ("oauth_pkce", "bidirectional", "idempotent", "signed_event_received", "webhook_accepted"):
            self.assertIs(proof[field], True)
        self.assertEqual(proof["native_wake"], "untested")

    def test_no_room_ambiguity(self):
        with patch("agent_connector.image_ops.call") as call:
            self.assertIn("error", run(["rekey", "party", "--room", "../other"]))
            self.assertIn("error", run(["export", "both"]))
            call.assert_not_called()
