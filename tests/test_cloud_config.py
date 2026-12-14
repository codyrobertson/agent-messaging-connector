"""Offline Railway settings and client pinning checks."""

import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from agent_connector.cloud_config import load
from agent_connector.core import Denied
from agent_connector.host import CHATGPT_CLIENT, CHATGPT_RECEIVER


REDIRECT = "https://client.example.test/callback"
ENV = dict(
    RAILWAY_PUBLIC_DOMAIN="relay.example.org",
    RAILWAY_VOLUME_MOUNT_PATH="/data",
    PORT="8080",
    CLANKER_REDIRECT=REDIRECT,
)
DOC = dict(
    client_id=CHATGPT_CLIENT,
    client_name="Test client",
    redirect_uris=[REDIRECT],
    token_endpoint_auth_method="none",
)


class CloudSettings(unittest.TestCase):
    @patch("agent_connector.cimd.fetch", return_value=DOC)
    def test_pinned_client_and_opt_in(self, fetch):
        base, redirect, events, port = load(ENV)
        self.assertEqual(tuple(urlsplit(base)), ("https", "relay.example.org", "", "", ""))
        self.assertEqual((redirect, events, port), (REDIRECT, [], 8080))
        fetch.assert_called_once_with(CHATGPT_CLIENT)
        self.assertEqual(load(dict(ENV, CLANKER_EVENTS="on"))[2], [CHATGPT_RECEIVER])
        self.assertEqual(load(dict(ENV, CLANKER_EVENTS="off"))[2], [])
        with self.assertRaises(Denied):
            load(dict(ENV, CLANKER_REDIRECT=REDIRECT + "/extra"))

    @patch("agent_connector.cimd.fetch")
    def test_bad_settings_rejected_before_metadata_fetch(self, fetch):
        for missing in ENV:
            with self.subTest(missing=missing), self.assertRaises(Denied):
                load({k: v for k, v in ENV.items() if k != missing})
        invalid = dict(
            RAILWAY_PUBLIC_DOMAIN=[
                "127.0.0.1", "127.1", "[::1]", "localhost", "relay.internal",
                "relay.example.org:443", "relay.example.org/path", "a@b.org",
                "a..org", "-bad.org", "bad-.org", "a" * 64 + ".org",
                "x.org\n", "x.org?fake", "foo_bar.org", "a.local",
            ],
            RAILWAY_VOLUME_MOUNT_PATH=["/tmp", "/data/", ""],
            PORT=["0", "-1", "65536", "8080 ", "+1", "９", "abc"],
            CLANKER_REDIRECT=["http://127.0.0.1", REDIRECT + "#fragment", "https://[bad"],
            CLANKER_EVENTS=["", "ON", "1", "yes"],
        )
        for key, values in invalid.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(Denied):
                    load({**ENV, key: value})
        fetch.assert_not_called()
