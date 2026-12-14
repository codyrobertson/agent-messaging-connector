import base64
import json
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import urlopen
from agent_connector.core import Relay, Denied, challenge, digest, fresh, signing_key
from agent_connector.cimd import validate_url, verify
from agent_connector.server import build_server

CLIENT = "https://client.example.test/oauth/client.json"
REDIRECT = "https://client.example.test/callback"
BASE = "https://relay.example.test"
DOC = dict(
    client_id=CLIENT,
    client_name="Client",
    redirect_uris=[REDIRECT],
    token_endpoint_auth_method="private_key_jwt",
    token_endpoint_auth_methods_supported=["none", "private_key_jwt"],
)


class Metadata(unittest.TestCase):
    def test_metadata_must_match_and_support_public_client(self):
        for key, value in [
            ("client_id", CLIENT + "/other"),
            ("redirect_uris", [REDIRECT + "/other"]),
            ("token_endpoint_auth_methods_supported", ["private_key_jwt"]),
            ("grant_types", ["client_credentials"]),
            ("response_types", ["token"]),
        ]:
            with (
                patch("agent_connector.cimd.fetch", return_value={**DOC, key: value}),
                self.assertRaises(Denied),
            ):
                verify(CLIENT, [REDIRECT])
        for url in (
            "http://client.example.test/doc",
            "https://client.example.test/",
            "https://client.example.test/doc#fragment",
        ):
            with self.assertRaises(Denied):
                validate_url(url)

    def test_pinned_public_client_pkce_and_issuer(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("agent_connector.cimd.fetch", return_value=DOC) as fetch,
        ):
            relay = Relay(
                root + "/db",
                dict(
                    development=False,
                    cimd=True,
                    public_url=BASE,
                    clients={CLIENT: [REDIRECT]},
                    agents={},
                    rooms={},
                ),
                digest(fresh()),
            )
            with build_server(relay, ("127.0.0.1", 0), admin_enabled=False) as srv:
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    with urlopen(
                        f"http://127.0.0.1:{srv.server_port}/.well-known/oauth-authorization-server",
                        timeout=3,
                    ) as r:
                        meta = json.load(r)
                    self.assertTrue(meta["client_id_metadata_document_supported"])
                    self.assertTrue(
                        meta["authorization_response_iss_parameter_supported"]
                    )
                    self.assertEqual(meta["issuer"], BASE)
                    self.assertEqual(
                        meta["token_endpoint_auth_methods_supported"], ["none"]
                    )
                finally:
                    srv.shutdown()
            args = dict(
                client_id=CLIENT,
                redirect_uri=REDIRECT,
                resource=BASE + "/mcp",
                response_type="code",
                state=fresh(),
                code_challenge=challenge(fresh()),
                code_challenge_method="S256",
                scope="messages:read",
            )
            for change in (
                dict(client_id=CLIENT + "x"),
                dict(redirect_uri=REDIRECT + "x"),
                dict(code_challenge_method="plain"),
            ):
                with self.assertRaises(Denied):
                    relay.start({**args, **change})
            fetch.assert_not_called()
            self.assertTrue(relay.start(args))
            fetch.assert_called_once_with(CLIENT)

    def test_webhook_key_lengths(self):
        for n in (23, 24, 32, 64, 65):
            key = "whsec_" + base64.b64encode(bytes(n)).decode()
            if 24 <= n <= 64:
                self.assertEqual(len(signing_key(key)), n)
            else:
                with self.assertRaises(Denied):
                    signing_key(key)
