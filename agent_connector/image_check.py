"""Disposable, offline OAuth and MCP smoke check for a packaged image."""

from contextlib import ExitStack
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import socket
import tempfile
import threading
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import getproxies, proxy_bypass

from . import probe
from .client import call
from .core import Relay, challenge, digest, fresh, require
from .server import build_server

LOOPBACK = "127.0.0.1"
SCOPES = ["messages:read", "messages:send"]
REDIRECT = "http://127.0.0.1/callback"


def _request(port, path, form=None, headers=None, expected=200):
    conn = HTTPConnection(LOOPBACK, port, timeout=5)
    try:
        if form is None:
            conn.request("GET", path)
        else:
            conn.request("POST", path, urlencode(form), {
                "Content-Type": "application/x-www-form-urlencoded", **(headers or {})
            })
        response = conn.getresponse()
        data = response.read()
        require(response.status == expected, "Unexpected OAuth response")
        return data, response.headers
    finally:
        conn.close()


def _pair(port, base, invitation):
    client = dict(client_id="fixture", redirect_uri=REDIRECT, resource=base + "/mcp")
    verifier, state = fresh(), fresh()
    query = dict(client, response_type="code", scope=" ".join(SCOPES), state=state,
                 code_challenge_method="S256", code_challenge=challenge(verifier))
    page, headers = _request(port, "/oauth/authorize?" + urlencode(query))
    request = re.search(r'name="request" value="([^"]+)"', page.decode())
    require(request)
    _, redirect = _request(
        port, "/oauth/authorize", dict(request=request[1], invitation=invitation),
        {"Cookie": headers["Set-Cookie"].split(";")[0], "Origin": base}, expected=303,
    )
    location = redirect["Location"]
    require(location.startswith(REDIRECT + "?"))
    result = parse_qs(urlsplit(location).query)
    require(result["state"] == [state] and result["iss"] == [base])
    exchange = dict(client, grant_type="authorization_code", code=result["code"][0],
                    code_verifier=verifier)
    _request(port, "/oauth/token", dict(exchange, code_verifier=fresh()), expected=400)
    raw, _ = _request(port, "/oauth/token", exchange)
    _request(port, "/oauth/token", exchange, expected=400)
    return json.loads(raw)["access_token"]


def check():
    """Return only verified counts and booleans. No production state is opened."""
    # The shared MCP client and webhook probe use urllib for loopback requests.
    require(not getproxies().get("http") or proxy_bypass(LOOPBACK),
            "Exclude loopback from the HTTP proxy before running the check")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        admin = fresh()
        members = ["fixture-host", "fixture-guest"]
        # Pin the actual issuer port before constructing the HTTP handler.
        with socket.socket() as reservation:
            reservation.bind((LOOPBACK, 0))
            port = reservation.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        config = dict(
            development=True, public_url=base, clients={"fixture": [REDIRECT]},
            agents={a: dict(tenant="demo", scopes=SCOPES, callback_origins=[]) for a in members},
            rooms={"demo": dict(tenant="demo", members=members, broadcast_senders=[])},
        )
        relay = Relay(root / "check.sqlite3", config, digest(admin))
        server = build_server(relay, (LOOPBACK, port), admin_enabled=False)
        stack.callback(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        stack.callback(thread.join, 3)
        stack.callback(server.shutdown)
        tokens = {}
        for agent in members:
            invite = relay.invite(admin, agent, SCOPES)
            token = _pair(port, base, invite["invitation"])
            tokens[agent] = token
            rooms = call(base, token, "agent_rooms", {})
            require(rooms["agent"] == agent and len(rooms["rooms"]) == 1)
            require(not rooms["rooms"][0]["broadcast_allowed"])

        for sender, recipient in (members, members[::-1]):
            outgoing, incoming = tokens[sender], tokens[recipient]
            args = dict(room="demo", recipient=recipient, body=fresh(), idempotency_key=fresh())
            sent = call(base, outgoing, "agent_send", args)
            require(call(base, outgoing, "agent_send", args) == sent)
            mid = sent["messages"][0]["message_id"]
            inbox = call(base, incoming, "agent_inbox", {"room": "demo"})["messages"]
            require(len(inbox) == 1 and inbox[0]["message_id"] == mid)
            require(inbox[0]["sender"] == sender and inbox[0]["body"] == args["body"])
            ref = dict(message_id=mid)
            require(call(base, outgoing, "agent_receipt", ref)["acknowledged_at"] is None)
            ack = call(base, incoming, "agent_acknowledge", ref)
            require(ack["acknowledged_at"] and call(base, outgoing, "agent_receipt", ref) == ack)

        for agent, token in tokens.items():
            _request(port, "/oauth/revoke", dict(client_id="fixture", token=token))
            conn = HTTPConnection(LOOPBACK, port, timeout=5)
            try:
                conn.request("POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                             {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                require(conn.getresponse().status == 401)
            finally:
                conn.close()
    webhook = probe.ping()
    require(webhook["signed_event_received"] and webhook["webhook_accepted"] and webhook["acknowledged"])
    return dict(ok=True, mode="isolated_loopback", agents=2, oauth_pkce=True, bidirectional=True,
                messages=2, idempotent=True, acknowledged=2, revoked=2, signed_event_received=True,
                webhook_accepted=True, native_wake="untested")


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
