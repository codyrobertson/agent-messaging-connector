"""Opt-in, TLS-proxy-only service. The operator panel listens separately."""

import json
import os
import threading
from urllib.parse import urlsplit

from .core import Denied, Relay, digest, fresh, require, validate_config
from .server import build_server
from .setup import HOST, ROOT, Panel, emit, save
from .operations import Operations
from .webhooks import post


def origin(value):
    parsed = urlsplit(value)
    require(
        parsed.scheme == "https"
        and parsed.hostname
        and parsed.username is None
        and parsed.password is None
        and value == "https://" + parsed.netloc
        and "*" not in value
        and not any(c.isspace() for c in value),
        "exact_https_origin_required",
    )
    return value


def serve(args):
    path = ROOT.parent / "shared"
    require(not path.is_symlink() and not path.parent.is_symlink(), "unsafe_directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        import fcntl

        require(
            path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077,
            "unsafe_directory",
        )
        lock = (path.parent / ".shared.lock").open("a+")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Denied("already_running") from None
    cfg = path / "config.json"
    if cfg.exists():
        config = validate_config(json.loads(cfg.read_text()))
        origin(config["public_url"])
        require(not config["development"], "https_required")
        require(
            not any((args.origin, args.client_id, args.redirect, args.events_origin, args.cimd)),
            "restart_with_shared_only",
        )
        require((path / "relay.sqlite3").exists(), "incomplete_state")
        admin = (path / "operator").read_text().strip()
        events = json.loads((path / "origins.json").read_text())
    else:
        require(not any(path.iterdir()), "incomplete_state")
        require(
            args.origin and args.client_id and args.redirect,
            "provide_origin_client_id_and_redirect",
        )
        events = [origin(v) for v in args.events_origin or []]
        config = validate_config(
            dict(
                development=False,
                cimd=args.cimd,
                public_url=origin(args.origin),
                clients={args.client_id: [args.redirect]},
                agents={},
                rooms={},
            )
        )
        admin = fresh()
    require(len(admin) == 43, "incomplete_state")
    if config.get("cimd"):
        from .cimd import verify
        for client, redirects in config["clients"].items():
            verify(client, redirects)
    relay = Relay(path / "relay.sqlite3", config, digest(admin))
    if not cfg.exists():
        save(path / "operator", admin)
        save(path / "origins.json", json.dumps(events))
        save(cfg, json.dumps(config, indent=2))
    # Use the actual listener for the port check so a recent close can restart.
    try:
        public = build_server(relay, (HOST, args.port or 8787), admin_enabled=False)
    except OSError:
        raise Denied("port_busy_restart_with_shared_and_port") from None
    with public, build_server(relay, (HOST, 0), admin_enabled=False, panel_only=True) as private:
        private.panel = Panel(path, relay, admin, events)
        public.discovery = private.panel.discovered
        emit(
            ready=True,
            mode="shared",
            mcp=config["public_url"] + "/mcp",
            proxy_target=f"http://{HOST}:{public.server_port}",
            setup=f"http://{HOST}:{private.server_port}/setup",
            login_file="runtime/shared/setup-code",
            external_https="check_required",
        )
        operations = Operations(relay)
        stop = threading.Event()

        def worker():
            while not stop.is_set():
                try:
                    sent = relay.dispatch_one(post)
                    operations.tick()
                    if not sent:
                        stop.wait(0.5)
                except Exception:
                    stop.wait(2)

        threading.Thread(target=worker, daemon=True).start()
        threading.Thread(target=public.serve_forever, daemon=True).start()
        try:
            private.serve_forever()
        finally:
            stop.set()
            public.shutdown()
            (path / "setup-code").unlink(missing_ok=True)


def check(value):
    """Probe the operator-specified HTTPS relay without credentials or redirects."""
    import http.client

    base = origin(value)
    domain = urlsplit(base)

    def request(path, payload=None):
        connection = http.client.HTTPSConnection(
            domain.hostname, domain.port or 443, timeout=8
        )
        try:
            connection.request(
                "GET" if payload is None else "POST",
                path,
                None if payload is None else json.dumps(payload),
                {"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            return (
                response.status,
                response.getheader("WWW-Authenticate", ""),
                response.read(32768),
            )
        finally:
            connection.close()

    for route in ("/admin", "/setup", "/setup.js"):
        require(
            request(route)[0] in (400, 403, 404),
            "operator_routes_exposed_or_redirected",
        )
    status, _, health = request("/health")
    require(status == 200 and json.loads(health)["ok"] is True, "health_failed")
    resource = "/.well-known/oauth-protected-resource/mcp"
    status, header, _ = request(
        "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    )
    require(
        status == 401 and f'resource_metadata="{base}{resource}"' in header,
        "missing_oauth_challenge",
    )
    status, _, raw = request(resource)
    meta = json.loads(raw)
    require(
        status == 200
        and meta["resource"] == base + "/mcp"
        and meta["authorization_servers"] == [base],
        "wrong_resource",
    )
    status, _, raw = request("/.well-known/oauth-authorization-server")
    issuer = json.loads(raw)
    require(
        status == 200
        and issuer["issuer"] == base
        and issuer["authorization_endpoint"] == base + "/oauth/authorize"
        and issuer["token_endpoint"] == base + "/oauth/token"
        and "S256" in issuer["code_challenge_methods_supported"],
        "wrong_issuer",
    )
    emit(
        https=True,
        discovery=True,
        operator_routes_blocked=True,
        grant="not_tested",
        native_wake="platform_evidence_required",
    )
