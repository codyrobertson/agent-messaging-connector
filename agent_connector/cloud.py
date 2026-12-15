"""Single-volume, one-replica HTTPS relay. No operator HTTP routes."""
import fcntl
import json
import math
import os
import re
import signal
import socketserver
import threading
import time

from .cloud_config import load
from .core import SCOPES, Denied, Relay, digest, fresh, require, validate_config
from .host import CHATGPT_CLIENT, Console, JOIN_HASH, join_page
from .panel import perform
from .server import build_server
from .setup import save
from .operations import Operations
from .webhooks import post


def restore(root, base, redirect, events):
    config = root / "config.json"
    db = root / "relay.sqlite3"
    expected = dict(public_url=base, development=False, cimd=True,
                    clients={CHATGPT_CLIENT: [redirect]}, agents={}, rooms={})
    key = fresh()
    marker = root / "policy.json"
    if config.exists():
        require(db.is_file() and db.stat().st_size > 0 and marker.is_file())
        require(json.loads(marker.read_text()) == events, "policy_changed")
        saved = validate_config(json.loads(config.read_text()))
        scopes = ["messages:read", "messages:send"] + (["events:subscribe"] if events else [])
        for room in saved["rooms"]:
            require(re.fullmatch("room-[0-9a-f]{16}", room))
            members = [role + room[4:] for role in ("host", "party")]
            expected["rooms"][room] = dict(tenant=room, members=members, broadcast_senders=[])
            for member in members:
                expected["agents"][member] = dict(tenant=room, scopes=scopes, callback_origins=events)
        require(saved == expected, "configuration_mismatch")
    else:
        require(not any(p.name != ".lock" for p in root.iterdir()), "incomplete_state")
    relay = Relay(db, expected, digest(key))
    if not config.exists():
        save(marker, json.dumps(events))
        save(config, json.dumps(expected))
    return Console(root, relay, key, events)


def serve(env, root):
    os.umask(0o077)
    base, redirect, events, port = load(env)
    state = root / "host"
    state.mkdir(exist_ok=True, mode=0o700)
    require(state.is_dir() and not state.is_symlink() and state.stat().st_uid == os.getuid()
            and not state.stat().st_mode & 0o077 and not any(p.is_symlink() for p in state.iterdir()))
    with (state / ".lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        console = restore(state, base, redirect, events)
        stop = threading.Event()
        guard = threading.Lock()
        control = state / "control.sock"
        if control.is_socket():
            control.unlink()

        class Control(socketserver.StreamRequestHandler):
            timeout = 5

            def handle(self):
                try:
                    data = json.loads(self.rfile.readline(2048))
                    require(data["origin"] == base, "Wrong relay origin.")
                    if data["command"] == "watch":
                        # No room selection, secrets or action lock on this path.
                        revision = data["revision"]
                        timeout = data["timeout"]
                        require(type(revision) is int and type(timeout) in (float, int)
                                and math.isfinite(timeout), "Invalid watch request.")
                        relay = console.relay
                        with relay.changes:
                            relay.changes.wait_for(
                                lambda: stop.is_set() or relay.revision != revision,
                                timeout=max(0, min(12, timeout)),
                            )
                            result = {"revision": relay.revision}
                    else:
                        names = data.get("names")
                        require(names is None or isinstance(names, list), "Invalid names.")
                        with guard:
                            result = perform(console, data["command"], data["room"],
                                             transfer=True, names=names)
                except Denied as exc:
                    result = {"error": str(exc)}
                except Exception:
                    result = {"error": "Check your room and operator command."}
                try:
                    self.wfile.write(json.dumps(result).encode() + b"\n")
                except OSError:
                    pass  # A disconnected operator must check status before retrying.

        operations = Operations(console.relay)

        def deliver():
            cleanup = 0
            while not stop.is_set():
                if time.monotonic() >= cleanup:
                    with guard, console.relay.db() as db:
                        for path in state.glob("*.txt"):
                            if not db.execute("SELECT 1 FROM invites WHERE agent=? AND expires>?",
                                              (path.stem, time.time())).fetchone():
                                path.unlink(missing_ok=True)
                    cleanup = time.monotonic() + 30
                try:
                    sent = console.relay.dispatch_one(post)
                    operations.tick()
                    if not sent:
                        stop.wait(.5)
                except Exception:
                    stop.wait(2)

        worker = threading.Thread(target=deliver, daemon=True)
        with socketserver.ThreadingUnixStreamServer(str(control), Control) as ops, build_server(
                console.relay, ("0.0.0.0", port), admin_enabled=False) as public:
            def ready():
                with console.relay.db() as db:
                    db.execute("SELECT 1 FROM grants LIMIT 1")
                return worker.is_alive() and operations.healthy() and not stop.is_set()

            public.ready = ready
            public.scopes = SCOPES if events else SCOPES - {"events:subscribe"}
            public.join_page = join_page(base, bool(events), True)
            public.join_hash = JOIN_HASH
            signal.signal(signal.SIGTERM, lambda *_: stop.set())
            worker.start()
            threading.Thread(target=ops.serve_forever, daemon=True).start()
            public.timeout = .5
            try:
                while not stop.is_set() and worker.is_alive() and operations.healthy():
                    public.handle_request()
                require(stop.is_set(), "worker_stopped")
            finally:
                stop.set()
                with console.relay.changes:
                    console.relay.changes.notify_all()
                ops.shutdown()
                worker.join(timeout=3)
                control.unlink(missing_ok=True)
