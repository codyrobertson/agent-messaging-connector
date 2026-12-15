"""Operator UI on a dedicated ephemeral loopback port. Never proxy this listener."""
import json
import secrets
import threading
import time
import unicodedata
from importlib.resources import files
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import Denied
from .dashboard_ui import HTML, JS

ALLOWED = {"room", "status", "test", "rename", "pause", "resume"} | {
    f"{action} {role}" for action in ("copy", "rekey", "revoke") for role in ("host", "party")
}


def perform(console, command, room, *, transfer=False, names=None):
    if command not in ALLOWED:
        raise ValueError
    rooms = console.relay.config["rooms"]
    if room and room not in rooms:
        raise ValueError
    if not room and command not in ("room", "status"):
        raise ValueError
    console.selected = room or next(iter(rooms), None)
    notice = proof = ""
    if command == "rename":
        from .setup import save
        if (not isinstance(names, list) or len(names) != 2
                or any(not isinstance(x, str) or not 1 <= len(x.strip()) <= 26
                       or not x.isprintable() for x in names)):
            raise Denied("Use two display names of 1–26 printable characters.")
        names = [unicodedata.normalize("NFC", x.strip()) for x in names]
        if names[0].casefold() == names[1].casefold():
            raise Denied("Give the agents distinct display names.")
        save(console.root / (room + ".labels"), json.dumps(names))
        console.relay.changed()
        notice = "Display names updated."
    elif command in ("pause", "resume"):
        console.relay.set_paused(room, command == "pause")
        notice = "Room paused." if command == "pause" else "Room resumed."
    elif command == "test":
        from .proof import guide
        proof = guide(console)
    elif transfer and command.startswith("copy "):
        role = int(command == "copy party")
        if not console.pending(role):
            raise Denied("Used or expired key. Check status before replacing.")
    elif command != "status":
        notice = console.command(command)
    result = dict(room=console.selected or "", rooms=list(console.relay.config["rooms"]),
                  status=console.command("status") if console.selected else "",
                  notice=notice, proof=proof,
                  join=console.relay.config["public_url"] + "/join")
    if hasattr(console.relay, "db"):
        from .dashboard_data import snapshot
        result["view"] = snapshot(console)
        result["labels"] = ["Host", "Guest"]
        if console.selected:
            file = console.root / (console.selected + ".labels")
            if file.is_file():
                result["labels"] = json.loads(file.read_text())
    if transfer and command.startswith("copy "):
        result["handoff"] = console.path(role).read_text()
    return result


def start_panel(console=None, lock=None, *, remote=None, watch=None):
    lock = lock or threading.Lock()
    token = secrets.token_urlsafe(32)

    locked = threading.Event()

    def wait_change(revision, timeout):
        if watch:
            return watch(revision, timeout)
        relay = console.relay
        with relay.changes:
            relay.changes.wait_for(lambda: relay.revision != revision or locked.is_set(), timeout)
            return relay.revision

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def reply(self, code, data, kind="application/json"):
            body = (json.dumps(data) if kind == "application/json" else data).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != host:
                return self.reply(403, {})
            if self.path == "/":
                return self.reply(200, HTML, "text/html")
            if self.path == "/app.js":
                return self.reply(200, JS, "text/javascript")
            if self.path in ("/orbs.js", "/three.js", "/three.LICENSE"):
                asset = files(__package__).joinpath(self.path[1:])
                if asset.is_file():
                    kind = "text/javascript" if self.path.endswith(".js") else "text/plain"
                    return self.reply(200, asset.read_text(encoding="utf-8"), kind)
            self.reply(404, {})

        def events(self):
            # Fetch-stream authentication stays in a header, never in a URL.
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            revision = -1
            try:
                while not locked.is_set():
                    current = wait_change(revision, 10)
                    if locked.is_set():
                        break
                    if current == revision:
                        self.wfile.write(b": keepalive\n\n")
                    else:
                        self.wfile.write(f"data: {int(current)}\n\n".encode())
                        revision = current
                    self.wfile.flush()
            except Exception:
                # EOF prompts a fresh authenticated subscription.
                return

        def do_POST(self):
            if (locked.is_set() or self.path not in ("/action", "/events") or self.headers.get("Host") != host
                    or self.headers.get("Origin") != origin
                    or not secrets.compare_digest(self.headers.get("X-Panel", "").encode(), token.encode())):
                return self.reply(403, {})
            if self.path == "/events":
                return self.events()
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2048 or self.headers.get_content_type() != "application/json":
                    raise ValueError
                payload = json.loads(self.rfile.read(size))
                command = payload["command"]
                room = payload.get("room")
                if command == "lock":
                    locked.set()
                    if not watch and hasattr(console.relay, "changes"):
                        with console.relay.changes:
                            console.relay.changes.notify_all()
                    return self.reply(200, {"locked": True})
                if command not in ALLOWED:
                    raise ValueError
                with lock:
                    if locked.is_set():
                        return self.reply(403, {})
                    if remote:
                        result = remote(command, room, payload.get("names"))
                    else:
                        result = perform(console, command, room, names=payload.get("names"))
                if "view" in result:
                    from .dashboard_view import render
                    result["html"] = render(result, bool(remote))
                    result["next"] = max(.2, result["view"]["nextChange"] - time.time())
                    result.pop("view")
                    result.pop("labels", None)
            except Denied as exc:
                return self.reply(400, {"notice": str(exc)})
            except (ValueError, KeyError, TypeError, RecursionError):
                return self.reply(400, {"notice": "Check the selected room and action."})
            except Exception:
                return self.reply(500, {"notice": "Check the host console and refresh."})
            self.reply(200, result)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.locked = locked
    host = f"127.0.0.1:{server.server_port}"
    origin = "http://" + host
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, origin + "/#" + token


def room_socket(console, guard):
    """Allow only local room creation within the owner's private state directory."""
    import socketserver
    from pathlib import Path

    class Create(socketserver.StreamRequestHandler):
        timeout = 2

        def handle(self):
            if self.rfile.readline(8) == b"create\n":
                with guard:
                    self.wfile.write(console.command("room").encode())

    path = Path(console.root) / "room.sock"
    if path.is_socket():
        path.unlink()
    server = socketserver.UnixStreamServer(str(path), Create)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
