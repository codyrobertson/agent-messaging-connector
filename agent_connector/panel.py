"""Operator UI on a dedicated ephemeral loopback port. Never proxy this listener."""
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import Denied
from .dashboard_ui import HTML, JS

ALLOWED = {"room", "status", "test"} | {
    f"{action} {role}" for action in ("copy", "rekey", "revoke") for role in ("host", "party")
}


def perform(console, command, room, *, transfer=False):
    if command not in ALLOWED:
        raise ValueError
    rooms = console.relay.config["rooms"]
    if room and room not in rooms:
        raise ValueError
    if not room and command not in ("room", "status"):
        raise ValueError
    console.selected = room or next(iter(rooms), None)
    notice = proof = ""
    if command == "test":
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
    if transfer and command.startswith("copy "):
        result["handoff"] = console.path(role).read_text()
    return result


def start_panel(console=None, lock=None, *, remote=None):
    lock = lock or threading.Lock()
    token = secrets.token_urlsafe(32)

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
            self.reply(404, {})

        def do_POST(self):
            if (self.path != "/action" or self.headers.get("Host") != host
                    or self.headers.get("Origin") != origin
                    or not secrets.compare_digest(self.headers.get("X-Panel", "").encode(), token.encode())):
                return self.reply(403, {})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2048 or self.headers.get_content_type() != "application/json":
                    raise ValueError
                payload = json.loads(self.rfile.read(size))
                command = payload["command"]
                room = payload.get("room")
                if command not in ALLOWED:
                    raise ValueError
                with lock:
                    if remote:
                        result = remote(command, room)
                    else:
                        result = perform(console, command, room)
            except Denied as exc:
                return self.reply(400, {"notice": str(exc)})
            except (ValueError, KeyError, TypeError, RecursionError):
                return self.reply(400, {"notice": "Check the selected room and action."})
            except Exception:
                return self.reply(500, {"notice": "Check the host console and refresh."})
            self.reply(200, result)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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
