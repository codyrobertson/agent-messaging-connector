"""Operator-only stream over an authenticated Railway SSH session."""
import argparse
import json
import re
import select
import shutil
import socket
import subprocess
import sys
import webbrowser

from .cloud_config import _public_domain
from .core import Denied, require
from .panel import start_panel


def bridge(path="/data/host/control.sock"):
    if sys.stdin.isatty() or sys.stdout.isatty():
        raise SystemExit("Use the local operator launcher.")
    while line := sys.stdin.buffer.readline(2048):
        if not line.endswith(b"\n"):
            raise SystemExit(1)
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(15)
            conn.connect(path)
            conn.sendall(line)
            reply = conn.makefile("rb").readline(65536)
            if not reply.endswith(b"\n"):
                raise SystemExit(1)
            sys.stdout.buffer.write(reply)
            sys.stdout.buffer.flush()


def sanitized(result, command, room, origin):
    if "error" in result:
        raise Denied(result["error"])
    require(result["join"] == origin + "/join", "Check relay origin.")
    secret = result.pop("handoff", None)
    if command in ("copy host", "copy party"):
        role = command.split()[1]
        require(result["room"] == room and re.fullmatch("room-[a-f0-9]{16}", room))
        peer = "host" if role == "party" else "party"
        prefix = (f"Setup: {origin}/join\nRoom: {room}\nYour ID: {role}{room[4:]}\n"
                  f"Peer: {peer}{room[4:]}\nOne-use key (10 minutes): ")
        require(secret and re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9_-]{43}\n", secret),
                "Unexpected handoff. Check relay identity.")
        cmd = next((c for c in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"])
                    if shutil.which(c[0])), None)
        require(cmd, "Install a supported local clipboard helper.")
        subprocess.run(cmd, input=secret.encode(), timeout=4, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result["notice"] = "Copied " + role + " only. Clear your clipboard after use."
    else:
        require(secret is None)
    return result


def main():
    parser = argparse.ArgumentParser(description="Local control panel for a dedicated Railway relay")
    for arg in ("project", "environment", "service", "domain"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(sys.argv[2:])
    origin = "https://" + _public_domain(args.domain)
    cmd = ["railway", "ssh", "-p", args.project, "-e", args.environment, "-s", args.service,
           "--", "python", "-B", "-u", "-m", "agent_connector.remote"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        def call(command, room):
            payload = dict(origin=origin, command=command, room=room)
            try:
                proc.stdin.write(json.dumps(payload).encode() + b"\n")
                proc.stdin.flush()
                if not select.select([proc.stdout], [], [], 20)[0]:
                    raise TimeoutError
                data = json.loads(proc.stdout.readline(65536))
            except (OSError, ValueError):
                proc.terminate()
                raise Denied("SSH interrupted. Reopen and check status before retrying.") from None
            return sanitized(data, command, room, origin)

        panel = None
        try:
            call("status", "")
            print("Operator connection verified for " + origin, flush=True)
            if not args.check:
                panel, address = start_panel(remote=call)
                require(webbrowser.open(address), "Open a browser on this computer.")
                input("Press Enter to close the local panel. The relay stays online.\n")
        finally:
            if panel:
                panel.shutdown()
                panel.server_close()
            proc.terminate()


if __name__ == "__main__":
    bridge()
