"""Private operator stream over Docker exec or authenticated Railway SSH."""
import argparse
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from contextlib import contextmanager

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
            conn.settimeout(17)  # A revision watch can wait up to 12 seconds.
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


@contextmanager
def channel(cmd):
    """Serialize one request per persistent operator stream. Never replay on failure."""
    lock = threading.Lock()
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        def request(payload):
            line = json.dumps(payload).encode() + b"\n"
            require(len(line) <= 2048, "Operator request too large.")
            with lock:
                try:
                    proc.stdin.write(line)
                    proc.stdin.flush()
                    deadline = time.monotonic() + 22
                    raw = bytearray()
                    while not raw.endswith(b"\n"):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                            raise TimeoutError
                        chunk = os.read(proc.stdout.fileno(), 65536 - len(raw))
                        if not chunk:
                            raise EOFError
                        raw.extend(chunk)
                    data = json.loads(raw)
                    if not isinstance(data, dict):
                        raise ValueError
                    return data
                except (OSError, ValueError, EOFError, RecursionError):
                    proc.terminate()
                    raise Denied("Operator connection interrupted. Reopen and check status before retrying.") from None

        try:
            yield request
        finally:
            proc.terminate()


def main():
    parser = argparse.ArgumentParser(description="Local control panel for a dedicated Railway relay")
    for arg in ("project", "environment", "service", "domain"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(sys.argv[2:])
    origin = "https://" + _public_domain(args.domain)
    cmd = ["railway", "ssh", "-p", args.project, "-e", args.environment, "-s", args.service,
           "--", "python", "-B", "-u", "-m", "agent_connector.remote"]
    launch(cmd, origin, args.check, "railway")


def docker_main():
    parser = argparse.ArgumentParser(
        description="Open the private dashboard for your trusted Docker relay on this computer.")
    parser.add_argument("--container", default="clankernet", help="Docker container name")
    parser.add_argument("--domain", required=True, help="Expected HTTPS hostname, without scheme or path")
    parser.add_argument("--check", action="store_true", help="Verify local control access and exit")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", args.container):
        parser.error("Use a valid Docker container name.")
    # No mounted Docker socket or operator port. Keep exec noninteractive with
    # separate stdin/stdout pipes so handoffs are never echoed to the terminal.
    cmd = ["docker", "exec", "-i", "--user", "65532:65532", args.container,
           "python", "-B", "-u", "-m", "agent_connector.remote"]
    try:
        origin = "https://" + _public_domain(args.domain)
        launch(cmd, origin, args.check, "docker")
    except (Denied, OSError, EOFError, KeyboardInterrupt, KeyError, TypeError):
        sys.exit("Check Docker access, container name, relay health and domain. "
                 "Use --check before retrying any action.")


def launch(cmd, origin, check, transport):
    with channel(cmd) as actions:
        def call(command, room, names=None):
            payload = dict(origin=origin, command=command, room=room)
            if names is not None:
                payload["names"] = names
            result = sanitized(actions(payload), command, room, origin)
            result["transport"] = transport
            return result

        call("status", "")
        print("Operator connection verified for " + origin, flush=True)
        if check:
            return

        # Waiting for a change must never block the command stream.
        with channel(cmd) as watches:
            def watch(revision, timeout):
                # A reconnect must not wait behind the previous, closing long poll.
                # Only use the action channel for an immediate revision read.
                stream = actions if revision == -1 else watches
                result = stream(dict(origin=origin, command="watch", revision=revision,
                                     timeout=0 if revision == -1 else timeout))
                require(set(result) == {"revision"} and type(result["revision"]) is int,
                        "Invalid watch response.")
                return result["revision"]

            panel, address = start_panel(remote=call, watch=watch)
            try:
                require(webbrowser.open(address), "Open a browser on this computer.")
                input("Press Enter to close the local panel. The relay stays online.\n")
            finally:
                panel.shutdown()
                panel.server_close()


if __name__ == "__main__":
    bridge()
