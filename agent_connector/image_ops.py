"""Container CLI. Invitations stay in private state until copied by the operator."""

import json
from pathlib import Path
import re
import socket
import stat
import sys
import time

from .cloud_config import _public_domain


ROOT = Path("/data/host")
ROOM = re.compile(r"room-[a-f0-9]{16}")
HELP = {
    "usage": "docker exec clankernet clankernet COMMAND [--room ID]",
    "dashboard": "Copy /app/dashboard.pyz from your trusted container and run python3 -I dashboard.pyz --help locally.",
    "commands": ["room", "status", "export host|party", "revoke host|party",
                 "rekey host|party", "test", "pause", "resume"],
    "export": "Copy the indicated file privately. Never share the host key.",
    "test": "Show instructions and receipts. This command sends no messages.",
}


def call(origin, command, room):
    payload = dict(origin=origin, command=command, room=room)
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(10)
        conn.connect(str(ROOT / "control.sock"))
        conn.sendall(json.dumps(payload).encode() + b"\n")
        with conn.makefile("rb") as stream:
            line = stream.readline(65536)
    if not line.endswith(b"\n"):
        raise ValueError
    result = json.loads(line)
    if ("error" in result or "handoff" in result or result["join"] != origin + "/join"
            or (room and result["room"] != room)
            or (result["room"] and not ROOM.fullmatch(result["room"]))
            or not all(ROOM.fullmatch(r) for r in result["rooms"])):
        raise ValueError
    public = {k: result[k] for k in ("room", "rooms", "join", "status", "proof")}
    # Explicitly allowlist operator metadata. Never print an entire control response.
    view = result["view"]
    public.update(mcp=origin + "/mcp", paused=view["paused"], events=view["events"],
                  counts=view["counts"])
    fields = ("role", "id", "connected", "subscribed", "grantExpires",
              "inviteExpires", "subscriptionExpires", "lastAck", "lastSent")
    public["agents"] = [{k: agent[k] for k in fields} for agent in view["agents"]]
    return public


def run(args):
    room = ""
    if "--room" in args:
        index = args.index("--room")
        if index + 1 >= len(args) or not ROOM.fullmatch(args[index + 1]):
            return {"error": "Use --room followed by a valid room ID."}
        room = args[index + 1]
        del args[index:index + 2]
    if not (args in (["room"], ["status"], ["test"], ["pause"], ["resume"]) or
            (len(args) == 2 and args[0] in ("revoke", "rekey", "export")
             and args[1] in ("host", "party"))):
        return {"error": "Invalid command.", **HELP}
    if args == ["room"] and room:
        return {"error": "Create a new room without --room."}

    if ROOT.exists():
        for _ in range(40):
            if (ROOT / "control.sock").exists():
                break
            time.sleep(.25)
    cfg = ROOT / "config.json"
    if (ROOT.parent.is_symlink() or ROOT.is_symlink() or cfg.is_symlink()
            or not stat.S_ISSOCK((ROOT / "control.sock").lstat().st_mode)):
        raise ValueError
    origin = json.loads(cfg.read_text())["public_url"]
    if not origin.startswith("https://") or origin != "https://" + _public_domain(origin[8:]):
        raise ValueError
    if args == ["room"]:
        return call(origin, "room", "")

    result = call(origin, "status", room)
    if not room and len(result["rooms"]) > 1:
        return {"error": "Select a room with --room ID.", "rooms": result["rooms"]}
    room = result["room"]
    if args == ["status"]:
        return result
    if not room:
        return {"error": "Create a room first."}
    if args[0] != "export":
        return call(origin, " ".join(args), room)

    # Avoid the socket's copy command, which returns a plaintext invitation.
    role = args[1]
    if not any(line.startswith(role + ": key pending") for line in result["status"].splitlines()):
        return {"error": "No pending key for this role. Check status before rekeying."}
    path = ROOT / (role + room[4:] + ".txt")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
            or info.st_nlink != 1 or info.st_uid != ROOT.stat().st_uid):
        raise ValueError
    result["file"] = str(path)
    container = socket.gethostname()
    if not re.fullmatch("[a-f0-9]{12}", container):
        container = "CONTAINER_NAME"
    result["instructions"] = (
        f'dir=$(mktemp -d) && docker cp {container}:{path} "$dir/" && echo "$dir"'
    )
    return result


def main(argv):
    try:
        args = list(argv)
        result = HELP if not args or args in (["help"], ["-h"], ["--help"]) else run(args)
    except Exception:
        result = {"error": "Operator request failed. Check service status before retrying."}
    print(json.dumps(result))
    return int("error" in result)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
