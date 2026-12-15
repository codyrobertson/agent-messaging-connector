"""Operator-pinned identity pair. Also usable as a private, single-tool MCP server."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from .cloud_config import _public_domain
from .core import Denied, require
from .remote import channel


def target(args):
    origin = "https://" + _public_domain(args.domain)
    names = [args.host, args.party]
    require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,25}", n) and n == n.strip()
                for n in names) and names[0].casefold() != names[1].casefold(),
            "Choose distinct, short display names.")
    bridge = ["python", "-B", "-u", "-m", "agent_connector.remote"]
    if args.railway:
        project, environment, service = args.railway
        require(all(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", x)
                    for x in args.railway), "Use three Railway UUIDs.")
        cmd = ["railway", "ssh", "-p", project, "-e", environment, "-s", service, "--"]
    else:
        container = args.container or "clankernet"
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container))
        cmd = ["docker", "exec", "-i", "--user", "65532:65532", container]
    return origin, names, cmd + bridge


def describe(result, origin, room):
    """Allowlist output. Never forward an operator response, including on error."""
    require(result["join"] == origin + "/join" and result["room"] == room)
    require(re.fullmatch(r"room-[0-9a-f]{16}", room))
    view = result["view"]
    require(len(view["agents"]) == 2)
    agents = {}
    for role, row in zip(("host", "party"), view["agents"]):
        expected = role + room[4:]
        require(row["role"] == role and row["id"] == expected)
        agents[role] = dict(id=expected, connected=row["connected"] is True,
                            invitation_pending=bool(row["inviteExpires"]),
                            verified_subscriptions=int(row["subscriptionCount"]))
    return dict(room=room, join=origin + "/join", mcp=origin + "/mcp",
                paused=view["paused"] is True, events=view["events"] is True,
                agents=agents, native_wake="unverified")


def ensure_pair(request, origin, names, state):
    """Pin the role order and reserve before creation. A lost reply must not create twice."""
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not state.is_symlink() and state.stat().st_uid == os.getuid()
            and not state.stat().st_mode & 0o077, "Use private operator state.")
    tag = hashlib.sha256(json.dumps([origin, sorted(n.casefold() for n in names)]).encode())
    receipt = state / (tag.hexdigest() + ".json")

    def call(command, room="", **kwargs):
        result = request(dict(origin=origin, command=command, room=room, **kwargs))
        require("error" not in result and result["join"] == origin + "/join")
        return result

    if receipt.exists():
        require(receipt.is_file() and not receipt.is_symlink())
        saved = json.loads(receipt.read_text())
        require(saved["names"] == names and saved["origin"] == origin)
        room = saved["room"]
        require(re.fullmatch(r"room-[0-9a-f]{16}", room))
    else:
        before = call("status")
        require(before["view"]["events"] is True, "Enable events before creating a wake pair.")
        # Exclusive creation also prevents two concurrent callers from racing.
        with receipt.open("x") as stream:
            os.fsync(stream.fileno())
            directory = os.open(state, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            new = call("room")
            room = new["room"]
            summary = describe(new, origin, room)
            require(room not in before["rooms"] and room in new["rooms"])
            require(not summary["paused"] and summary["events"] and
                    all(a["invitation_pending"] and not a["connected"]
                        for a in summary["agents"].values()))
            json.dump(dict(origin=origin, room=room, names=names), stream)
            stream.flush()
            os.fsync(stream.fileno())
        call("rename", room, names=names)
    current = call("status", room)
    require(current["labels"] == names, "Labels changed. Check the operator dashboard.")
    return describe(current, origin, room)


TOOL = {
    "name": "ensure_agent_pair",
    "description": "Create or inspect the one private pair authorized at launch. "
                   "No invitation keys. Requires separate OAuth pairing and wake verification.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    "annotations": {"readOnlyHint": False, "destructiveHint": False,
                    "idempotentHint": True, "openWorldHint": True},
}
FAILURE = "Pair unavailable. Check operator access, names, events and dashboard before retrying."


def stdio(run, source, output):
    """One pinned capability. No room selectors, credentials or admin command passthrough."""
    initialized = ready = False
    while raw := source.readline(65537):
        if len(raw) > 65536 or not raw.endswith(b"\n"):
            return
        try:
            msg = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            continue
        method, params = msg.get("method"), msg.get("params", {})
        if "id" not in msg:
            if method == "notifications/initialized" and initialized:
                ready = True
            continue
        if type(msg["id"]) not in (str, int):
            continue
        reply = dict(jsonrpc="2.0", id=msg["id"])
        if method == "initialize" and isinstance(params, dict):
            supported = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
            version = params.get("protocolVersion")
            reply["result"] = dict(protocolVersion=version if version in supported else supported[0],
                                   capabilities={"tools": {}},
                                   serverInfo={"name": "agent-pair", "version": "1.0"})
            initialized, ready = True, False
        elif method == "ping":
            reply["result"] = {}
        elif ready and method == "tools/list":
            reply["result"] = {"tools": [TOOL]}
        elif ready and method == "tools/call" and isinstance(params, dict) and (
                params.get("name") == TOOL["name"] and params.get("arguments", {}) == {}):
            try:
                text, failed = json.dumps(run()), False
            except Exception:
                text, failed = FAILURE, True
            reply["result"] = dict(content=[dict(type="text", text=text)], isError=failed)
        else:
            reply["error"] = dict(code=-32602 if method == "tools/call" else -32601,
                                  message="Unsupported request")
        print(json.dumps(reply), file=output, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--party", required=True)
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--container")
    transport.add_argument("--railway", nargs=3, metavar=("PROJECT", "ENVIRONMENT", "SERVICE"))
    parser.add_argument("--stdio", action="store_true")
    args = parser.parse_args()
    try:
        origin, names, cmd = target(args)

        def run():
            with channel(cmd) as request:
                return ensure_pair(request, origin, names, Path.home() / ".clankernet-pairs")

        if args.stdio:
            stdio(run, sys.stdin.buffer, sys.stdout)
        else:
            print(json.dumps(run()))
    except Exception:
        sys.exit(FAILURE)


if __name__ == "__main__":
    main()
