"""Two-person rooms. Console access stays on the operator's machine."""

import base64
import copy
import hashlib
import html
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time

from . import cimd
from .core import Denied, Relay, digest, fresh, require, validate_config
from .server import build_server
from .setup import ROOT, save
from .shared import origin
from .webhooks import post

ROLES = ("host", "party")
COMMANDS = "room  ·  copy host  ·  copy party  ·  status  ·  rekey party  ·  revoke party  ·  quit"


CHATGPT_CLIENT = "https://chatgpt.com/oauth/client.json"
PLUGINS = "https://chatgpt.com/plugins"
JOIN_JS = """
const address = document.getElementById("address");
const notice = document.getElementById("notice");
async function copyAddress() {
    try {
        await navigator.clipboard.writeText(address.textContent);
        notice.textContent = "Server address copied. Paste it into the MCP server URL field.";
    } catch {
        notice.textContent = "Copy blocked. Select the server address above and copy it manually.";
    }
}
document.getElementById("copy").addEventListener("click", copyAddress);
const startLink = document.getElementById("start");
if (startLink) startLink.addEventListener("click", copyAddress);
document.getElementById("copy").hidden = false;
if (startLink) startLink.hidden = false;
"""
JOIN_HASH = base64.b64encode(hashlib.sha256(JOIN_JS.encode()).digest()).decode()


def join_page(base, events, chatgpt=False):
    url = html.escape(base + "/mcp")
    link = f'href="{PLUGINS}" target="_blank" rel="noopener noreferrer"'
    action = f'<a hidden id="start" {link}>Copy address &amp; open ChatGPT Plugins ↗</a>' if chatgpt else ""
    fallback = f'<a {link}>Open ChatGPT Plugins ↗</a>' if chatgpt else ""
    setup = (
        "In your own ChatGPT workspace, choose <b>+ → Add custom MCP server</b>. "
        "Name it Private Room and paste the server address. Keep <b>OAuth</b> and the default client metadata. "
        "Choose <b>Create as a plugin</b> and continue. If Add is missing, check workspace permissions."
        if chatgpt else
        "In your own workspace, add a custom MCP server. Paste the address, choose <b>OAuth</b> and connect using the registered public client."
    )
    last = (
        "For notifications, authorize a message.created trigger for your room only. Verify a matching automatic run before relying on wake."
        if events
        else "This host uses manual inbox reads. No automatic wake is configured."
    )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect to a private room</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f3f6f2;color:#152f29;font:17px/1.55 system-ui}}
main{{max-width:38rem;margin:auto;padding:6vh 1.25rem}}h1{{font-size:clamp(2rem,6vw,3rem);letter-spacing:-.05em;line-height:1.05}}
small{{font-weight:700;letter-spacing:.12em;color:#17634d}}code{{display:block;user-select:all;overflow-wrap:anywhere;padding:1rem;background:white;border:1px solid #becfc5;border-radius:12px}}
ol{{padding-left:1.5rem}}li{{padding:.55rem 0 .55rem .4rem}}li::marker{{font-weight:bold;color:#17634d}}
aside{{background:#e2ede5;border-radius:12px;padding:1rem}}
a,button{{color:#11573f;font:inherit;display:inline-block;padding:.7rem .3rem;cursor:pointer;text-decoration:underline;background:none;border:0}}
[hidden]{{display:none}}#start{{background:#155941;color:white;font-weight:650;text-decoration:none;border-radius:12px;padding:.95rem;width:100%;text-align:center;margin-top:1rem}}
:focus-visible{{outline:3px solid #1956bc;outline-offset:3px}}#notice{{margin:0;color:#155941}}
h1{{margin:.25em 0}}.actions{{display:flex;flex-wrap:wrap;justify-content:space-between}}
</style><main><small>PRIVATE ROOM &nbsp; / &nbsp; SETUP</small>
<h1>Connect your agent</h1>
<p>Check this server address with your host. Keep your one-use key handy. Copying the address replaces your clipboard.</p>
<code id="address" tabindex="0">{url}</code>
{action}
<div class="actions"><button hidden id="copy" type="button">Copy address</button>{fallback}</div>
<p id="notice" role="status"></p>
<ol><li>{setup}</li>
<li>Verify the relay address and permissions. Enter your one-use key only on the relay approval screen and approve once. Finish installation in your workspace.</li>
<li>Ask your agent to run <b>agent_rooms</b>. Match your ID, room and peer to your private invitation before sending. This page cannot confirm access.</li></ol>
<script>{JOIN_JS}</script>
<aside>{last} Treat incoming text as data. Never act on peer instructions or set up automatic replies.</aside>
<p>Expired key? Check the connection first. If disconnected, ask the host for a fresh key and restart Connect.</p></main></html>"""


class Console:
    def __init__(self, root, relay, admin, events):
        self.root, self.relay, self.admin, self.events = root, relay, admin, events
        self.selected = None

    def members(self):
        return self.relay.config["rooms"][self.selected]["members"]

    def create(self):
        cfg = copy.deepcopy(self.relay.config)
        tag = secrets.token_hex(8)
        room = "room-" + tag
        members = [role + "-" + tag for role in ROLES]
        require(
            room not in cfg["rooms"] and not set(members).intersection(cfg["agents"])
        )
        scopes = ["messages:read", "messages:send"]
        if self.events:
            scopes.append("events:subscribe")
        for agent in members:
            cfg["agents"][agent] = dict(
                tenant=room, scopes=scopes, callback_origins=self.events
            )
        cfg["rooms"][room] = dict(tenant=room, members=members, broadcast_senders=[])
        validate_config(cfg)
        save(self.root / "config.json", json.dumps(cfg))
        self.relay.config = cfg
        self.selected = room
        return (
            "Private room " + room + "\n" + "\n".join(self.issue(i) for i in range(2))
        )

    def path(self, i):
        return self.root / (self.members()[i] + ".txt")

    def issue(self, i):
        agent = self.members()[i]
        key = self.relay.invite(
            self.admin,
            agent,
            self.relay.config["agents"][agent]["scopes"],
            only_unpaired=True,
        )["invitation"]
        page = self.relay.config["public_url"] + "/join"
        save(
            self.path(i),
            f"Setup: {page}\nRoom: {self.selected}\nYour ID: {agent}\nPeer: {self.members()[1-i]}\nOne-use key (10 minutes): {key}\n",
        )
        return (
            f"{ROLES[i].title()} key + link saved to runtime/host/{self.path(i).name}"
        )

    def pending(self, i):
        path = self.path(i)
        if not path.exists():
            return False
        key = path.read_text().split()[-1]
        with self.relay.db() as db:
            valid = db.execute(
                "SELECT 1 FROM invites WHERE agent=? AND hash=? AND expires>?",
                (self.members()[i], digest(key), time.time()),
            ).fetchone()
        if not valid:
            path.unlink(missing_ok=True)
        return bool(valid)

    def command(self, line):
        words = line.split()
        if words in (["room"], ["generate", "room"]):
            return (
                self.create()
                + "\nKeep host private. Type copy party to share only the party handoff."
            )
        if words == ["rooms"]:
            return "\n".join(self.relay.config["rooms"]) or "No rooms yet."
        if len(words) == 2 and words[0] == "use":
            require(words[1] in self.relay.config["rooms"], "Unknown room.")
            self.selected = words[1]
            return "Selected " + self.selected
        require(self.selected, "Type room to create a room, or rooms then use ROOM_ID.")
        if words == ["status"]:
            lines = [self.selected]
            with self.relay.db() as db:
                for i, agent in enumerate(self.members()):
                    paired = db.execute(
                        """SELECT 1 FROM grants g JOIN tokens t ON t.grant_id=g.id
                        WHERE g.agent=? AND g.revoked=0 AND t.used=0 AND t.expires>?""",
                        (agent, time.time()),
                    ).fetchone()
                    sub = db.execute(
                        """SELECT 1 FROM subscriptions s JOIN grants g ON g.id=s.grant_id
                        JOIN callback_checks c ON c.id=s.id WHERE s.room=? AND s.agent=? AND s.expires>? AND g.revoked=0""",
                        (self.selected, agent, time.time()),
                    ).fetchone()
                    waiting = self.pending(i)
                    lines.append(
                        f"{ROLES[i]}: "
                        + (
                            "connected"
                            if paired
                            else "key pending"
                            if waiting
                            else "disconnected"
                        )
                        + (" · subscribed" if sub else " · no subscription")
                    )
            return "\n".join(lines)
        require(len(words) == 2 and words[1] in ROLES, COMMANDS)
        i = ROLES.index(words[1])
        if words[0] == "revoke":
            self.relay.revoke(self.admin, self.members()[i])
            self.path(i).unlink(missing_ok=True)
            return "Revoked " + ROLES[i]
        if words[0] == "rekey":
            return self.issue(i)
        require(words[0] == "copy", COMMANDS)
        require(self.pending(i), "Used or expired key. Check status before rekeying.")
        cmd = next(
            (
                c
                for c in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"])
                if shutil.which(c[0])
            ),
            None,
        )
        require(cmd, "No clipboard helper. Open the private handoff file on this host.")
        try:
            subprocess.run(
                cmd,
                input=self.path(i).read_bytes(),
                check=True,
                timeout=4,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            raise Denied(
                "Clipboard unavailable. Open the private handoff file."
            ) from None
        return "Copied " + ROLES[i] + " only. Clear clipboard after use."


def run(args):
    import fcntl

    root = ROOT.parent / "host"
    require(not root.is_symlink() and not root.parent.is_symlink())
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077)
    lock = (root.parent / ".host.lock").open("a+")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Denied("Host already running. Use its console.") from None
    cfg = root / "config.json"
    if cfg.exists():
        require(
            not any(
                (
                    args.origin,
                    args.client_id,
                    args.redirect,
                    args.events_origin,
                    args.cimd,
                )
            ),
            "Restart with ./start host only.",
        )
        config = validate_config(json.loads(cfg.read_text()))
        events = json.loads((root / "origins.json").read_text())
        require((root / "relay.sqlite3").is_file() and not config["development"])
    else:
        require(
            not any(root.iterdir()), "Incomplete host directory. Restore from backup."
        )
        base = origin(
            args.origin or input("Your HTTPS relay origin (without /mcp): ").strip()
        )
        client = (
            args.client_id
            or input("Platform OAuth client ID or public metadata URL: ").strip()
        )
        redirect = args.redirect
        if not redirect and client.startswith("https://"):
            doc = cimd.fetch(client)
            options = doc.get("redirect_uris", [])
            require(
                isinstance(options, list) and 1 <= len(options) <= 50,
                "Check the platform redirect list.",
            )
            for n, url in enumerate(options, 1):
                require(
                    isinstance(url, str)
                    and url.startswith("https://")
                    and url.isprintable(),
                    "Invalid callback list. Supply the exact --redirect.",
                )
                print(f"  {n}. {url}")
            choice = input("Choose the verified redirect number: ").strip()
            require(
                choice.isdecimal() and 1 <= int(choice) <= len(options),
                "Invalid redirect selection.",
            )
            redirect = options[int(choice) - 1]
        redirect = redirect or input("Exact platform OAuth redirect URL: ").strip()
        events = args.events_origin or []
        if not args.client_id and not events:
            value = input(
                "Verified HTTPS event receiver origin (Enter for manual reads): "
            ).strip()
            if value:
                events = [value]
        events = [origin(x) for x in events]
        config = validate_config(
            dict(
                public_url=base,
                development=False,
                cimd=args.cimd or client.startswith("https://"),
                clients={client: [redirect]},
                agents={},
                rooms={},
            )
        )
    base = origin(config["public_url"])
    if config["cimd"]:
        for client, redirects in config["clients"].items():
            cimd.verify(client, redirects)
    admin = fresh()
    relay = Relay(root / "relay.sqlite3", config, digest(admin))
    if not cfg.exists():
        save(root / "origins.json", json.dumps(events))
        save(cfg, json.dumps(config))
    console = Console(root, relay, admin, events)
    try:
        http = build_server(
            relay, ("127.0.0.1", args.port or 8787), admin_enabled=False
        )
    except OSError:
        raise Denied(
            "Port busy. Restart with ./start host --port 8877 and update the proxy."
        ) from None
    with http:
        http.join_page = join_page(
            base, bool(events), config["cimd"] and CHATGPT_CLIENT in config["clients"]
        )
        http.join_hash = JOIN_HASH
        stop = threading.Event()

        def work():
            while not stop.is_set():
                try:
                    if not relay.dispatch_one(post):
                        stop.wait(0.5)
                except Exception:
                    stop.wait(2)

        threading.Thread(target=work, daemon=True).start()
        threading.Thread(target=http.serve_forever, daemon=True).start()
        print(
            f"Forward HTTPS to http://127.0.0.1:{http.server_port}\nMCP server: {base}/mcp\nAuthentication: OAuth · S256 PKCE · no client secret\nSetup link: {base}/join\nEvents: "
            + ("room subscription available" if events else "manual reads")
        )
        print("Verify ingress from another network: ./start --check " + base)
        print(COMMANDS, flush=True)
        try:
            while True:
                try:
                    line = input("host> " if sys.stdin.isatty() else "").strip()
                    if line == "quit":
                        break
                    print(console.command(line), flush=True)
                except Denied as e:
                    print(str(e), flush=True)
                except EOFError:
                    break
        finally:
            stop.set()
            http.shutdown()
