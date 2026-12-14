"""Local operator entry point. No public listener and no persistent browser credentials."""
import argparse
import hmac
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time

from .core import Denied, Relay, SCOPES, digest, fresh, require, validate_config
from .probe import ping
from .server import build_server
from .webhooks import post

ROOT = Path(__file__).resolve().parents[1] / 'runtime' / 'local'
HOST = '127.0.0.1'


def emit(**data):
    print(json.dumps(dict(schema=1, **data)), flush=True)


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def check_port(port):
    with socket.socket() as sock:
        sock.bind((HOST, port))
        return sock.getsockname()[1]


def prepare(root, requested):
    if root.is_symlink() or root.parent.is_symlink():
        raise Denied('unsafe_directory')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == 'posix' and (root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077):
        raise Denied('unsafe_directory')
    path = root / 'config.json'
    if path.exists():
        config = validate_config(json.loads(path.read_text()))
        port = int(config['public_url'].split(':')[-1])
        require(config['development'] is True and config['public_url'] == f'http://{HOST}:{port}',
                'local_only')
        require(requested is None or requested == port, 'existing_port_mismatch')
        require((root / 'operator').is_file() and (root / 'relay.sqlite3').is_file(), 'incomplete_state')
        return config, port
    require(not any(root.iterdir()), 'incomplete_state')
    try:
        port = check_port(8080 if requested is None else requested)
    except OSError:
        if requested is not None:
            raise Denied('port_busy') from None
        port = check_port(0)
    callback = check_port(0)
    while callback == port:
        callback = check_port(0)
    ports = {callback}
    while len(ports) < 4:
        candidate = check_port(0)
        if candidate != port:
            ports.add(candidate)
    config = dict(development=True, public_url=f'http://{HOST}:{port}',
                  clients={'local-client': [f'http://{HOST}:{n}/callback' for n in sorted(ports)]},
                  agents={}, rooms={})
    return config, port


class Panel:
    def __init__(self, root, relay, admin, origins=()):
        self.origins = list(origins)
        self.root, self.relay, self.admin = root, relay, admin
        self.lock = threading.Lock()
        self.discovered = set()
        self.login = fresh()
        self.session = None
        self.expiry = time.monotonic() + 600
        save(root / 'setup-code', self.login + '\n')

    def status(self):
        config = self.relay.config
        members = []
        with self.relay.db() as db:
            for agent in sorted(config['agents']):
                grants = db.execute("""SELECT DISTINCT g.id,g.scopes FROM grants g JOIN tokens t
                    ON t.grant_id=g.id WHERE g.agent=? AND g.revoked=0 AND t.used=0 AND t.expires>?""",
                                    (agent, time.time())).fetchall()
                for room in config['rooms']:
                    if not self.relay.member(agent, room):
                        continue
                    enabled = db.execute("""SELECT grant_id,url FROM subscriptions
                        WHERE agent=? AND room=? AND expires>?""", (agent, room, time.time()))
                    active = any(row['grant_id'] in {g['id'] for g in grants} and
                                 self.allowed(agent, row['url']) for row in enabled)
                    members.append(dict(agent=agent, room=room, grants=len(grants),
                                        subscription='active' if active else 'disabled',
                                        event_discovery=any(g['id'] in self.discovered for g in grants),
                                        native_wake='unverified' if active else 'no_subscription'))
        return dict(mcp=config['public_url'] + '/mcp', membership=members,
                    callback_port=url_port(config) if config["development"] else None, native_wake='platform_evidence_required')

    def allowed(self, agent, url):
        try:
            self.relay.callback(agent, url)
            return 'events:subscribe' in self.relay.config['agents'][agent]['scopes']
        except Denied:
            return False

    def action(self, body, session):
        with self.lock:
            require(time.monotonic() < self.expiry, 'setup_expired')
            op = body['op']
            if op == 'login':
                require(self.login and hmac.compare_digest(self.login, body['code']), 'invalid_setup_code')
                self.login = None
                (self.root / 'setup-code').unlink(missing_ok=True)
                self.session = fresh()
                self.expiry = time.monotonic() + 1800
                return dict(session=self.session, **self.status())
            require(self.session and hmac.compare_digest(self.session, session), 'login_required')
            if op == 'status':
                return self.status()
            if op == 'ping':
                return ping()
            if op == 'room':
                room = body['room']
                agents = body['agents']
                require(isinstance(agents, list) and 2 <= len(agents) <= 64 and
                        all(re.fullmatch('[a-z][a-z0-9-]{0,47}', x) for x in [room, *agents]) and
                        len(set(agents)) == len(agents), 'invalid_members')
                config = json.loads(json.dumps(self.relay.config))
                require(room not in config['rooms'], 'room_exists')
                for agent in agents:
                    config['agents'].setdefault(agent, dict(tenant='local', scopes=sorted(SCOPES),
                                                           callback_origins=self.origins.copy()))
                config['rooms'][room] = dict(tenant='local', members=agents, broadcast_senders=[])
                validate_config(config)
                save(self.root / 'config.json', json.dumps(config, indent=2))
                self.relay.config = config
                return self.status()
            agent = body['agent']
            require(agent in self.relay.config['agents'] and
                    re.fullmatch('[a-z][a-z0-9-]{0,47}', agent), 'unknown_agent')
            path = self.root / ('invite-' + agent)
            if op == 'invite':
                require(body.get('verified') is True, 'verify_owner')
                invite = self.relay.invite(self.admin, agent, body['scopes'])
                save(path, invite['invitation'] + '\n')
                return dict(file='runtime/' + self.root.name + '/' + path.name, expires_in=600)
            if op == 'revoke':
                require(body.get('confirm') == agent, 'confirm_agent')
                self.relay.revoke(self.admin, agent)
                path.unlink(missing_ok=True)
                return self.status()
            raise Denied('unknown_operation')


def url_port(config):
    from urllib.parse import urlsplit
    return urlsplit(config['clients']['local-client'][0]).port


def run(args):
    if args.command == 'host':
        require(not any((args.check,args.shared,args.ping,args.pair)), 'host_uses_separate_state')
        require(args.port is None or 1 <= args.port <= 65535, 'invalid_port')
        from .host import run as host
        return host(args)
    if args.check:
        from .shared import check
        check(args.check)
        return
    if args.ping:
        emit(**ping())
        return
    require(args.port is None or 1 <= args.port <= 65535, 'invalid_port')
    if args.shared:
        from .shared import serve
        require(not args.pair, 'use_platform_connect')
        serve(args)
        return
    require(not any((args.origin,args.client_id,args.redirect,args.events_origin,args.cimd)), 'shared_flag_required')
    if args.pair:
        import runpy
        from urllib.parse import urlsplit
        config = validate_config(json.loads((ROOT / 'config.json').read_text()))
        require(args.pair in config['agents'] and re.fullmatch('[a-z][a-z0-9-]{0,47}',args.pair), 'unknown_agent')
        port = urlsplit(config['public_url']).port
        require(port and config['public_url'] == f'http://{HOST}:{port}', 'local_only')
        for url in config['clients']['local-client']:
            try:
                callback = check_port(urlsplit(url).port)
                break
            except OSError:
                continue
        else:
            raise Denied('callback_ports_busy')
        name = args.pair + '-' + fresh()[:8] + '.json'
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'enroll.py'
        sys.argv = [str(script), '--base',config['public_url'], '--client','local-client',
                    '--callback-port',str(callback), '--output',str(ROOT / name),
                    '--expect-agent',args.pair,'--scopes',' '.join(args.scopes)]
        runpy.run_path(str(script),run_name='__main__')
        emit(grant_verified=True, token_file='runtime/local/'+name)
        return
    # A second launcher must not rotate the running instance's login code.
    ROOT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not ROOT.parent.is_symlink(), 'unsafe_directory')
    lock = (ROOT.parent / '.local.lock').open('a+')
    if os.name == 'posix':
        import fcntl
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Denied('already_running') from None
    config, port = prepare(ROOT, args.port)
    first = not (ROOT / 'config.json').exists()
    admin = fresh() if first else (ROOT / 'operator').read_text().strip()
    require(len(admin) == 43, 'incomplete_state')
    relay = Relay(ROOT / 'relay.sqlite3', config, digest(admin))
    try:
        server = build_server(relay, (HOST, port), admin_enabled=False)
    except OSError:
        raise Denied('port_busy') from None
    if first:
        save(ROOT / 'operator', admin)
        save(ROOT / 'config.json', json.dumps(config, indent=2))
    base = config['public_url']
    server.panel = Panel(ROOT, relay, admin)
    emit(ready=True, setup=base+'/setup', mcp=base+'/mcp', mode='loopback',
         login_file='runtime/local/setup-code', callback_port=url_port(config))
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            try:
                if not relay.dispatch_one(post):
                    stop.wait(0.5)
            except Exception:
                stop.wait(2)
    threading.Thread(target=worker, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
        (ROOT / 'setup-code').unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description='Local operator setup, persistent runtime/local')
    parser.add_argument('command', nargs='?', choices=['host'], help='Run the two-person room console')
    parser.add_argument('--port', type=int, help='First start only. Existing installations retain their URL.')
    parser.add_argument('--check',metavar='HTTPS_ORIGIN',help='Verify public TLS, discovery and control isolation without credentials')
    parser.add_argument('--shared',action='store_true',help='Create or restart the separate HTTPS proxy installation')
    parser.add_argument('--origin',help='Canonical HTTPS relay origin, first shared run only')
    parser.add_argument('--chatgpt', action='store_true', help='Host with verified ChatGPT metadata and optional OpenAI notifications')
    parser.add_argument('--cimd', action='store_true', help='Pin and verify the HTTPS client metadata URL supplied as client ID')
    parser.add_argument('--client-id',help='Registered platform client identifier')
    parser.add_argument('--redirect',help='Exact HTTPS OAuth redirect URI')
    parser.add_argument('--events-origin',action='append',help='Exact trusted HTTPS receiver origin, repeatable')
    parser.add_argument('--pair', metavar='EXPECTED_AGENT')
    parser.add_argument('--scopes', nargs='+', choices=sorted(SCOPES), default=['messages:read'])
    parser.add_argument('--ping', action='store_true', help='Test disposable peers without touching local state')
    args = parser.parse_args()
    if args.chatgpt and (args.command != 'host' or args.client_id is not None or args.events_origin is not None):
        parser.error('--chatgpt requires host and manages the client and notification origin')
    os.umask(0o077)
    try:
        run(args)
    except KeyboardInterrupt:
        return
    except Exception as exc:
        error = str(exc) if isinstance(exc, Denied) else 'check_configuration_permissions_or_network'
        emit(ready=False, error=error)
        sys.exit(1)
