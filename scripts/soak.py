"""Exercise two disposable peers on loopback. Independent of any operator state."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_connector import core
from agent_connector.core import Relay, challenge, digest, fresh, require
from agent_connector.server import Server, build_server
from agent_connector.webhooks import ReceiverInbox, post

LOCAL = '127.0.0.1'
BASE = 'http://127.0.0.1'
CLIENT = dict(client_id='soak', redirect_uri=BASE + '/callback', resource=BASE + '/mcp')
PEERS = ('amber', 'blue')
SCOPES = sorted(core.SCOPES)


def serve(stack, server):
    stack.callback(server.server_close)
    thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
    thread.start()
    stack.callback(thread.join, 3)
    stack.callback(server.shutdown)
    return server.server_port


def receiver(stack, root, agent):
    key = 'whsec_' + base64.b64encode(secrets.token_bytes(32)).decode()
    inbox = ReceiverInbox(root / agent, key)
    activated = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            require(self.path == '/hook')
            size = int(self.headers['Content-Length'])
            require(0 < size <= 32768)
            response = inbox.accept(self.headers, self.rfile.read(size))
            if response.get('accepted') and not response.get('duplicate'):
                activated.set()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(response).encode())

    port = serve(stack, Server((LOCAL, 0), Handler))
    return SimpleNamespace(origin=f'{BASE}:{port}', key=key, inbox=inbox,
                           activated=activated, expires=0, cursor=0)


def rpc(port, peer, method, **params):
    # Direct HTTP avoids proxy environment settings and never follows redirects.
    conn = HTTPConnection(LOCAL, port, timeout=10)
    try:
        payload = dict(jsonrpc='2.0', id=1, method=method, params=params)
        conn.request('POST', '/mcp', json.dumps(payload),
                     {'Authorization': 'Bearer ' + peer.tokens['access_token'],
                      'Content-Type': 'application/json', 'Accept': 'application/json'})
        response = conn.getresponse()
        require(response.status == 200)
        return json.load(response)['result']
    finally:
        conn.close()


def pair(relay, admin, agent):
    verifier = fresh()
    request = relay.start(dict(CLIENT, response_type='code', scope=' '.join(SCOPES),
                               state=fresh(), code_challenge_method='S256',
                               code_challenge=challenge(verifier)))
    invite = relay.invite(admin, agent, SCOPES)
    redirect = relay.approve(request, invite['invitation'])
    code = parse_qs(urlsplit(redirect).query)['code'][0]
    return relay.exchange(dict(CLIENT, grant_type='authorization_code',
                               code=code, code_verifier=verifier))


def subscribe(port, peer):
    result = rpc(port, peer, 'events/subscribe', name='message.created',
                 arguments={'room': 'soak'}, ttlMs=None,
                 delivery=dict(mode='webhook', url=peer.origin + '/hook', secret=peer.key))
    expiry = datetime.fromisoformat(result['refreshBefore'].replace('Z', '+00:00')).timestamp()
    require(expiry > max(peer.expires, core.time.time()))
    if peer.expires:
        require(result['id'] == peer.inbox.subscription)
    peer.expires = expiry
    peer.inbox.subscription = result['id']


def exchange(relay, port, peers, sender, target):
    def tool(agent, name, **arguments):
        result = rpc(port, peers[agent], 'tools/call', name=name, arguments=arguments)
        require(not result.get('isError'))
        return json.loads(result['content'][0]['text'])

    peer = peers[target]
    args = dict(room='soak', recipient=target, body=fresh(), idempotency_key=fresh())
    sent = tool(sender, 'agent_send', **args)
    require(tool(sender, 'agent_send', **args) == sent)
    one, = sent['messages']
    mid = one['message_id']
    require(relay.dispatch_one(post) and peer.activated.wait(timeout=3))
    peer.activated.clear()
    event, = peer.inbox.pending()
    require(event['data']['message_id'] == mid and event['data']['sender'] == sender)
    message, = tool(target, 'agent_inbox', room='soak', after=peer.cursor)['messages']
    require(message['message_id'] == mid and message['body'] == args['body'])
    peer.cursor = message['seq']
    ack = tool(target, 'agent_acknowledge', message_id=mid)
    require(ack['acknowledged_at'] and tool(sender, 'agent_receipt', message_id=mid) == ack)
    notice, = ack['notifications']
    require(notice['event_id'] == event['eventId'] and notice['state'] == 'accepted'
            and notice['attempts'] == 1)
    peer.inbox.complete(event['eventId'])
    require(not relay.dispatch_one(post))


def run(mode, record):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        peers = {name: receiver(stack, root, name) for name in PEERS}
        admin = fresh()
        config = dict(development=True, public_url=BASE, clients={'soak': [CLIENT['redirect_uri']]},
                      agents={a: dict(tenant='soak', scopes=SCOPES, callback_origins=[p.origin])
                              for a, p in peers.items()},
                      rooms={'soak': dict(tenant='soak', members=list(PEERS), broadcast_senders=[])})
        relay = Relay(root / 'relay', config, digest(admin))
        port = serve(stack, build_server(relay, (LOCAL, 0), admin_enabled=False))
        start = time.monotonic()
        wall = time.time()
        if mode == 'accelerated':
            clock = SimpleNamespace(time=lambda: wall)
            stack.enter_context(patch.object(core, 'time', clock))
        checkpoints = {'accelerated': range(0, 169, 12), 'smoke': (0,), 'elapsed': range(169)}
        renewals = 0
        for step, hour in enumerate(checkpoints[mode]):
            if mode == 'elapsed':
                due = start + hour * 3600
                time.sleep(max(0, due - time.monotonic()))
                require(abs(time.monotonic() - due) < 180 and
                        abs(time.time() - wall - hour * 3600) < 180)
            elif mode == 'accelerated':
                clock.time = lambda: wall + hour * 3600
            for name, peer in peers.items():
                if not step:
                    peer.tokens = pair(relay, admin, name)
                    subscribe(port, peer)
                else:
                    peer.tokens = relay.exchange(dict(CLIENT, grant_type='refresh_token',
                                                      refresh_token=peer.tokens['refresh_token']))
                    require(peer.expires > core.time.time())
                    if hour % 12 == 0:
                        subscribe(port, peer)
                        renewals += 1
            for sender, target in (PEERS, PEERS[::-1]):
                exchange(relay, port, peers, sender, target)
            record('checkpoint', hour=hour, acknowledged=2*(step+1), renewals=renewals)
        for peer in peers.values():
            rpc(port, peer, 'events/unsubscribe', id=peer.inbox.subscription)
            relay.revoke_token(dict(client_id='soak', token=peer.tokens['access_token']))
        with relay.db() as db:
            require(not db.execute('SELECT 1 FROM subscriptions WHERE expires>0').fetchone())
            require(not db.execute('SELECT 1 FROM grants WHERE revoked=0').fetchone())
        elapsed = time.monotonic() - start
        require(mode == 'smoke' or renewals == 28)
        require(mode != 'elapsed' or elapsed >= 604800)
    record('complete', elapsed_seconds=round(elapsed, 3), acknowledged=2*(step+1),
           renewals=renewals, seven_days_elapsed=mode == 'elapsed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    for mode in ('smoke', 'accelerated'):
        modes.add_argument('--' + mode, action='store_const', const=mode, dest='mode')
    parser.set_defaults(mode='elapsed')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        with args.report.open('x', encoding='utf-8') as stream:
            def record(status, **data):
                row = dict(status=status, mode=args.mode, at=datetime.now(timezone.utc).isoformat(),
                           version=core.VERSION, native_wake='untested', **data)
                stream.write(json.dumps(row) + '\n')
                stream.flush()
                os.fsync(stream.fileno())
            record('started')
            try:
                run(args.mode, record)
            except (Exception, KeyboardInterrupt) as exc:
                record('failed', error_type=type(exc).__name__)
                return 1
    except OSError:
        sys.exit('Use a fresh report path in a private writable directory.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
