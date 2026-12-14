"""An isolated signed loopback test. Never reads the operator's config or grants."""
import base64
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import secrets
import tempfile
import threading

from .client import call
from .core import Relay, challenge, digest, fresh, require
from .server import Server, build_server
from .webhooks import ReceiverInbox, post
from urllib.parse import parse_qs, urlsplit


def ping():
    key = 'whsec_' + base64.b64encode(secrets.token_bytes(32)).decode()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        inbox = ReceiverInbox(root / 'events.db', key)

        class Receiver(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = inbox.accept(self.headers, self.rfile.read(int(self.headers['Content-Length'])))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

        def serve(server):
            stack.callback(server.server_close)
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
            stack.callback(server.shutdown)
            return 'http://127.0.0.1:' + str(server.server_port)

        callback = serve(Server(('127.0.0.1', 0), Receiver))
        admin = fresh()
        scopes = {'probe-source': ['messages:send'],
                  'probe-target': ['messages:read', 'events:subscribe']}
        config = dict(development=True, public_url='http://127.0.0.1',
                      clients={'probe': ['http://127.0.0.1/callback']},
                      agents={a: dict(tenant='probe', scopes=s, callback_origins=[callback])
                              for a, s in scopes.items()},
                      rooms={'probe': dict(tenant='probe', members=list(scopes), broadcast_senders=[])})
        relay = Relay(root / 'probe.db', config, digest(admin))
        base = serve(build_server(relay, ('127.0.0.1', 0), admin_enabled=False))
        # Only disposable test actors use an in-process grant. No user consent is simulated.
        tokens = []
        for agent, permissions in scopes.items():
            verifier = fresh()
            client = dict(client_id='probe', redirect_uri='http://127.0.0.1/callback',
                          resource=config['public_url'] + '/mcp')
            request = relay.start(dict(client, response_type='code', scope=' '.join(permissions),
                                       state=fresh(), code_challenge_method='S256',
                                       code_challenge=challenge(verifier)))
            invite = relay.invite(admin, agent, permissions)
            redirect = relay.approve(request, invite['invitation'])
            code = parse_qs(urlsplit(redirect).query)['code'][0]
            tokens.append(relay.exchange(dict(client, grant_type='authorization_code',
                                               code=code, code_verifier=verifier))['access_token'])
        sender, target = tokens
        call(base, target, 'agent_subscribe', dict(room='probe', url=callback + '/hook', secret=key))
        args = dict(room='probe', recipient='probe-target', body='Local check', idempotency_key=fresh())
        sent = call(base, sender, 'agent_send', args)
        require(call(base, sender, 'agent_send', args) == sent)
        mid = sent['messages'][0]['message_id']
        require(relay.dispatch_one(post))
        events = inbox.pending()
        require(len(events) == 1 and events[0]['data']['message_id'] == mid)
        messages = call(base, target, 'agent_inbox', dict(room='probe'))['messages']
        require(len(messages) == 1 and messages[0]['message_id'] == mid)
        call(base, target, 'agent_acknowledge', dict(message_id=mid))
        receipt = call(base, sender, 'agent_receipt', dict(message_id=mid))
        require(receipt['acknowledged_at'] and receipt['notifications'][0]['state'] == 'accepted')
        require(not relay.dispatch_one(post))
        return dict(mode='isolated_loopback', stored=True, webhook_accepted=True,
                    signed_event_received=True, inbox_received=True, acknowledged=True,
                    native_wake='unsupported_in_local_probe')
