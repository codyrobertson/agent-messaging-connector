"""Dedicated two-owner relay, Grok DCR opt-in; never load an existing relay."""
import hashlib
import hmac
import json
import os
import re
import signal
import threading
import time
from urllib.parse import urlsplit

from . import cimd
from .cloud_config import _public_domain
from .core import Denied, Relay, SCOPES, canonical, digest, fresh, require
from .host import CHATGPT_CLIENT, CHATGPT_RECEIVER
from .operations import Operations
from .server import build_server
from .webhooks import connection, post

ROOM = 'clanker-theobert'
HOST = 'clanker'
GUEST = 'theobert-matthews-iii'
CHATGPT_REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect'
MAX_CLIENTS = 64
GROK_DOMAINS = ('x.ai', 'grok.com')
# Exact web/Agents callback documented by Grok Build.
GROK_STATIC_CLIENT = 'grok-theobert-public'
GROK_CURSOR_REDIRECT = 'https://www.cursor.com/agents/mcp/oauth/callback'

def grok_https(url):
    require(isinstance(url,str) and 1 <= len(url) <= 2048 and url.isascii()
            and all(32 < ord(c) < 127 for c in url)
            and not any(c in url for c in '\\#'))
    p = urlsplit(url)
    require(p.scheme == 'https' and p.netloc == p.hostname and p.port is None
            and p.path.startswith('/') and p.path != '/'
            and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                    for label in p.hostname.split('.'))
            and any(p.hostname == d or p.hostname.endswith('.'+d) for d in GROK_DOMAINS))
    return p

def oauth_redirect(url):
    if url == GROK_CURSOR_REDIRECT:
        return urlsplit(url)
    return grok_https(url)

def configure(base, webhook_url=None):
    callbacks = []
    if webhook_url:
        u = grok_https(webhook_url)
        callbacks = [u.scheme+'://'+u.netloc]
    return dict(public_url=base, development=False, cimd=False,
                clients={CHATGPT_CLIENT: [CHATGPT_REDIRECT], GROK_STATIC_CLIENT:[GROK_CURSOR_REDIRECT]},
                rooms={ROOM:dict(tenant=ROOM, members=[HOST,GUEST], broadcast_senders=[])},
                agents={HOST:dict(tenant=ROOM, scopes=sorted(SCOPES), callback_origins=[CHATGPT_RECEIVER]),
                        GUEST:dict(tenant=ROOM, scopes=sorted(SCOPES), callback_origins=callbacks)})

class GrokRelay(Relay):
    def __init__(self,path,base,webhook_url=None,webhook_secret=None):
        super().__init__(path,configure(base,webhook_url),digest(fresh()))
        self.webhook_url, self.webhook_secret = webhook_url,webhook_secret
        self.dcr_lock=threading.Lock()
        with self.db() as d:
            d.execute('CREATE TABLE IF NOT EXISTS grok_clients(id TEXT PRIMARY KEY, redirect TEXT NOT NULL UNIQUE)')
            d.execute('CREATE TABLE IF NOT EXISTS grok_bootstrap(agent TEXT PRIMARY KEY, hash TEXT NOT NULL)')
            for row in d.execute('SELECT id,redirect FROM grok_clients'):
                oauth_redirect(row['redirect'])
                self.config['clients'][row['id']]=[row['redirect']]

    def register_client(self,p):
        # Public DCR creates an unprivileged client ID only, never a room grant.
        require(isinstance(p,dict) and p.get('token_endpoint_auth_method','none')=='none')
        require(p.get('grant_types',['authorization_code','refresh_token'])==['authorization_code','refresh_token']
                or set(p.get('grant_types',[]))=={'authorization_code','refresh_token'}
                or p.get('grant_types')==['authorization_code'])
        require(p.get('response_types',['code'])==['code'])
        redirects=p.get('redirect_uris')
        require(isinstance(redirects,list) and len(redirects)==1)
        redirect=redirects[0]
        oauth_redirect(redirect)
        require(set(p.get('scope',' '.join(SCOPES)).split())<=SCOPES)
        with self.dcr_lock,self.db() as d:
            d.execute('BEGIN IMMEDIATE')
            existing=d.execute('SELECT id FROM grok_clients WHERE redirect=?',(redirect,)).fetchone()
            if existing:
                cid=existing['id']
            else:
                require(d.execute('SELECT count(*) FROM grok_clients').fetchone()[0]<MAX_CLIENTS)
                cid='grok-'+fresh()
                d.execute('INSERT INTO grok_clients VALUES(?,?)',(cid,redirect))
        self.config['clients'][cid]=[redirect]
        return dict(client_id=cid,token_endpoint_auth_method='none',redirect_uris=[redirect],
                    grant_types=['authorization_code','refresh_token'],response_types=['code'],scope=' '.join(sorted(SCOPES)))

    def start(self,p):
        # This isolated issuer serves exactly one resource. Legacy OAuth clients
        # sometimes omit RFC8707 resource; bind omissions to that resource only.
        # A nonempty mismatched resource is always denied.
        p={**p, 'resource':p.get('resource') or self.config['public_url']+'/mcp',
           'scope':p.get('scope') or ' '.join(sorted(SCOPES))}
        client=p.get('client_id','')
        if client not in self.config['clients'] and isinstance(client,str) and client.startswith('https://'):
            # Validate unknown public client metadata under an approved Grok domain
            # before attempting an SSRF-safe outbound request. Do not trust the
            # callback even when the metadata document lists it without allowlisting.
            try:
                grok_https(client)
                cimd.validate_url(client)
                redirect=p.get('redirect_uri')
                oauth_redirect(redirect)
                cimd.verify(client,[redirect])
            except (Denied,ValueError,AttributeError,TypeError):
                raise Denied('oauth_grok_metadata_not_verified') from None
            # A CIMD client is not persisted or enrolled by discovery. Use the
            # static ID if the platform does not support public metadata fetches.
            with self.dcr_lock,self.db() as d:
                d.execute('BEGIN IMMEDIATE')
                count=d.execute('SELECT COUNT(*) FROM grok_clients').fetchone()[0]
                require(count<MAX_CLIENTS,'oauth_client_capacity')
                if d.execute('SELECT 1 FROM grok_clients WHERE id=?',(client,)).fetchone() is None:
                    # There may be a DCR registration for the same callback.
                    # Don't alias the callback to a different client ID.
                    require(not d.execute('SELECT 1 FROM grok_clients WHERE redirect=?',(redirect,)).fetchone(),'oauth_redirect_registration_conflict')
                    d.execute('INSERT INTO grok_clients VALUES(?,?)',(client,redirect))
            self.config['clients'][client]=[redirect]
        require(client in self.config['clients'],'oauth_client_unregistered')
        require(p.get('redirect_uri') in self.config['clients'][client],'oauth_redirect_not_registered')
        require(p['resource']==self.config['public_url']+'/mcp','oauth_resource_mismatch')
        require(p.get('response_type')=='code','oauth_response_type_required')
        require(p.get('code_challenge_method')=='S256' and
                re.fullmatch('[A-Za-z0-9_-]{43}',p.get('code_challenge','')),'oauth_s256_pkce_required')
        require(1<=len(p.get('state',''))<=512,'oauth_state_required')
        require(set(p['scope'].split())<=SCOPES,'oauth_scope_unsupported')
        if client==CHATGPT_CLIENT:
            try: cimd.verify(CHATGPT_CLIENT,[CHATGPT_REDIRECT])
            except Denied: raise Denied('oauth_chatgpt_metadata_failed') from None
        else:
            if client.startswith('https://'):
                try: cimd.verify(client,[p['redirect_uri']])
                except Denied: raise Denied('oauth_grok_metadata_not_verified') from None
            else:
                require(client.startswith('grok-'),'oauth_client_unregistered')
        return super().start(p)

    def exchange(self,p):
        # Same singleton binding in the token request; cannot change audience.
        return super().exchange({**p, 'resource':p.get('resource') or self.config['public_url']+'/mcp'})

    @staticmethod
    def public_oauth_error(exc):
        allowed={'oauth_client_unregistered','oauth_redirect_not_registered','oauth_resource_mismatch',
                 'oauth_response_type_required','oauth_s256_pkce_required','oauth_state_required',
                 'oauth_scope_unsupported','oauth_chatgpt_metadata_failed','oauth_grok_metadata_not_verified',
                 'oauth_client_capacity','oauth_redirect_registration_conflict'}
        return str(exc) if isinstance(exc,Denied) and str(exc) in allowed else 'oauth_invalid_request'

    def invitation_client(self,agent,client):
        return (agent==HOST and client==CHATGPT_CLIENT) or (agent==GUEST and client!=CHATGPT_CLIENT and client in self.config['clients'])

    def bootstrap(self,agent,hashed):
        # Explicit one-use hash, no plaintext in config, DB, or logs. Repeating
        # a restart does not renew it. A new hash may only replace an unused invite.
        require(agent in (HOST,GUEST) and re.fullmatch('[0-9a-f]{64}',hashed))
        with self.db() as d:
            d.execute('BEGIN IMMEDIATE')
            previous=d.execute('SELECT hash FROM grok_bootstrap WHERE agent=?',(agent,)).fetchone()
            if previous and previous['hash']==hashed: return
            require(not d.execute('SELECT 1 FROM grants WHERE agent=? AND revoked=0',(agent,)).fetchone())
            require(not d.execute('SELECT 1 FROM codes WHERE agent=? AND expires>?',(agent,time.time())).fetchone())
            d.execute('DELETE FROM invites WHERE agent=?',(agent,))
            d.execute('INSERT INTO invites VALUES(?,?,?,?)',(hashed,agent,canonical(sorted(SCOPES)),time.time()+3600))
            d.execute('INSERT OR REPLACE INTO grok_bootstrap VALUES(?,?)',(agent,hashed))

    def callback(self,agent,url):
        if agent==GUEST:
            require(self.webhook_url and url==self.webhook_url)
            grok_https(url)
        return super().callback(agent,url)

    def subscribe(self,token,room,url,secret,transport,ttl=86400):
        # Grok's routine isn't a challenge-echo endpoint. An operator must
        # configure the exact URL and credential privately; no client chooses it.
        require(self.auth(token,'events:subscribe')['agent']!=GUEST)
        return super().subscribe(token,room,url,secret,transport,ttl)

    def provision_grok_webhook(self):
        if not self.webhook_url: return
        require(bool(self.webhook_secret))
        with self.db() as d:
            d.execute('BEGIN IMMEDIATE')
            g=d.execute('SELECT * FROM grants WHERE agent=? AND revoked=0',(GUEST,)).fetchone()
            if not g or 'events:subscribe' not in json.loads(g['scopes']): return
            sid=digest(canonical([g['id'],ROOM,self.webhook_url]))
            old=d.execute('SELECT * FROM subscriptions WHERE id=?',(sid,)).fetchone()
            if old and old['expires']<=0: return  # Respect explicit unsubscribe.
            if old and old['secret']!=self.webhook_secret:
                d.execute('UPDATE subscriptions SET expires=0 WHERE id=?',(sid,))
                return # Rotate/re-enable only through explicit operator reconfiguration.
            if old and old['expires']>time.time()+3600: return
            if old:
                d.execute('UPDATE subscriptions SET expires=? WHERE id=?',(time.time()+86400,sid))
            else:
                d.execute('INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?)',
                          (sid,g['id'],GUEST,ROOM,self.webhook_url,self.webhook_secret,time.time()+86400))
            # Operator allowlisted, not live proof; actual acceptance recorded by dispatch.
            d.execute('INSERT OR REPLACE INTO callback_checks VALUES(?,?)',(sid,time.time()))

    def transport(self,url,secret,subscription,event_id,payload,development=False,**kwargs):
        if not self.webhook_url or url!=self.webhook_url:
            return post(url,secret,subscription,event_id,payload,development,**kwargs)
        require(hmac.compare_digest(secret,self.webhook_secret))
        p=grok_https(url)
        body=canonical(payload).encode()
        sig='sha256='+hmac.new(secret.encode(),body,hashlib.sha256).hexdigest()
        conn=connection(p)
        try:
            conn.request('POST',p.path+('?' + p.query if p.query else ''),body,
                         {'Content-Type':'application/json','X-Hub-Signature-256':sig,'webhook-id':event_id})
            res=conn.getresponse()
            return res.status,res.read(8192)
        finally: conn.close()

def serve(env,root):
    import fcntl
    domain=_public_domain(env.get('RAILWAY_PUBLIC_DOMAIN'))
    require(env.get('RAILWAY_VOLUME_MOUNT_PATH')=='/data')
    port=int(env.get('PORT','8080')); require(1<=port<=65535)
    url=env.get('GROK_WAKE_URL'); secret=env.get('GROK_WAKE_SECRET')
    require(bool(url)==bool(secret))
    if secret: require(16<=len(secret)<=512)
    state=root/'host'; base='https://'+domain
    require(state.is_dir() and not state.is_symlink() and state.stat().st_uid==os.getuid()
            and not state.stat().st_mode&0o077 and not any(x.is_symlink() for x in state.iterdir()))
    marker=state/'grok-isolated-v1'
    with (state/'.lock').open('a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if marker.exists():
            require(marker.read_text()==base and (state/'relay.sqlite3').is_file())
        else:
            require(not any(x.name!='.lock' for x in state.iterdir()))
        cimd.verify(CHATGPT_CLIENT,[CHATGPT_REDIRECT],startup=True)
        relay=GrokRelay(state/'relay.sqlite3',base,url,secret)
        if not marker.exists(): marker.write_text(base)
        for agent,var in ((HOST,'CLANKER_HOST_INVITE_HASH'),(GUEST,'CLANKER_GROK_INVITE_HASH')):
            if env.get(var): relay.bootstrap(agent,env[var])
        stop=threading.Event()
        operations=Operations(relay)
        def run():
            next_check=0
            while not stop.is_set():
                try:
                    if time.monotonic() >= next_check:
                        relay.provision_grok_webhook()
                        next_check=time.monotonic()+5
                    sent=relay.dispatch_one(relay.transport)
                    operations.tick()
                    if not sent: stop.wait(.5)
                except Exception: stop.wait(2)
        worker=threading.Thread(target=run,daemon=True)
        with build_server(relay,('0.0.0.0',port),relay.transport,admin_enabled=False) as public:
            public.ready=lambda: worker.is_alive() and operations.healthy() and not stop.is_set()
            public.timeout=.5
            signal.signal(signal.SIGTERM,lambda *_: stop.set())
            worker.start()
            while not stop.is_set() and worker.is_alive() and operations.healthy():
                public.handle_request()
            graceful=stop.is_set()
            stop.set(); worker.join(timeout=3)
            require(graceful,'worker_stopped')
