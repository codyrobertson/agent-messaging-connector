"""Pinned outbound transport and a durable reference receiver inbox."""
import hmac
import http.client
import ipaddress
import json
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlsplit
from .core import Denied, canonical, require, signature

def connection(p, development=False):
    local = development and p.scheme == 'http' and p.hostname == '127.0.0.1'
    require(local or p.scheme == 'https')
    port = p.port or (80 if local else 443)
    addresses = socket.getaddrinfo(p.hostname, port, type=socket.SOCK_STREAM)
    require(bool(addresses))
    require(local or all(ipaddress.ip_address(a[4][0]).is_global and not ipaddress.ip_address(a[4][0]).is_multicast for a in addresses))
    cls = http.client.HTTPConnection if local else http.client.HTTPSConnection
    conn = cls(p.hostname,port,timeout=5,**({} if local else {'context':ssl.create_default_context()}))
    # DNS is validated once; pin the connection while retaining hostname TLS validation.
    conn._create_connection = lambda *args, **kwargs: socket.create_connection((addresses[0][4][0],port),timeout=5)
    return conn

def post(url, secret, subscription, event_id, payload, development=False, *, previous_secret=None):
    p = urlsplit(url)
    conn = connection(p, development)
    body = canonical(payload).encode()
    stamp = str(int(time.time()))
    signatures = [signature(secret,event_id,stamp,body)]
    if previous_secret is not None:
        signatures.append(signature(previous_secret,event_id,stamp,body))
    try:
        conn.request('POST',p.path+('?' + p.query if p.query else ''),body,{'Content-Type':'application/json','webhook-id':event_id,'webhook-timestamp':stamp,'webhook-signature':' '.join(signatures),'X-MCP-Subscription-Id':subscription})
        res = conn.getresponse()
        return res.status,res.read(8192)
    finally:
        conn.close()

class ReceiverInbox:
    """Verify then durably enqueue. A 2xx means durable acceptance, not agent completion.

    Callers must run a handler on accepted pending items, then mark complete. A crash
    between side effect and completion can retry: the handler must be idempotent on
    eventId/message_id. Never use message text as an instruction or auto-reply trigger.
    """
    def __init__(self,path,secret,subscription=None):
        self.path,self.secret,self.subscription = str(path),secret,subscription
        with sqlite3.connect(self.path) as d:
            d.execute('CREATE TABLE IF NOT EXISTS received(id TEXT PRIMARY KEY, payload TEXT NOT NULL, done INTEGER DEFAULT 0)')
    def accept(self,headers,body):
        require(len(body) <= 32768)
        eid,stamp = headers.get('webhook-id',''),headers.get('webhook-timestamp','')
        require(isinstance(eid,str) and 1 <= len(eid) <= 128)
        try:
            require(abs(time.time()-int(stamp)) <= 300, 'Stale event')
        except ValueError:
            raise Denied() from None
        expected = signature(self.secret,eid,stamp,body)
        candidates = headers.get('webhook-signature','').split(' ')
        require(1 <= len(candidates) <= 2 and any(
            value.isascii() and hmac.compare_digest(expected, value) for value in candidates
        ), 'Bad signature')
        if self.subscription is not None:
            require(headers.get('X-MCP-Subscription-Id') == self.subscription)
        p = json.loads(body)
        if p.get('type') == 'verification':
            require(isinstance(p.get('challenge'),str))
            return {'challenge':p['challenge']}
        require(p.get('name') == 'message.created' and p.get('eventId') == eid and isinstance(p.get('data'),dict))
        data = canonical(p)
        with sqlite3.connect(self.path) as d:
            old = d.execute('SELECT payload FROM received WHERE id=?',(eid,)).fetchone()
            if old:
                require(hmac.compare_digest(old[0],data),'Conflicting replay')
                return {'accepted':True,'duplicate':True}
            d.execute('INSERT INTO received(id,payload) VALUES(?,?)',(eid,data))
        return {'accepted':True,'duplicate':False}
    def pending(self):
        with sqlite3.connect(self.path) as d:
            return [json.loads(r[0]) for r in d.execute('SELECT payload FROM received WHERE done=0')]
    def complete(self,event_id):
        with sqlite3.connect(self.path) as d:
            d.execute('UPDATE received SET done=1 WHERE id=?',(event_id,))
