"""Deployable reference webhook receiver. Handler is operator-configured Python code."""
import argparse
import base64
import importlib
import json
import os
from pathlib import Path
import secrets
import threading
from .core import Denied
from .server import Server
from .webhooks import ReceiverInbox
from http.server import BaseHTTPRequestHandler

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--init-key',help='Generate a unique key into a NEW private file and exit')
    p.add_argument('--key-file')
    p.add_argument('--db',default='runtime/receiver.sqlite3')
    p.add_argument('--handler',help='Trusted local module:function; invoked with event metadata, never evaluated remote text')
    p.add_argument('--subscription-id')
    p.add_argument('--bind',default='127.0.0.1')
    p.add_argument('--port',type=int,default=8090)
    a=p.parse_args();os.umask(0o077)
    if a.init_key:
        with Path(a.init_key).open('x') as f:
            f.write('whsec_'+base64.b64encode(secrets.token_bytes(32)).decode()+'\n')
        print('Created private receiver key file.')
        return
    if not a.key_file or not a.handler:
        p.error('--key-file and --handler are required')
    module,name=a.handler.split(':',1)
    handler=getattr(importlib.import_module(module),name)
    receiver=ReceiverInbox(a.db,Path(a.key_file).read_text().strip(),a.subscription_id)
    lock=threading.Lock()
    def drain():
        with lock:
            for event in receiver.pending():
                handler(event)
                receiver.complete(event['eventId'])
    class HTTP(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            try:
                if self.path != '/hook' or self.headers.get('Transfer-Encoding'):raise Denied()
                n=int(self.headers.get('Content-Length','0'))
                if not 1 <= n <= 32768:raise Denied()
                response=receiver.accept(self.headers,self.rfile.read(n))
                if 'challenge' not in response:drain()
                data=json.dumps(response).encode()
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
            except (Denied,ValueError,TypeError,KeyError):
                self.send_response(400);self.end_headers()
            except Exception:
                # Relay retries; durable pending metadata survives receiver restart.
                self.send_response(503);self.end_headers()
    server=Server((a.bind,a.port),HTTP)
    try:
        drain() # Recover durable pending work once at startup; not polling.
        server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=='__main__':main()
