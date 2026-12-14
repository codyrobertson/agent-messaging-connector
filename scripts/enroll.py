"""Local example OAuth client. Runs a loopback callback; prints no credentials."""
import argparse
import json
from pathlib import Path
import secrets
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlencode,parse_qs,urlsplit
from urllib.request import Request,urlopen
from agent_connector.core import challenge

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--base',default='http://127.0.0.1:8080')
    p.add_argument('--client',default='client-example')
    p.add_argument('--callback-port',type=int,default=8765)
    p.add_argument('--output',default='runtime/client-token.json')
    p.add_argument('--scopes',default='messages:read messages:send events:subscribe')
    p.add_argument('--expect-agent')
    a=p.parse_args()
    if Path(a.output).exists():
        p.exit(1,'Choose a new credential file before starting approval.\n')
    state,verifier=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    if not 1 <= a.callback_port <= 65535: p.error('callback port must be 1–65535')
    redirect=f'http://127.0.0.1:{a.callback_port}/callback'
    params={'client_id':a.client,'redirect_uri':redirect,'resource':a.base+'/mcp','response_type':'code','code_challenge_method':'S256','code_challenge':challenge(verifier),'state':state,'scope':a.scopes}
    class Callback(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            q=parse_qs(urlsplit(self.path).query)
            if q.get('state') != [state] or q.get('iss') != [a.base] or 'code' not in q:
                self.send_error(400); return
            payload={**params,'grant_type':'authorization_code','code_verifier':verifier,'code':q['code'][0]}
            req=Request(a.base+'/oauth/token',data=urlencode(payload).encode(),headers={'Content-Type':'application/x-www-form-urlencoded'})
            with urlopen(req,timeout=10) as response:
                token=json.load(response)
            if a.expect_agent:
                from agent_connector.client import call
                rooms=call(a.base,token['access_token'],'agent_rooms',{})
                if rooms['agent'] != a.expect_agent:
                    revoke={'client_id':a.client,'token':token['access_token']}
                    with urlopen(Request(a.base+'/oauth/revoke',data=urlencode(revoke).encode()),timeout=10):
                        pass
                    self.server.failed=True
                    self.server.done=True
                    self.send_error(403,'Wrong agent. Grant revoked. Check account and request a fresh invitation.')
                    return
            os.umask(0o077)
            # Never overwrite a previous agent credential accidentally.
            with Path(a.output).open('x') as f: json.dump(token,f)
            self.send_response(200); self.send_header('Content-Type','text/plain'); self.end_headers()
            self.wfile.write(b'Enrollment complete. Credentials saved locally. You may close this tab.')
            self.server.done=True
    try:
        server=HTTPServer(('127.0.0.1',a.callback_port),Callback)
    except OSError:
        p.exit(1,'Callback port unavailable. Choose --callback-port and register that exact redirect URI in the relay config.\n')
    server.failed=False
    server.done=False
    print('Open this authorization URL in your browser and enter the one-use invitation:')
    print(a.base+'/oauth/authorize?'+urlencode(params),flush=True)
    while not server.done: server.handle_request()
    server.server_close()
    if server.failed: p.exit(1,'Wrong agent. Grant revoked.\n')
    print('Enrollment complete; credentials saved to the requested file.')
if __name__ == '__main__': main()
