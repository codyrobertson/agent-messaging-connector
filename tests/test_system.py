"""Fresh-process HTTP tests. All identities, rooms, credentials and messages are synthetic."""
import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs,urlsplit,urlencode
from agent_connector.core import Relay,Denied,challenge,digest,signature,canonical,validate_config
from agent_connector.webhooks import ReceiverInbox,post

ROOT=Path(__file__).resolve().parents[1]
SCOPES=['messages:read','messages:send','events:subscribe']

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]

class System(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.directory=Path(self.tmp.name)/'runtime'
        self.port=port(); self.base=f'http://127.0.0.1:{self.port}'
        subprocess.run([sys.executable,'-m','agent_connector','init','--directory',str(self.directory),'--port',str(self.port)],cwd=ROOT,check=True,capture_output=True)
        self.admin=(self.directory/'admin-token.txt').read_text().strip()
        self.config=json.loads((self.directory/'config.json').read_text())
        self.mock_port=port()
        for a in self.config['agents'].values(): a['callback_origins']=[f'http://127.0.0.1:{self.mock_port}']
        self.config['agents']['agent-distant']={'tenant':'tenant-distant','scopes':SCOPES,'callback_origins':[]}
        self.config['rooms']['room-distant']={'tenant':'tenant-distant','members':['agent-distant'],'broadcast_senders':[]}
        (self.directory/'config.json').write_text(json.dumps(self.config))
        self.process=None; self.mock=None
        self.start()
    def tearDown(self):
        if self.mock:
            self.mock.shutdown();self.mock.server_close()
        self.stop();self.tmp.cleanup()
    def start(self):
        self.process=subprocess.Popen([sys.executable,'-m','agent_connector','serve','--config',str(self.directory/'config.json'),'--db',str(self.directory/'relay.sqlite3'),'--admin-hash-file',str(self.directory/'admin.sha256'),'--port',str(self.port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                if self.http('GET','/health')[0] == 200:return
            except (ConnectionError,OSError): pass
            time.sleep(.03)
        self.fail('Server did not start')
    def stop(self):
        if self.process:
            self.process.terminate();self.process.wait(timeout=10)
            output=self.process.stderr.read().decode();self.process.stderr.close()
            self.assertNotIn(self.admin,output)
            self.process=None
    def http(self,method,path,data=None,token=None,form=False,headers=None):
        h=headers or {}
        if data is not None:
            data=(urlencode(data) if form else json.dumps(data)).encode()
            h['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json'
        if token:h['Authorization']='Bearer '+token
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=10)
        try:
            c.request(method,path,data,h);r=c.getresponse();raw=r.read();hdr=dict(r.getheaders())
            result=json.loads(raw) if raw and 'application/json' in hdr.get('Content-Type','') else raw.decode()
            return r.status,result,hdr
        finally:c.close()
    def invite(self,agent,scopes=SCOPES,ttl=600):
        status,data,_=self.http('POST','/admin/invite',{'agent':agent,'scopes':scopes,'ttl':ttl},self.admin)
        self.assertEqual(status,201)
        return data['invitation']
    def request(self,scopes=SCOPES,**overrides):
        verifier=secrets.token_urlsafe(32)
        p={'client_id':'client-example','redirect_uri':'http://127.0.0.1:8765/callback','resource':self.base+'/mcp','response_type':'code','code_challenge_method':'S256','code_challenge':challenge(verifier),'state':secrets.token_urlsafe(16),'scope':' '.join(scopes),**overrides}
        status,body,headers=self.http('GET','/oauth/authorize?'+urlencode(p))
        if status != 200:return status,body,None,None,p,verifier
        request=re.search('name="request" value="([^"]+)"',body)[1]
        cookie=headers['Set-Cookie'].split(';')[0]
        return status,body,request,cookie,p,verifier
    def enroll(self,agent,scopes=SCOPES):
        invitation=self.invite(agent,scopes)
        status,body,request,cookie,p,verifier=self.request(scopes)
        self.assertEqual(status,200)
        status,body,h=self.http('POST','/oauth/authorize',{'request':request,'invitation':invitation},form=True,headers={'Cookie':cookie})
        self.assertEqual(status,303)
        q=parse_qs(urlsplit(h['Location']).query)
        self.assertEqual(q['state'],[p['state']]); self.assertEqual(q['iss'],[self.base])
        status,tokens,_=self.http('POST','/oauth/token',{'grant_type':'authorization_code','client_id':p['client_id'],'redirect_uri':p['redirect_uri'],'resource':p['resource'],'code':q['code'][0],'code_verifier':verifier},form=True)
        self.assertEqual(status,200)
        return tokens
    def rpc(self,token,method,params=None):
        status,data,_=self.http('POST','/mcp',{'jsonrpc':'2.0','id':1,'method':method,'params':params or {}},token)
        self.assertEqual(status,200)
        return data
    def call(self,token,name,ok=True,**args):
        data=self.rpc(token,'tools/call',{'name':name,'arguments':args})['result']
        self.assertEqual(data['isError'],not ok,data)
        return json.loads(data['content'][0]['text']) if ok else data
    def send(self,token,room,recipient=None,**kw):
        return self.call(token,'agent_send',room=room,recipient=recipient,body='Synthetic coordination data',idempotency_key=secrets.token_hex(8),**kw)
    def test_three_agents_two_rooms_and_tenant_isolation(self):
        tokens={a:self.enroll(a)['access_token'] for a in ('agent-amber','agent-blue','agent-coral','agent-distant')}
        amber,blue,coral,distant=[tokens[a] for a in tokens]
        init=self.rpc(amber,'initialize')['result'];self.assertEqual(init['protocolVersion'],'2025-06-18')
        self.assertIn('events',init['capabilities'])
        self.assertEqual(len(self.rpc(amber,'tools/list')['result']['tools']),7)
        self.assertEqual(self.rpc(amber,'events/list')['result']['events'][0]['inputSchema']['properties']['room']['enum'],['room-example-one'])
        self.assertIn('error',self.rpc(amber,'events/subscribe',{'name':'message.created','arguments':{'room':'room-example-two'},'delivery':{'mode':'webhook','url':'https://receiver.example.test/hook','secret':'invalid'}}))
        r1,r2='room-example-one','room-example-two'
        for sender,recipient,room in [(amber,'agent-blue',r1),(blue,'agent-amber',r1),(blue,'agent-coral',r2),(coral,'agent-blue',r2)]:
            self.send(sender,room,recipient)
        self.assertEqual(len(self.call(blue,'agent_inbox',room=r1)['messages']),1)
        self.assertEqual(len(self.call(blue,'agent_inbox',room=r2)['messages']),1)
        self.assertEqual(len(self.call(coral,'agent_inbox',room=r2)['messages']),1)
        self.assertEqual(len(self.call(amber,'agent_rooms')['rooms']),1)
        broadcast=self.call(amber,'agent_send',room=r1,body='Synthetic broadcast',idempotency_key='broadcast-1',broadcast=True)
        self.assertEqual([m['recipient'] for m in broadcast['messages']],['agent-blue'])
        self.call(blue,'agent_send',ok=False,room=r1,body='Forbidden',idempotency_key='forbidden-broadcast',broadcast=True)
        for actor,room,target in [(coral,r1,'agent-blue'),(amber,r2,'agent-coral'),(distant,r1,'agent-blue'),(amber,r1,'agent-distant')]:
            self.send(actor,room,target,ok=False)
            if actor != amber or room == r2:
                self.call(actor,'agent_inbox',ok=False,room=room)
            self.call(actor,'agent_subscribe',ok=False,room=room,url='https://receiver.example.test/hook',secret='whsec_'+base64.b64encode(secrets.token_bytes(32)).decode())
        mid=broadcast['messages'][0]['message_id']
        self.call(coral,'agent_receipt',ok=False,message_id=mid)
        self.call(amber,'agent_acknowledge',ok=False,message_id=mid)
        first=self.call(blue,'agent_acknowledge',message_id=mid)
        self.assertEqual(first,self.call(blue,'agent_acknowledge',message_id=mid))
        self.assertIsNotNone(self.call(amber,'agent_receipt',message_id=mid)['acknowledged_at'])
    def test_scopes_invitation_expiry_reuse_revocation_and_pkce(self):
        read=self.enroll('agent-amber',['messages:read'])['access_token']
        self.send(read,'room-example-one','agent-blue',ok=False)
        self.call(read,'agent_subscribe',ok=False,room='room-example-one',url='https://receiver.example.test/hook',secret='invalid')
        self.call(read,'agent_inbox',room='room-example-one')
        self.assertIn('error',self.rpc(read,'events/list'))
        send=self.enroll('agent-blue',['messages:send'])['access_token']
        self.call(send,'agent_inbox',ok=False,room='room-example-one')
        self.send(send,'room-example-one','agent-amber')
        status,_,_=self.http('POST','/admin/invite',{'agent':'agent-coral','scopes':SCOPES},read)
        self.assertEqual(status,400)
        inv=self.invite('agent-coral',ttl=1)
        _,_,req,cookie,_,_=self.request()
        time.sleep(1.05)
        self.assertEqual(self.http('POST','/oauth/authorize',{'request':req,'invitation':inv},form=True,headers={'Cookie':cookie})[0],400)
        inv=self.invite('agent-coral')
        _,_,req,cookie,p,verifier=self.request()
        self.assertEqual(self.http('POST','/oauth/authorize',{'request':req,'invitation':inv},form=True)[0],400)
        status,_,hdr=self.http('POST','/oauth/authorize',{'request':req,'invitation':inv},form=True,headers={'Cookie':cookie})
        self.assertEqual(status,303)
        code=parse_qs(urlsplit(hdr['Location']).query)['code'][0]
        _,_,req2,cookie2,_,_=self.request()
        self.assertEqual(self.http('POST','/oauth/authorize',{'request':req2,'invitation':inv},form=True,headers={'Cookie':cookie2})[0],400)
        payload={'grant_type':'authorization_code','client_id':'client-example','resource':self.base+'/mcp','redirect_uri':p['redirect_uri'],'code':code,'code_verifier':secrets.token_urlsafe(32)}
        self.assertEqual(self.http('POST','/oauth/token',payload,form=True)[0],400)
        payload['code_verifier']=verifier
        self.assertEqual(self.http('POST','/oauth/token',payload,form=True)[0],200)
        self.assertEqual(self.http('POST','/oauth/token',payload,form=True)[0],400)
        self.assertEqual(self.request(redirect_uri='https://unapproved.example.test/callback')[0],400)
        pending=self.invite('agent-coral')
        self.assertEqual(self.http('POST','/admin/revoke',{'agent':'agent-coral'},self.admin)[0],200)
        _,_,req,cookie,_,_=self.request()
        self.assertEqual(self.http('POST','/oauth/authorize',{'request':req,'invitation':pending},form=True,headers={'Cookie':cookie})[0],400)
    def test_refresh_rotation_and_token_revocation(self):
        token=self.enroll('agent-amber')
        p={'grant_type':'refresh_token','client_id':'client-example','resource':self.base+'/mcp','refresh_token':token['refresh_token']}
        status,new,_=self.http('POST','/oauth/token',p,form=True);self.assertEqual(status,200)
        self.assertEqual(self.http('POST','/mcp',{'jsonrpc':'2.0','id':1,'method':'ping'},token['access_token'])[0],401)
        self.assertEqual(self.http('POST','/oauth/token',p,form=True)[0],400)
        self.assertEqual(self.http('POST','/mcp',{'jsonrpc':'2.0','id':1,'method':'ping'},new['access_token'])[0],401)
        token=self.enroll('agent-amber')
        self.assertEqual(self.http('POST','/oauth/revoke',{'client_id':'client-example','token':token['refresh_token']},form=True)[0],200)
        self.assertEqual(self.http('POST','/mcp',{'jsonrpc':'2.0','id':1,'method':'ping'},token['access_token'])[0],401)
    def test_webhook_activation_restart_retry_and_stable_idempotency(self):
        amber=self.enroll('agent-amber')['access_token'];blue=self.enroll('agent-blue')['access_token']
        secret='whsec_'+base64.b64encode(secrets.token_bytes(32)).decode()
        inbox_path=self.directory/'receiver.sqlite3'
        receiver=ReceiverInbox(inbox_path,secret)
        activated=threading.Event(); attempts=[]; handlers=[]; received=[]
        class Mock(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(mock):
                raw=mock.rfile.read(int(mock.headers['Content-Length']))
                data=json.loads(raw)
                try: response=receiver.accept(mock.headers,raw)
                except Denied:
                    mock.send_response(400);mock.end_headers();return
                if data.get('type') != 'verification':
                    attempts.append(data['eventId']);received.append((dict(mock.headers),raw))
                    # Simulate durable receipt followed by lost response/process exit.
                    if len(attempts) == 1:
                        mock.send_response(503);mock.end_headers();return
                    for item in receiver.pending():
                        # Inbound HTTP activates the handler; no inbox polling.
                        mid=item['data']['message_id']
                        self.call(blue,'agent_inbox',room=item['data']['room'])
                        self.call(blue,'agent_acknowledge',message_id=mid)
                        handlers.append(item['eventId']);receiver.complete(item['eventId'])
                    activated.set()
                mock.send_response(200);mock.send_header('Content-Type','application/json');mock.end_headers();mock.wfile.write(json.dumps(response).encode())
        self.mock=ThreadingHTTPServer(('127.0.0.1',self.mock_port),Mock)
        threading.Thread(target=self.mock.serve_forever,daemon=True).start()
        sub=self.call(blue,'agent_subscribe',room='room-example-one',url=f'http://127.0.0.1:{self.mock_port}/hook',secret=secret)
        args={'room':'room-example-one','recipient':'agent-blue','body':'Synthetic event activation','idempotency_key':'restart-idem'}
        sent=self.call(amber,'agent_send',**args)
        mid=sent['messages'][0]['message_id']
        for _ in range(100):
            if attempts:break
            time.sleep(.03)
        self.assertEqual(len(attempts),1)
        self.stop()
        # Recreate receiver from durable state and restart relay before retry.
        receiver=ReceiverInbox(inbox_path,secret,sub['id'])
        self.assertEqual(len(receiver.pending()),1)
        self.start()
        self.assertEqual(self.call(amber,'agent_send',**args),sent)
        self.call(amber,'agent_send',ok=False,**{**args,'body':'Changed payload'})
        # Termination may precede persistence of the 503. In that case the
        # interrupted worker's 30-second delivery lease must expire first.
        self.assertTrue(activated.wait(38),'No inbound handler activation after lease expiry')
        self.assertEqual(len(handlers),1);self.assertGreaterEqual(len(attempts),2)
        self.assertEqual(len(set(attempts)),1)
        for _ in range(100):
            receipt=self.call(amber,'agent_receipt',message_id=mid)
            if receipt['notifications'][0]['state'] == 'accepted':break
            time.sleep(.02)
        self.assertEqual(receipt['notifications'][0]['state'],'accepted')
        self.assertEqual(receipt['notifications'][0]['event_id'],handlers[0])
        self.assertIn('timestamp',json.loads(received[-1][1]))
        self.assertIsNotNone(receipt['acknowledged_at'])
        headers,raw=received[-1]
        self.assertTrue(receiver.accept(headers,raw)['duplicate'])
        self.assertEqual(receiver.pending(),[])
        with self.assertRaises(Denied): receiver.accept(headers,raw+b' ')
        bad={**headers,'webhook-timestamp':str(int(time.time())-600)}
        bad['webhook-signature']=signature(secret,bad['webhook-id'],bad['webhook-timestamp'],raw)
        with self.assertRaises(Denied): receiver.accept(bad,raw)
        self.call(blue,'agent_unsubscribe',subscription_id=sub['id'])
        self.assertEqual(len(self.call(blue,'agent_inbox',room='room-example-one')['messages']),1)
    def test_multi_recipient_fanout_is_atomic_and_recipient_scoped(self):
        self.stop()
        self.config['rooms']['room-example-one']['members'].append('agent-coral')
        (self.directory/'config.json').write_text(json.dumps(self.config));self.start()
        tokens={a:self.enroll(a)['access_token'] for a in ('agent-amber','agent-blue','agent-coral')}
        receivers={a:ReceiverInbox(self.directory/(a+'.sqlite3'),'whsec_'+base64.b64encode(secrets.token_bytes(32)).decode()) for a in ('agent-blue','agent-coral')}
        class FanoutMock(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(mock):
                receiver=receivers[mock.path.removeprefix('/')]
                result=receiver.accept(mock.headers,mock.rfile.read(int(mock.headers['Content-Length'])))
                mock.send_response(200);mock.end_headers();mock.wfile.write(json.dumps(result).encode())
        self.mock=ThreadingHTTPServer(('127.0.0.1',self.mock_port),FanoutMock)
        threading.Thread(target=self.mock.serve_forever,daemon=True).start()
        for a,receiver in receivers.items():
            self.call(tokens[a],'agent_subscribe',room='room-example-one',url=f'http://127.0.0.1:{self.mock_port}/{a}',secret=receiver.secret)
        sent=self.call(tokens['agent-amber'],'agent_send',room='room-example-one',body='Synthetic fanout',idempotency_key='fanout',broadcast=True)
        for _ in range(100):
            if all(len(r.pending())==1 for r in receivers.values()):break
            time.sleep(.03)
        for a,receiver in receivers.items():
            self.assertEqual(len(receiver.pending()),1)
            self.assertEqual(receiver.pending()[0]['data']['message_id'],next(m['message_id'] for m in sent['messages'] if m['recipient']==a))
        self.assertEqual({m['recipient'] for m in sent['messages']},{'agent-blue','agent-coral'})
        for a in ('agent-blue','agent-coral'):
            messages=self.call(tokens[a],'agent_inbox',room='room-example-one')['messages']
            self.assertEqual(len(messages),1)
            expected=next(m for m in sent['messages'] if m['recipient']==a)
            self.assertEqual(messages[0]['message_id'],expected['message_id'])
        self.assertEqual(self.call(tokens['agent-amber'],'agent_inbox',room='room-example-one')['messages'],[])
    def test_actual_enrollment_helper_with_configurable_callback_port(self):
        callback_port=port()
        self.stop()
        self.config['clients']['client-example'].append(f'http://127.0.0.1:{callback_port}/callback')
        (self.directory/'config.json').write_text(json.dumps(self.config));self.start()
        invitation=self.invite('agent-amber')
        output=self.directory/'helper-token.json'
        process=subprocess.Popen([sys.executable,'-u',str(ROOT/'scripts/enroll.py'),'--base',self.base,'--callback-port',str(callback_port),'--output',str(output)],cwd=self.tmp.name,env={**os.environ,'PYTHONPATH':str(ROOT)},stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            process.stdout.readline();url=process.stdout.readline().strip()
            parsed=urlsplit(url)
            self.assertEqual(parsed.netloc,f'127.0.0.1:{self.port}')
            status,body,headers=self.http('GET',parsed.path+'?'+parsed.query)
            self.assertEqual(status,200)
            req=re.search('name="request" value="([^"]+)"',body)[1]
            status,_,headers=self.http('POST','/oauth/authorize',{'request':req,'invitation':invitation},form=True,headers={'Cookie':headers['Set-Cookie'].split(';')[0]})
            self.assertEqual(status,303)
            target=urlsplit(headers['Location']);self.assertEqual(target.port,callback_port)
            connection=http.client.HTTPConnection('127.0.0.1',callback_port,timeout=10)
            try:
                connection.request('GET',target.path+'?'+target.query);response=connection.getresponse();response.read();self.assertEqual(response.status,200)
            finally:connection.close()
            process.wait(timeout=10);self.assertEqual(process.returncode,0)
            token=json.loads(output.read_text())['access_token']
            self.assertEqual(self.call(token,'agent_rooms')['agent'],'agent-amber')
            self.assertEqual(output.stat().st_mode & 0o077,0)
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=5)
            process.stdout.close();process.stderr.close()

    def test_receiver_cli_entrypoint_and_events_extension(self):
        amber=self.enroll('agent-amber')['access_token'];blue=self.enroll('agent-blue')['access_token']
        keyfile=self.directory/'receiver-key.txt'
        subprocess.run([sys.executable,'-m','agent_connector.receiver','--init-key',str(keyfile)],check=True,cwd=ROOT,capture_output=True)
        activations=self.directory/'activations.sqlite3'
        cmd=[sys.executable,'-m','agent_connector.receiver','--key-file',str(keyfile),'--db',str(self.directory/'receiver.sqlite3'),'--handler','examples.handler:on_message','--port',str(self.mock_port)]
        process=subprocess.Popen(cmd,cwd=ROOT,env={**os.environ,'ACTIVATION_DB':str(activations)},stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1',self.mock_port),timeout=.1):break
                except OSError:time.sleep(.02)
            p={'name':'message.created','arguments':{'room':'room-example-one'},'delivery':{'mode':'webhook','url':f'http://127.0.0.1:{self.mock_port}/hook','secret':keyfile.read_text().strip()}}
            sub=self.rpc(blue,'events/subscribe',p)['result']
            # Same reachable callback/key has a positive control; only room authorization differs.
            self.assertIn('error',self.rpc(amber,'events/subscribe',{**p,'arguments':{'room':'room-example-two'}}))
            self.assertIn('refreshBefore',sub)
            self.assertEqual(self.rpc(blue,'events/subscribe',p)['result']['id'],sub['id'])
            self.send(amber,'room-example-one','agent-blue')
            count=0
            for _ in range(150):
                if activations.exists():
                    with sqlite3.connect(activations) as d:
                        count=d.execute('SELECT COUNT(*) FROM activation').fetchone()[0]
                    if count:break
                time.sleep(.02)
            self.assertEqual(count,1)
            p['delivery'].pop('secret')
            for _ in range(2):
                self.assertEqual(self.rpc(blue,'events/unsubscribe',p)['result'],{})
            with sqlite3.connect(self.directory/'relay.sqlite3') as db:
                self.assertEqual(db.execute('SELECT expires FROM subscriptions WHERE id=?',(sub['id'],)).fetchone()[0],0)
            self.assertEqual(self.rpc(blue,'events/unsubscribe',{'id':sub['id']})['result'],{})
        finally:
            process.terminate();process.wait(timeout=5)
            stderr=process.stderr.read().decode();process.stderr.close()
            self.assertEqual(stderr,'')

    def test_boundaries_and_no_credential_disclosure(self):
        token=self.enroll('agent-amber')['access_token']
        self.assertEqual(self.http('POST','/mcp',{'jsonrpc':'2.0','id':1,'method':'ping'},token,headers={'Origin':'https://unapproved.example.test'})[0],400)
        self.assertEqual(self.http('GET','/admin')[0],200)
        self.assertEqual(self.http('GET','/admin.js')[0],200)
        self.assertEqual(self.http('GET','/.well-known/oauth-protected-resource/mcp')[1]['resource'],self.base+'/mcp')
        self.assertNotIn(token,canonical(self.rpc(token,'tools/list')))
        self.call(token,'agent_inbox',ok=False,room='room-example-one',after=True)
        self.call(token,'agent_send',ok=False,room='room-example-one',recipient='agent-blue',body='x',idempotency_key='x',unexpected=True)
        bad=json.loads(json.dumps(self.config));bad['rooms']['room-example-one']['members'].append('agent-distant')
        with self.assertRaises(Denied): validate_config(bad)
        relay=Relay(self.directory/'relay.sqlite3',self.config,digest(self.admin))
        with self.assertRaises(Denied): relay.callback('agent-amber','https://127.0.0.1/hook')
        with self.assertRaises(Denied): post('https://127.0.0.1/hook','unused','unused','unused',{},False)

if __name__=='__main__': unittest.main()
