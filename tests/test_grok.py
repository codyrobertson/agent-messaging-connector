import hashlib
import hmac
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from urllib.parse import parse_qs,urlsplit
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from agent_connector import grok
from agent_connector.core import Denied,challenge,digest
from agent_connector.server import build_server

BASE='https://relay.example.test'
CALLBACK='https://grok.example.test/oauth/callback'
WEBHOOK='https://grok.example.test/routines/hook'
SECRET='a-valid-synthetic-secret'

class GrokTests(unittest.TestCase):
    def setUp(self):
        self.domains=patch.object(grok,'GROK_DOMAINS',('grok.example.test','x.example.test'))
        self.domains.start();self.addCleanup(self.domains.stop)
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/'relay.db'
        self.relay=grok.GrokRelay(self.path,BASE,WEBHOOK,SECRET)
    def tearDown(self):
        self.tmp.cleanup()
    def register(self):
        return self.relay.register_client({'redirect_uris':[CALLBACK],'token_endpoint_auth_method':'none'})['client_id']
    def start(self,client,uri):
        verifier='v'*64
        p={'client_id':client,'redirect_uri':uri,'response_type':'code','code_challenge_method':'S256',
           'code_challenge':challenge(verifier),'resource':BASE+'/mcp','scope':'messages:read messages:send events:subscribe','state':'test'}
        with patch('agent_connector.cimd.verify'):
            return self.relay.start(p),verifier
    def auth(self,agent,client,uri,code):
        self.relay.bootstrap(agent,digest(code))
        req,v=self.start(client,uri)
        approved=self.relay.approve(req,code)
        oauth=parse_qs(urlsplit(approved).query)['code'][0]
        return self.relay.exchange({'grant_type':'authorization_code','client_id':client,'redirect_uri':uri,
            'resource':BASE+'/mcp','code':oauth,'code_verifier':v})['access_token']
    def test_discovery_and_register_http(self):
        with build_server(self.relay,('127.0.0.1',0),admin_enabled=False) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            url='http://127.0.0.1:'+str(server.server_port)
            try:
                result=json.load(urlopen(url+'/.well-known/oauth-authorization-server'))
                self.assertEqual(result['registration_endpoint'],BASE+'/oauth/register')
                response=urlopen(Request(url+'/oauth/register',data=json.dumps({'redirect_uris':[CALLBACK]}).encode(),
                                           headers={'Content-Type':'application/json'}))
                self.assertEqual(response.status,201)
                client=json.load(response)['client_id']
                self.assertTrue(client.startswith('grok-'))
                from urllib.parse import urlencode
                params={'client_id':client,'redirect_uri':CALLBACK,'response_type':'code',
                    'code_challenge_method':'S256','code_challenge':challenge('v'*64),'state':'test'}
                form=urlopen(url+'/oauth/authorize?'+urlencode(params))
                self.assertEqual(form.status,200)
                self.assertIn(b'One-use invitation',form.read())
                with self.assertRaises(HTTPError) as exc:
                    urlopen(Request(url+'/mcp',data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                                   headers={'Content-Type':'application/json'}))
                self.assertEqual(exc.exception.code,401)
            finally: server.shutdown();t.join()
    def test_single_resource_compatibility(self):
        cid=self.register(); self.relay.bootstrap(grok.GUEST,digest('guest-code'))
        verifier='v'*64
        p={'client_id':cid,'redirect_uri':CALLBACK,'response_type':'code','code_challenge_method':'S256',
           'code_challenge':challenge(verifier),'state':'test'}
        with self.assertRaisesRegex(Denied,'oauth_resource_mismatch'):
            self.relay.start({**p,'resource':'https://wrong.example.test/mcp'})
        req=self.relay.start(p)
        approved=self.relay.approve(req,'guest-code')
        code=parse_qs(urlsplit(approved).query)['code'][0]
        token=self.relay.exchange({'grant_type':'authorization_code','client_id':cid,
            'redirect_uri':CALLBACK,'code':code,'code_verifier':verifier})['access_token']
        self.assertEqual(self.relay.rooms(token)['agent'],grok.GUEST)
        with self.assertRaisesRegex(Denied,'oauth_s256_pkce_required'):
            self.relay.start({**p,'code_challenge_method':'plain'})
    def test_static_and_metadata_clients(self):
        guest=self.auth(grok.GUEST,grok.GROK_STATIC_CLIENT,grok.GROK_CURSOR_REDIRECT,'guest-code')
        self.assertEqual(self.relay.rooms(guest)['agent'],grok.GUEST)
        self.assertEqual(self.relay.register_client({'redirect_uris':[grok.GROK_CURSOR_REDIRECT]})['redirect_uris'],
                         [grok.GROK_CURSOR_REDIRECT])
        metadata='https://grok.example.test/oauth/client.json'
        self.start(metadata,CALLBACK)
        self.assertIn(metadata,self.relay.config['clients'])
        with patch('agent_connector.cimd.verify',side_effect=Denied()):
            with self.assertRaisesRegex(Denied,'oauth_grok_metadata_not_verified'):
                self.relay.start({'client_id':metadata,'redirect_uri':CALLBACK,'response_type':'code',
                    'code_challenge_method':'S256','code_challenge':challenge('v'*64),'state':'test'})
    def test_reject_bad_redirects(self):
        for url in ['https://grok.example.test.evil.example.test/callback','https://grok.example.test@evil.example.test/callback','http://grok.example.test/callback',
                    'https://grok.example.test:444/callback','https://127.0.0.1/callback','https://grok.example.test/','https://grok.example.test/callback#bad']:
            with self.assertRaises(Denied): self.relay.register_client({'redirect_uris':[url]})
        with self.assertRaises(Denied): self.relay.register_client({'redirect_uris':[CALLBACK],'token_endpoint_auth_method':'client_secret_basic'})
    def test_invites_bound_and_restart(self):
        cid=self.register()
        self.assertEqual(cid,self.register())
        self.relay.bootstrap(grok.HOST,digest('host-code'))
        req,_=self.start(cid,CALLBACK)
        with self.assertRaises(Denied):self.relay.approve(req,'host-code')
        self.relay.bootstrap(grok.GUEST,digest('guest-code'))
        req,_=self.start(grok.CHATGPT_CLIENT,grok.CHATGPT_REDIRECT)
        with self.assertRaises(Denied):self.relay.approve(req,'guest-code')
        guest=self.auth(grok.GUEST,cid,CALLBACK,'guest-code')
        host=self.auth(grok.HOST,grok.CHATGPT_CLIENT,grok.CHATGPT_REDIRECT,'host-code')
        self.relay= grok.GrokRelay(self.path,BASE,WEBHOOK,SECRET)
        self.assertEqual(self.relay.rooms(guest)['agent'],grok.GUEST)
        self.assertEqual(self.relay.rooms(host)['rooms'][0]['recipients'],[grok.GUEST])
        self.assertEqual(self.register(),cid)
        self.relay.bootstrap(grok.GUEST,digest('guest-code'))
        with self.assertRaises(Denied):self.relay.bootstrap(grok.GUEST,digest('replacement'))
        with self.assertRaises(Denied):self.relay.send(guest,'unrelated','no','test',grok.HOST)
        m=self.relay.send(host,grok.ROOM,'hello','message-1',grok.GUEST)
        self.assertEqual(self.relay.send(host,grok.ROOM,'hello','message-1',grok.GUEST),m)
        self.relay.send(guest,grok.ROOM,'hello back','message-2',grok.HOST)
        self.assertEqual(len(self.relay.inbox(host,grok.ROOM)['messages']),1)
        self.assertEqual(len(self.relay.inbox(guest,grok.ROOM)['messages']),1)
    def test_grok_webhook(self):
        cid=self.register()
        guest=self.auth(grok.GUEST,cid,CALLBACK,'guest-code')
        host=self.auth(grok.HOST,grok.CHATGPT_CLIENT,grok.CHATGPT_REDIRECT,'host-code')
        with self.assertRaises(Denied): self.relay.subscribe(guest,grok.ROOM,WEBHOOK,SECRET,None)
        self.relay.provision_grok_webhook()
        self.relay.send(host,grok.ROOM,'test','event-1',grok.GUEST)
        with patch('agent_connector.grok.connection') as connect:
            response=MagicMock(status=200);response.read.return_value=b'{}'
            conn=connect.return_value;conn.getresponse.return_value=response
            self.assertTrue(self.relay.dispatch_one(self.relay.transport))
            method,path,body,headers=conn.request.call_args.args
            self.assertEqual((method,path),('POST','/routines/hook'))
            self.assertEqual(headers['X-Hub-Signature-256'],'sha256='+hmac.new(SECRET.encode(),body,hashlib.sha256).hexdigest())
            self.assertEqual(json.loads(body)['data']['sender'],grok.HOST)
            self.assertNotIn('test',body.decode())
        with self.relay.db() as d:
            self.assertEqual(d.execute('select state from deliveries').fetchone()['state'],'accepted')
        self.assertEqual(self.relay.inbox(guest,grok.ROOM)['messages'][0]['body'],'test')
