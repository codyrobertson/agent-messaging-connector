"""Drive the shipped operator entry point with a private, disposable checkout."""
import http.client
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

from test_system import ROOT
import test_system


class Setup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ('scripts', 'agent_connector'):
            shutil.copytree(ROOT/name, self.root/name, ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copy(ROOT/'start', self.root)
        self.data = self.root/'runtime/local'
        self.process = None
        self.addCleanup(self.stop)

    def start(self):
        self.process = subprocess.Popen([sys.executable, 'start'], cwd=self.root,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.process.stdout.readline()
        self.info = json.loads(line)
        self.assertTrue(self.info['ready'])
        self.base = self.info['mcp'][:-4]
        self.port = urlsplit(self.base).port
        self.session = ''
        code = (self.data/'setup-code').read_text().strip()
        self.assertNotIn(code, line)
        self.assertNotIn((self.data/'operator').read_text().strip(), line)
        self.assertEqual(self.panel('status')[0], 400)
        self.assertEqual(self.panel('login', code=code, origin='https://wrong.example.test')[0], 400)
        self.session = self.panel('login', code=code)[1]['session']
        self.assertEqual(self.panel('login', code=code)[0], 400)

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait(timeout=10)
            self.process.stdout.close()
            errors = self.process.stderr.read()
            self.process.stderr.close()
            self.process = None
            self.assertEqual(errors, '')

    def panel(self, op, origin=None, **kwargs):
        return test_system.System.http(self, 'POST', '/setup', dict(op=op, **kwargs),
                          headers={'Origin':origin or self.base, 'X-Setup-Session':self.session})

    def test_clean_start_recovery_and_no_public_admin(self):
        self.start()
        self.assertEqual(test_system.System.http(self,'GET','/setup',headers={'Host':'wrong.example.test'})[0],400)
        self.assertEqual(test_system.System.http(self,'GET','/admin')[0],404)
        self.assertEqual(test_system.System.http(self,'POST','/admin/invite',{},'invalid')[0],404)
        for room, agents in [('room-one',['peer-one','peer-two']), ('room-two',['peer-two','peer-three'])]:
            status, result, _ = self.panel('room',room=room,agents=agents)
            self.assertEqual(status,200)
        self.assertEqual(len(result['membership']),4)
        self.assertTrue(all(row['subscription']=='disabled' for row in result['membership']))
        self.assertEqual(self.panel('room',room=room,agents=agents)[0],400)
        invitation = dict(agent='peer-one',scopes=['messages:read'])
        self.assertEqual(self.panel('invite',**invitation)[0],400)
        response = self.panel('invite',verified=True,**invitation)[1]
        ticket = (self.root/response['file']).read_text().strip()
        self.assertNotIn(ticket,json.dumps(response))
        self.assertEqual(self.panel('revoke',agent='peer-one',confirm='peer-two')[0],400)
        self.assertEqual(self.panel('revoke',agent='peer-one',confirm='peer-one')[0],200)
        self.assertFalse((self.root/response['file']).exists())
        operator = (self.data/'operator').read_bytes()
        url = self.base
        old = self.session
        self.stop()
        self.start()
        self.assertEqual(url,self.base)
        self.assertEqual(operator,(self.data/'operator').read_bytes())
        self.assertEqual(self.panel('status')[1]['membership'],result['membership'])
        self.session=old
        self.assertEqual(self.panel('status')[0],400)

    def test_preflight_and_disposable_ping(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            sock.listen()
            result=subprocess.run([sys.executable,'start','--port',str(sock.getsockname()[1])],
                                  cwd=self.root,capture_output=True,text=True,timeout=10)
            self.assertEqual(json.loads(result.stdout)['error'],'port_busy')
        result=subprocess.run([sys.executable,'start','--ping'],cwd=self.root,
                              capture_output=True,text=True,check=True,timeout=20)
        proof=json.loads(result.stdout)
        self.assertTrue(proof['signed_event_received'] and proof['acknowledged'])
        self.assertEqual(proof['native_wake'],'unsupported_in_local_probe')
        self.assertFalse((self.data/'config.json').exists())
        (self.root/'agent_connector/probe.py').unlink()
        result=subprocess.run([sys.executable,'start'],cwd=self.root,capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('complete connector checkout',result.stderr)

    def test_pair_rejects_wrong_identity_and_skips_busy_callback(self):
        self.start()
        self.panel('room',room='room-one',agents=['peer-one','peer-two'])
        invite=self.panel('invite',agent='peer-one',verified=True,scopes=['messages:read'])[1]
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1',self.info['callback_port']))
            occupied.listen()
            with subprocess.Popen([sys.executable,'start','--pair','peer-two'],cwd=self.root,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
                try:
                    proc.stdout.readline()
                    url=urlsplit(proc.stdout.readline().strip())
                    status,body,headers=test_system.System.http(self,'GET',url.path+'?'+url.query)
                    self.assertEqual(status,200)
                    self.assertEqual(headers['Referrer-Policy'],'same-origin')
                    cookie=headers['Set-Cookie'].split(';')[0]
                    code=(self.root/invite['file']).read_text().strip()
                    status,_,headers=test_system.System.http(self,'POST','/oauth/authorize',
                        dict(request=cookie.split('=')[1],invitation=code),form=True,
                        headers={'Cookie':cookie,'Origin':self.base})
                    self.assertEqual(status,303)
                    callback=urlsplit(headers['Location'])
                    self.assertNotEqual(callback.port,self.info['callback_port'])
                    conn=http.client.HTTPConnection('127.0.0.1',callback.port,timeout=5)
                    try:
                        conn.request('GET',callback.path+'?'+callback.query)
                        self.assertEqual(conn.getresponse().status,403)
                    finally:
                        conn.close()
                    self.assertEqual(proc.wait(timeout=5),1)
                    self.assertFalse(list(self.data.glob('peer-two-*.json')))
                    self.assertTrue(all(r['grants']==0 for r in self.panel('status')[1]['membership']))
                finally:
                    if proc.poll() is None:
                        proc.kill()
