"""Run from the checkout root with Docker Desktop and OpenSSL 3. Synthetic data only."""

import http.client, json, tempfile, subprocess as sp, shutil, sys, secrets

from pathlib import Path
from urllib.parse import urlsplit

sys.path[:0] = [".", "tests"]
from test_system import port


def run(*a):
    return sp.check_output(a, text=True, stderr=sp.DEVNULL).strip()


if not __debug__:
    raise SystemExit("Assertions required")
with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    d = Path(tmp)
    shutil.copytree("agent_connector", d / "agent_connector")
    shutil.copy("start", d)
    proxy = port()
    net = "relay-proof-" + str(proxy)
    base = "https://relay.example.test"
    shared = sp.Popen(
        [
            "./start",
            "--shared",
            "--origin",
            base,
            "--port",
            str(proxy),
            "--client-id",
            "client-example",
            "--redirect",
            "https://client.example.test/callback",
        ],
        cwd=d,
        stdout=sp.PIPE,
        text=True,
    )
    ids = []
    try:
        info = json.loads(shared.stdout.readline())
        panel = urlsplit(info["setup"])
        session = ""

        def op(**body):
            c = http.client.HTTPConnection(panel.hostname, panel.port, timeout=5)
            c.request(
                "POST",
                "/setup",
                json.dumps(body),
                {
                    "Content-Type": "application/json",
                    "Origin": "http://" + panel.netloc,
                    "X-Setup-Session": session,
                },
            )
            resp = c.getresponse()
            data = json.load(resp)
            assert resp.status == 200, data.get("error")
            c.close()
            return data

        session = op(op="login", code=(d / info["login_file"]).read_text().strip())[
            "session"
        ]
        op(op="room", room="proof", agents=["peer-one", "peer-two"])
        run(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(d / "key"),
            "-out",
            str(d / "cert"),
            "-days",
            "1",
            "-subj",
            "/CN=relay.example.test",
            "-addext",
            "subjectAltName=DNS:relay.example.test",
        )
        (d / "proxy.conf").write_text(
            "server {listen 443 ssl;ssl_certificate /qa/cert;ssl_certificate_key /qa/key;access_log off;location / {proxy_pass http://host.docker.internal:"
            + str(proxy)
            + ";}}"
        )
        run("docker", "network", "create", net)
        ids.append(
            run(
                "docker",
                "run",
                "-d",
                "--network",
                net,
                "--network-alias",
                "relay.example.test",
                "-v",
                f"{d}/cert:/qa/cert:ro",
                "-v",
                f"{d}/key:/qa/key:ro",
                "-v",
                f"{d}/proxy.conf:/etc/nginx/conf.d/default.conf:ro",
                "nginx:alpine",
            )
        )
        for who in ["peer-one", "peer-two"]:
            channel = d / who
            channel.mkdir()
            (channel / "invite").write_text(
                (
                    d
                    / op(
                        op="invite",
                        agent=who,
                        verified=True,
                        scopes=["messages:read", "messages:send"],
                    )["file"]
                ).read_text()
            )
            ids.append(
                run(
                    "docker",
                    "run",
                    "-d",
                    "--network",
                    net,
                    "-v",
                    f"{d}/cert:/qa/cert:ro",
                    "-v",
                    f"{channel}:/private",
                    "-v",
                    f"{d}/agent_connector:/app/agent_connector:ro",
                    "-e",
                    "SSL_CERT_FILE=/qa/cert",
                    "-w",
                    "/app",
                    "python:3.12-slim",
                    "sleep",
                    "120",
                )
            )

        def client(i, code):
            return run(
                "docker",
                "exec",
                ids[i],
                "python",
                "-c",
                """from agent_connector.client import call
from pathlib import Path
import json
base='https://relay.example.test'
file=Path('/private/credentials')
def tool(name,**kwargs):return call(base,json.loads(file.read_text())['access_token'],'agent_'+name,kwargs)
"""
                + code,
            )

        print(client(1, "from agent_connector.shared import check;check(base)"))
        for i in (1, 2):
            client(
                i,
                """import http.client,ssl,secrets,re
from urllib.parse import urlencode,urlsplit,parse_qs
from agent_connector.core import challenge
def req(path,body=None,cookie=''):
 c=http.client.HTTPSConnection('relay.example.test',timeout=5)
 c.request('GET' if body is None else 'POST',path,urlencode(body) if body else None,{'Content-Type':'application/x-www-form-urlencoded','Cookie':cookie,'Origin':base})
 r=c.getresponse();data=r.read();assert r.status in (200,303),r.status
 return data,dict(r.getheaders())
assert json.loads(req('/health')[0])['ok']
v=secrets.token_urlsafe(32)
common=dict(client_id='client-example',redirect_uri='https://client.example.test/callback',resource=base+'/mcp')
body,h=req('/oauth/authorize?'+urlencode(dict(common,scope='messages:read messages:send',state=secrets.token_hex(16),code_challenge=challenge(v),code_challenge_method='S256',response_type='code')))
cookie=h['Set-Cookie'].split(';')[0]
_,h=req('/oauth/authorize',dict(request=cookie.split('=')[1],invitation=Path('/private/invite').read_text().strip()),cookie)
code=parse_qs(urlsplit(h['Location']).query)['code'][0]
file.write_bytes(req('/oauth/token',dict(common,code=code,code_verifier=v,grant_type='authorization_code'))[0])
assert tool('rooms')['agent']=="""
                + repr(["peer-one", "peer-two"][i - 1]),
            )
        for i, j in [(1, 2), (2, 1)]:
            phrase = secrets.token_hex(16)

            def send(idx, to, key):
                payload = (
                    repr(phrase)
                    if key == "request"
                    else "tool('inbox',room='proof')['messages'][-1]['body']"
                )
                return client(
                    idx,
                    "print(tool('send',room='proof',recipient="
                    + repr(["peer-one", "peer-two"][to - 1])
                    + ",body="
                    + payload
                    + ",idempotency_key="
                    + repr(key)
                    + ")['messages'][0]['message_id'])",
                )

            def read(idx, mid):
                client(
                    idx,
                    "m=tool('inbox',room='proof')['messages'][-1];assert m['message_id']=="
                    + repr(mid)
                    + " and m['body']=="
                    + repr(phrase)
                    + ";assert tool('acknowledge',message_id=m['message_id'])['acknowledged_at']",
                )

            mid = send(i, j, "request")
            read(j, mid)
            reply = send(j, i, "return")
            assert send(j, i, "return") == reply
            read(i, reply)
            client(
                i,
                "assert tool('receipt',message_id="
                + repr(mid)
                + ")['acknowledged_at']",
            )
            print(
                "PASS HTTPS distinct Linux clients",
                i,
                "to",
                j,
                "read, ACK, one return, stable retry. Explicit reads only.",
            )
    finally:
        for x in ids:
            run("docker", "rm", "-f", x)
        if ids:
            run("docker", "network", "rm", net)
        shared.terminate()
        shared.wait()
