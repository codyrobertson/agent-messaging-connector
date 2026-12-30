"""Fail closed on common secret and runtime-file leaks in the Git index.
This is a packaging guard, not a substitute for human review or secret scanning.
"""
import re
import subprocess
from pathlib import PurePosixPath
from urllib.parse import urlsplit

files=subprocess.check_output(['git','ls-files','-z']).decode().split('\0')
patterns=[r'AGE-SECRET-KEY-1[0-9A-Z]{30,}',r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',r'gh[pousr]_[A-Za-z0-9]{30,}',r'github_pat_[A-Za-z0-9_]{30,}',r'AKIA[0-9A-Z]{16}',r'whsec_[A-Za-z0-9+/=]{30,}',r'Bearer [A-Za-z0-9_-]{40,}']
allowed={'127.0.0.1','modelcontextprotocol.io','www.standardwebhooks.com','github.com'}
errors=[]
for name in filter(None,files):
    p=PurePosixPath(name)
    if p.suffix in {'.age','.agekey','.key'} or any(part in ('runtime','.venv','__pycache__') for part in p.parts) or p.name.startswith('.env') or any(x in p.name for x in ('.sqlite3','.db-wal','admin-token','admin.sha256')):
        errors.append((name,'runtime or credential filename'))
    raw=subprocess.check_output(['git','show',':'+name])
    try:text=raw.decode()
    except UnicodeDecodeError:
        errors.append((name,'unreviewed binary'));continue
    if any(re.search(pattern,text) for pattern in patterns):errors.append((name,'credential-like literal'))
    if name == "agent_connector/three.js":
        # Namespace used by createElementNS. No network request.
        text = text.replace("http:" "//www.w3.org/1999/xhtml", "")
    if name == "agent_connector/host.py":
        # Only these exact, public platform constants. Keep scanning all other URLs.
        text = re.sub(r'^PLUGINS = "https[:]//chatgpt\.com/plugins"$', '', text, flags=re.M)
        text = re.sub(r'^CHATGPT_CLIENT = "https[:]//chatgpt\.com/oauth/client\.json"$', '', text, flags=re.M)
        text = re.sub(r'^CHATGPT_RECEIVER = "https[:]//connectors\.api\.openai\.com"$', '', text, flags=re.M)
    if name == "agent_connector/grok.py":
        # The exact fixed ChatGPT CIMD callback; no wildcard host exemption.
        text = re.sub(r"^CHATGPT_REDIRECT = 'https[:]//chatgpt\.com/connector_platform_oauth_redirect'$", '', text, flags=re.M)
        text = re.sub(r"^GROK_CURSOR_REDIRECT = 'https[:]//www\.cursor\.com/agents/mcp/oauth/callback'$", '', text, flags=re.M)
    for url in re.findall(r'https?://[a-zA-Z0-9_.:-]+',text):
        host=urlsplit(url).hostname or ''
        if name == "scripts/prove_self_host.py" and host == "host.docker.internal":
            continue  # Docker Desktop gateway for the temporary TLS proxy only
        if host not in allowed and not host.endswith(('.example.test','.example.invalid')):
            errors.append((name,'nonexample network host'))
if errors:
    for name,reason in errors:print(name+': '+reason)
    raise SystemExit(1)
print(f'PASS: scanned {len(list(filter(None,files)))} indexed text files; no common credential/runtime leaks or unapproved hosts.')
