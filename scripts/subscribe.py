"""Subscribe using private local files; no key/token in argv, stdout or history."""
import argparse
import json
from pathlib import Path
from agent_connector.client import call
p=argparse.ArgumentParser()
p.add_argument('--base',default='http://127.0.0.1:8080')
p.add_argument('--token-file',required=True)
p.add_argument('--key-file',required=True)
p.add_argument('--room',required=True)
p.add_argument('--url',required=True)
a=p.parse_args()
print(json.dumps(call(a.base,json.loads(Path(a.token_file).read_text())['access_token'],'agent_subscribe',{'room':a.room,'url':a.url,'secret':Path(a.key_file).read_text().strip()}),indent=2))
