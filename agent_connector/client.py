"""Small HTTP MCP client for local setup and deterministic operator checks."""
import argparse
import json
from pathlib import Path
from urllib.request import Request,urlopen

def call(base,token,name,arguments):
    p={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':arguments}}
    req=Request(base+'/mcp',data=json.dumps(p).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-06-18'})
    with urlopen(req,timeout=15) as r:
        response=json.load(r)
    if 'error' in response or response['result'].get('isError'):
        raise RuntimeError('MCP request rejected; check scopes, membership and allowlists')
    return json.loads(response['result']['content'][0]['text'])

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--base',default='http://127.0.0.1:8080')
    p.add_argument('--token-file',required=True)
    p.add_argument('--tool',required=True)
    p.add_argument('--arguments-file')
    a=p.parse_args()
    token=json.loads(Path(a.token_file).read_text())['access_token']
    arguments=json.loads(Path(a.arguments_file).read_text()) if a.arguments_file else {}
    print(json.dumps(call(a.base,token,a.tool,arguments),indent=2))
if __name__=='__main__':main()
