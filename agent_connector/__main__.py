import argparse
import json
import os
from pathlib import Path
import threading
import time
from .core import Relay, digest, fresh
from .server import build_server
from .operations import Operations
from .webhooks import post

def main():
    parser=argparse.ArgumentParser(description='Agent messaging connector')
    sub=parser.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init',help='Create a local synthetic demo; never overwrite existing files')
    init.add_argument('--directory',default='runtime')
    init.add_argument('--port',type=int,default=8080)
    run=sub.add_parser('serve')
    run.add_argument('--config',default='runtime/config.json')
    run.add_argument('--db',default='runtime/relay.sqlite3')
    run.add_argument('--admin-hash-file',default='runtime/admin.sha256')
    run.add_argument('--bind',default='127.0.0.1')
    run.add_argument('--port',type=int,default=8080)
    args=parser.parse_args()
    os.umask(0o077)
    if args.command == 'init':
        directory=Path(args.directory)
        directory.mkdir(mode=0o700,parents=True,exist_ok=False)
        scopes=['messages:read','messages:send','events:subscribe']
        config={'development':True,'public_url':f'http://127.0.0.1:{args.port}',
            'agents':{a:{'tenant':'tenant-example','scopes':scopes,'callback_origins':[]} for a in ('agent-amber','agent-blue','agent-coral')},
            'rooms':{'room-example-one':{'tenant':'tenant-example','members':['agent-amber','agent-blue'],'broadcast_senders':['agent-amber']},'room-example-two':{'tenant':'tenant-example','members':['agent-blue','agent-coral'],'broadcast_senders':['agent-blue']}},
            'clients':{'client-example':['http://127.0.0.1:8765/callback']}}
        token=fresh()
        for name,value in [('config.json',json.dumps(config,indent=2)+'\n'),('admin-token.txt',token+'\n'),('admin.sha256',digest(token)+'\n')]:
            (directory/name).write_text(value)
        print('Created synthetic local configuration. Admin credential is in admin-token.txt inside the chosen directory; keep it private. See README for enrollment.')
        return
    config=json.loads(Path(args.config).read_text())
    relay=Relay(args.db,config,Path(args.admin_hash_file).read_text().strip())
    server=build_server(relay,(args.bind,args.port))
    operations = Operations(relay)
    stop=threading.Event()
    def worker():
        while not stop.is_set():
            try:
                sent = relay.dispatch_one(post)
                operations.tick()
                if not sent: stop.wait(0.5)
            except Exception:
                # Deliberately omit payloads, URLs and secrets. Operators inspect counts via receipts.
                stop.wait(2)
    thread=threading.Thread(target=worker,daemon=True)
    thread.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set(); server.server_close(); thread.join(timeout=6)

if __name__ == '__main__':
    main()
