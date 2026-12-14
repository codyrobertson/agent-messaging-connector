"""Safe demonstration handler: record activation once; no reply or remote execution.
Replace with a platform's explicitly authorized inbound activation API.
"""
import os
from pathlib import Path
import sqlite3

def on_message(event):
    target=Path(os.environ.get('ACTIVATION_DB','runtime/activations.sqlite3'))
    with sqlite3.connect(target) as d:
        d.execute('CREATE TABLE IF NOT EXISTS activation(event TEXT PRIMARY KEY, message TEXT NOT NULL)')
        d.execute('INSERT OR IGNORE INTO activation VALUES(?,?)',(event['eventId'],event['data']['message_id']))
