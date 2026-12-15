"""Exercise the public shell entry point with disposable Docker and release fixtures."""
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Install(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / 'clankernet-arm64.tar.gz'
        self.image.write_bytes(gzip.compress(b'fixture'))
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        (self.root / 'SHA256SUMS').write_text(digest + '  ' + self.image.name + '\n')
        self.tool('curl', 'cp "$FIX/${11}" "${11}"')
        self.tool('docker', """
echo "$*" >> "$FIX/calls"
case "$1 $2" in
    'context inspect') echo unix:///var/run/docker.sock ;;
    'info --format') echo 'aarch64 linux' ;;
    'ps -a') if [ -f "$FIX/started" ]; then echo clankernet; fi ;;
    'volume ls') if [ -f "$FIX/volume" ]; then echo clankernet-data; fi ;;
    'image inspect') test -f "$FIX/loaded"; echo sha256:fixture ;;
    'load -i') touch "$FIX/loaded" ;;
    'run -d') echo "${8#*=} true" > "$FIX/started"; touch "$FIX/volume" ;;
    'run --rm') if [ "$3" = -p ]; then test ! -f "$FIX/busy"; else echo checked; fi ;;
    'inspect --type') case "$*" in *Labels*) cat "$FIX/started";; *) echo healthy;; esac ;;
    *) exit 33 ;;
esac
""")

    def tool(self, name, script):
        path = self.root / name
        path.write_text('#!/bin/sh\nset -eu\n' + script + '\n')
        path.chmod(0o700)

    def invoke(self, *args, ok=True):
        script = Path(__file__).resolve().parents[1] / 'install.sh'
        result = subprocess.run(['sh', str(script), *args], capture_output=True, text=True,
            env=dict(HOME=str(self.root), PATH=f"{self.root}:{os.environ['PATH']}", FIX=str(self.root), TMPDIR=str(self.root)),
            timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def test_check_and_checksum(self):
        self.assertEqual(self.invoke('--check').strip(), 'checked')
        self.assertFalse((self.root / 'started').exists())
        self.assertFalse(list(self.root.glob('clankernet.*')))
        (self.root / 'loaded').unlink()
        self.image.write_bytes(b'corrupt')
        self.invoke('--check', ok=False)
        self.assertFalse((self.root / 'loaded').exists())

    def test_rerun_and_conflicts(self):
        self.invoke('bad/path', ok=False)
        self.invoke('relay.example.org', '--port', '65536', ok=False)
        (self.root / 'busy').touch()
        self.invoke('relay.example.org', ok=False)
        self.assertFalse((self.root / 'volume').exists())
        (self.root / 'busy').unlink()
        args = ('relay.example.org', '--port', '8787', '--events')
        self.assertIn('127.0.0.1:8787', self.invoke(*args))
        self.assertIn('Events: on', self.invoke(*args))
        self.invoke('relay.example.org', ok=False)
        (self.root / 'started').unlink()
        self.invoke('relay.example.org', ok=False)
        self.assertEqual((self.root / 'calls').read_text().count('run -d'), 1)

    def test_unknown_local_image(self):
        (self.root / 'loaded').touch()
        self.invoke('--check', ok=False)
        self.assertEqual(self.invoke('--local-image', '--check').strip(), 'checked')

    def test_default_manual(self):
        self.assertIn("Events: off", self.invoke("relay.example.org"))
        self.assertIn("CLANKER_EVENTS=off", (self.root / 'calls').read_text())
