"""Exercise the ChatGPT guest preset through the real host command offline."""
import json
import os
import subprocess
import sys
import unittest
from urllib.parse import urlsplit

import test_setup
import test_system
from agent_connector.host import CHATGPT_CLIENT


@unittest.skipUnless(os.name == "posix", "Host console needs POSIX permissions")
class Preset(unittest.TestCase):
    setUp = test_setup.Setup.setUp
    stop = test_setup.Setup.stop

    def launch(self, *extra, answer=""):
        fixture = (
            "import runpy, agent_connector.cimd as cimd; "
            "cimd.fetch=lambda client: dict(client_id=client, client_name='Example', "
            "redirect_uris=['https://client.example.test/callback'], "
            "token_endpoint_auth_method='none'); runpy.run_path('start')"
        )
        return subprocess.run(
            [sys.executable, "-c", fixture, "host", "--chatgpt",
             "--port", str(test_system.port()), *extra],
            cwd=self.root, input=f"https://relay.example.test\n1\n{answer}\nquit\n",
            capture_output=True, text=True, timeout=10,
        )

    def test_default_manual(self):
        self.assertEqual(self.launch().returncode, 0)
        state = self.root / "runtime/host"
        config = json.loads((state / "config.json").read_text())
        self.assertEqual(config["clients"], {CHATGPT_CLIENT: ["https://client.example.test/callback"]})
        self.assertTrue(config["cimd"])
        self.assertEqual(json.loads((state / "origins.json").read_text()), [])

    def test_explicit_notifications(self):
        self.assertEqual(self.launch(answer="yes").returncode, 0)
        state = self.root / "runtime/host"
        receiver, = json.loads((state / "origins.json").read_text())
        self.assertEqual(tuple(urlsplit(receiver)), ("https", "connectors.api.openai.com", "", "", ""))

    def test_reject_override_and_unlisted_redirect(self):
        for option in ("--client-id", "--events-origin", "--redirect"):
            self.assertNotEqual(self.launch(option, "https://other.example.test").returncode, 0)
        self.assertFalse((self.root / "runtime/host/config.json").exists())

    def test_shortcuts_from_empty_state(self):
        import shutil
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            for name in ["start", "clankernet"]:
                shutil.copy(test_system.ROOT / name, root)
            shutil.copytree(self.root / "agent_connector", root / "agent_connector")
            (root / "sitecustomize.py").write_text(
                "import agent_connector.cimd as cimd\n"
                "cimd.fetch=lambda client: dict(client_id=client, client_name='Example', "
                "redirect_uris=['https://client.example.test/callback'], "
                "token_endpoint_auth_method='none')\n"
            )
            env = dict(os.environ, PYTHONPATH=tmp)
            with subprocess.Popen(
                [sys.executable, "clankernet", "start", "--port", str(test_system.port())],
                cwd=tmp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            ) as host:
                try:
                    host.stdin.write("https://relay.example.test\n1\nn\n")
                    host.stdin.flush()
                    for line in host.stdout:
                        if "dashboard" in line:
                            break
                    result = subprocess.run(
                        [sys.executable, "clankernet", "room", "create"],
                        cwd=tmp, env=env, capture_output=True, text=True, timeout=8,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Private room", result.stdout)
                    files = list((root / "runtime/host").glob("*.txt"))
                    self.assertEqual(len(files), 2)
                    for path in files:
                        self.assertNotIn(path.read_text().split()[-1], result.stdout)
                finally:
                    host.communicate("quit\n", timeout=10)
