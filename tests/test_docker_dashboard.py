"""Exercise the image's operator zipapp and both private streams without Docker."""
from contextlib import contextmanager, redirect_stdout, redirect_stderr
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipapp

from agent_connector import remote


class DockerDashboard(unittest.TestCase):
    def test_separate_streams_and_private_output(self):
        sent = []

        @contextmanager
        def stream(command):
            self.assertEqual(command, ["docker", "exec", "-i", "--user", "65532:65532",
                                       "clankernet", "python", "-B", "-u", "-m",
                                       "agent_connector.remote"])
            calls = []
            sent.append(calls)

            def send(payload):
                calls.append(payload["command"])
                if payload["command"] == "watch":
                    return {"revision": 1}
                return {"join": payload["origin"] + "/join", "room": "", "rooms": []}

            yield send

        def panel(remote, watch):
            self.assertEqual(remote("status", "")["transport"], "docker")
            self.assertEqual(watch(-1, 1), 1)
            self.assertEqual(watch(1, 1), 1)
            return FakePanel(), "http://127.0.0.1:23456/#private-panel-token"

        class FakePanel:
            def shutdown(self): pass
            def server_close(self): pass

        output = io.StringIO()
        with patch.object(sys, "argv", ["dashboard.pyz", "--domain", "relay.example.org"]), \
                patch.object(remote, "channel", stream), patch.object(remote, "start_panel", panel), \
                patch.object(remote.webbrowser, "open", return_value=True), \
                patch("builtins.input", return_value=""), redirect_stdout(output):
            remote.docker_main()
        self.assertNotIn("private-panel-token", output.getvalue())
        self.assertEqual(sent, [["status", "status", "watch"], ["watch"]])

    def test_container_and_origin_rejected_before_launch(self):
        for args in (["--domain", "relay.example.org", "--container=--privileged"],
                     ["--domain", "localhost"], ["--domain", "relay.example.org/path"]):
            with patch.object(sys, "argv", ["dashboard.pyz", *args]), \
                    patch.object(remote, "launch") as launch, redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                remote.docker_main()
            launch.assert_not_called()

    def test_standalone_package_on_fresh_host(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "app" / "agent_connector"
            shutil.copytree(Path(remote.__file__).parent, package,
                            ignore=shutil.ignore_patterns("__pycache__"))
            zipapp.create_archive(root / "app", root / "dashboard.pyz",
                                  main="agent_connector.remote:docker_main", compressed=True)
            shutil.rmtree(root / "app")
            docker = root / "docker"
            docker.write_text("""#!/bin/sh
read -r line
printf '%s\\n' '{"join":"https://relay.example.test/join","room":"","rooms":[]}'
""")
            docker.chmod(0o700)
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"])
            cmd = [sys.executable, "-I", "dashboard.pyz", "--check", "--domain", "relay.example.org"]
            # A wrong relay identity must not open a browser or expose the returned data.
            denied = subprocess.run(cmd, env=env, capture_output=True, cwd=root, timeout=10)
            self.assertNotEqual(denied.returncode, 0)
            self.assertNotIn(b"/join", denied.stdout + denied.stderr)
            docker.write_text(docker.read_text().replace("example.test", "example.org"))
            checked = subprocess.run(cmd, env=env, capture_output=True, cwd=root, timeout=10)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn(b"Operator connection verified", checked.stdout)
            self.assertNotIn(b"/join", checked.stdout)

    def test_headless_controls_allowlist(self):
        from agent_connector import image_ops
        import test_cloud
        case = test_cloud.Cloud()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.launch()
        with patch.object(image_ops, "ROOT", case.root / "host"):
            first = image_ops.run(["room"])
            self.assertEqual(len(first["agents"]), 2)
            self.assertEqual(first["mcp"], case.base + "/mcp")
            self.assertNotIn("handoff", first)
            self.assertNotIn("labels", first)
            self.assertTrue(image_ops.run(["pause"])["paused"])
            self.assertFalse(image_ops.run(["resume"])["paused"])
            image_ops.run(["room"])
            self.assertIn("error", image_ops.run(["pause"]))
            self.assertTrue(image_ops.run(["pause", "--room", first["room"]])["paused"])
            self.assertIn("error", image_ops.run(["copy", "party"]))
