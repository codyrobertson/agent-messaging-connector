import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "soak.py"


class Soak(unittest.TestCase):
    def test_real_clock_smoke_and_accelerated_week_do_not_claim_native_wake(self):
        with tempfile.TemporaryDirectory() as root:
            for mode, count, acks, renewals in [('smoke', 1, 2, 0), ('accelerated', 15, 30, 28)]:
                report = Path(root) / (mode + '.jsonl')
                cmd = [sys.executable, '-I', str(SCRIPT), '--' + mode, '--report', str(report)]
                result = subprocess.run(cmd, capture_output=True, timeout=90, cwd=root)
                self.assertEqual(result.returncode, 0, (result.stderr, report.read_text()[-300:]))
                self.assertEqual(result.stdout, b'')
                self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
                data = report.read_bytes()
                rows = list(map(json.loads, data.splitlines()))
                self.assertEqual([r['status'] for r in rows],
                                 ['started'] + ['checkpoint'] * count + ['complete'])
                for row in rows:
                    self.assertEqual(row['native_wake'], 'untested')
                    self.assertEqual(row['mode'], mode)
                    self.assertLessEqual(set(row), {'status', 'mode', 'at', 'version', 'native_wake',
                                                    'hour', 'acknowledged', 'renewals',
                                                    'elapsed_seconds', 'seven_days_elapsed'})
                self.assertFalse(rows[-1]['seven_days_elapsed'])
                self.assertEqual(rows[-1]['acknowledged'], acks)
                self.assertEqual(rows[-1]['renewals'], renewals)
                if mode == 'accelerated':
                    self.assertEqual(rows[-2]['hour'], 168)
                self.assertNotEqual(subprocess.run(cmd, capture_output=True, timeout=10).returncode, 0)
                self.assertEqual(report.read_bytes(), data)
