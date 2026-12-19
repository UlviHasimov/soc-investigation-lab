import unittest
import json
import subprocess
import sys
from pathlib import Path
from analyze import analyze, report

class AnalyzeTest(unittest.TestCase):
    def test_out_of_order_threshold_and_success(self):
        lines = [f'Nov 12 09:0{i}:00 host sshd[1]: Failed password for root from 192.0.2.1 port 123 ssh2' for i in [4, 0, 3, 1, 2]]
        lines += ['Nov 12 09:06:00 host sshd[2]: Accepted publickey for alice from 198.51.100.1 port 3 ssh2']
        _, skipped, failed, success, _, alerts = analyze(lines, 2026)
        self.assertEqual((skipped, failed['192.0.2.1'], success['198.51.100.1']), (0, 5, 1))
        self.assertIn('192.0.2.1', alerts)

    def test_success_only_source_appears_in_report(self):
        lines = ['Nov 12 09:06:00 host sshd[2]: Accepted publickey for alice from 198.51.100.1 port 3 ssh2']
        text = report(analyze(lines, 2026), 'sample.log', 2026, 5, 10)
        self.assertIn('198.51.100.1', text)
        self.assertIn('alice', text)
        self.assertIn('No matching failed', text)

    def test_json_cli_on_sample(self):
        root = Path(__file__).parent
        result = subprocess.run([sys.executable, str(root / 'analyze.py'), str(root / 'sample-auth.log'), '--year', '2026', '--format', 'json'], capture_output=True, text=True, check=True)
        data = json.loads(result.stdout)
        self.assertEqual(data['parsed_events'], 7)
        self.assertEqual(data['alerts'][0]['source_ip'], '192.0.2.10')
        self.assertTrue(any(item['source_ip'] == '198.51.100.5' and item['accepted'] == 1 for item in data['sources']))
        self.assertEqual(data['timezone'], 'unspecified in source logs')

    def test_window_and_invalid_lines(self):
        lines = ['Nov 12 09:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2', 'Nov 12 09:11:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2', 'broken line']
        _, skipped, _, _, _, alerts = analyze(lines, 2026, 2, 10)
        self.assertEqual(skipped, 1)
        self.assertFalse(alerts)

if __name__ == '__main__':
    unittest.main()
