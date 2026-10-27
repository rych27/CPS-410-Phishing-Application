import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
os.environ['PHISHGUARD_CONFIG_DIR'] = tempfile.mkdtemp()
SPEC = importlib.util.spec_from_file_location('phishguard_agent', ROOT / 'macos' / 'phishguard_agent.py')
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class MacAgentTests(unittest.TestCase):
    def test_clipboard_scanning_defaults_off(self):
        self.assertFalse(agent.load_config()['clipboard_scanning'])

    def test_clipboard_setting_persists(self):
        agent.set_clipboard_scanning(True)
        self.assertTrue(agent.load_config()['clipboard_scanning'])

    @patch.object(agent.subprocess, 'run')
    def test_clipboard_accepts_only_complete_urls(self, run):
        run.return_value.stdout = 'https://example.com/login\n'
        self.assertEqual(agent.clipboard_url(), 'https://example.com/login')
        run.return_value.stdout = 'Please open https://example.com/login'
        self.assertIsNone(agent.clipboard_url())

    def test_status_does_not_include_raw_url(self):
        agent.STATE.record(result={'host': 'example.com', 'score': 65, 'verdict': 'high'})
        status = agent.STATE.status()
        self.assertNotIn('url', status)
        self.assertEqual(status['last_checked_host'], 'example.com')


if __name__ == '__main__':
    unittest.main()
