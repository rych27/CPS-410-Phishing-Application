import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
from app import scanner


class ScannerTests(unittest.TestCase):
    def test_public_suffix_extraction(self):
        self.assertEqual(scanner.registrable('login.example.co.uk'), 'example.co.uk')
        self.assertEqual(scanner.registrable('login.example.co.jp'), 'example.co.jp')

    def test_private_ip_is_flagged_without_connection(self):
        checks = scanner.certificate_check('127.0.0.1')
        self.assertTrue(checks[0]['hit'])
        self.assertEqual(checks[0]['category'], 'network')

    def test_scoring_caps_correlated_clues(self):
        checks = [
            scanner.check('one', True, 20, 'deception'),
            scanner.check('two', True, 20, 'deception'),
            scanner.check('reputation', True, 60, 'reputation'),
        ]
        self.assertEqual(scanner.score(checks), 90)

    def test_scan_uses_bounded_checks(self):
        with patch.object(scanner, 'domain_age', return_value=[]), patch.object(scanner, 'safe_browsing', return_value=[]), patch.object(scanner, 'certificate_check', return_value=[]):
            result = scanner.scan('https://secure-example.zip/login')
        self.assertEqual(result['host'], 'secure-example.zip')
        self.assertGreater(result['score'], 0)


if __name__ == '__main__':
    unittest.main()
