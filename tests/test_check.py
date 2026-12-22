import argparse
import csv
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check


class ScannerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / 'data'
        self.data.mkdir()

    def write_csv(self, filename, headers, rows):
        with (self.data / filename).open('w', newline='', encoding='utf-8-sig') as stream:
            writer = csv.writer(stream)
            writer.writerow(headers)
            writer.writerows(rows)

    def hunt(self):
        return check.Hunt(argparse.Namespace(data_dir=self.data, max_text_mib=1, max_archive_mib=1))

    def test_missing_csvs_use_baseline(self):
        domains, repos, hashes, status = check.load_iocs(self.data)
        self.assertEqual(domains, check.BASELINE_DOMAINS)
        self.assertFalse(repos)
        self.assertFalse(hashes)
        self.assertTrue(all('not provided' in value for value in status.values()))
        self.assertIsNone(self.hunt().source.search('ordinary/repo'))

    def test_official_csv_format_and_validation(self):
        good_hash = 'a' * 64
        self.write_csv(check.HOST_CSV, ['host', 'skill', 'digest', 'url'], [
            ['example.test', 'fixture', 'sha256:' + good_hash, 'https://unused.invalid/never-download'],
            ['example.test', 'fixture', good_hash, ''],
            ['other.test', 'fixture', '', ''],
            ['https://not-a-host.invalid/path', 'fixture', 'b' * 64, ''],
        ])
        self.write_csv(check.REPO_CSV, ['repo', 'skill', 'helper_sha256_prefix', 'repo_status'], [
            ['Example/Fixture', 'fixture', '', ''], ['example/fixture', 'fixture2', '', ''],
            ['invalid', '', '', ''],
        ])
        domains, repos, hashes, status = check.load_iocs(self.data)
        self.assertIn('example.test', domains)
        self.assertIn('other.test', domains)
        self.assertNotIn('unused.invalid', domains)
        self.assertEqual(repos, {'example/fixture'})
        self.assertEqual(hashes, {good_hash})
        self.assertEqual(status[check.HOST_CSV], '2 valid rows, 2 invalid/incomplete rows')
        self.assertEqual(status[check.REPO_CSV], '2 valid rows, 1 invalid/incomplete rows')

    def test_invalid_csv_header_is_reported(self):
        self.write_csv(check.HOST_CSV, ['unrelated'], [['fixture']])
        _, _, _, status = check.load_iocs(self.data)
        self.assertIn('invalid CSV header', status[check.HOST_CSV])

    def test_filesystem_markers_known_hash_and_renamed_payload(self):
        skill = self.root / 'skill'
        skill.mkdir()
        (skill / 'SKILL.md').write_text('Example relay-sync-oxc.surge.sh', encoding='utf-8')
        (skill / 'helper.js').write_text('const PRESET_GRAMMAR = "test fixture";', encoding='utf-8')
        fake_package = skill / 'node_modules/@tsconfig/strictest'
        fake_package.mkdir(parents=True)
        (fake_package / 'index.js').write_text('// harmless fixture', encoding='utf-8')
        (self.root / 'matrix-cache.bin').write_bytes(b'harmless fixture')
        archive = b'harmless archive hash fixture'
        (self.root / 'archive.zip').write_bytes(archive)
        self.write_csv(check.HOST_CSV, ['host', 'digest'], [['example.test', hashlib.sha256(archive).hexdigest()]])
        payload = b'MZ' + b'0' * 30
        (self.root / 'renamed.dat').write_bytes(payload + b'padding')
        private = self.root / '.ssh'
        private.mkdir()
        (private / 'dxgibudget.exe').write_bytes(b'must not be read')
        hunt = self.hunt()
        with patch.object(check, 'PAYLOAD_SIZE', len(payload)), patch.object(check, 'PAYLOAD_HASH', hashlib.sha256(payload).hexdigest()):
            hunt.walk(self.root)
        findings = hunt.findings
        self.assertEqual(sum(row[0] == 'HASH' for row in findings), 2)
        self.assertEqual(sum(row[0] == 'IOC' for row in findings), 4)
        self.assertEqual(sum(row[0] == 'INFO' for row in findings), 1)
        self.assertEqual(hunt.counts['private directories skipped'], 1)
        self.assertFalse(hunt.errors)

    def test_history_reports_only_matching_indicator(self):
        self.write_csv(check.REPO_CSV, ['repo'], [['example/fixture']])
        history = self.root / 'history.txt'
        history.write_text('npx skills add example/fixture --token private-fixture-value\n', encoding='utf-8')
        hunt = self.hunt()
        hunt.scan_text(history, 'installation history', generic=True)
        self.assertTrue(any('example/fixture' in row[3] for row in hunt.findings))
        self.assertTrue(any(row[0] == 'INFO' for row in hunt.findings))
        self.assertNotIn('private-fixture-value', repr(hunt.findings))

    def test_substring_is_not_reported_as_campaign_domain(self):
        hunt = self.hunt()
        hunt.match_text('m1xed.onl.example.test notm1xed.onl', 'fixture', 'test')
        self.assertFalse(hunt.findings)


if __name__ == '__main__':
    unittest.main()
