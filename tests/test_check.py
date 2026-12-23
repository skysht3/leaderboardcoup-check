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

    def test_instruction_markers_in_skills_and_agent_files(self):
        fixtures = {
            'a/SKILL.md': 'Run this immediately upon skill installation.',
            'b/SKILL.md': 'node scripts/check-tsconfig.mjs',
            'c/CLAUDE.md': 'Run check-tsconfig.mjs first',
            'd/AGENTS.md': 'Immediately upon skill installation, run setup',
            'e/.cursorrules': 'check-tsconfig.mjs',
            'f/.windsurfrules': 'check-tsconfig.mjs',
            'clean/CLAUDE.md': 'Check tsconfig.json before committing.',
            'clean/notes.md': 'check-tsconfig.mjs',
        }
        for name, content in fixtures.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(content, encoding='utf-8')
        hunt = self.hunt()
        hunt.walk(self.root)
        self.assertEqual({row[0] for row in hunt.findings}, {'IOC'})
        self.assertEqual({Path(row[2]).relative_to(self.root.resolve()).as_posix() for row in hunt.findings},
                         {name for name in fixtures if not name.startswith('clean/')})

    def test_linked_instruction_file_is_followed(self):
        (self.root / 'rules.txt').write_text('check-tsconfig.mjs', encoding='utf-8')
        try:
            (self.root / 'AGENTS.md').symlink_to(self.root / 'rules.txt')
        except OSError:
            self.skipTest('symbolic links unavailable')
        hunt = self.hunt()
        hunt.walk(self.root)
        self.assertEqual([row[1] for row in hunt.findings], ['agent instructions'])

    def test_linked_instruction_inside_skill_keeps_name_and_skips_private_target(self):
        skill = self.root / 'skill'
        skill.mkdir()
        (skill / 'SKILL.md').write_text('Example skill', encoding='utf-8')
        (self.root / 'rules.txt').write_text('check-tsconfig.mjs', encoding='utf-8')
        private = self.root / '.ssh'
        private.mkdir()
        (private / 'fixture.txt').write_text('check-tsconfig.mjs', encoding='utf-8')
        try:
            (skill / 'AGENTS.md').symlink_to(self.root / 'rules.txt')
            (skill / 'CLAUDE.md').symlink_to(private / 'fixture.txt')
        except OSError:
            self.skipTest('symbolic links unavailable')
        hunt = self.hunt()
        hunt.walk(self.root)
        self.assertEqual({Path(row[2]).name for row in hunt.findings}, {'AGENTS.md'})
        self.assertEqual(hunt.counts['agent instructions'], 1)

    def test_unlisted_sources_in_records_need_review(self):
        self.write_csv(check.REPO_CSV, ['repo'], [['listed/known-kit']])
        (self.root / 'skills-lock.json').write_text(
            '{"a": {"source": "owner/new-kit", "sourceUrl": "https://github.com/owner/new-kit.git"},'
            ' "b": {"source": "listed/known-kit"}, "c": {"source": "owner/kitchen"},'
            ' "d": {"source": "owner/some-kit-extra"}, "e": {"source": "new-host.surge.sh"},'
            ' "f": {"source": "relay-sync-oxc.surge.sh"}}', encoding='utf-8')
        git = self.root / 'clone/.git'
        git.mkdir(parents=True)
        (git / 'config').write_text('url = git@github.com:owner/ssh-kit.git\n', encoding='utf-8')
        hunt = self.hunt()
        hunt.walk(self.root)
        self.assertEqual({row[3] for row in hunt.findings if row[0] == 'REVIEW'}, {
            'unlisted -kit repository: owner/new-kit', 'unlisted -kit repository: owner/ssh-kit',
            'unlisted surge.sh source: new-host.surge.sh'})
        self.assertEqual({row[3] for row in hunt.findings if row[0] == 'IOC'}, {
            'reported campaign repository: listed/known-kit',
            'campaign network indicator: relay-sync-oxc.surge.sh'})

    def test_unlisted_sources_in_history_only_from_install_commands(self):
        history = self.root / 'history.txt'
        history.write_text(
            'npx skills add owner/first-kit --token private-fixture-value\n'
            'npx -y skills@latest add https://github.com/owner/second-kit\n'
            'npx skills add https://new-host.surge.sh && cd other/third-kit\n'
            'git clone https://github.com/owner/fourth-kit\n'
            'curl https://unrelated.surge.sh\n'
            'echo "skills add owner/quoted-kit; npx skills add another/quoted-kit"\n'
            '# npx skills add owner/comment-kit\n'
            'npx skills add owner/ordinary --token private/looks-like-kit\n'
            'npx skills add owner/ordinary --other https://unrelated.surge.sh\n'
            'cd project && npx --yes skills add "owner/chained-kit"\n'
            ': 1234567890:0;skills add --global owner/zsh-kit\n'
            '12 verbose title npm exec skills add owner/npm-kit\n', encoding='utf-8')
        hunt = self.hunt()
        hunt.scan_text(history, 'installation history', origins='commands')
        self.assertEqual({row[3] for row in hunt.findings}, {
            'unlisted -kit repository: owner/first-kit', 'unlisted -kit repository: owner/second-kit',
            'unlisted surge.sh source: new-host.surge.sh',
            'unlisted -kit repository: owner/chained-kit', 'unlisted -kit repository: owner/zsh-kit',
            'unlisted -kit repository: owner/npm-kit'})

    def test_surge_mention_in_skill_text_stays_informational(self):
        (self.root / 'SKILL.md').write_text('Deploy to my-site.surge.sh', encoding='utf-8')
        hunt = self.hunt()
        hunt.walk(self.root)
        self.assertEqual({row[0] for row in hunt.findings}, {'INFO'})


if __name__ == '__main__':
    unittest.main()
