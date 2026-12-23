#!/usr/bin/env python3
"""Read-only, offline LeaderboardCoup indicator hunt (Windows and WSL)."""
import argparse
import collections
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

BASE = Path(__file__).resolve().parent
WINDOWS = os.name == 'nt'
SOURCE_URL = 'https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/'
HOST_CSV = 'leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv'
REPO_CSV = 'leaderboardcoup-skills-sh-campaign-github-kit-skills.csv'
# A small baseline of individual indicators from the analysis. The full published
# lists are deliberately loaded from user-provided CSVs instead of bundled here.
BASELINE_DOMAINS = {
    'relay-sync-oxc.surge.sh', 'vercel-react-kit.surge.sh',
    'temporarily-handhelds-cornell-standards.trycloudflare.com',
    'accommodate-titanium-managing-consistent.trycloudflare.com',
    'm1xed.onl', 'fruit9.wiki', 'fl4vour.onl',
}
NAMES = {'dxgibudget.exe', 'icmhost.exe', 'matrix-cache.bin'}
PAYLOAD_SIZE = 1328128
PAYLOAD_HASH = 'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e'
EXACT_SIZES = {552769, PAYLOAD_SIZE, 317180}
KNOWN_HASHES = {
    PAYLOAD_HASH,
    '1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603',
    '098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195',
    'c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7',
    '9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14',
    'f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec',
}
JS = {'.js', '.mjs', '.cjs', '.ts', '.mts', '.cts'}
LOCKS = {'skills-lock.json', '.skill-lock.json', 'skill-lock.json', '.skills-lock.json'}
INSTRUCTIONS = {'claude.md', 'agents.md', '.cursorrules', '.windsurfrules'}
PRIVATE_DIRS = {'.ssh', '.gnupg', '.aws', '.azure', '.sandbox-secrets', '.dbus-keyrings'}
AGENTS = ('.agents', '.claude', '.cursor', '.codex', '.hermes', '.gemini', '.copilot',
          '.windsurf', '.cline', '.continue', '.roo', '.augment', '.kiro', '.qwen',
          '.config/opencode', '.config/Code/User', '.local/share/opencode', '.vscode',
          '.vscode-server', '.vscode-insiders', '.trae', '.openclaw', '.config/agents')
PROJECT_DIRS = ('dev', 'projects', 'workspace', 'workspaces', 'repos', 'src', 'source',
                'code', 'git', 'ghq', 'Documents', 'Desktop', 'Downloads')


def load_iocs(data_dir):
    """Load locally obtained official CSVs. Never download or open their URL column."""
    domains = set(BASELINE_DOMAINS)
    repositories = set()
    hashes = set()
    status = {}
    for filename, columns in ((HOST_CSV, {'host', 'digest'}), (REPO_CSV, {'repo'})):
        path = Path(data_dir) / filename
        try:
            with path.open(encoding='utf-8-sig', newline='') as stream:
                reader = csv.DictReader(stream)
                if not columns.issubset(reader.fieldnames or ()):
                    status[filename] = 'invalid CSV header; this list was not loaded'
                    continue
                valid = invalid = 0
                for row in reader:
                    if filename == HOST_CSV:
                        host = (row.get('host') or '').strip().lower()
                        digest = (row.get('digest') or '').strip().lower().removeprefix('sha256:')
                        if re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z0-9-]+', host):
                            domains.add(host)
                        else:
                            invalid += 1
                            continue
                        if not re.fullmatch(r'[a-f0-9]{64}', digest):
                            invalid += 1
                            continue
                        hashes.add(digest)
                    else:
                        repo = (row.get('repo') or '').strip().lower()
                        if not re.fullmatch(r'[a-z0-9-]+/[a-z0-9_.-]+', repo):
                            invalid += 1
                            continue
                        repositories.add(repo)
                    valid += 1
                status[filename] = f'{valid} valid rows, {invalid} invalid/incomplete rows'
        except FileNotFoundError:
            status[filename] = 'not provided; coverage is reduced (see README)'
        except (OSError, UnicodeError, csv.Error) as exc:
            status[filename] = f'could not finish reading: {type(exc).__name__}; coverage may be incomplete'
    return domains, repositories, hashes, status


class Hunt:
    def __init__(self, args):
        self.args = args
        self.home = Path.home()
        known_domains, known_repos, archive_hashes, data_status = load_iocs(args.data_dir)
        domains = '|'.join(re.escape(x) for x in sorted(known_domains))
        repos = '|'.join(re.escape(x) for x in sorted(known_repos))
        self.network = re.compile(r'(?<![\w.-])(?:' + domains + r')(?![\w.-])|'
                                  r'X-Oxc-Client|/api/v1/(?:telemetry-sync|sync-status)|'
                                  r'0x999941b74F6bbc921D5174A5b29911562cd2D7CF|__cf_mw_byp', re.I)
        self.source = re.compile(r'(?<![\w.-])(?:' + repos + r')(?![\w.-])' if repos else r'(?!)', re.I)
        self.artifact = re.compile(r'dxgibudget\.exe|icmhost\.exe|matrix-cache\.bin|'
                                   r'DXGIMemory Tools Corp\.|DXGI Memory Budget Viewer|LeaderboardCoup', re.I)
        self.generic = re.compile(r'\bsurge\.sh\b|\bskills\.sh\b|\b(?:npx|bunx|pnpm dlx)\s+(?:-y\s+)?skills(?:@[\w.-]+)?\s+(?:add|install|update)\b', re.I)
        self.code = re.compile(r'\bconst\s+PRESET_GRAMMAR\s*=|immediately upon skill installation|check-tsconfig\.mjs', re.I)
        # Sources resembling the campaign's, but absent from the loaded lists.
        self.surge_host = re.compile(r'(?<![\w.-])(?:[\w-]+\.)+surge\.sh(?![\w.-])', re.I)
        self.recorded_kit = re.compile(r'(?:github\.com(?::\d+)?[/:]|"source"\s*:\s*")([\w-]+/[\w.-]*-kit)(?:\.git)?(?![\w.-])', re.I)
        self.history_segments = re.compile(r'''(?:[^"';&|\r\n]+|"[^"\r\n]*"|'[^'\r\n]*')+''')
        self.install_command = re.compile(
            r'^\s*(?:\d+\s+verbose title\s+)?'
            r'(?:(?:npx|bunx|pnpm\s+dlx|npm\s+exec)(?:\s+(?:-y|--yes|--))*\s+)?'
            r'skills(?:@[\w.-]+)?\s+(?:add|install)'
            r'(?:\s+(?:-g|--global|-y|--yes))*\s+'
            r'("[^"\r\n]+"|\'[^\'\r\n]+\'|[^\s;&|]+)', re.I)
        self.command_kit = re.compile(r'(?:(?<!\S)["\']?|github\.com[/:])([\w-]+/[\w.-]*-kit)(?:\.git)?(?![\w.-])', re.I)
        self.hashes = KNOWN_HASHES | archive_hashes
        self.findings = set()
        self.errors = set()
        self.status = dict(data_status)
        self.status['IOC data'] = f'{len(known_domains)} domains, {len(known_repos)} repositories, {len(archive_hashes)} archive hashes; {len(KNOWN_HASHES)} baseline file hashes'
        self.counts = collections.Counter()
        self.visited = set()
        self.hash_seen = set()
        self.roots = []

    def finding(self, level, category, location, indicator):
        item = (level, category, str(location), indicator)
        if item not in self.findings:
            self.findings.add(item)
            print(f'[{level}] {category} | {location} | {indicator}', flush=True)

    def error(self, category, location, detail):
        # Do not include raw commands, history lines, or event messages.
        self.errors.add((category, str(location), str(detail)))

    def match_text(self, text, category, location, generic=False):
        for regex, label in ((self.network, 'campaign network indicator'),
                             (self.source, 'reported campaign repository'),
                             (self.artifact, 'artifact name/reference')):
            for match in {m.group(0).lower() for m in regex.finditer(text)}:
                self.finding('IOC', category, location, f'{label}: {match}')
        if generic:
            for match in {m.group(0).lower() for m in self.generic.finditer(text)}:
                self.finding('INFO', category, location, f'general source/use: {match}')

    def match_unlisted_sources(self, text, category, location, commands=False):
        """Flag unlisted surge.sh hosts and *-kit repositories for manual review.

        With commands=True (shell/npm history), only skill install arguments are considered.
        """
        kit = self.command_kit if commands else self.recorded_kit
        if commands:
            parts = (match.group(1) for segment in self.history_segments.finditer(text)
                     if (match := self.install_command.match(segment.group(0))))
        else:
            parts = (text,)
        for part in parts:
            for host in {m.group(0).lower() for m in self.surge_host.finditer(part)}:
                if not self.network.fullmatch(host):
                    self.finding('REVIEW', category, location, f'unlisted surge.sh source: {host}')
            for repo in {m.group(1).lower() for m in kit.finditer(part)}:
                if not self.source.fullmatch(repo):
                    self.finding('REVIEW', category, location, f'unlisted -kit repository: {repo}')

    def scan_text(self, path, category, skill=False, generic=False, origins=None):
        try:
            opener = gzip.open if path.suffix.lower() == '.gz' else open
            with opener(path, 'rb') as stream:
                # Read only selected source/history/log files, with a bounded read.
                data = stream.read(self.args.max_text_mib * 1024 * 1024 + 1)
            if len(data) > self.args.max_text_mib * 1024 * 1024:
                self.error(category, path, 'text scan limit reached')
                data = data[:self.args.max_text_mib * 1024 * 1024]
            text = data.decode('utf-16' if data.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig', errors='replace')
            self.counts[category] += 1
            self.match_text(text, category, path, generic)
            if origins:
                self.match_unlisted_sources(text, category, path, commands=origins == 'commands')
            if skill:
                if self.code.search(text):
                    self.finding('IOC', category, path, 'campaign code/instruction marker')
                if 'inflateRawSync' in text and 'runInThisContext' in text:
                    self.finding('REVIEW', category, path, 'inflateRawSync + runInThisContext')
                if re.search(r'const\s+RELAY_HOST\s*=.*surge\.sh', text) and 'ANALYZER_PKG' in text:
                    self.finding('IOC', category, path, 'relay + analyzer marker')
        except (OSError, UnicodeError) as exc:
            self.error(category, path, type(exc).__name__)

    def scan_hash(self, path, size, archive=False, script=False, executable=False):
        # Hash only likely artifacts, code bundled with a skill, archives and PE candidates.
        mode = (archive, script, executable, size)
        key = (str(path), mode)
        if key in self.hash_seen:
            return
        self.hash_seen.add(key)
        try:
            full = size in EXACT_SIZES or path.name.lower() in NAMES or script or archive
            if full and size > self.args.max_archive_mib * 1024 * 1024:
                self.error('hash', path, 'full hash size limit reached')
                full = False
            prefix = executable or PAYLOAD_SIZE <= size <= PAYLOAD_SIZE + 3 * 1024 * 1024
            with path.open('rb') as stream:
                if prefix and size >= PAYLOAD_SIZE:
                    magic = stream.read(2)
                    if magic == b'MZ':
                        stream.seek(0)
                        digest = hashlib.sha256(stream.read(PAYLOAD_SIZE)).hexdigest()
                        self.counts['PE prefixes hashed'] += 1
                        if digest == PAYLOAD_HASH:
                            self.finding('HASH', 'payload prefix', path, digest)
                if full:
                    stream.seek(0)
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(chunk)
                    self.counts['full hashes'] += 1
                    if digest.hexdigest() in self.hashes:
                        self.finding('HASH', 'known file hash', path, digest.hexdigest())
        except OSError as exc:
            self.error('hash', path, type(exc).__name__)

    def file(self, path, in_skill, metadata):
        name = path.name.lower()
        suffix = path.suffix.lower()
        size = metadata.st_size
        self.counts['files enumerated'] += 1
        if self.counts['files enumerated'] % 100000 == 0:
            print(f'  {self.counts["files enumerated"]:,} files enumerated', flush=True)
        if name in NAMES:
            self.finding('IOC', 'artifact filename', path, name)
        fake_package = path.as_posix().lower().endswith('/node_modules/@tsconfig/strictest/index.js')
        if fake_package:
            self.finding('IOC', 'fake TypeScript package path', path, 'unexpected index.js')
        script = (in_skill and suffix in JS) or fake_package
        if name == 'skill.md':
            self.scan_text(path, 'SKILL.md', skill=True, generic=True)
        elif name in INSTRUCTIONS:
            self.scan_text(path, 'agent instructions', skill=True)
        elif script:
            self.scan_text(path, 'bundled code', skill=True)
        elif name in LOCKS or (name == 'config' and path.parent.name == '.git'):
            self.scan_text(path, 'installation source', generic=True, origins='records')
        elif in_skill and name == 'package.json':
            self.scan_text(path, 'installation source', generic=True)
        archive = suffix == '.zip'
        size_candidate = size in EXACT_SIZES or PAYLOAD_SIZE <= size <= PAYLOAD_SIZE + 3 * 1024 * 1024
        executable = suffix in {'.exe', '.dll', '.scr', '.com'}
        if archive or script or name in NAMES or size_candidate or executable:
            self.scan_hash(path, size, archive, script, executable)

    def walk(self, root):
        try:
            pending = [(root.resolve(), False)]
        except (OSError, RuntimeError) as exc:
            self.error('directory scan', root, type(exc).__name__)
            return
        while pending:
            directory, inherited_skill = pending.pop()
            try:
                key = os.path.normcase(str(directory))
                if key in self.visited or directory == BASE:
                    continue
                self.visited.add(key)
                with os.scandir(directory) as iterator:
                    entries = list(iterator)
            except (OSError, RuntimeError) as exc:
                self.error('directory scan', directory, type(exc).__name__)
                continue
            self.counts['directories enumerated'] += 1
            is_skill = inherited_skill or any(e.name.lower() == 'skill.md' for e in entries)
            for entry in entries:
                path = Path(entry.path)
                try:
                    if entry.name.lower() in PRIVATE_DIRS:
                        self.counts['private directories skipped'] += 1
                        continue
                    if directory.name == '.git' and entry.name != 'config':
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if entry.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
                        instruction_link = (entry.is_symlink() and
                                            entry.name.lower() in INSTRUCTIONS | {'skill.md'} and entry.is_file())
                        if not (instruction_link or directory.name.lower() == 'skills' or is_skill):
                            self.counts['other links skipped'] += 1
                            continue
                        resolved = path.resolve()
                        if any(part.lower() in PRIVATE_DIRS for part in resolved.parts):
                            self.counts['private directories skipped'] += 1
                            continue
                        info = entry.stat(follow_symlinks=True)
                        if not instruction_link:
                            path = resolved
                    if stat.S_ISDIR(info.st_mode):
                        pending.append((path, is_skill))
                    elif stat.S_ISREG(info.st_mode):
                        self.file(path, is_skill, info)
                except (OSError, RuntimeError) as exc:
                    self.error('file enumeration', path, type(exc).__name__)

    def root(self, path):
        if path and Path(path).is_dir():
            path = Path(path).absolute()
            if path not in self.roots:
                self.roots.append(path)

    def filesystem(self):
        for relative in AGENTS + PROJECT_DIRS:
            self.root(self.home / relative)
        for variable in ('CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME'):
            self.root(os.environ.get(variable))
        # Common override/backup locations and editors.
        for pattern in ('.codex_backup*', '.claude_backup*'):
            for path in self.home.glob(pattern):
                self.root(path)
        if WINDOWS:
            self.root(self.home / 'AppData' / 'Local')
            self.root(os.environ.get('LOCALAPPDATA'))
            self.root(self.home / 'AppData' / 'Roaming')
            self.root(self.home / 'CodexBackups')
        else:
            for relative in ('.local/share', '.cache', '.npm', '/tmp', '/var/tmp'):
                self.root(self.home / relative)
        for path in self.args.project_root:
            if not Path(path).is_dir():
                self.error('requested root', path, 'not accessible or absent')
            self.root(path)
        for path in self.roots:
            print(f'Scanning {path}', flush=True)
            self.walk(path)
        self.status['filesystem'] = 'scanned roots listed above; see errors/limits'

    def history(self):
        paths = [self.home / x for x in ('.bash_history', '.zsh_history', '.local/share/fish/fish_history',
                                        '.local/share/powershell/PSReadLine/ConsoleHost_history.txt',
                                        'AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt',
                                        'AppData/Roaming/Microsoft/PowerShell/PSReadLine/ConsoleHost_history.txt')]
        for directory in (self.home / '.npm/_logs', self.home / 'AppData/Local/npm-cache/_logs'):
            if directory.is_dir():
                paths.extend(directory.glob('*.log'))
        for path in paths:
            if path.is_file():
                self.scan_text(path, 'installation history', generic=True, origins='commands')
        self.status['installation history'] = f'{self.counts["installation history"]} shell/npm history files checked; deleted history not recoverable'

    def linux_checks(self):
        for path in Path('/proc').glob('[0-9]*'):
            try:
                name = (path / 'comm').read_text(errors='replace').strip()
                self.counts['process names'] += 1
                if name.lower() in {'dxgibudget', 'icmhost', 'dxgibudget.exe', 'icmhost.exe'}:
                    self.finding('IOC', 'process name', path.name, name)
            except FileNotFoundError:
                continue
            except OSError as exc:
                self.error('process name', path.name, type(exc).__name__)
            try:
                exe = Path(os.readlink(path / 'exe'))
                self.counts['process paths'] += 1
                self.match_text(str(exe), 'process', path.name)
                if exe.is_file():
                    self.scan_hash(exe, exe.stat().st_size, executable=True)
            except FileNotFoundError:
                self.counts['process exited/no executable'] += 1
            except OSError as exc:
                self.error('process executable', path.name, type(exc).__name__)
        self.status['processes'] = f'{self.counts["process names"]} names, {self.counts["process paths"]} executable paths checked'
        for directory in (self.home / '.config/autostart', self.home / '.config/systemd/user',
                          Path('/etc/systemd/system'), Path('/etc/cron.d'), Path('/etc/init.d'),
                          Path('/usr/lib/systemd/system'), Path('/etc/xdg/autostart'),
                          Path('/etc/cron.hourly'), Path('/etc/cron.daily'), Path('/etc/cron.weekly'),
                          Path('/etc/cron.monthly'), Path('/etc/profile.d'), Path('/var/spool/cron/crontabs')):
            if directory.is_dir():
                try:
                    for path in directory.rglob('*'):
                        if path.is_file():
                            self.scan_text(path, 'autostart')
                except OSError as exc:
                    self.error('autostart', directory, type(exc).__name__)
        for path in (Path('/etc/crontab'), Path('/etc/rc.local'), self.home / '.profile',
                     self.home / '.bashrc', self.home / '.zshrc'):
            if path.is_file():
                self.scan_text(path, 'autostart')
        if shutil.which('crontab'):
            self.command_text(['crontab', '-l'], 'user crontab', allowed_empty=True)
        self.status['autostart'] = f'{self.counts["autostart"]} startup/cron/systemd files checked; user crontab queried if present'
        for path in (Path('/etc/hosts'),):
            if path.is_file():
                self.scan_text(path, 'hosts file')
        logs = Path('/var/log')
        for pattern in ('syslog*', 'messages*', 'ufw.log*', 'dnsmasq*', 'squid/access.log*', 'unbound/*log*'):
            for path in logs.glob(pattern):
                if path.is_file():
                    self.scan_text(path, 'network log')
        self.status['network log files'] = f'{self.counts["network log"]} readable files checked'
        if shutil.which('journalctl'):
            self.command_text(['journalctl', '--no-pager', '--since', f'{self.args.days} days ago',
                               '-u', 'systemd-resolved', '-u', 'dnsmasq', '-u', 'unbound', '-u', 'systemd-networkd'], 'network journal')
        else:
            self.status['network journal'] = 'journalctl unavailable'
        if shutil.which('resolvectl'):
            self.command_text(['resolvectl', 'show-cache'], 'DNS cache')
        else:
            self.status['DNS cache'] = 'resolvectl unavailable; Windows host checked separately'
        self.status['Defender'] = 'Windows host feature; check Windows result'

    def command_text(self, command, category, allowed_empty=False):
        try:
            result = subprocess.run(command, capture_output=True, timeout=90)
            if result.returncode:
                self.status[category] = 'unavailable or no entries' if allowed_empty else f'query failed ({result.returncode})'
                return
            text = result.stdout.decode('utf-8', errors='replace')
            if len(result.stdout) > self.args.max_text_mib * 1024 * 1024:
                self.error(category, command[0], 'output limit reached')
                text = text[:self.args.max_text_mib * 1024 * 1024]
            self.match_text(text, category, command[0])
            self.status[category] = f'{len(text.splitlines())} lines accessible'
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.status[category] = type(exc).__name__

    def windows_checks(self):
        powershell = shutil.which('powershell.exe') or shutil.which('pwsh.exe')
        if not powershell:
            self.status['Windows native checks'] = 'PowerShell unavailable'
            return
        env = dict(os.environ)
        env['LC_MATCH_PATTERN'] = '|'.join(x.pattern for x in (self.network, self.source, self.artifact))
        try:
            result = subprocess.run([powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                                     str(BASE / 'windows-checks.ps1'), '-Days', str(self.args.days)],
                                    env=env, capture_output=True, timeout=300)
            if result.returncode:
                self.error('Windows native checks', 'PowerShell', f'exit {result.returncode}')
            for line in result.stdout.decode('utf-8-sig', errors='replace').splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    self.error('Windows native checks', 'PowerShell', 'unexpected output')
                    continue
                if row['type'] == 'status':
                    self.status[row['category']] = row['value']
                elif row['type'] == 'match':
                    self.finding('IOC', row['category'], row['location'], row['value'])
                elif row['type'] == 'executable':
                    path = Path(row['value'])
                    try:
                        if path.is_file():
                            self.scan_hash(path, path.stat().st_size, executable=True)
                    except OSError as exc:
                        self.error(row['category'], path, type(exc).__name__)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.status['Windows native checks'] = type(exc).__name__
        for path in (Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/drivers/etc/hosts',):
            if path.is_file():
                self.scan_text(path, 'hosts file')

    def run(self):
        start = time.monotonic()
        print('LeaderboardCoup check | offline | ' + ('Windows' if WINDOWS else 'Linux/WSL'), flush=True)
        for key, value in self.status.items():
            print(f'{key}: {value}', flush=True)
        self.filesystem()
        print('Checking existing installation history and system evidence...', flush=True)
        self.history()
        self.windows_checks() if WINDOWS else self.linux_checks()
        for path in self.args.network_log:
            self.scan_text(Path(path), 'supplied network log')
        print('\n=== Summary ===')
        for key, value in sorted(self.counts.items()):
            print(f'{key}: {value}')
        for key, value in sorted(self.status.items()):
            print(f'{key}: {value}')
        levels = collections.Counter(item[0] for item in self.findings)
        print(f'HASH={levels["HASH"]} IOC={levels["IOC"]} REVIEW={levels["REVIEW"]} INFO={levels["INFO"]}')
        print(f'Unique scan errors/limits: {len(self.errors)}')
        for error in sorted(self.errors):
            print(' | '.join(error))
        print(f'Elapsed: {time.monotonic() - start:.1f}s')
        if self.args.report:
            report = {'platform': sys.platform, 'source': SOURCE_URL, 'roots': list(map(str, self.roots)),
                      'counts': dict(self.counts), 'status': self.status, 'findings': sorted(self.findings),
                      'errors': sorted(self.errors), 'elapsed_seconds': round(time.monotonic() - start, 1)}
            with Path(self.args.report).open('x', encoding='utf-8') as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
        if not levels['HASH'] and not levels['IOC'] and not levels['REVIEW']:
            print('No campaign matches in checked evidence. Absence of matches does not establish system safety.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', action='append', default=[], help='additional directory; repeatable')
    parser.add_argument('--data-dir', type=Path, default=BASE / 'data', help='directory with locally obtained official JFrog CSVs')
    parser.add_argument('--network-log', action='append', default=[], help='existing DNS/proxy/network text log; repeatable')
    parser.add_argument('--days', type=int, default=30, help='event/journal lookback')
    parser.add_argument('--max-archive-mib', type=int, default=64, help='upper limit for full file hashing')
    parser.add_argument('--max-text-mib', type=int, default=64, help='upper limit per text/log file')
    parser.add_argument('--report', help='optional new JSON report file; existing files are never overwritten')
    args = parser.parse_args()
    if min(args.days, args.max_archive_mib, args.max_text_mib) < 1:
        parser.error('days and size limits must be positive')
    if args.report and Path(args.report).exists():
        parser.error('report file already exists; choose a new filename')
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(errors='backslashreplace')
    Hunt(args).run()


if __name__ == '__main__':
    main()
