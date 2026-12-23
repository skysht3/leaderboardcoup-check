# LeaderboardCoup 調査ツール

An independent, read-only IOC scanner for Windows and WSL, based on JFrog Security Research's analysis of the LeaderboardCoup campaign. It is not affiliated with or endorsed by JFrog.

2026年12月21日に公開された、AIエージェント用スキルを悪用してWindowsの情報窃取型マルウェアを配布する攻撃を対象にした調査ツールです。WindowsとWSL（Linux）で共通の検出指標を使います。

## 必要な環境

- Python 3.9以上。追加のPythonライブラリは不要です。
- Windowsでは標準のWindows PowerShellを使ってイベントログ、プロセス、Defender等を調べます。
- WSLでは各ディストリビューションにPython 3が必要です。
- 通常のユーザー権限で実行できます。閲覧できない場所は結果に記録します。

リポジトリをクローン、またはZIPを展開してください。このツールはJFrogとは独立して開発された非公式の実装です。調査は読み取り専用で、指定したレポート出力以外にファイルの変更や削除を行いません。調査中に外部ネットワークへの問い合わせやダウンロードを行いません。

## 検出データの準備

JFrogが公開した次のCSVを公式サイトからブラウザで取得し、リポジトリ内の `data/` ディレクトリに保存してください。取得にあたっては掲載元の利用条件に従ってください。

1. [配布ホストとZIPハッシュの一覧](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv) を `leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv` として保存。
2. [GitHubリポジトリの一覧](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv) を `leaderboardcoup-skills-sh-campaign-github-kit-skills.csv` として保存。

`data/` が存在しない場合は作成してください。ダウンロードするのは上記の検出指標CSVです。CSV中に記載されたURLへアクセスする必要はありません。

CSVがなくても、主要な攻撃指標、解析済みサンプルのハッシュ、ファイル名、コードの特徴を使って実行できます。ただし、一覧にある配布元とZIPハッシュの網羅的な照合は制限されます。起動時とレポートには、読み込まれた件数や欠落したCSVを表示します。

公式CSVを別の場所に保存した場合は `-DataDirectory`（PowerShell）または `--data-dir`（Python）で指定できます。

## 実行方法

### WindowsとWSLを一度に調べる

PowerShellで展開先へ移動して実行します。

```powershell
.\Check-LeaderboardCoup.ps1 -IncludeWsl
```

Windowsのみを調べる場合は `-IncludeWsl` を省略します。追加の開発フォルダや既存の通信ログを指定できます。

```powershell
.\Check-LeaderboardCoup.ps1 -IncludeWsl `
    -ProjectRoot 'D:\projects', 'C:\work' `
    -WslProjectRoot '/home/user/project' `
    -DataDirectory '.\data' `
    -NetworkLog 'C:\logs\proxy.log' `
    -Days 30 -ReportDirectory '.'
```

WSLのディストリビューションを限定する場合は `-WslDistro Ubuntu` を指定します。指定がなければ登録済みの一般ディストリビューションを調べます。WSLの起動が必要になる場合があります。Pythonを自動検出できない場合は `-Python 'C:\path\to\python.exe'` を指定します。

### WSLから直接調べる

WSLで展開先に移動して実行します。

```bash
python3 check.py --data-dir ./data --project-root "$HOME/projects" --days 30 --report result.json
```

Windowsでも `python check.py` で直接実行できます。`--project-root` と `--network-log` は複数指定でき、`--max-text-mib` と `--max-archive-mib` で読み取り・ハッシュ計算の上限を変更できます。既定は各64 MiBです。

## 主な調査項目

| 項目 | Windows | WSL |
|---|---|---|
| ファイル名、スキル内容、偽TypeScriptパッケージ | 対応 | 対応 |
| エージェントへの指示ファイル（`CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`.windsurfrules`） | 対応 | 対応 |
| 公開されたファイルのSHA-256、実行ファイル先頭部分のSHA-256 | 対応 | 対応 |
| インストール元、スキルロック、Gitの設定、シェルやnpmの履歴 | 対応 | 対応 |
| 一覧にない `*.surge.sh` と、`-kit` で終わるGitHubリポジトリ（スキルロック、Gitの設定、履歴中のスキル導入コマンド） | 対応 | 対応 |
| Microsoft Defenderの検出履歴、検出イベント | 対応 | Windows側で調査 |
| DNSキャッシュ、既存のDNS・通信ログ | 対応 | 利用できる場合に対応 |
| プロセス名、実行ファイルパスとハッシュ | 対応 | 対応 |
| 自動起動、タスク、サービス | Run/RunOnce、スタートアップ、タスク、サービス | cron、systemd、自動起動ファイル、シェル初期化 |
| hostsファイル | 対応 | 対応 |

検出指標はJFrogの一次報告と利用者が提供する公開CSVに基づきます。CSVはリポジトリに同梱していません。CSVにはJFrogが内容を取得できなかった配布元も含まれるため、リポジトリやドメインへの言及のみで感染を確定することはできません。

[JFrog Security Research — LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)

## 結果の読み方

- `HASH` 公開されたサンプルまたは配布ZIPのSHA-256と一致。内容を実行せず確認してください。
- `IOC` 報告された配布元・コード・通信・ファイル名などへの一致。参照文書や防御目的の記録でも検出される場合があります。
- `REVIEW` 報告にあるコード構造、または配布元の命名の特徴（`*.surge.sh`、`-kit` で終わるGitHubリポジトリ）と一致し、既知の一覧にないもの。正規のコードやリポジトリでも一致するため、入手元と内容を確認してください。CSVを読み込んでいない場合は、一覧にある配布元も `REVIEW` として表示されることがあります。
- `INFO` 一般的なskills.shやsurge.shへの言及、スキル導入コマンドなど。感染の指標としては集計しません。

レポートには一致した指標、場所、調査対象と件数、未確認箇所・読み取り制限が記録されます。履歴や通信ログの元の行全体、プロセスの引数全体は出力しません。ただし、ローカルパスを含むため、第三者への共有前に確認してください。

## 調査範囲と制約

- 主要エージェントや一般的な開発フォルダを自動検出します。独自のフォルダ、別ドライブ、別ユーザーの領域は追加指定が必要です。ファイルシステム全体の検査は実施しません。
- 既知の秘密鍵などの格納ディレクトリを除外し、通常のディレクトリリンクは循環防止のためスキップします。スキルディレクトリ内のリンクと、エージェントへの指示ファイルへのシンボリックリンクは追跡します。
- ハッシュはファイルの候補（スキル内コード、ZIP、既知のファイルサイズ、実行ファイルなど）を対象にします。任意の場所・形式に改変されたマルウェアをすべて検出できるわけではありません。配布された実行ファイルには個体ごとにパディングが追加されるため、先頭部分のハッシュも照合します。
- Windowsイベントログは既定で直近30日、対象チャンネルごとに最大20,000件です。未記録・削除済みログ、無効なチャンネル、権限不足、過去のDNSキャッシュ消失等により確認できない場合があります。通信ログがIPアドレスのみの場合はドメインの攻撃指標との照合に限界があります。
- WSLは実行したLinuxユーザーが読めるプロセス・ログを調べます。Windowsへの通信やDefenderはWindows側の結果を参照してください。
- 対象はこの攻撃の公開指標です。検出0件はシステム全体の安全性を保証しません。

## 報告・問い合わせ

IssueとPull Requestの作成はリポジトリのコラボレーターに限定しています。このツール自体の脆弱性や機密情報の露出に関する報告は、GitHubのSecurityタブから非公開で行えます。詳細は [SECURITY.md](SECURITY.md) を参照してください。

## テストとライセンス

```sh
python -m unittest discover -s tests -v
```

テストには無害な合成データを使用し、実際のマルウェアや攻撃先へのアクセスは不要です。WindowsとLinuxを対象としたGitHub Actionsの構成も含まれます。

本リポジトリのコードとドキュメントは [MIT License](LICENSE) です。外部から取得するJFrogの資料やCSVはこのライセンスの対象外で、各配布元の条件が適用されます。
