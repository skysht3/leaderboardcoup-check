[CmdletBinding()]
param(
    [string[]]$ProjectRoot = @(),
    [string[]]$NetworkLog = @(),
    [string]$DataDirectory,
    [int]$Days = 30,
    [string]$Python,
    [switch]$IncludeWsl,
    [string[]]$WslDistro = @(),
    [string[]]$WslProjectRoot = @(),
    [string]$ReportDirectory
)
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'check.py'
$pythonArgs = @()
if (-not $Python) {
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    $command = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($launcher) {
        $Python = $launcher.Source
        $pythonArgs = @('-3')
    } elseif ($command -and $command.Source -notlike '*\WindowsApps\*') {
        $Python = $command.Source
    } else {
        $local = Join-Path $env:USERPROFILE 'AppData\Local'
        $candidates = @(Get-ChildItem -Path "$local\Programs\Python\*\python.exe", "$local\uv\python\*\python.exe", "$local\mise\installs\python\*\python.exe" -File -ErrorAction SilentlyContinue)
        if ($candidates.Count) { $Python = ($candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName }
    }
}
if (-not $Python) { throw 'Python 3 is required. Install Python or specify -Python with an existing python.exe path.' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ($ReportDirectory) {
    if (-not (Test-Path -LiteralPath $ReportDirectory -PathType Container)) { throw 'ReportDirectory must already exist.' }
    $ReportDirectory = (Resolve-Path -LiteralPath $ReportDirectory).Path
}
$arguments = @($scriptPath, '--days', [string]$Days)
if ($DataDirectory) {
    $DataDirectory = (Resolve-Path -LiteralPath $DataDirectory).Path
    $arguments += @('--data-dir', $DataDirectory)
}
foreach ($root in $ProjectRoot) { $arguments += @('--project-root', $root) }
foreach ($log in $NetworkLog) { $arguments += @('--network-log', $log) }
if ($ReportDirectory) { $arguments += @('--report', (Join-Path $ReportDirectory "windows-$stamp.json")) }
& $Python @pythonArgs @arguments
if ($LASTEXITCODE -ne 0) { throw "Windows scan failed (exit $LASTEXITCODE)." }

function ConvertTo-WslPath([string]$Distro, [string]$WindowsPath) {
    $output = & wsl.exe -d $Distro -- wslpath -a ($WindowsPath.Replace('\','/'))
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) { return $null }
    $lines = @($output | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ })
    if ($lines.Count -eq 1 -and $lines[0].StartsWith('/')) { return $lines[0] }
    return $null
}

if ($IncludeWsl -or $WslDistro.Count) {
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { Write-Warning 'WSL unavailable.'; return }
    if (-not $WslDistro.Count) {
        $raw = & wsl.exe --list --quiet
        if ($LASTEXITCODE -ne 0) { Write-Warning 'WSL distribution listing unavailable.'; return }
        $WslDistro = @($raw | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ -and $_ -notlike 'docker-desktop*' })
    }
    foreach ($distro in $WslDistro) {
        Write-Host "=== WSL: $distro ==="
        $linuxPath = ConvertTo-WslPath $distro $scriptPath
        if (-not $linuxPath) { Write-Warning "Cannot resolve scanner path in $distro"; continue }
        $linuxArgs = @($linuxPath, '--days', [string]$Days)
        if ($DataDirectory) {
            $linuxData = ConvertTo-WslPath $distro $DataDirectory
            if (-not $linuxData) { Write-Warning "Cannot resolve data directory in $distro"; continue }
            $linuxArgs += @('--data-dir', $linuxData)
        }
        foreach ($root in $WslProjectRoot) { $linuxArgs += @('--project-root', $root) }
        if ($ReportDirectory) {
            $safe = $distro -replace '[^a-zA-Z0-9_.-]', '_'
            $target = Join-Path $ReportDirectory "wsl-$safe-$stamp.json"
            $linuxReport = ConvertTo-WslPath $distro $target
            if (-not $linuxReport) { Write-Warning "Cannot resolve report path in $distro"; continue }
            $linuxArgs += @('--report', $linuxReport)
        }
        & wsl.exe -d $distro -- python3 @linuxArgs
        if ($LASTEXITCODE -ne 0) { Write-Warning "WSL scan failed in $distro (exit $LASTEXITCODE). Check Python 3 availability." }
    }
}
