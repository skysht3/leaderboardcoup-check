param([int]$Days = 30)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$pattern = [regex]::new($env:LC_MATCH_PATTERN, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$since = (Get-Date).AddDays(-$Days)

function Emit($type, $category, $location, $value) {
    [ordered]@{type=$type; category=$category; location=[string]$location; value=[string]$value} | ConvertTo-Json -Compress
}

function Match-Indicator($category, $location, [string]$text) {
    foreach ($match in @($pattern.Matches($text) | ForEach-Object Value | Sort-Object -Unique)) {
        Emit 'match' $category $location $match
    }
}

function Check-Command($category, $location, [string]$command) {
    Match-Indicator $category $location $command
    $expanded = [Environment]::ExpandEnvironmentVariables($command.Trim())
    if ($expanded -match '^"([^"\r\n]+)"') { $candidate = $Matches[1] }
    elseif ($expanded -match '^(.+?\.(exe|dll|scr|com))(?=\s|$)') { $candidate = $Matches[1] }
    else { $candidate = $expanded }
    if ($candidate -and [IO.Path]::IsPathRooted($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction SilentlyContinue)) {
        Emit 'executable' $category $location $candidate
    }
}

try {
    $processes = @(Get-Process)
    $available = 0
    foreach ($process in $processes) {
        Match-Indicator 'process' $process.Id ($process.ProcessName + '.exe')
        try { $path = $process.Path } catch { $path = $null }
        if ($path) {
            $available++
            Check-Command 'process executable' $process.Id $path
        }
    }
    Emit 'status' 'processes' '' "$available/$($processes.Count) executable paths available; all process names checked"
} catch { Emit 'status' 'processes' '' "Unavailable: $($_.Exception.GetType().Name)" }

try {
    $records = @(Get-DnsClientCache)
    foreach ($record in $records) {
        Match-Indicator 'DNS cache' 'cached record' ($record.Entry + ' ' + $record.RecordName + ' ' + $record.Data)
    }
    Emit 'status' 'DNS cache' '' "$($records.Count) cache entries checked"
} catch { Emit 'status' 'DNS cache' '' "Unavailable: $($_.Exception.GetType().Name)" }

try {
    $detections = @(Get-MpThreatDetection)
    foreach ($record in $detections) {
        Match-Indicator 'Defender history' $record.DetectionID ($record.Resources -join ' ')
    }
    $threats = @(Get-MpThreat)
    foreach ($threat in $threats) { Match-Indicator 'Defender history' $threat.ThreatID $threat.ThreatName }
    Emit 'status' 'Defender history' '' "$($detections.Count) detection records and $($threats.Count) threat records checked for campaign IOCs"
} catch { Emit 'status' 'Defender history' '' "Unavailable: $($_.Exception.GetType().Name)" }

function Check-Events([string]$channel, [int[]]$ids, [string]$category) {
    try {
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
        if (-not $log.IsEnabled) { Emit 'status' $category '' 'Log disabled'; return }
        $filter = @{LogName=$channel; StartTime=$since; Id=$ids}
        $limit = 20000
        try { $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $limit -ErrorAction Stop) }
        catch {
            if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events = @() } else { throw }
        }
        foreach ($event in $events) {
            Match-Indicator $category "$channel/$($event.RecordId)" ($event.ToXml())
        }
        $note = if ($events.Count -eq $limit) { ' (limit reached; older entries not checked)' } else { '' }
        Emit 'status' $category '' "$($events.Count) matching event IDs checked over $Days days$note"
    } catch { Emit 'status' $category '' "Unavailable: $($_.Exception.GetType().Name)" }
}

Check-Events 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,1006,1007,1008) 'Defender events'
Check-Events 'Microsoft-Windows-DNS-Client/Operational' @(3006,3008,3010,3018,3020) 'DNS events'
Check-Events 'Microsoft-Windows-Sysmon/Operational' @(3,22) 'Sysmon network events'
Check-Events 'Security' @(5156,5157) 'Windows network audit events'

try {
    $keyPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $count = 0
    foreach ($key in $keyPaths) {
        if (Test-Path -LiteralPath $key) {
            $item = Get-Item -LiteralPath $key
            foreach ($name in $item.GetValueNames()) {
                $count++
                Check-Command 'registry autostart' "$key/$name" ([string]$item.GetValue($name))
            }
        }
    }
    Emit 'status' 'registry autostart' '' "$count values checked"
} catch { Emit 'status' 'registry autostart' '' "Incomplete: $($_.Exception.GetType().Name)" }

try {
    $count = 0
    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        if ($folder -and (Test-Path -LiteralPath $folder)) {
            foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force) {
                $count++
                Check-Command 'startup folder' $file.FullName $file.FullName
                if ($file.Extension -ieq '.lnk') {
                    $shortcut = $shell.CreateShortcut($file.FullName)
                    Check-Command 'startup shortcut' $file.FullName $shortcut.TargetPath
                    Match-Indicator 'startup shortcut' $file.FullName $shortcut.Arguments
                }
            }
        }
    }
    Emit 'status' 'startup folders' '' "$count entries checked"
} catch { Emit 'status' 'startup folders' '' "Incomplete: $($_.Exception.GetType().Name)" }

try {
    $tasks = @(Get-ScheduledTask)
    $count = 0
    foreach ($task in $tasks) {
        foreach ($action in $task.Actions) {
            $count++
            $location = $task.TaskPath + $task.TaskName
            Check-Command 'scheduled task' $location $action.Execute
            Match-Indicator 'scheduled task' $location $action.Arguments
        }
    }
    Emit 'status' 'scheduled tasks' '' "$($tasks.Count) tasks, $count actions checked"
} catch { Emit 'status' 'scheduled tasks' '' "Incomplete: $($_.Exception.GetType().Name)" }

try {
    $services = @(Get-CimInstance Win32_Service)
    foreach ($service in $services) { Check-Command 'service' $service.Name $service.PathName }
    Emit 'status' 'services' '' "$($services.Count) service paths checked"
} catch { Emit 'status' 'services' '' "Unavailable: $($_.Exception.GetType().Name)" }

try {
    $profiles = @(Get-NetFirewallProfile)
    $paths = @($profiles | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.LogFileName) } | Sort-Object -Unique)
    $count = 0
    foreach ($path in $paths) {
        if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            foreach ($line in Get-Content -LiteralPath $path) { Match-Indicator 'firewall log' $path $line }
            $count++
        }
    }
    Emit 'status' 'firewall logs' '' "$count files checked; IP-only records cannot be matched to domain IOCs without historical DNS"
} catch { Emit 'status' 'firewall logs' '' "Unavailable: $($_.Exception.GetType().Name)" }
