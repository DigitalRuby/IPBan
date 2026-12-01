# Alert for every IPBan ban and unban, in the style of CSF/lfd on Linux:
#   Subject: ipban on <host>: blocked 1.2.3.4 (CN/China/host.example.net)
#   Body:    Time, IP, Failures (source), Interval, Blocked, user names tried, and the matching log entries.
# Delivery: SMTP (any server), a pickup folder (e.g. the IIS SMTP service), or a webhook (Slack, Teams, Discord, JSON).
#
# Setup (ipban.config, appSettings). Pass ONLY the ip address: user names and log text come from attackers and
# should never be placed on a command line. This script looks them up itself in IPBan's logfile.txt and in the
# Windows event log.
#   <add key="ProcessToRunOnBan"   value="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;C:\Program Files\IPBan\EmailAlert.ps1&quot; -Action ban -Ip ###IPADDRESS###"/>
#   <add key="ProcessToRunOnUnban" value="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;C:\Program Files\IPBan\EmailAlert.ps1&quot; -Action unban -Ip ###IPADDRESS###"/>
#
# No alerts at all: leave ProcessToRunOnBan / ProcessToRunOnUnban empty (the IPBan default). Only ban alerts or only
# unban alerts: set $AlertOnBan / $AlertOnUnban below (or simply configure only one of the two keys).
#
# Ban time and interval are read from BanTime and ExpireTime in ipban.config (and ipban.override.config), so the
# alert always matches the running policy, including escalating ban times and permanent bans.
#
# Test once by hand (subject gets a [TEST] prefix):
#   powershell -File EmailAlert.ps1 -Action ban -Ip 192.0.2.1 -Test
#
# The script never throws, so IPBan is never affected. Its own log (sent, skipped, errors) is EmailAlert.log next to it.
# Works with Windows PowerShell 5.1 and PowerShell 7.
param(
    [Parameter(Mandatory = $true)] [ValidateSet('ban', 'unban')] [string] $Action,
    [Parameter(Mandatory = $true)] [string] $Ip,
    [switch] $Test
)

# ---- settings -------------------------------------------------------------------------------------------------
$AlertOnBan    = $true                      # $false = no alert when an ip is banned
$AlertOnUnban  = $true                      # $false = no alert when an ip is unbanned
$Transport     = 'Smtp'                     # Smtp | Pickup | Webhook

# Smtp
$SmtpServer    = 'smtp.example.com'
$SmtpPort      = 587
$SmtpUseSsl    = $true                      # STARTTLS; System.Net.Mail does not support implicit TLS (465)
$SmtpUser      = ''                         # empty = no authentication
$SmtpPassword  = $env:IPBAN_SMTP_PASSWORD   # or read it from a file only SYSTEM and Administrators can read

# Pickup: write the message as an .eml file into a folder a local mail service picks up (IIS SMTP service, etc.)
$PickupDirectory = 'C:\inetpub\mailroot\Pickup'

# Webhook: POST the alert to a url
$WebhookUrl    = ''
$WebhookFormat = 'json'                     # slack | teams | discord | json ({"subject":..,"text":..,"action":..,"ip":..})

# Mail addresses (Smtp and Pickup)
$MailFrom      = 'ipban@example.com'
$MailFromName  = "ipban on $env:COMPUTERNAME"
$MailTo        = 'security@example.com'     # several: 'a@example.com,b@example.com'

$HostLabel     = ''                         # empty = this machine's DNS name
$IPBanFolder   = Join-Path $env:ProgramFiles 'IPBan'
$BanTimeText   = ''                         # empty = read BanTime from ipban.config
$IntervalSecs  = 0                          # 0 = read ExpireTime from ipban.config
$MaxPerHour    = 60                         # flood cap: above this many alerts per hour, they are only logged
$CountryLookup = $false                     # true = look up the country at ipinfo.io (sends the ip to that service)
# ----------------------------------------------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$alertLog = Join-Path $PSScriptRoot 'EmailAlert.log'
function Write-AlertLog([string] $msg) {
    try { Add-Content -Path $alertLog -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg) } catch { }
}

# value of an appSetting, ipban.override.config wins over ipban.config
function Get-IPBanSetting([string] $key) {
    $val = $null
    foreach ($f in 'ipban.config', 'ipban.override.config') {
        try {
            $p = Join-Path $IPBanFolder $f
            if (Test-Path $p) {
                $n = ([xml](Get-Content $p -Raw)).SelectSingleNode("//appSettings/add[@key='$key']")
                if ($n -and $n.value) { $val = $n.value }
            }
        } catch { }
    }
    return $val
}

# IPBan time span DD:HH:MM:SS -> "7 days", "1 day 12 hours", "30 minutes"; 00:00:00:00 = maximum ("permanent")
function Format-IPBanSpan([string] $s) {
    $p = $s.Trim().Split(':')
    if ($p.Count -ne 4) { return $s.Trim() }
    $d, $h, $m, $sec = [int]$p[0], [int]$p[1], [int]$p[2], [int]$p[3]
    if ($d + $h + $m + $sec -eq 0) { return 'permanent' }
    $parts = @()
    if ($d)   { $parts += "$d day$(if ($d -ne 1) { 's' })" }
    if ($h)   { $parts += "$h hour$(if ($h -ne 1) { 's' })" }
    if ($m)   { $parts += "$m minute$(if ($m -ne 1) { 's' })" }
    if ($sec) { $parts += "$sec second$(if ($sec -ne 1) { 's' })" }
    return ($parts -join ' ')
}
function Get-IPBanSpanSeconds([string] $s) {
    $p = $s.Trim().Split(':')
    if ($p.Count -ne 4) { return 0 }
    return ((([int]$p[0] * 24 + [int]$p[1]) * 60 + [int]$p[2]) * 60 + [int]$p[3])
}

try {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref] $addr)) { Write-AlertLog "ignored invalid ip '$Ip'"; exit 0 }
    $Ip = $addr.ToString()
    if (($Action -eq 'ban' -and -not $AlertOnBan) -or ($Action -eq 'unban' -and -not $AlertOnUnban)) { exit 0 }
    if (-not $HostLabel) { try { $HostLabel = [System.Net.Dns]::GetHostEntry('').HostName } catch { $HostLabel = $env:COMPUTERNAME } }

    if (-not $Test -and (Test-Path $alertLog)) {
        $since = (Get-Date).AddHours(-1)
        $sent = @(Get-Content $alertLog -Tail 500 | Where-Object { $_ -match '^(\S+ \S+) SENT ' -and [datetime]$Matches[1] -gt $since }).Count
        if ($sent -ge $MaxPerHour) { Write-AlertLog "SKIPPED (flood cap $MaxPerHour/h) $Action $Ip"; exit 0 }
    }

    # ban policy from ipban.config
    if (-not $BanTimeText) {
        $bt = Get-IPBanSetting 'BanTime'
        if ($bt) {
            $spans = @($bt.Split(',') | Where-Object { $_.Trim() } | ForEach-Object { Format-IPBanSpan $_ })
            $BanTimeText = if ($spans.Count -gt 1) { 'escalating: ' + ($spans -join ', then ') } else { $spans[0] }
        } else { $BanTimeText = 'see BanTime in ipban.config' }
    }
    if (-not $IntervalSecs) { $et = Get-IPBanSetting 'ExpireTime'; if ($et) { $IntervalSecs = Get-IPBanSpanSeconds $et } }
    $blocked = if ($BanTimeText -eq 'permanent') { 'Permanent Block' } else { "Temporary Block ($BanTimeText)" }

    # (CC/Country/reverse dns), like CSF's CC_LOOKUPS
    $cc = '-'; $country = '-'; $rdns = '-'
    if ($CountryLookup) {
        try {
            $j = Invoke-RestMethod -Uri "https://ipinfo.io/$Ip/json" -TimeoutSec 5 -UseBasicParsing
            if ($j.country) { $cc = $j.country; try { $country = ([System.Globalization.RegionInfo]::new($cc)).EnglishName } catch { $country = $cc } }
        } catch { }
    }
    try {
        $t = [System.Net.Dns]::GetHostEntryAsync($Ip)
        if ($t.Wait(3000) -and $t.Result.HostName -and $t.Result.HostName -ne $Ip) { $rdns = $t.Result.HostName }
    } catch { }
    $ipInfo = "$Ip ($cc/$country/$rdns)"

    # failed logins IPBan recorded for this ip
    $esc = [regex]::Escape($Ip)
    $seen = @()
    $ipbanLog = Join-Path $IPBanFolder 'logfile.txt'
    if (Test-Path $ipbanLog) {
        $seen = @(Get-Content $ipbanLog -Tail 20000 | Where-Object { $_ -match "Login failure: $esc, " })
    }
    $sources = @($seen | ForEach-Object { if ($_ -match "Login failure: $esc, [^,]*, ([^,]+), ") { $Matches[1].Trim() } } | Sort-Object -Unique)
    $users   = @($seen | ForEach-Object { if ($_ -match "Login failure: $esc, ([^,]*), ") { $Matches[1].Trim() } } | Where-Object { $_ } | Sort-Object -Unique)
    $failCount = ($seen | ForEach-Object { if ($_ -match "Login failure: $esc, [^,]*, [^,]+, (\d+),") { [int]$Matches[1] } } | Measure-Object -Maximum).Maximum
    if (-not $failCount) { $failCount = $seen.Count }

    # raw log entries: Windows event log messages that mention the ip (last 2 hours), else IPBan's own lines
    $entries = @()
    try {
        $entries = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application', 'Security'; StartTime = (Get-Date).AddHours(-2) } -MaxEvents 5000 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match "(^|[^0-9a-fA-F:.])$esc([^0-9a-fA-F:.]|$)" } | Select-Object -First 10 |
            ForEach-Object { '{0:yyyy-MM-dd HH:mm:ss} {1} {2}: {3}' -f $_.TimeCreated, $_.ProviderName, $_.Id, (($_.Message -split "`r?`n")[0]) })
    } catch { }
    if (-not $entries) { $entries = @($seen | Select-Object -Last 10) }

    $now = Get-Date
    $time = $now.ToString('ddd MMM d HH:mm:ss yyyy ') + $now.ToString('zzz').Replace(':', '')
    $src = if ($sources) { ($sources -join ', ').ToLower() } else { 'unknown' }
    if ($Action -eq 'ban') {
        $subject = "ipban on ${HostLabel}: blocked $ipInfo"
        $body = @(
            "Time:     $time"
            "IP:       $ipInfo"
            "Failures: $failCount ($src)"
            "Interval: $(if ($IntervalSecs) { "$IntervalSecs seconds" } else { '-' })"
            "Blocked:  $blocked"
            "Users:    $(if ($users) { ($users | Select-Object -First 10) -join ', ' } else { '-' })"
            ''
            'Log entries:'
            ''
        ) + $entries + @('', "Unblock: put the ip in unban.txt in the IPBan folder on $HostLabel (one per line).")
    } else {
        $subject = "ipban on ${HostLabel}: unblocked $ipInfo"
        $body = @(
            "Time:     $time"
            "IP:       $ipInfo"
            "Reason:   ban expired or removed via unban.txt"
        )
    }
    if ($Test) { $subject = "[TEST] $subject" }
    $text = ($body -join "`r`n")

    switch ($Transport) {
        'Webhook' {
            if (-not $WebhookUrl) { throw 'WebhookUrl is empty' }
            $plain = "$subject`n$($text -replace "`r", '')"
            $payload = switch ($WebhookFormat) {
                'slack'   { @{ text = $plain } }
                'teams'   { @{ title = $subject; text = ($text -replace "`r`n", "<br>") } }
                'discord' { @{ content = if ($plain.Length -gt 1990) { $plain.Substring(0, 1990) } else { $plain } } }
                default   { @{ subject = $subject; text = $text; action = $Action; ip = $Ip; host = $HostLabel } }
            }
            Invoke-RestMethod -Uri $WebhookUrl -Method Post -ContentType 'application/json; charset=utf-8' -TimeoutSec 20 -UseBasicParsing `
                -Body ([System.Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress))) | Out-Null
        }
        default {
            $msg = New-Object System.Net.Mail.MailMessage
            $msg.From = New-Object System.Net.Mail.MailAddress($MailFrom, $MailFromName)
            foreach ($r in ($MailTo -split ',')) { if ($r.Trim()) { $msg.To.Add($r.Trim()) } }
            $msg.Subject = $subject
            $msg.Body = $text
            $msg.BodyEncoding = [System.Text.Encoding]::UTF8
            if ($Transport -eq 'Pickup') {
                $smtp = New-Object System.Net.Mail.SmtpClient
                $smtp.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::SpecifiedPickupDirectory
                $smtp.PickupDirectoryLocation = $PickupDirectory
            } else {
                $smtp = New-Object System.Net.Mail.SmtpClient($SmtpServer, $SmtpPort)
                $smtp.EnableSsl = $SmtpUseSsl
                if ($SmtpUser) { $smtp.Credentials = New-Object System.Net.NetworkCredential($SmtpUser, $SmtpPassword) }
                $smtp.Timeout = 20000
            }
            $smtp.Send($msg)
        }
    }
    Write-AlertLog "SENT $Action $ipInfo via $Transport failures=$failCount src=$src$(if ($Test) { ' TEST' })"
} catch {
    Write-AlertLog "ERROR $Action $Ip : $($_.Exception.Message)"
}
exit 0
