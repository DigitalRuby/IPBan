# E-mail alert for every IPBan ban and unban, in the style of CSF/lfd on Linux:
#   Subject: ipban on <host>: blocked 1.2.3.4 (CN/China/host.example.net)
#   Body:    Time, IP, Failures (source), Interval, Blocked, user names tried, and the matching log entries.
#
# Setup (ipban.config, appSettings). Pass ONLY the ip address: user names and log text come from attackers and
# should never be placed on a command line. This script looks them up itself in IPBan's logfile.txt and in the
# Windows event log.
#   <add key="ProcessToRunOnBan"   value="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;C:\Program Files\IPBan\EmailAlert.ps1&quot; -Action ban -Ip ###IPADDRESS###"/>
#   <add key="ProcessToRunOnUnban" value="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;C:\Program Files\IPBan\EmailAlert.ps1&quot; -Action unban -Ip ###IPADDRESS###"/>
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
$SmtpServer   = 'smtp.example.com'
$SmtpPort     = 587
$SmtpUseSsl   = $true                      # STARTTLS on 587, implicit TLS is not supported by System.Net.Mail
$SmtpUser     = ''                         # empty = no authentication
$SmtpPassword = $env:IPBAN_SMTP_PASSWORD   # or read from a file only SYSTEM and Administrators can read
$MailFrom     = 'ipban@example.com'
$MailFromName = "ipban on $env:COMPUTERNAME"
$MailTo       = 'security@example.com'     # several: 'a@example.com,b@example.com'
$HostLabel    = [System.Net.Dns]::GetHostEntry('').HostName
$BanTimeText  = '1 day'                    # describe your BanTime setting
$IntervalSecs = 86400                      # your ExpireTime setting, in seconds
$MaxPerHour   = 60                         # flood cap: above this many mails per hour, alerts are only logged
$CountryLookup = $false                    # true = look up the country at ipinfo.io (sends the ip to that service)
$IPBanLog     = Join-Path $env:ProgramFiles 'IPBan\logfile.txt'
# ----------------------------------------------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$alertLog = Join-Path $PSScriptRoot 'EmailAlert.log'
function Write-AlertLog([string] $msg) {
    try { Add-Content -Path $alertLog -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg) } catch { }
}

try {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref] $addr)) { Write-AlertLog "ignored invalid ip '$Ip'"; exit 0 }
    $Ip = $addr.ToString()

    if (-not $Test -and (Test-Path $alertLog)) {
        $since = (Get-Date).AddHours(-1)
        $sent = @(Get-Content $alertLog -Tail 500 | Where-Object { $_ -match '^(\S+ \S+) SENT ' -and [datetime]$Matches[1] -gt $since }).Count
        if ($sent -ge $MaxPerHour) { Write-AlertLog "SKIPPED (flood cap $MaxPerHour/h) $Action $Ip"; exit 0 }
    }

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
    if (Test-Path $IPBanLog) {
        $seen = @(Get-Content $IPBanLog -Tail 20000 | Where-Object { $_ -match "address: $esc," -and $_ -match 'Login failure' })
    }
    $sources = @($seen | ForEach-Object { if ($_ -match 'source: ([^,]+)') { $Matches[1].Trim() } } | Sort-Object -Unique)
    $users   = @($seen | ForEach-Object { if ($_ -match 'user name: ([^,]*),') { $Matches[1].Trim() } } | Where-Object { $_ } | Sort-Object -Unique)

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
            "Failures: $($seen.Count) ($src)"
            "Interval: $IntervalSecs seconds"
            "Blocked:  Temporary Block for $BanTimeText"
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

    $msg = New-Object System.Net.Mail.MailMessage
    $msg.From = New-Object System.Net.Mail.MailAddress($MailFrom, $MailFromName)
    foreach ($r in ($MailTo -split ',')) { if ($r.Trim()) { $msg.To.Add($r.Trim()) } }
    $msg.Subject = $subject
    $msg.Body = ($body -join "`r`n")
    $msg.BodyEncoding = [System.Text.Encoding]::UTF8
    $smtp = New-Object System.Net.Mail.SmtpClient($SmtpServer, $SmtpPort)
    $smtp.EnableSsl = $SmtpUseSsl
    if ($SmtpUser) { $smtp.Credentials = New-Object System.Net.NetworkCredential($SmtpUser, $SmtpPassword) }
    $smtp.Timeout = 20000
    $smtp.Send($msg)
    Write-AlertLog "SENT $Action $ipInfo failures=$($seen.Count) src=$src$(if ($Test) { ' TEST' })"
} catch {
    Write-AlertLog "ERROR $Action $Ip : $($_.Exception.Message)"
}
exit 0
