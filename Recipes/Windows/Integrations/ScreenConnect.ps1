# ScreenConnect (ConnectWise Control) logins, for self-hosted servers on Windows.
#
# ScreenConnect keeps login attempts in its own database and not in a log file. It can send a web request for each
# one, using a security automation. This script receives those requests on this computer only (http://localhost)
# and writes one line for each login to C:\IPBanCustomLogs\ScreenConnect.log:
#   2026-01-01T01:01:01Z, ipban failed login, ip address: 1.2.3.4, source: ScreenConnect, user: bob
# The default ipban.config already reads that folder (IPBanCustom_Windows), so ipban.config needs no change.
#
# 1. Create the log folder, with access for only SYSTEM and Administrators:
#      mkdir C:\IPBanCustomLogs
#      icacls C:\IPBanCustomLogs /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
#
# 2. Copy this script to C:\Program Files\IPBan\ScreenConnect.ps1 and set $Key below to a long random text.
#
# 3. Run it at startup, as SYSTEM (one line):
#      schtasks /Create /TN "IPBan ScreenConnect" /SC ONSTART /RU SYSTEM /TR "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\Program Files\IPBan\ScreenConnect.ps1\""
#    Task Scheduler stops tasks after 3 days by default. Open the task, Settings, and clear
#    "Stop the task if it runs longer than". Then start the task.
#
# 4. In ScreenConnect: Administration, Automations, Create Security Event Automation (Triggers in older versions).
#      Event filter:  Event.EventType = 'LoginAttempt'
#      Action:        Perform Web Request
#      Url:           http://localhost:8042/
#      Method:        POST
#      Content type:  text/plain
#      Body, these four lines in this order, the first one is $Key:
#        your key
#        {Event.OperationResult}
#        {Event.NetworkAddress}
#        {Event.UserName}
#
# 5. Log in once with a wrong password and check that a line is added to ScreenConnect.log.
#
# If ScreenConnect is behind a reverse proxy, check that the line has the address of the user and not the proxy.
# Works with Windows PowerShell 5.1 and PowerShell 7.
param(
    [string] $Key = '',
    [int] $Port = 8042,
    [string] $LogFile = 'C:\IPBanCustomLogs\ScreenConnect.log'
)

$ErrorActionPreference = 'Stop'

# results of the LoginAttempt event, see the audit page in the ScreenConnect documentation
# others, such as OneTimePasswordRequired, are a normal part of logging in
$failedResults = 'UserNameInvalid', 'PasswordInvalid', 'OneTimePasswordInvalid', 'CredentialsInvalid', 'LockedOut'
$maxLength = 4096

if ($Key.Length -lt 16) { throw 'Set $Key to a text of at least 16 characters' }

# log line for a request body, or nothing if there is nothing to log
function Get-LoginLine([string] $body) {
    # the user name is last, so nothing in it can change the other values
    $parts = $body -split "`r?`n", 4
    if ($parts.Count -lt 4 -or $parts[0].Trim() -cne $Key) { return }

    $result = $parts[1].Trim()
    if ($result -eq 'Success') { $type = 'success' }
    elseif ($failedResults -contains $result) { $type = 'failed' }
    else { return }

    # remove the port, if any: 1.2.3.4:55 or [::1]:55
    $ip = $parts[2].Trim() -replace '^\[([^\]]+)\](:\d+)?$', '$1' -replace '^(\d+\.\d+\.\d+\.\d+):\d+$', '$1'
    $address = $null
    if ($ip -notmatch '[.:]' -or -not [System.Net.IPAddress]::TryParse($ip, [ref] $address)) { return }
    if ([System.Net.IPAddress]::IsLoopback($address)) { return }

    $user = $parts[3].Trim() -replace '[^\w@.\\-]', '_'
    if ($user.Length -gt 128) { $user = $user.Substring(0, 128) }
    $time = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    return "$time, ipban $type login, ip address: $address, source: ScreenConnect, user: $user"
}

function Add-LogLine([string] $line) {
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = [System.IO.File]::Open($LogFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, $share)
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($line + "`n")
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$Port/")
$listener.Start()
$listener.TimeoutManager.EntityBody = [TimeSpan]::FromSeconds(5)
try {
    while ($true) {
        $context = $listener.GetContext()
        $status = 400
        try {
            $length = $context.Request.ContentLength64
            if ($context.Request.HttpMethod -eq 'POST' -and $length -gt 0 -and $length -le $maxLength) {
                $reader = New-Object System.IO.StreamReader($context.Request.InputStream, [System.Text.Encoding]::UTF8)
                try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
                $line = Get-LoginLine $body
                if ($line) { Add-LogLine $line }
                $status = 204
            }
        } catch {
            $status = 500
            Write-Warning $_.Exception.Message
        }
        try {
            $context.Response.StatusCode = $status
            $context.Response.Close()
        } catch { }
    }
} finally { $listener.Close() }
