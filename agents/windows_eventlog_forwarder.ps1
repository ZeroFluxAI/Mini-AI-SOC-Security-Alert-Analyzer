# One-shot Windows Security Event Log forwarder.
# Run with a service account that has permission to read the Security event log.
$ErrorActionPreference = "Stop"

$apiBase = if ($env:MINISOC_API_URL) { $env:MINISOC_API_URL.TrimEnd("/") } else { "http://127.0.0.1:8765" }
$apiToken = $env:MINISOC_API_TOKEN
if ([string]::IsNullOrWhiteSpace($apiToken) -or $apiToken.Length -lt 24) {
    throw "MINISOC_API_TOKEN must contain at least 24 characters."
}

$apiUri = [Uri]$apiBase
if ($apiUri.Scheme -notin @("http", "https")) {
    throw "MINISOC_API_URL must use HTTP or HTTPS."
}
$isLoopback = $apiUri.IsLoopback -or $apiUri.Host -eq "localhost"
if ($apiUri.Scheme -ne "https" -and -not $isLoopback) {
    throw "Remote collector endpoints must use HTTPS."
}
if (-not [string]::IsNullOrEmpty($apiUri.UserInfo) -or -not [string]::IsNullOrEmpty($apiUri.Query) -or -not [string]::IsNullOrEmpty($apiUri.Fragment)) {
    throw "MINISOC_API_URL must not contain credentials, query or fragment."
}

$lookback = 10
if ($env:MINISOC_LOOKBACK_MINUTES) {
    $lookback = [Math]::Min([Math]::Max([int]$env:MINISOC_LOOKBACK_MINUTES, 1), 60)
}
$since = (Get-Date).AddMinutes(-$lookback)
$endpoint = "$apiBase/api/v1/collectors/host"
Add-Type -AssemblyName System.Net.Http
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [System.Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(10)
$client.DefaultRequestHeaders.Add("X-SOC-Token", $apiToken)
$client.DefaultRequestHeaders.Accept.ParseAdd("application/json")

$events = Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = @(4624, 4625, 1102, 4720)
    StartTime = $since
} -MaxEvents 200 -ErrorAction Stop

$sent = 0
try {
foreach ($event in $events) {
    $identity = "{0}|{1}|{2}|{3}|{4}" -f $event.MachineName, $event.LogName, $event.RecordId, $event.ProviderName, $event.TimeCreated.ToUniversalTime().Ticks
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))
    }
    finally {
        $sha.Dispose()
    }
    $guidText = -join ($hash[0..15] | ForEach-Object { $_.ToString("x2") })
    $eventGuid = [Guid]::ParseExact($guidText, "N")

    $message = ""
    try {
        $message = [string]$event.Message
    }
    catch {
        $message = "Event message unavailable."
    }

    # Prefer the target account for logon events and the subject account for
    # audit events. These values are normalized evidence fields, not credentials.
    $userIdentity = $null
    try {
        [xml]$eventXml = $event.ToXml()
        $eventData = @{}
        foreach ($entry in @($eventXml.Event.EventData.Data)) {
            if ($null -ne $entry -and -not [string]::IsNullOrWhiteSpace([string]$entry.Name)) {
                $eventData[[string]$entry.Name] = [string]$entry.InnerText
            }
        }
        $userName = [string]$eventData["TargetUserName"]
        $userDomain = [string]$eventData["TargetDomainName"]
        if ([string]::IsNullOrWhiteSpace($userName) -or $userName -in @("-", "ANONYMOUS LOGON", "SYSTEM")) {
            $userName = [string]$eventData["SubjectUserName"]
            $userDomain = [string]$eventData["SubjectDomainName"]
        }
        if (-not [string]::IsNullOrWhiteSpace($userName) -and $userName -notin @("-", "ANONYMOUS LOGON", "SYSTEM")) {
            $userIdentity = if ([string]::IsNullOrWhiteSpace($userDomain) -or $userDomain -eq "-") {
                $userName
            }
            else {
                '{0}\{1}' -f $userDomain, $userName
            }
        }
    }
    catch {
        # Some providers do not expose EventData. Leave the identity absent rather
        # than infer an account from the process owner or untrusted message text.
        $userIdentity = $null
    }

    $payload = @{
        platform = "windows"
        host = [string]$event.MachineName
        event_code = [string]$event.Id
        event_id = $eventGuid.ToString()
        observed_at = $event.TimeCreated.ToUniversalTime().ToString("o")
        user_identity = $userIdentity
        message = $message.Substring(0, [Math]::Min($message.Length, 16384))
        raw = @{
            record_id = [string]$event.RecordId
            log_name = [string]$event.LogName
            provider = [string]$event.ProviderName
            process_id = [string]$event.ProcessId
            user_id = [string]$event.UserId
            level = [string]$event.LevelDisplayName
        }
    } | ConvertTo-Json -Depth 6 -Compress

    $content = [System.Net.Http.StringContent]::new(
        $payload, [Text.Encoding]::UTF8, "application/json"
    )
    try {
        $response = $client.PostAsync($endpoint, $content).GetAwaiter().GetResult()
        try {
            if (-not $response.IsSuccessStatusCode) {
                throw "Mini SOC API returned HTTP $([int]$response.StatusCode)."
            }
        }
        finally {
            $response.Dispose()
        }
    }
    finally {
        $content.Dispose()
    }
    $sent++
}
}
finally {
    $client.Dispose()
}

Write-Output "Forwarded $sent Windows Security events to Mini SOC Center."
