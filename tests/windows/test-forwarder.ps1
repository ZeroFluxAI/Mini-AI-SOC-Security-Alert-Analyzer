$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "../..")
$modulePath = Join-Path $repoRoot "agents/WindowsEventLogNormalizer.psm1"
$forwarderPath = Join-Path $repoRoot "agents/windows_eventlog_forwarder.ps1"

Import-Module $modulePath -Force

$targetUserEvent = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="TargetDomainName">CONTOSO</Data>
    <Data Name="SubjectUserName">SYSTEM</Data>
  </EventData>
</Event>
'@
$identity = Get-MiniSocNormalizedWindowsUserIdentity -EventXml $targetUserEvent
if ($identity -ne 'CONTOSO\alice') {
    throw "Expected target account CONTOSO\alice, got '$identity'."
}

$subjectFallbackEvent = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <EventData>
    <Data Name="TargetUserName">-</Data>
    <Data Name="TargetDomainName">-</Data>
    <Data Name="SubjectUserName">svc-audit</Data>
    <Data Name="SubjectDomainName">CONTOSO</Data>
  </EventData>
</Event>
'@
$identity = Get-MiniSocNormalizedWindowsUserIdentity -EventXml $subjectFallbackEvent
if ($identity -ne 'CONTOSO\svc-audit') {
    throw "Expected subject fallback CONTOSO\svc-audit, got '$identity'."
}

$anonymousEvent = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <EventData>
    <Data Name="TargetUserName">ANONYMOUS LOGON</Data>
    <Data Name="SubjectUserName">SYSTEM</Data>
  </EventData>
</Event>
'@
$identity = Get-MiniSocNormalizedWindowsUserIdentity -EventXml $anonymousEvent
if ($null -ne $identity) {
    throw "Expected anonymous/system event identity to remain absent."
}

$identity = Get-MiniSocNormalizedWindowsUserIdentity -EventXml "not XML"
if ($null -ne $identity) {
    throw "Malformed event XML must not produce an inferred account identity."
}

$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    $forwarderPath,
    [ref]$tokens,
    [ref]$parseErrors
) | Out-Null
if ($parseErrors.Count -gt 0) {
    $details = ($parseErrors | ForEach-Object { $_.Message }) -join "; "
    throw "Windows forwarder PowerShell syntax errors: $details"
}

Write-Output "Windows event identity normalization and forwarder syntax checks passed."
