$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "../..")
$modulePath = Join-Path $repoRoot "powershell/MiniSOC/MiniSOC.psd1"

$global:MiniSOC_SshCalls = @()
$global:MiniSOC_WslCalls = @()

# Mock native transports: validate command construction without network access.
function global:ssh.exe {
    $global:MiniSOC_SshCalls += ,@($args)
    $global:LASTEXITCODE = 0
}
function global:wsl.exe {
    $global:MiniSOC_WslCalls += ,@($args)
    $global:LASTEXITCODE = 0
}

Import-Module $modulePath -Force

$expected = @("Invoke-MiniSOCKali", "Get-MiniSOCKaliToolStatus", "Open-MiniSOCKali")
$exported = @(Get-Command -Module MiniSOC | Select-Object -ExpandProperty Name)
foreach ($name in $expected) {
    if ($name -notin $exported) {
        throw "MiniSOC module did not export expected function '$name'."
    }
}

Invoke-MiniSOCKali -Profile offline-pcap -Transport SSH -ComputerName "192.0.2.20" -User "kali" -Target "~/minisoc-evidence/capture'quoted.pcap" -OutputDirectory "~/minisoc-evidence/results" -PythonExecutable "/home/kali/.venvs/minisoc/bin/python"

if ($global:MiniSOC_SshCalls.Count -ne 1) {
    throw "Expected exactly one mocked SSH invocation."
}
$sshCall = $global:MiniSOC_SshCalls[0]
if ($sshCall.Count -ne 2 -or $sshCall[0] -ne "kali@192.0.2.20") {
    throw "SSH transport did not receive the expected host and one remote command."
}
$remoteCommand = [string]$sshCall[1]
if (-not $remoteCommand.Contains("'--profile' 'offline-pcap'")) {
    throw "Remote command did not preserve the fixed allowlisted profile."
}
if (-not $remoteCommand.Contains("capture'\''quoted.pcap")) {
    throw "Remote argument quoting did not safely escape an embedded single quote."
}
if (-not $remoteCommand.Contains("'--target' '~/minisoc-evidence/capture'\''quoted.pcap'")) {
    throw "PCAP target was not preserved as one quoted argument."
}

$beforeRejectedCalls = $global:MiniSOC_SshCalls.Count
$rejected = $false
try {
    Invoke-MiniSOCKali -Profile host-audit -Transport SSH -ComputerName "192.0.2.20;id" -User "kali"
} catch {
    $rejected = $true
}
if (-not $rejected -or $global:MiniSOC_SshCalls.Count -ne $beforeRejectedCalls) {
    throw "Invalid SSH host input was not rejected before transport invocation."
}

$rejected = $false
try {
    Invoke-MiniSOCKali -Profile host-audit -Transport SSH -ComputerName "192.0.2.20" -User "kali" -PythonExecutable "python;whoami"
} catch {
    $rejected = $true
}
if (-not $rejected -or $global:MiniSOC_SshCalls.Count -ne $beforeRejectedCalls) {
    throw "Invalid Python executable input was not rejected before transport invocation."
}

$rejected = $false
try {
    Invoke-MiniSOCKali -Profile offline-pcap -Transport SSH -ComputerName "192.0.2.20" -User "kali" -Target "-rf"
} catch {
    $rejected = $true
}
if (-not $rejected -or $global:MiniSOC_SshCalls.Count -ne $beforeRejectedCalls) {
    throw "Option-like target input was not rejected before transport invocation."
}

Get-MiniSOCKaliToolStatus -Transport WSL -Distro "kali-linux"
if ($global:MiniSOC_WslCalls.Count -ne 1) {
    throw "Expected exactly one mocked WSL invocation."
}
$wslCall = $global:MiniSOC_WslCalls[0]
if ($wslCall -notcontains "-d" -or $wslCall -notcontains "kali-linux" -or $wslCall -notcontains "--list") {
    throw "WSL status query did not use the expected fixed arguments."
}

$beforeWslCalls = $global:MiniSOC_WslCalls.Count
$rejected = $false
try {
    Get-MiniSOCKaliToolStatus -Transport WSL -Distro "kali-linux;id"
} catch {
    $rejected = $true
}
if (-not $rejected -or $global:MiniSOC_WslCalls.Count -ne $beforeWslCalls) {
    throw "Invalid WSL distribution input was not rejected before transport invocation."
}

Write-Output "Kali SSH/WSL bridge exports, allowlisted profiles, quoting and input validation passed."
