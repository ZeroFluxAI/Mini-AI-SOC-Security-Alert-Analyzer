Set-StrictMode -Version Latest

function Resolve-MiniSOCKaliTransport {
    param(
        [ValidateSet('SSH','WSL')][string]$Transport = 'SSH',
        [string]$ComputerName, [string]$User, [string]$Distro = 'kali-linux'
    )
    if ($Transport -eq 'SSH') {
        if (-not $ComputerName -or -not $User) { throw 'SSH requires -ComputerName and -User.' }
        if ($ComputerName -notmatch '^[a-zA-Z0-9.:-]+$' -or $User -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]*) { throw 'Invalid SSH host or username.' }
        if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { throw 'OpenSSH client ssh.exe is unavailable.' }
        return @{ Transport='SSH'; Host="$User@$ComputerName" }
    }
    if ($Distro -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*
}

function Invoke-MiniSOCKali {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('host-audit','filesystem-audit','offline-pcap')][string]$Profile,
        [ValidateSet('SSH','WSL')][string]$Transport='SSH',
        [string]$ComputerName, [string]$User, [string]$Distro='kali-linux',
        [string]$Target, [string]$OutputDirectory='~/minisoc-investigations',
        [ValidateRange(1,900)][int]$Timeout=180,
        [ValidateSet('small','local','industrial')][string]$AITier='small',
        [switch]$AllowRemoteEvidence
    )
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($Profile -eq 'host-audit' -and $Target) { throw 'host-audit does not accept -Target.' }
    if ($Profile -ne 'host-audit' -and -not $Target) { throw "$Profile requires -Target." }
    foreach ($value in @($Target,$OutputDirectory)) {
        if ($value -and ($value -match '[\x00\r\n]' -or $value.StartsWith('-'))) { throw 'Invalid path argument.' }
    }
    $commandArgs = @('python3','-m','minisoc.tool_orchestrator','--profile',$Profile,'--output-dir',$OutputDirectory,'--timeout',"$Timeout",'--ai-tier',$AITier)
    if ($Target) { $commandArgs += @('--target',$Target) }
    if ($AllowRemoteEvidence) { $commandArgs += '--allow-remote-evidence' }
    if ($connection.Transport -eq 'WSL') {
        & wsl.exe -d $connection.Distro --exec @commandArgs
    } else {
        $quoted = $commandArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }
        & ssh.exe $connection.Host ("python3 -m minisoc.tool_orchestrator " + ($quoted -join ' '))
    }
    if ($LASTEXITCODE -ne 0) { throw "Mini SOC Kali execution failed (exit $LASTEXITCODE)." }
}

function Get-MiniSOCKaliToolStatus {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { & wsl.exe -d $connection.Distro --exec python3 -m minisoc.tool_orchestrator --list }
    else { & ssh.exe $connection.Host 'python3 -m minisoc.tool_orchestrator --list' }
    if ($LASTEXITCODE -ne 0) { throw "Unable to query Kali tools (exit $LASTEXITCODE)." }
}

function Open-MiniSOCKali {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { Start-Process wsl.exe -ArgumentList @('-d',$connection.Distro) }
    else { Start-Process ssh.exe -ArgumentList @($connection.Host) }
}

Export-ModuleMember -Function Invoke-MiniSOCKali,Get-MiniSOCKaliToolStatus,Open-MiniSOCKali
) { throw 'Invalid SSH host or username.' }
        if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { throw 'OpenSSH client ssh.exe is unavailable.' }
        return @{ Transport='SSH'; Host="$User@$ComputerName" }
    }
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw 'WSL executable is unavailable.' }
    return @{ Transport='WSL'; Distro=$Distro }
}

function Invoke-MiniSOCKali {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('host-audit','filesystem-audit','offline-pcap')][string]$Profile,
        [ValidateSet('SSH','WSL')][string]$Transport='SSH',
        [string]$ComputerName, [string]$User, [string]$Distro='kali-linux',
        [string]$Target, [string]$OutputDirectory='~/minisoc-investigations',
        [ValidateRange(1,900)][int]$Timeout=180
    )
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($Profile -eq 'host-audit' -and $Target) { throw 'host-audit does not accept -Target.' }
    if ($Profile -ne 'host-audit' -and -not $Target) { throw "$Profile requires -Target." }
    foreach ($value in @($Target,$OutputDirectory)) {
        if ($value -and ($value -match '[\x00\r\n]' -or $value.StartsWith('-'))) { throw 'Invalid path argument.' }
    }
    $commandArgs = @('python3','-m','minisoc.tool_orchestrator','--profile',$Profile,'--output-dir',$OutputDirectory,'--timeout',"$Timeout")
    if ($Target) { $commandArgs += @('--target',$Target) }
    if ($connection.Transport -eq 'WSL') {
        & wsl.exe -d $connection.Distro --exec @commandArgs
    } else {
        $quoted = $commandArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }
        & ssh.exe $connection.Host ("python3 -m minisoc.tool_orchestrator " + ($quoted -join ' '))
    }
    if ($LASTEXITCODE -ne 0) { throw "Mini SOC Kali execution failed (exit $LASTEXITCODE)." }
}

function Get-MiniSOCKaliToolStatus {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { & wsl.exe -d $connection.Distro --exec python3 -m minisoc.tool_orchestrator --list }
    else { & ssh.exe $connection.Host 'python3 -m minisoc.tool_orchestrator --list' }
    if ($LASTEXITCODE -ne 0) { throw "Unable to query Kali tools (exit $LASTEXITCODE)." }
}

function Open-MiniSOCKali {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { Start-Process wsl.exe -ArgumentList @('-d',$connection.Distro) }
    else { Start-Process ssh.exe -ArgumentList @($connection.Host) }
}

Export-ModuleMember -Function Invoke-MiniSOCKali,Get-MiniSOCKaliToolStatus,Open-MiniSOCKali
) { throw 'Invalid WSL distribution name.' }
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw 'WSL executable is unavailable.' }
    return @{ Transport='WSL'; Distro=$Distro }
}

function Invoke-MiniSOCKali {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('host-audit','filesystem-audit','offline-pcap')][string]$Profile,
        [ValidateSet('SSH','WSL')][string]$Transport='SSH',
        [string]$ComputerName, [string]$User, [string]$Distro='kali-linux',
        [string]$Target, [string]$OutputDirectory='~/minisoc-investigations',
        [ValidateRange(1,900)][int]$Timeout=180,
        [ValidateSet('small','local','industrial')][string]$AITier='small',
        [switch]$AllowRemoteEvidence
    )
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($Profile -eq 'host-audit' -and $Target) { throw 'host-audit does not accept -Target.' }
    if ($Profile -ne 'host-audit' -and -not $Target) { throw "$Profile requires -Target." }
    foreach ($value in @($Target,$OutputDirectory)) {
        if ($value -and ($value -match '[\x00\r\n]' -or $value.StartsWith('-'))) { throw 'Invalid path argument.' }
    }
    $commandArgs = @('python3','-m','minisoc.tool_orchestrator','--profile',$Profile,'--output-dir',$OutputDirectory,'--timeout',"$Timeout",'--ai-tier',$AITier)
    if ($Target) { $commandArgs += @('--target',$Target) }
    if ($AllowRemoteEvidence) { $commandArgs += '--allow-remote-evidence' }
    if ($connection.Transport -eq 'WSL') {
        & wsl.exe -d $connection.Distro --exec @commandArgs
    } else {
        $quoted = $commandArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }
        & ssh.exe $connection.Host ("python3 -m minisoc.tool_orchestrator " + ($quoted -join ' '))
    }
    if ($LASTEXITCODE -ne 0) { throw "Mini SOC Kali execution failed (exit $LASTEXITCODE)." }
}

function Get-MiniSOCKaliToolStatus {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { & wsl.exe -d $connection.Distro --exec python3 -m minisoc.tool_orchestrator --list }
    else { & ssh.exe $connection.Host 'python3 -m minisoc.tool_orchestrator --list' }
    if ($LASTEXITCODE -ne 0) { throw "Unable to query Kali tools (exit $LASTEXITCODE)." }
}

function Open-MiniSOCKali {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { Start-Process wsl.exe -ArgumentList @('-d',$connection.Distro) }
    else { Start-Process ssh.exe -ArgumentList @($connection.Host) }
}

Export-ModuleMember -Function Invoke-MiniSOCKali,Get-MiniSOCKaliToolStatus,Open-MiniSOCKali
) { throw 'Invalid SSH host or username.' }
        if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { throw 'OpenSSH client ssh.exe is unavailable.' }
        return @{ Transport='SSH'; Host="$User@$ComputerName" }
    }
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw 'WSL executable is unavailable.' }
    return @{ Transport='WSL'; Distro=$Distro }
}

function Invoke-MiniSOCKali {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('host-audit','filesystem-audit','offline-pcap')][string]$Profile,
        [ValidateSet('SSH','WSL')][string]$Transport='SSH',
        [string]$ComputerName, [string]$User, [string]$Distro='kali-linux',
        [string]$Target, [string]$OutputDirectory='~/minisoc-investigations',
        [ValidateRange(1,900)][int]$Timeout=180
    )
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($Profile -eq 'host-audit' -and $Target) { throw 'host-audit does not accept -Target.' }
    if ($Profile -ne 'host-audit' -and -not $Target) { throw "$Profile requires -Target." }
    foreach ($value in @($Target,$OutputDirectory)) {
        if ($value -and ($value -match '[\x00\r\n]' -or $value.StartsWith('-'))) { throw 'Invalid path argument.' }
    }
    $commandArgs = @('python3','-m','minisoc.tool_orchestrator','--profile',$Profile,'--output-dir',$OutputDirectory,'--timeout',"$Timeout")
    if ($Target) { $commandArgs += @('--target',$Target) }
    if ($connection.Transport -eq 'WSL') {
        & wsl.exe -d $connection.Distro --exec @commandArgs
    } else {
        $quoted = $commandArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }
        & ssh.exe $connection.Host ("python3 -m minisoc.tool_orchestrator " + ($quoted -join ' '))
    }
    if ($LASTEXITCODE -ne 0) { throw "Mini SOC Kali execution failed (exit $LASTEXITCODE)." }
}

function Get-MiniSOCKaliToolStatus {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { & wsl.exe -d $connection.Distro --exec python3 -m minisoc.tool_orchestrator --list }
    else { & ssh.exe $connection.Host 'python3 -m minisoc.tool_orchestrator --list' }
    if ($LASTEXITCODE -ne 0) { throw "Unable to query Kali tools (exit $LASTEXITCODE)." }
}

function Open-MiniSOCKali {
    [CmdletBinding()]
    param([ValidateSet('SSH','WSL')][string]$Transport='SSH',[string]$ComputerName,[string]$User,[string]$Distro='kali-linux')
    $connection = Resolve-MiniSOCKaliTransport -Transport $Transport -ComputerName $ComputerName -User $User -Distro $Distro
    if ($connection.Transport -eq 'WSL') { Start-Process wsl.exe -ArgumentList @('-d',$connection.Distro) }
    else { Start-Process ssh.exe -ArgumentList @($connection.Host) }
}

Export-ModuleMember -Function Invoke-MiniSOCKali,Get-MiniSOCKaliToolStatus,Open-MiniSOCKali
