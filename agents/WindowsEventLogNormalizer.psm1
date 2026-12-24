# Pure event-XML normalization helper shared by the Windows forwarder and tests.
function Get-MiniSocNormalizedWindowsUserIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$EventXml
    )

    try {
        [xml]$document = $EventXml
        $eventData = @{}
        foreach ($entry in $document.SelectNodes("//*[local-name()='Data']")) {
            $name = [string]$entry.GetAttribute("Name")
            if (-not [string]::IsNullOrWhiteSpace($name)) {
                $eventData[$name] = [string]$entry.InnerText
            }
        }
    }
    catch {
        return $null
    }

    $userName = [string]$eventData["TargetUserName"]
    $userDomain = [string]$eventData["TargetDomainName"]

    if (
        [string]::IsNullOrWhiteSpace($userName) -or
        $userName -in @("-", "ANONYMOUS LOGON", "SYSTEM")
    ) {
        $userName = [string]$eventData["SubjectUserName"]
        $userDomain = [string]$eventData["SubjectDomainName"]
    }

    if (
        [string]::IsNullOrWhiteSpace($userName) -or
        $userName -in @("-", "ANONYMOUS LOGON", "SYSTEM")
    ) {
        return $null
    }

    if ([string]::IsNullOrWhiteSpace($userDomain) -or $userDomain -eq "-") {
        return $userName.Trim()
    }

    return ("{0}\{1}" -f $userDomain.Trim(), $userName.Trim())
}

Export-ModuleMember -Function Get-MiniSocNormalizedWindowsUserIdentity
