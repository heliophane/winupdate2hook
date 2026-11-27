<#
.SYNOPSIS
    Read-only diagnostic collector for Windows Update event logs and pending reboot registry keys.

.DESCRIPTION
    Collects Windows Update provider metadata, channel configuration, recent XML events,
    and pending reboot registry key structures into a scrubbed UTF-8 text report so
    winupdate2hook's parser and state machine can be verified against real Windows output.

    This script is strictly read-only with respect to system state: it does not modify
    registry keys, event logs, Windows Update settings, or scheduled tasks.

.PARAMETER OutPath
    Destination file path for the collected, scrubbed report.

.PARAMETER MaxEvents
    Maximum number of recent events (IDs 19, 20, 43) to collect per channel.
#>
[CmdletBinding()]
param(
    [string]$OutPath = '.\winupdate2hook-collected.txt',
    [ValidateRange(1, 500)]
    [int]$MaxEvents = 25
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-CommandLineArgs {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string[]]$Arguments
    )

    $formatted = New-Object System.Collections.Generic.List[string]
    foreach ($arg in $Arguments) {
        if ($null -eq $arg -or $arg -eq '') {
            $formatted.Add('""')
            continue
        }
        if ($arg -notmatch '[\s"]') {
            $formatted.Add($arg)
            continue
        }

        # Escape backslashes preceding quotes and double trailing backslashes per CommandLineToArgvW.
        $escaped = [regex]::Replace($arg, '(\\*)"', '$1$1\"')
        $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
        $formatted.Add('"' + $escaped + '"')
    }
    return ($formatted -join ' ')
}

function Invoke-Wevtutil {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $wevtutilPath = Join-Path $env:SystemRoot 'System32\wevtutil.exe'
    if (-not (Test-Path -LiteralPath $wevtutilPath)) {
        return [pscustomobject]@{
            ExitCode = -1
            Stdout   = ''
            Stderr   = "wevtutil.exe not found at $wevtutilPath"
        }
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $wevtutilPath
    $psi.Arguments = Format-CommandLineArgs -Arguments $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    try {
        [void]$proc.Start()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            Stdout   = $stdout
            Stderr   = $stderr
        }
    }
    finally {
        $proc.Dispose()
    }
}

function Get-RegistryStringValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SubKeyPath,
        [Parameter(Mandatory = $true)]
        [string]$ValueName
    )

    $baseKey = $null
    $subKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64
        )
        $subKey = $baseKey.OpenSubKey($SubKeyPath, $false)
        if ($null -eq $subKey) {
            return $null
        }
        $val = $subKey.GetValue($ValueName)
        if ($null -eq $val) {
            return $null
        }
        return "$val".Trim()
    }
    catch {
        return $null
    }
    finally {
        if ($null -ne $subKey) { $subKey.Dispose() }
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }
}

function New-ScrubContext {
    [CmdletBinding()]
    param(
        [switch]$SkipEnvironment,
        [string[]]$HostNames = @(),
        [string[]]$DomainNames = @(),
        [string[]]$UserNames = @(),
        [string]$UserDomain = '',
        [string[]]$IPAddresses = @(),
        [string[]]$DeviceNames = @()
    )

    $hostTokens = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $domainTokens = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $userTokens = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $ipTokens = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $shortUserList = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $warnings = New-Object System.Collections.Generic.List[string]

    foreach ($h in @($HostNames) + @($DeviceNames)) {
        if (-not [string]::IsNullOrWhiteSpace($h)) {
            [void]$hostTokens.Add($h.Trim())
        }
    }
    foreach ($d in @($DomainNames)) {
        if (-not [string]::IsNullOrWhiteSpace($d)) {
            [void]$domainTokens.Add($d.Trim())
        }
    }
    foreach ($ip in @($IPAddresses)) {
        if (-not [string]::IsNullOrWhiteSpace($ip)) {
            [void]$ipTokens.Add($ip.Trim())
        }
    }

    $collectedUsers = New-Object System.Collections.Generic.List[string]
    foreach ($u in @($UserNames)) {
        if (-not [string]::IsNullOrWhiteSpace($u)) {
            $collectedUsers.Add($u.Trim())
        }
    }

    $rawUserDomain = if (-not [string]::IsNullOrWhiteSpace($UserDomain)) { $UserDomain.Trim() } else { '' }

    if (-not $SkipEnvironment) {
        try {
            $dnsEntry = [System.Net.Dns]::GetHostEntry('')
            if ($null -ne $dnsEntry -and -not [string]::IsNullOrWhiteSpace($dnsEntry.HostName)) {
                $fqdn = $dnsEntry.HostName.Trim()
                [void]$hostTokens.Add($fqdn)
                $dotIdx = $fqdn.IndexOf('.')
                if ($dotIdx -gt 0 -and $dotIdx -lt ($fqdn.Length - 1)) {
                    [void]$domainTokens.Add($fqdn.Substring($dotIdx + 1))
                }
            }
        }
        catch {
            # Best effort only; continue with environment values.
        }

        try {
            $dnsHost = [System.Net.Dns]::GetHostName()
            if (-not [string]::IsNullOrWhiteSpace($dnsHost)) {
                [void]$hostTokens.Add($dnsHost.Trim())
            }
        }
        catch {
            # Best effort only.
        }

        if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) {
            [void]$hostTokens.Add($env:COMPUTERNAME.Trim())
        }
        if (-not [string]::IsNullOrWhiteSpace([System.Environment]::MachineName)) {
            [void]$hostTokens.Add([System.Environment]::MachineName.Trim())
        }

        $activeName = Get-RegistryStringValue -SubKeyPath 'SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ValueName 'ComputerName'
        if (-not [string]::IsNullOrWhiteSpace($activeName)) {
            [void]$hostTokens.Add($activeName)
        }
        $nvHost = Get-RegistryStringValue -SubKeyPath 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ValueName 'NV Hostname'
        if (-not [string]::IsNullOrWhiteSpace($nvHost)) {
            [void]$hostTokens.Add($nvHost)
        }
        foreach ($regDomName in @('Domain', 'DhcpDomain')) {
            $regDom = Get-RegistryStringValue -SubKeyPath 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ValueName $regDomName
            if (-not [string]::IsNullOrWhiteSpace($regDom)) {
                [void]$domainTokens.Add($regDom)
            }
        }

        try {
            $ipProps = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            if ($null -ne $ipProps -and -not [string]::IsNullOrWhiteSpace($ipProps.DomainName)) {
                [void]$domainTokens.Add($ipProps.DomainName.Trim())
            }
        }
        catch {
            # Best effort only.
        }

        try {
            $addrs = [System.Net.Dns]::GetHostAddresses('')
            if ($null -ne $addrs) {
                foreach ($addr in @($addrs)) {
                    if ($null -eq $addr -or [System.Net.IPAddress]::IsLoopback($addr)) {
                        continue
                    }
                    $ipText = $addr.ToString()
                    if (-not [string]::IsNullOrWhiteSpace($ipText)) {
                        [void]$ipTokens.Add($ipText)
                        $baseIp = ($ipText -split '%')[0]
                        if (-not [string]::IsNullOrWhiteSpace($baseIp)) {
                            [void]$ipTokens.Add($baseIp)
                        }
                    }
                }
            }
        }
        catch {
            # Best effort only.
        }

        if (-not [string]::IsNullOrWhiteSpace($env:USERDNSDOMAIN)) {
            [void]$domainTokens.Add($env:USERDNSDOMAIN.Trim())
        }
        if ($rawUserDomain -eq '' -and -not [string]::IsNullOrWhiteSpace($env:USERDOMAIN)) {
            $rawUserDomain = $env:USERDOMAIN.Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
            $collectedUsers.Add($env:USERNAME.Trim())
        }
    }

    $ignoredDomains = @('WORKGROUP', 'NT AUTHORITY', 'BUILTIN')
    if ($rawUserDomain.Length -ge 3 -and ($ignoredDomains -notcontains $rawUserDomain.ToUpperInvariant())) {
        [void]$domainTokens.Add($rawUserDomain)
    }

    foreach ($rawUserName in $collectedUsers) {
        if ($rawUserDomain -ne '') {
            [void]$userTokens.Add("$rawUserDomain\$rawUserName")
        }
        if ($rawUserName.Length -ge 4) {
            [void]$userTokens.Add($rawUserName)
        }
        elseif ($rawUserName.Length -eq 3) {
            [void]$shortUserList.Add($rawUserName)
        }
        else {
            $warnings.Add("Username length is under 3 characters; automatic literal scrubbing was skipped for the short username to avoid false replacements. Review the output file manually before sharing.")
        }
    }

    $tokenEntries = New-Object System.Collections.Generic.List[psobject]
    $seenTokens = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($t in $userTokens) {
        if ($t.Length -ge 3 -and $seenTokens.Add($t)) {
            $tokenEntries.Add([pscustomobject]@{
                Pattern     = '(?i)' + [regex]::Escape($t)
                Replacement = '[REDACTED-USER]'
                Length      = $t.Length
            })
        }
    }
    foreach ($t in $hostTokens) {
        if ($t.Length -ge 2 -and $seenTokens.Add($t)) {
            $tokenEntries.Add([pscustomobject]@{
                Pattern     = '(?i)' + [regex]::Escape($t)
                Replacement = '[REDACTED-HOST]'
                Length      = $t.Length
            })
        }
    }
    foreach ($t in $domainTokens) {
        if ($t.Length -ge 3 -and $seenTokens.Add($t)) {
            $pattern = if ($t.IndexOf('.') -lt 0 -and $t.Length -le 6) {
                '(?i)\b' + [regex]::Escape($t) + '\b'
            }
            else {
                '(?i)' + [regex]::Escape($t)
            }
            $tokenEntries.Add([pscustomobject]@{
                Pattern     = $pattern
                Replacement = '[REDACTED-DOMAIN]'
                Length      = $t.Length
            })
        }
    }
    foreach ($t in $ipTokens) {
        if ($t.Length -ge 3 -and $seenTokens.Add($t)) {
            $tokenEntries.Add([pscustomobject]@{
                Pattern     = '(?i)' + [regex]::Escape($t)
                Replacement = '[REDACTED-IP]'
                Length      = $t.Length
            })
        }
    }

    $sortedEntries = @($tokenEntries | Sort-Object -Property Length -Descending)

    $shortUserRegexes = New-Object System.Collections.Generic.List[string]
    foreach ($su in $shortUserList) {
        $shortUserRegexes.Add('(?i)\b' + [regex]::Escape($su) + '\b')
    }

    return [pscustomobject]@{
        TokenEntries     = $sortedEntries
        ShortUserRegexes = @($shortUserRegexes)
        Warnings         = @($warnings)
    }
}

function Protect-CollectedText {
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text,
        [Parameter(Mandatory = $true)]
        [psobject]$ScrubContext
    )

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }

    $result = $Text

    # 1. Strip XML Computer element values.
    $result = [regex]::Replace($result, '(?is)<Computer>[^<]*</Computer>', '<Computer>REDACTED-HOST</Computer>')

    # 2. Strip values of sensitive EventData <Data Name="..."> elements while keeping field names visible.
    $sensitiveDataPattern = '(?is)(<Data\b[^>]*\bName=(["''])(?:deviceName|machineName|computerName|hostName|workstationName|clientName|deviceId|machineId|userName|user|accountName|targetUserName|subjectUserName|domainName|targetDomainName|ipAddress|clientIp|remoteAddress)\2[^>]*>)([^<]+)(</Data>)'
    $result = [regex]::Replace($result, $sensitiveDataPattern, {
        param($m)
        if ([string]::IsNullOrWhiteSpace($m.Groups[3].Value)) {
            return $m.Value
        }
        return $m.Groups[1].Value + '[REDACTED-FIELD]' + $m.Groups[4].Value
    })

    # 3. Strip non-well-known UserID SIDs while preserving S-1-5-18/19/20 and S-1-5-32-*.
    $result = [regex]::Replace($result, 'UserID=(["''])(?!S-1-5-(?:18|19|20)\1)(?!S-1-5-32-\d+\1)[^"'']+\1', 'UserID="REDACTED-SID"')

    # 4. Strip standalone domain/machine SIDs.
    $result = [regex]::Replace($result, 'S-1-5-21-\d+(?:-\d+)+', 'S-1-5-21-REDACTED')

    # 5. Strip Windows user profile directory names.
    $result = [regex]::Replace($result, '(?i)([A-Z]:\\Users\\)[^\\\r\n"''<>]+', '${1}REDACTED')

    # 6. Strip UNC share paths (\\host\share).
    $result = [regex]::Replace($result, '(?<![A-Za-z0-9_:\\])\\\\[^\\\s"''<>]+\\[^\\\s"''<>]+', '\\[REDACTED-HOST]\[REDACTED-SHARE]')

    # 7. Strip email addresses.
    $result = [regex]::Replace($result, '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[REDACTED-EMAIL]')

    # 8. Scrub URLs with non-allowlisted hosts (keep schema/Windows Update hosts, strip any userinfo).
    $result = [regex]::Replace($result, '(?i)\b(https?://)([^/\s"''<>]+)', {
        param($m)
        $scheme = $m.Groups[1].Value
        $authority = $m.Groups[2].Value
        $hostPort = $authority
        $hasUserinfo = $false
        $atIdx = $hostPort.LastIndexOf('@')
        if ($atIdx -ge 0) {
            $hasUserinfo = $true
            $hostPort = $hostPort.Substring($atIdx + 1)
        }
        $hostOnly = $hostPort
        if ($hostOnly.StartsWith('[')) {
            $closeIdx = $hostOnly.IndexOf(']')
            if ($closeIdx -gt 0) {
                $hostOnly = $hostOnly.Substring(1, $closeIdx - 1)
            }
        }
        else {
            $colonIdx = $hostOnly.IndexOf(':')
            if ($colonIdx -ge 0) {
                $hostOnly = $hostOnly.Substring(0, $colonIdx)
            }
        }
        $hostLower = $hostOnly.TrimEnd('.').ToLowerInvariant()
        $isAllowed = $hostLower -match '^(?:[a-z0-9-]+\.)*(?:microsoft\.com|windowsupdate\.com|w3\.org|msedge\.net|aka\.ms)$'
        if ($isAllowed) {
            if ($hasUserinfo) {
                return "${scheme}[REDACTED]@${hostPort}"
            }
            return $m.Value
        }
        return "${scheme}[REDACTED-HOST]"
    })

    # 9. Strip IPv6 addresses (full 8-group or :: compressed, with optional %zone) before IPv4.
    $ipv6Full = '(?<![A-Za-z0-9_:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?:%[0-9A-Za-z._-]+)?(?![A-Za-z0-9_:])'
    $ipv6Compressed = '(?<![A-Za-z0-9_:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?:%[0-9A-Za-z._-]+)?(?![A-Za-z0-9_:])'
    $result = [regex]::Replace($result, "(?i)(?:$ipv6Full|$ipv6Compressed)", '[REDACTED-IP]')

    # 10. Strip IPv4 addresses (strict 0-255 octets, not part of larger dotted version/build numbers).
    $result = [regex]::Replace($result, '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])', '[REDACTED-IP]')

    # 11. Strip MAC addresses.
    $result = [regex]::Replace($result, '(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b', '[REDACTED-MAC]')

    # 12. Strip non-allowlisted FQDNs / internal domain names while keeping Microsoft namespaces/hosts.
    $fqdnPattern = '(?i)(?<![A-Za-z0-9._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:local|lan|home|arpa|internal|corp|localdomain|intranet|priv|private|ad|lab|homelab|ts\.net|com|net|org|io|dev|co|edu|gov|uk|de|ca|au|fr|nl|me|xyz|app|cloud|info|biz|us|eu)(?![A-Za-z0-9._-])'
    $result = [regex]::Replace($result, $fqdnPattern, {
        param($m)
        $val = $m.Value
        $lower = $val.TrimEnd('.').ToLowerInvariant()
        if ($lower -match '^(?:[a-z0-9-]+\.)*(?:microsoft\.com|windowsupdate\.com|w3\.org|msedge\.net|aka\.ms)$') {
            return $val
        }
        if ($lower -match '^(?:microsoft|system|windows|update)\.') {
            return $val
        }
        return '[REDACTED-DOMAIN]'
    })

    # 13. Replace collected host/domain/user/IP tokens longest-first, case-insensitively.
    foreach ($entry in $ScrubContext.TokenEntries) {
        $result = [regex]::Replace($result, $entry.Pattern, $entry.Replacement)
    }
    foreach ($suPattern in $ScrubContext.ShortUserRegexes) {
        $result = [regex]::Replace($result, $suPattern, '[REDACTED-USER]')
    }

    return $result
}

function Add-Section {
    param(
        [Parameter(Mandatory = $true)]
        [System.Text.StringBuilder]$Builder,
        [Parameter(Mandatory = $true)]
        [string]$Title,
        [AllowEmptyString()]
        [string]$Body,
        [Parameter(Mandatory = $true)]
        [psobject]$ScrubContext
    )

    [void]$Builder.AppendLine("===== BEGIN $Title =====")
    $scrubbed = Protect-CollectedText -Text $Body -ScrubContext $ScrubContext
    if ($scrubbed -ne '') {
        [void]$Builder.AppendLine($scrubbed.TrimEnd("`r", "`n"))
    }
    [void]$Builder.AppendLine("===== END $Title =====")
    [void]$Builder.AppendLine('')
}

function Format-WevtutilResult {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Args,
        [Parameter(Mandatory = $true)]
        [psobject]$Result
    )

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("Command : wevtutil $($Args -join ' ')")
    [void]$sb.AppendLine("ExitCode: $($Result.ExitCode)")
    [void]$sb.AppendLine("StdoutLen: $($Result.Stdout.Length)")
    if (-not [string]::IsNullOrWhiteSpace($Result.Stderr)) {
        [void]$sb.AppendLine("--- STDERR ---")
        [void]$sb.AppendLine($Result.Stderr.TrimEnd("`r", "`n"))
    }
    [void]$sb.AppendLine("--- STDOUT ---")
    if ($Result.Stdout.Length -gt 0) {
        [void]$sb.AppendLine($Result.Stdout.TrimEnd("`r", "`n"))
    }
    else {
        [void]$sb.AppendLine("(empty)")
    }
    return $sb.ToString()
}

function Get-OsSummaryMetadata {
    $fields = [ordered]@{
        ProductName    = '(unavailable)'
        DisplayVersion = '(unavailable)'
        ReleaseId      = '(unavailable)'
        CurrentBuild   = '(unavailable)'
        UBR            = '(unavailable)'
        EditionID      = '(unavailable)'
    }

    $baseKey = $null
    $subKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64
        )
        $subKey = $baseKey.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion', $false)
        if ($null -ne $subKey) {
            foreach ($name in @($fields.Keys)) {
                $val = $subKey.GetValue($name)
                if ($null -ne $val -and "$val" -ne '') {
                    $fields[$name] = "$val"
                }
            }
        }
    }
    catch {
        # Best effort only.
    }
    finally {
        if ($null -ne $subKey) { $subKey.Dispose() }
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }

    return $fields
}

function Get-RebootKeyReport {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$KeyPaths
    )

    $sb = New-Object System.Text.StringBuilder
    $baseKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64
        )

        foreach ($path in $KeyPaths) {
            [void]$sb.AppendLine("Key: HKLM\$path")
            $subKey = $null
            $accessError = $null
            try {
                $subKey = $baseKey.OpenSubKey($path, $false)
            }
            catch [System.Security.SecurityException], [System.UnauthorizedAccessException] {
                $accessError = $_.Exception.Message
            }
            catch {
                $accessError = $_.Exception.Message
            }

            if ($null -ne $accessError) {
                [void]$sb.AppendLine("  Exists     : unknown")
                [void]$sb.AppendLine("  AccessError: $accessError")
                [void]$sb.AppendLine('')
                continue
            }

            if ($null -eq $subKey) {
                [void]$sb.AppendLine("  Exists     : False")
                [void]$sb.AppendLine('')
                continue
            }

            try {
                [void]$sb.AppendLine("  Exists     : True")
                $subKeyNames = @($subKey.GetSubKeyNames())
                [void]$sb.AppendLine("  SubKeyCount: $($subKeyNames.Count)")
                if ($subKeyNames.Count -gt 0) {
                    [void]$sb.AppendLine("  SubKeyNames: $($subKeyNames -join ', ')")
                }

                $valNames = @($subKey.GetValueNames())
                [void]$sb.AppendLine("  ValueCount : $($valNames.Count)")
                foreach ($vn in $valNames) {
                    $displayName = if ($vn -eq '') { '(Default)' } else { $vn }
                    $kind = $subKey.GetValueKind($vn)
                    [void]$sb.AppendLine("    Value: Name=$displayName, Kind=$kind")
                }
            }
            finally {
                $subKey.Dispose()
            }
            [void]$sb.AppendLine('')
        }
    }
    finally {
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }

    return $sb.ToString()
}

function Invoke-CollectMain {
    [CmdletBinding()]
    param(
        [string]$OutPath = '.\winupdate2hook-collected.txt',
        [ValidateRange(1, 500)]
        [int]$MaxEvents = 25
    )

    $providerName = 'Microsoft-Windows-WindowsUpdateClient'
    $scrubContext = New-ScrubContext
    $report = New-Object System.Text.StringBuilder
    $accessWarnings = New-Object System.Collections.Generic.List[string]

    $isElevated = $false
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        $isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    finally {
        if ($null -ne $identity) { $identity.Dispose() }
    }

    $osMeta = Get-OsSummaryMetadata
    $summaryLines = New-Object System.Collections.Generic.List[string]
    $summaryLines.Add("CollectedUTC        : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    $summaryLines.Add("OS ProductName      : $($osMeta['ProductName'])")
    $summaryLines.Add("OS DisplayVersion   : $($osMeta['DisplayVersion'])")
    $summaryLines.Add("OS ReleaseId        : $($osMeta['ReleaseId'])")
    $summaryLines.Add("OS Build            : $($osMeta['CurrentBuild']).$($osMeta['UBR'])")
    $summaryLines.Add("OS EditionID        : $($osMeta['EditionID'])")
    $summaryLines.Add("ProcessorArch       : $env:PROCESSOR_ARCHITECTURE")
    $summaryLines.Add("PowerShellVersion   : $($PSVersionTable.PSVersion)")
    $summaryLines.Add("IsElevated          : $isElevated")
    $summaryLines.Add("MaxEventsPerChannel : $MaxEvents")
    $summaryLines.Add("ScrubbingNote       : Computer/device names, DNS host/domain names, IPs, MACs, emails, non-Microsoft URLs, UNC/user paths, user/domain SIDs, and sensitive EventData fields were automatically redacted. Well-known service/group SIDs (S-1-5-18/19/20, S-1-5-32-*) are preserved for permission analysis.")
    foreach ($w in $scrubContext.Warnings) {
        $summaryLines.Add("WARNING             : $w")
        $accessWarnings.Add($w)
    }
    Add-Section -Builder $report -Title 'SUMMARY' -Body ($summaryLines -join "`n") -ScrubContext $scrubContext

    # 2. Provider metadata (text)
    $gpTextArgs = @('gp', $providerName, '/ge:true', '/gm:true')
    $gpTextRes = Invoke-Wevtutil -Arguments $gpTextArgs
    if ($gpTextRes.ExitCode -ne 0) {
        $accessWarnings.Add("wevtutil gp (text) returned exit code $($gpTextRes.ExitCode)")
    }
    Add-Section -Builder $report -Title 'PROVIDER_METADATA_TEXT' -Body (Format-WevtutilResult -Args $gpTextArgs -Result $gpTextRes) -ScrubContext $scrubContext

    # 3. Provider metadata (XML)
    $gpXmlArgs = @('gp', $providerName, '/ge:true', '/gm:true', '/f:xml')
    $gpXmlRes = Invoke-Wevtutil -Arguments $gpXmlArgs
    if ($gpXmlRes.ExitCode -ne 0) {
        $accessWarnings.Add("wevtutil gp (xml) returned exit code $($gpXmlRes.ExitCode)")
    }
    Add-Section -Builder $report -Title 'PROVIDER_METADATA_XML' -Body (Format-WevtutilResult -Args $gpXmlArgs -Result $gpXmlRes) -ScrubContext $scrubContext

    # 4. Discover channels
    $channels = New-Object System.Collections.Generic.List[string]
    $seenChannels = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($defaultCh in @('System', 'Microsoft-Windows-WindowsUpdateClient/Operational')) {
        if ($seenChannels.Add($defaultCh)) {
            $channels.Add($defaultCh)
        }
    }

    $xmlParseNote = 'Parsed from PROVIDER_METADATA_XML: none extra'
    if ($gpXmlRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($gpXmlRes.Stdout)) {
        try {
            [xml]$metaDoc = $gpXmlRes.Stdout
            $channelNodes = $metaDoc.SelectNodes('//*[local-name()="channel"]')
            $discoveredList = New-Object System.Collections.Generic.List[string]
            if ($null -ne $channelNodes) {
                foreach ($node in @($channelNodes)) {
                    $rawChName = $node.GetAttribute('name')
                    if (-not [string]::IsNullOrWhiteSpace($rawChName)) {
                        $chName = $rawChName.Trim()
                        $discoveredList.Add($chName)
                        if ($seenChannels.Add($chName)) {
                            $channels.Add($chName)
                        }
                    }
                }
            }
            $xmlParseNote = "Discovered in PROVIDER_METADATA_XML: $(if ($discoveredList.Count -gt 0) { $discoveredList -join ', ' } else { '(none)' })"
        }
        catch {
            $xmlParseNote = "Failed to parse PROVIDER_METADATA_XML for channels: $($_.Exception.Message)"
        }
    }

    $discoveryBody = @(
        $xmlParseNote
        "ChannelsToInspect: $($channels -join ', ')"
    ) -join "`n"
    Add-Section -Builder $report -Title 'CHANNEL_DISCOVERY' -Body $discoveryBody -ScrubContext $scrubContext

    # 5. Channel configuration (wevtutil gl)
    foreach ($ch in $channels) {
        $glArgs = @('gl', $ch)
        $glRes = Invoke-Wevtutil -Arguments $glArgs
        if ($glRes.ExitCode -ne 0) {
            $accessWarnings.Add("wevtutil gl '$ch' returned exit code $($glRes.ExitCode)")
        }
        Add-Section -Builder $report -Title "CHANNEL_CONFIG [$ch]" -Body (Format-WevtutilResult -Args $glArgs -Result $glRes) -ScrubContext $scrubContext
    }

    # 6. Zero-match probe on System
    $zeroArgs = @(
        'qe',
        'System',
        "/q:*[System[Provider[@Name='$providerName'] and EventRecordID=0]]",
        '/f:xml',
        '/e:Events'
    )
    $zeroRes = Invoke-Wevtutil -Arguments $zeroArgs
    Add-Section -Builder $report -Title 'ZERO_MATCH_PROBE' -Body (Format-WevtutilResult -Args $zeroArgs -Result $zeroRes) -ScrubContext $scrubContext

    # 7 & 8. Events 19, 20, 43 and All Recent EventIDs per channel
    foreach ($ch in $channels) {
        $qe192043Args = @(
            'qe',
            $ch,
            "/q:*[System[Provider[@Name='$providerName'] and (EventID=19 or EventID=20 or EventID=43)]]",
            "/c:$MaxEvents",
            '/rd:true',
            '/f:xml',
            '/e:Events'
        )
        $qe192043Res = Invoke-Wevtutil -Arguments $qe192043Args
        if ($qe192043Res.ExitCode -ne 0) {
            $accessWarnings.Add("wevtutil qe (19/20/43) on '$ch' returned exit code $($qe192043Res.ExitCode)")
        }
        Add-Section -Builder $report -Title "CHANNEL_EVENTS_19_20_43 [$ch]" -Body (Format-WevtutilResult -Args $qe192043Args -Result $qe192043Res) -ScrubContext $scrubContext

        $qeAllArgs = @(
            'qe',
            $ch,
            "/q:*[System[Provider[@Name='$providerName']]]",
            '/c:50',
            '/rd:true',
            '/f:xml',
            '/e:Events'
        )
        $qeAllRes = Invoke-Wevtutil -Arguments $qeAllArgs
        if ($qeAllRes.ExitCode -ne 0) {
            $accessWarnings.Add("wevtutil qe (all) on '$ch' returned exit code $($qeAllRes.ExitCode)")
        }

        $allSummary = New-Object System.Text.StringBuilder
        [void]$allSummary.AppendLine("Command : wevtutil $($qeAllArgs -join ' ')")
        [void]$allSummary.AppendLine("ExitCode: $($qeAllRes.ExitCode)")
        [void]$allSummary.AppendLine("StdoutLen: $($qeAllRes.Stdout.Length)")
        if (-not [string]::IsNullOrWhiteSpace($qeAllRes.Stderr)) {
            [void]$allSummary.AppendLine("--- STDERR ---")
            [void]$allSummary.AppendLine($qeAllRes.Stderr.TrimEnd("`r", "`n"))
        }

        if ($qeAllRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($qeAllRes.Stdout)) {
            try {
                [xml]$evDoc = $qeAllRes.Stdout
                $eventNodes = $evDoc.SelectNodes('//*[local-name()="Event"]')
                $idCounts = @{}
                $otherSamples = New-Object System.Collections.Generic.List[string]
                $totalEvents = 0

                if ($null -ne $eventNodes) {
                    foreach ($ev in @($eventNodes)) {
                        $totalEvents++
                        $idNode = $ev.SelectSingleNode('./*[local-name()="System"]/*[local-name()="EventID"]')
                        $evId = if ($null -ne $idNode) { $idNode.InnerText.Trim() } else { '(unknown)' }
                        if ($idCounts.ContainsKey($evId)) {
                            $idCounts[$evId] = $idCounts[$evId] + 1
                        }
                        else {
                            $idCounts[$evId] = 1
                        }

                        if (@('19', '20', '43') -notcontains $evId -and $otherSamples.Count -lt 5) {
                            $otherSamples.Add($ev.OuterXml)
                        }
                    }
                }

                [void]$allSummary.AppendLine("TotalEventsReturned: $totalEvents")
                [void]$allSummary.AppendLine("--- EVENT_ID_COUNTS ---")
                if ($idCounts.Count -eq 0) {
                    [void]$allSummary.AppendLine("(none)")
                }
                else {
                    foreach ($k in ($idCounts.Keys | Sort-Object)) {
                        [void]$allSummary.AppendLine("  EventID $k : $($idCounts[$k])")
                    }
                }

                [void]$allSummary.AppendLine("--- NON_19_20_43_SAMPLES (up to 5) ---")
                if ($otherSamples.Count -eq 0) {
                    [void]$allSummary.AppendLine("(none)")
                }
                else {
                    foreach ($sample in $otherSamples) {
                        [void]$allSummary.AppendLine($sample)
                    }
                }
            }
            catch {
                [void]$allSummary.AppendLine("XMLParseError: $($_.Exception.Message)")
                [void]$allSummary.AppendLine("--- RAW_STDOUT ---")
                [void]$allSummary.AppendLine($qeAllRes.Stdout.TrimEnd("`r", "`n"))
            }
        }
        else {
            [void]$allSummary.AppendLine("TotalEventsReturned: 0")
        }

        Add-Section -Builder $report -Title "CHANNEL_RECENT_ALL_IDS [$ch]" -Body $allSummary.ToString() -ScrubContext $scrubContext
    }

    # 9. Pending reboot registry keys (read-only)
    $rebootPaths = @(
        'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    )
    $rebootBody = Get-RebootKeyReport -KeyPaths $rebootPaths
    Add-Section -Builder $report -Title 'REBOOT_REGISTRY_KEYS' -Body $rebootBody -ScrubContext $scrubContext

    # Write UTF-8 without BOM using resolved PowerShell path.
    $resolvedOutPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutPath)
    $parentDir = Split-Path -Path $resolvedOutPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        [void](New-Item -ItemType Directory -Path $parentDir -Force)
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($resolvedOutPath, $report.ToString(), $utf8NoBom)

    Write-Host "Collection complete."
    Write-Host "  Output file        : $resolvedOutPath"
    Write-Host "  Channels inspected : $($channels -join ', ')"
    if ($accessWarnings.Count -gt 0) {
        Write-Host "  Warnings ($($accessWarnings.Count)):"
        foreach ($w in $accessWarnings) {
            Write-Host "    - $w"
        }
    }
    else {
        Write-Host "  Warnings           : none"
    }
    Write-Host "Please inspect the output file to confirm no sensitive hostname, user, or domain strings remain before sharing."
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-CollectMain -OutPath $OutPath -MaxEvents $MaxEvents
}
