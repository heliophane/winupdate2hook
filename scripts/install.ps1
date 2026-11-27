<#
.SYNOPSIS
    Installs or uninstalls winupdate2hook on Windows with least-privilege ACLs and Task Scheduler triggers.

.DESCRIPTION
    Copies winupdate2hook.exe to %ProgramFiles%\winupdate2hook, stores the Discord webhook URL
    in %ProgramData%\winupdate2hook\webhook.url (applying strict ACLs before writing the secret),
    creates %ProgramData%\winupdate2hook\config.json and state\, registers Task Scheduler tasks
    for Events 19/20, startup, and periodic retry, and runs a baseline initialization under the
    configured task account so historical events are not posted.

    Never modifies Windows Update settings, triggers update installs, or reboots the machine.

.PARAMETER Uninstall
    Removes the scheduled tasks and %ProgramFiles%\winupdate2hook. Preserves %ProgramData%\winupdate2hook
    unless -Purge is also specified.

.PARAMETER Purge
    When combined with -Uninstall, also deletes %ProgramData%\winupdate2hook (config, webhook, state).

.PARAMETER BinaryPath
    Path to winupdate2hook.exe. When omitted, checks local paths first and otherwise downloads the
    matching architecture binary from GitHub Releases and verifies its SHA-256 checksum.

.PARAMETER Version
    Release tag to download from GitHub Releases (for example 'v0.1.0-rc1' or 'latest') when no
    local binary is present or when explicitly specified.

.PARAMETER Account
    Scheduled task service account: 'NT AUTHORITY\LOCAL SERVICE' (default) or 'NT AUTHORITY\SYSTEM'.

.PARAMETER WebhookFile
    Optional path to a file containing the Discord webhook URL (for non-interactive automation).
    When omitted, prompts interactively using hidden input.

.PARAMETER SkipBaseline
    Skip running the immediate baseline scheduled task at install time.
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Purge,
    [string]$BinaryPath = '',
    [string]$Version = '',
    [string]$Account = 'NT AUTHORITY\LOCAL SERVICE',
    [string]$WebhookFile = '',
    [switch]$SkipBaseline
)

#Requires -RunAsAdministrator
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ReleaseRepo = 'heliophane/winupdate2hook'
$script:DefaultReleaseVersion = 'latest'
$script:InstallerScriptDir = if (-not [string]::IsNullOrEmpty($PSCommandPath)) { Split-Path -Parent $PSCommandPath } else { '' }

function Assert-Elevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'install.ps1 must be run from an elevated Administrator PowerShell session.'
        }
    }
    finally {
        if ($null -ne $identity) { $identity.Dispose() }
    }
}

function Resolve-TaskAccount {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RawAccount
    )

    $norm = $RawAccount.Trim().ToUpperInvariant()
    switch ($norm) {
        { $_ -in @('NT AUTHORITY\LOCAL SERVICE', 'LOCAL SERVICE', 'LOCALSERVICE', 'S-1-5-19') } {
            return [pscustomobject]@{
                DisplayName = 'NT AUTHORITY\LOCAL SERVICE'
                SIDString   = 'S-1-5-19'
                SID         = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-19')
            }
        }
        { $_ -in @('NT AUTHORITY\SYSTEM', 'SYSTEM', 'LOCALSYSTEM', 'S-1-5-18') } {
            return [pscustomobject]@{
                DisplayName = 'NT AUTHORITY\SYSTEM'
                SIDString   = 'S-1-5-18'
                SID         = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            }
        }
        default {
            throw "Unsupported -Account '$RawAccount'. Use 'NT AUTHORITY\LOCAL SERVICE' (recommended) or 'NT AUTHORITY\SYSTEM'."
        }
    }
}

function Test-OfficialDiscordWebhookURL {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    if ([string]::IsNullOrWhiteSpace($Url)) {
        throw 'Discord webhook URL is empty.'
    }
    if ($Url -match '[\s\p{C}]') {
        throw 'Discord webhook URL must not contain whitespace or control characters.'
    }

    $uri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) {
        throw 'Discord webhook URL syntax is invalid.'
    }
    if ($uri.Scheme -ne 'https') {
        throw 'Discord webhook URL must use HTTPS.'
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw 'Discord webhook URL must not contain credentials.'
    }
    if (-not [string]::IsNullOrEmpty($uri.Fragment)) {
        throw 'Discord webhook URL must not contain a URL fragment.'
    }
    if (-not $uri.IsDefaultPort -and $uri.Port -ne 443) {
        throw 'Discord webhook URL must use standard HTTPS port 443.'
    }

    $allowedHosts = @('discord.com', 'discordapp.com', 'ptb.discord.com', 'canary.discord.com')
    if ($allowedHosts -notcontains $uri.Host.ToLowerInvariant()) {
        throw 'Discord webhook URL host must be discord.com, discordapp.com, ptb.discord.com, or canary.discord.com.'
    }

    if ($uri.AbsolutePath -notmatch '^/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9._-]{16,}$') {
        throw 'Discord webhook URL path must match /api/[vN/]webhooks/<id>/<token>.'
    }
}

function Read-WebhookSecret {
    param(
        [string]$FilePath
    )

    $raw = $null
    if (-not [string]::IsNullOrWhiteSpace($FilePath)) {
        $resolved = (Resolve-Path -LiteralPath $FilePath).Path
        $raw = [System.IO.File]::ReadAllText($resolved, [System.Text.Encoding]::UTF8)
        $raw = $raw.TrimStart([char]0xFEFF).Trim()
    }
    else {
        $sec = Read-Host -Prompt 'Enter Discord Webhook URL (input hidden)' -AsSecureString
        $bstr = [System.IntPtr]::Zero
        try {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
            $raw = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        finally {
            if ($bstr -ne [System.IntPtr]::Zero) {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
            if ($null -ne $sec) {
                $sec.Dispose()
            }
        }
        if ($null -ne $raw) {
            $raw = $raw.Trim()
        }
    }

    Test-OfficialDiscordWebhookURL -Url $raw
    return $raw
}

function Get-TargetArch {
    param(
        [string]$ProcessorArch = $env:PROCESSOR_ARCHITECTURE,
        [string]$Wow64Arch = $env:PROCESSOR_ARCHITEW6432
    )

    $raw = if (-not [string]::IsNullOrWhiteSpace($Wow64Arch)) { $Wow64Arch } else { $ProcessorArch }
    $norm = if ($null -ne $raw) { $raw.Trim().ToUpperInvariant() } else { '' }
    switch ($norm) {
        'ARM64' { return 'arm64' }
        'AMD64' { return 'amd64' }
        default { throw "Unsupported Windows processor architecture '$raw'. Supported architectures: amd64, arm64." }
    }
}

function Get-ReleaseAssetUrls {
    param(
        [string]$Version = '',
        [Parameter(Mandatory = $true)]
        [string]$Arch,
        [string]$Repo = $script:ReleaseRepo
    )

    $normArch = $Arch.Trim().ToLowerInvariant()
    if ($normArch -notin @('amd64', 'arm64')) {
        throw "Unsupported architecture '$Arch'. Expected 'amd64' or 'arm64'."
    }

    if ([string]::IsNullOrWhiteSpace($Repo) -or $Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        throw "Invalid GitHub repository slug '$Repo'."
    }

    $effective = if (-not [string]::IsNullOrWhiteSpace($Version)) { $Version.Trim() } else { $script:DefaultReleaseVersion }
    if ($effective -match '[\s\p{C}]') {
        throw "Invalid release version '$effective'."
    }

    $baseUrl = $null
    if ($effective.Equals('latest', [System.StringComparison]::OrdinalIgnoreCase)) {
        $effective = 'latest'
        $baseUrl = "https://github.com/$Repo/releases/latest/download"
    }
    elseif ($effective -cmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
        $baseUrl = "https://github.com/$Repo/releases/download/$effective"
    }
    else {
        throw "Invalid release version '$effective'. Expected 'latest' or a tag like 'v0.1.0' or 'v0.1.0-rc1'."
    }

    $assetName = "winupdate2hook-windows-$normArch.exe"
    return [pscustomobject]@{
        Version      = $effective
        AssetName    = $assetName
        BinaryUrl    = "$baseUrl/$assetName"
        ChecksumsUrl = "$baseUrl/SHA256SUMS.txt"
    }
}

function Get-ExpectedSha256FromSums {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$SumsContent,
        [Parameter(Mandatory = $true)]
        [string]$FileName
    )

    $cleanContent = $SumsContent.TrimStart([char]0xFEFF)
    $targetName = $FileName.Trim()
    $matchedHashes = New-Object System.Collections.Generic.List[string]
    $lines = $cleanContent -split "\r?\n"

    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?([^\r\n]+?)\s*$') {
            $hash = $Matches[1].ToLowerInvariant()
            $entryName = $Matches[2].Trim()
            if ($entryName.StartsWith('./')) {
                $entryName = $entryName.Substring(2)
            }
            if ($entryName.Equals($targetName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchedHashes.Add($hash)
            }
        }
    }

    if ($matchedHashes.Count -eq 0) {
        throw "Checksum entry for '$FileName' was not found in SHA256SUMS.txt."
    }

    $firstHash = $matchedHashes[0]
    foreach ($h in $matchedHashes) {
        if ($h -ne $firstHash) {
            throw "Conflicting SHA-256 checksum entries found for '$FileName' in SHA256SUMS.txt."
        }
    }

    return $firstHash
}

function Assert-FileSha256Match {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedHash
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Cannot verify checksum; file not found: '$FilePath'."
    }

    $expected = $ExpectedHash.Trim().ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid expected SHA-256 hash '$ExpectedHash'."
    }

    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification failed for '$FilePath'. Expected $expected, got $actual."
    }
}

function Invoke-ReleaseBinaryDownload {
    param(
        [string]$Version = '',
        [Parameter(Mandatory = $true)]
        [string]$Arch
    )

    if ($PSVersionTable.ContainsKey('PSEdition') -and $PSVersionTable.PSEdition -eq 'Desktop') {
        $secProto = [System.Net.ServicePointManager]::SecurityProtocol
        $secProto = $secProto -bor [System.Net.SecurityProtocolType]::Tls12
        if ([System.Enum]::GetNames([System.Net.SecurityProtocolType]) -contains 'Tls13') {
            $secProto = $secProto -bor [System.Net.SecurityProtocolType]::Tls13
        }
        [System.Net.ServicePointManager]::SecurityProtocol = $secProto
    }

    $urls = Get-ReleaseAssetUrls -Version $Version -Arch $Arch
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("winupdate2hook-dl-" + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $tempDir -Force)

    $sumsPath = Join-Path $tempDir 'SHA256SUMS.txt'
    $exePath = Join-Path $tempDir $urls.AssetName
    $prevProgress = $ProgressPreference

    try {
        $ProgressPreference = 'SilentlyContinue'

        try {
            Invoke-WebRequest -UseBasicParsing -Uri $urls.ChecksumsUrl -OutFile $sumsPath -ErrorAction Stop
        }
        catch {
            $hint = ''
            if ($urls.Version -eq 'latest') {
                $hint = " Note: GitHub's 'latest' release URL ignores prereleases; if only a prerelease exists, re-run with -Version <tag> or -BinaryPath <local-exe>."
            }
            throw "Failed to download checksums from $($urls.ChecksumsUrl): $($_.Exception.Message).$hint"
        }

        $sumsContent = [System.IO.File]::ReadAllText($sumsPath, [System.Text.Encoding]::UTF8)
        $expectedHash = Get-ExpectedSha256FromSums -SumsContent $sumsContent -FileName $urls.AssetName

        try {
            Invoke-WebRequest -UseBasicParsing -Uri $urls.BinaryUrl -OutFile $exePath -ErrorAction Stop
        }
        catch {
            throw "Failed to download binary from $($urls.BinaryUrl): $($_.Exception.Message)"
        }

        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf) -or (Get-Item -LiteralPath $exePath).Length -le 0) {
            throw "Downloaded binary '$exePath' is missing or empty."
        }

        Assert-FileSha256Match -FilePath $exePath -ExpectedHash $expectedHash
        Write-Host "Downloaded $($urls.AssetName) ($($urls.Version)) and verified SHA-256."

        return [pscustomobject]@{
            Path    = $exePath
            TempDir = $tempDir
        }
    }
    catch {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    finally {
        $ProgressPreference = $prevProgress
    }
}

function Resolve-BinarySourcePath {
    param(
        [string]$ExplicitPath = '',
        [string]$Version = '',
        [switch]$NoDownload
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath) -and -not [string]::IsNullOrWhiteSpace($Version)) {
        throw 'Specify either -BinaryPath or -Version, not both.'
    }

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $resolved = (Resolve-Path -LiteralPath $ExplicitPath).Path
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            throw "BinaryPath '$ExplicitPath' is not a file."
        }
        return [pscustomobject]@{
            Path    = $resolved
            TempDir = ''
        }
    }

    $arch = Get-TargetArch

    if ([string]::IsNullOrWhiteSpace($Version)) {
        $candidates = New-Object System.Collections.Generic.List[string]
        $candidates.Add((Join-Path $PWD.Path 'winupdate2hook.exe'))
        $candidates.Add((Join-Path $PWD.Path "winupdate2hook-windows-$arch.exe"))
        if (-not [string]::IsNullOrWhiteSpace($script:InstallerScriptDir)) {
            $candidates.Add((Join-Path $script:InstallerScriptDir 'winupdate2hook.exe'))
            $candidates.Add((Join-Path $script:InstallerScriptDir "winupdate2hook-windows-$arch.exe"))
            $repoRoot = Split-Path -Parent $script:InstallerScriptDir
            if (-not [string]::IsNullOrWhiteSpace($repoRoot)) {
                $candidates.Add((Join-Path $repoRoot "dist\winupdate2hook-windows-$arch.exe"))
                $candidates.Add((Join-Path $repoRoot 'dist\winupdate2hook.exe'))
            }
        }

        foreach ($c in $candidates) {
            if (Test-Path -LiteralPath $c -PathType Leaf) {
                return [pscustomobject]@{
                    Path    = (Resolve-Path -LiteralPath $c).Path
                    TempDir = ''
                }
            }
        }
    }

    if ($NoDownload) {
        throw 'Could not locate winupdate2hook.exe locally. Pass -BinaryPath <path-to-exe>.'
    }

    return Invoke-ReleaseBinaryDownload -Version $Version -Arch $arch
}

function Set-RestrictedDirectoryACL {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [System.Security.Principal.SecurityIdentifier]$TaskAccountSID,
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.FileSystemRights]$TaskRights,
        [switch]$AllowUsersReadExecute
    )

    $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inheritFlags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propFlags = [System.Security.AccessControl.PropagationFlags]'None'
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, [System.Security.AccessControl.FileSystemRights]::FullControl, $inheritFlags, $propFlags, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, [System.Security.AccessControl.FileSystemRights]::FullControl, $inheritFlags, $propFlags, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($TaskAccountSID, $TaskRights, $inheritFlags, $propFlags, $allow)))

    if ($AllowUsersReadExecute) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inheritFlags, $propFlags, $allow)))
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-RestrictedFileACL {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [System.Security.Principal.SecurityIdentifier]$TaskAccountSID,
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.FileSystemRights]$TaskRights,
        [switch]$AllowUsersReadExecute
    )

    $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sidUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, [System.Security.AccessControl.FileSystemRights]::FullControl, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, [System.Security.AccessControl.FileSystemRights]::FullControl, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($TaskAccountSID, $TaskRights, $allow)))

    if ($AllowUsersReadExecute) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $allow)))
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Escape-XmlText {
    param([string]$Value)
    return [System.Security.SecurityElement]::Escape($Value)
}

function New-TaskXml {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PrincipalSID,
        [Parameter(Mandatory = $true)]
        [string]$ExePath,
        [Parameter(Mandatory = $true)]
        [string]$TriggersXml,
        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $escExe = Escape-XmlText $ExePath
    $escDesc = Escape-XmlText $Description

    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>$escDesc</Description>
  </RegistrationInfo>
  <Triggers>
$TriggersXml
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$PrincipalSID</UserId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escExe</Command>
      <Arguments>run</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

function Remove-ScheduledTasksAndFolder {
    $taskNames = @('OnUpdateEvent', 'OnStartup', 'PeriodicRetry')
    foreach ($name in $taskNames) {
        try {
            $existing = Get-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName $name -ErrorAction SilentlyContinue
            if ($null -ne $existing) {
                Unregister-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName $name -Confirm:$false
            }
        }
        catch {
            # Ignore missing task errors during cleanup.
        }
    }

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')
        $rootFolder.DeleteFolder('winupdate2hook', 0)
    }
    catch {
        # Folder already removed or non-empty with unrelated tasks; ignore.
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Assert-Elevated

    $programFilesDir = Join-Path $env:ProgramFiles 'winupdate2hook'
    $programDataDir = Join-Path $env:ProgramData 'winupdate2hook'

    if ($Uninstall) {
        Remove-ScheduledTasksAndFolder

        if (Test-Path -LiteralPath $programFilesDir) {
            Remove-Item -LiteralPath $programFilesDir -Recurse -Force
        }

        if ($Purge) {
            if (Test-Path -LiteralPath $programDataDir) {
                Remove-Item -LiteralPath $programDataDir -Recurse -Force
            }
            Write-Host "Uninstalled winupdate2hook and purged $programDataDir."
        }
        else {
            Write-Host "Uninstalled scheduled tasks and $programFilesDir."
            Write-Host "Preserved $programDataDir (configuration, webhook, and state). Re-run with -Uninstall -Purge to remove it."
        }
        return
    }

    $taskAccount = Resolve-TaskAccount -RawAccount $Account
    $resolvedBinary = $null
    $webhookSecret = $null

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $installedExe = Join-Path $programFilesDir 'winupdate2hook.exe'
    $configFile = Join-Path $programDataDir 'config.json'
    $webhookOutFile = Join-Path $programDataDir 'webhook.url'
    $stateDir = Join-Path $programDataDir 'state'
    $stateFile = Join-Path $stateDir 'state.json'

    try {
        $resolvedBinary = Resolve-BinarySourcePath -ExplicitPath $BinaryPath -Version $Version
        $webhookSecret = Read-WebhookSecret -FilePath $WebhookFile

        # 1. Install executable with locked-down Program Files ACLs (Users read+execute only).
        [void](New-Item -ItemType Directory -Path $programFilesDir -Force)
        Copy-Item -LiteralPath $resolvedBinary.Path -Destination $installedExe -Force
        Unblock-File -LiteralPath $installedExe -ErrorAction SilentlyContinue
        Set-RestrictedDirectoryACL -Path $programFilesDir -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -AllowUsersReadExecute
        Set-RestrictedFileACL -Path $installedExe -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -AllowUsersReadExecute

        # 2. Prepare ProgramData root and state directory with non-admin Users removed.
        [void](New-Item -ItemType Directory -Path $programDataDir -Force)
        Set-RestrictedDirectoryACL -Path $programDataDir -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute)

        [void](New-Item -ItemType Directory -Path $stateDir -Force)
        Set-RestrictedDirectoryACL -Path $stateDir -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::Modify)

        # 3. Apply strict ACL to webhook.url BEFORE writing the secret into it.
        if (-not (Test-Path -LiteralPath $webhookOutFile)) {
            [System.IO.File]::WriteAllBytes($webhookOutFile, [byte[]]@())
        }
        Set-RestrictedFileACL -Path $webhookOutFile -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::Read)
        [System.IO.File]::WriteAllText($webhookOutFile, $webhookSecret, $utf8NoBom)

        # 4. Write default config.json if absent, then lock down its ACL.
        if (-not (Test-Path -LiteralPath $configFile)) {
            $defaultConfig = @'
{
  "quiet_period": "10m",
  "include_defender_updates": false,
  "reboot_reminder_after": "24h",
  "max_install_wait": "60m",
  "discord_username": "winupdate2hook",
  "http_timeout": "15s",
  "log_channels": ["System"]
}
'@
            [System.IO.File]::WriteAllText($configFile, $defaultConfig + "`n", $utf8NoBom)
        }
        Set-RestrictedFileACL -Path $configFile -TaskAccountSID $taskAccount.SID -TaskRights ([System.Security.AccessControl.FileSystemRights]::Read)
    }
    finally {
        $webhookSecret = $null
        if ($null -ne $resolvedBinary -and -not [string]::IsNullOrWhiteSpace($resolvedBinary.TempDir)) {
            Remove-Item -LiteralPath $resolvedBinary.TempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # 5. Reset any stale state.json so a reinstall establishes a fresh baseline.
    if (Test-Path -LiteralPath $stateFile) {
        Remove-Item -LiteralPath $stateFile -Force
    }

    # 6. Register the three scheduled tasks under \winupdate2hook\.
    Remove-ScheduledTasksAndFolder

    $eventTriggerXml = @'
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
      <Delay>PT10M</Delay>
    </EventTrigger>
'@
    $bootTriggerXml = @'
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT2M</Delay>
    </BootTrigger>
'@
    $startBoundary = (Get-Date).AddMinutes(5).ToString('yyyy-MM-ddTHH:mm:ss')
    $periodicTriggerXml = @"
    <TimeTrigger>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>$startBoundary</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
"@

    $tasks = @(
        @{ Name = 'OnUpdateEvent'; Triggers = $eventTriggerXml; Desc = 'Trigger winupdate2hook after Windows Update Events 19/20 (10m quiet delay).' },
        @{ Name = 'OnStartup'; Triggers = $bootTriggerXml; Desc = 'Trigger winupdate2hook 2 minutes after startup to detect post-reboot completion or startup failures.' },
        @{ Name = 'PeriodicRetry'; Triggers = $periodicTriggerXml; Desc = 'Run winupdate2hook every 5 minutes to flush quiet periods and retry failed Discord posts.' }
    )

    foreach ($t in $tasks) {
        $xml = New-TaskXml -PrincipalSID $taskAccount.SIDString -ExePath $installedExe -TriggersXml $t.Triggers -Description $t.Desc
        [void](Register-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName $t.Name -Xml $xml -Force)
    }

    # 7. Seed a fresh baseline immediately under the configured task account.
    if (-not $SkipBaseline) {
        Start-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName 'PeriodicRetry'
        $deadline = (Get-Date).AddSeconds(25)
        $completed = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
            $taskObj = Get-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName 'PeriodicRetry'
            $taskInfo = Get-ScheduledTaskInfo -TaskPath '\winupdate2hook\' -TaskName 'PeriodicRetry'
            if ($taskObj.State -ne 'Running' -and $taskInfo.LastTaskResult -ne 267009 -and (Test-Path -LiteralPath $stateFile)) {
                $completed = $true
                break
            }
        }
        $taskInfo = Get-ScheduledTaskInfo -TaskPath '\winupdate2hook\' -TaskName 'PeriodicRetry'
        if (-not $completed -or $taskInfo.LastTaskResult -ne 0) {
            throw "Baseline task verification failed under $($taskAccount.DisplayName) (completed=$completed, LastTaskResult=$($taskInfo.LastTaskResult))."
        }
    }

    Write-Host 'Installation complete.'
    Write-Host "  Executable    : $installedExe"
    Write-Host "  Data dir      : $programDataDir"
    Write-Host "  Task account  : $($taskAccount.DisplayName)"
    Write-Host '  Tasks         : \winupdate2hook\OnUpdateEvent, \winupdate2hook\OnStartup, \winupdate2hook\PeriodicRetry'
    if (-not $SkipBaseline) {
        Write-Host "  Baseline      : OK ($stateFile initialized by $($taskAccount.DisplayName))"
    }
    Write-Host "Next: run `"$installedExe`" doctor --send-test to verify Discord webhook delivery."
}
