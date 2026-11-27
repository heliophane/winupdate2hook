<#
.SYNOPSIS
    Unit tests for the pure helper functions inside scripts/install.ps1.

.DESCRIPTION
    Dot-sources scripts/install.ps1 in an Administrator PowerShell session without running
    installation side effects, and verifies architecture detection, release asset URL construction,
    SHA256SUMS.txt parsing and verification, Discord webhook URL validation, and binary lookup.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$installScript = Join-Path $scriptDir 'install.ps1'

# Ensure dot-sourcing triggers no side effects or unexpected files.
$tempWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("winupdate2hook-insttest-" + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tempWorkDir -Force)
$prevLocation = Get-Location

$failures = New-Object System.Collections.Generic.List[string]
$checks = 0

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )
    $script:checks++
    if (-not $Condition) {
        $script:failures.Add($Message)
    }
}

function Assert-Equal {
    param(
        $Actual,
        $Expected,
        [string]$Label
    )
    $script:checks++
    if ($Actual -ne $Expected) {
        $script:failures.Add("$Label : got '$Actual', want '$Expected'")
    }
}

function Assert-Throws {
    param(
        [scriptblock]$Action,
        [string]$Label
    )
    $script:checks++
    $threw = $false
    try {
        & $Action | Out-Null
    }
    catch {
        $threw = $true
    }
    if (-not $threw) {
        $script:failures.Add("$Label : expected exception, succeeded")
    }
}

try {
    Set-Location -LiteralPath $tempWorkDir
    . $installScript

    Assert-True ($MyInvocation.InvocationName -ne '.') 'Test script itself must not appear dot-sourced'

    # 1. Get-TargetArch
    Assert-Equal (Get-TargetArch -ProcessorArch 'AMD64' -Wow64Arch '') 'amd64' 'Get-TargetArch AMD64'
    Assert-Equal (Get-TargetArch -ProcessorArch 'ARM64' -Wow64Arch '') 'arm64' 'Get-TargetArch ARM64'
    Assert-Equal (Get-TargetArch -ProcessorArch ' arm64 ' -Wow64Arch '') 'arm64' 'Get-TargetArch trimmed lowercase'
    Assert-Equal (Get-TargetArch -ProcessorArch 'x86' -Wow64Arch 'ARM64') 'arm64' 'Get-TargetArch WOW64 takes precedence'
    Assert-Throws { Get-TargetArch -ProcessorArch 'x86' -Wow64Arch '' } 'Get-TargetArch unsupported x86'
    Assert-Throws { Get-TargetArch -ProcessorArch '' -Wow64Arch '' } 'Get-TargetArch empty arch'

    # 2. Get-ReleaseAssetUrls
    $latestArm = Get-ReleaseAssetUrls -Version 'latest' -Arch 'arm64'
    Assert-Equal $latestArm.Version 'latest' 'latest arm64 version'
    Assert-Equal $latestArm.AssetName 'winupdate2hook-windows-arm64.exe' 'latest arm64 asset'
    Assert-Equal $latestArm.BinaryUrl 'https://github.com/heliophane/winupdate2hook/releases/latest/download/winupdate2hook-windows-arm64.exe' 'latest arm64 binary url'
    Assert-Equal $latestArm.ChecksumsUrl 'https://github.com/heliophane/winupdate2hook/releases/latest/download/SHA256SUMS.txt' 'latest arm64 sums url'

    $defaultArm = Get-ReleaseAssetUrls -Version '' -Arch 'arm64'
    Assert-Equal $defaultArm.Version $script:DefaultReleaseVersion 'default release version matches anchor'

    $taggedAmd = Get-ReleaseAssetUrls -Version 'v0.1.0' -Arch 'amd64'
    Assert-Equal $taggedAmd.Version 'v0.1.0' 'v0.1.0 version'
    Assert-Equal $taggedAmd.BinaryUrl 'https://github.com/heliophane/winupdate2hook/releases/download/v0.1.0/winupdate2hook-windows-amd64.exe' 'v0.1.0 amd64 binary url'
    Assert-Equal $taggedAmd.ChecksumsUrl 'https://github.com/heliophane/winupdate2hook/releases/download/v0.1.0/SHA256SUMS.txt' 'v0.1.0 sums url'

    $rcArm = Get-ReleaseAssetUrls -Version 'v0.1.0-rc1' -Arch 'arm64'
    Assert-Equal $rcArm.Version 'v0.1.0-rc1' 'v0.1.0-rc1 version'
    Assert-Equal $rcArm.BinaryUrl 'https://github.com/heliophane/winupdate2hook/releases/download/v0.1.0-rc1/winupdate2hook-windows-arm64.exe' 'v0.1.0-rc1 binary url'

    foreach ($badTag in @('../bad', 'main', 'v1.0.0/extra', 'v1.0.0 rc1', 'v1.0', 'v1.0.0-..', 'V0.1.0')) {
        Assert-Throws { Get-ReleaseAssetUrls -Version $badTag -Arch 'amd64' } "Reject invalid tag '$badTag'"
    }
    Assert-Throws { Get-ReleaseAssetUrls -Version 'v0.1.0' -Arch '386' } 'Reject invalid arch 386'

    # 3. Get-ExpectedSha256FromSums & Assert-FileSha256Match
    $fakeExe = Join-Path $tempWorkDir 'winupdate2hook-windows-arm64.exe'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fakeExe, "fake-windows-binary-payload`n", $utf8NoBom)
    $realHash = (Get-FileHash -LiteralPath $fakeExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $realHashUpper = $realHash.ToUpperInvariant()
    $otherHash = ('a' * 64)

    $sumsLf = "$realHashUpper  winupdate2hook-windows-arm64.exe`n$otherHash *winupdate2hook-windows-amd64.exe`n"
    Assert-Equal (Get-ExpectedSha256FromSums -SumsContent $sumsLf -FileName 'winupdate2hook-windows-arm64.exe') $realHash 'SHA256SUMS two-space uppercase hex LF'
    Assert-Equal (Get-ExpectedSha256FromSums -SumsContent $sumsLf -FileName 'winupdate2hook-windows-amd64.exe') $otherHash 'SHA256SUMS star binary indicator'

    $sumsCrlfPrefix = ([char]0xFEFF) + "$otherHash  ./winupdate2hook-windows-amd64.exe`r`n`r`n$realHash  winupdate2hook-windows-arm64.exe`r`n$realHash  winupdate2hook-windows-arm64.exe`r`n"
    Assert-Equal (Get-ExpectedSha256FromSums -SumsContent $sumsCrlfPrefix -FileName 'winupdate2hook-windows-amd64.exe') $otherHash 'SHA256SUMS ./ prefix + BOM + CRLF'
    Assert-Equal (Get-ExpectedSha256FromSums -SumsContent $sumsCrlfPrefix -FileName 'winupdate2hook-windows-arm64.exe') $realHash 'SHA256SUMS identical duplicates allowed'

    Assert-Throws { Get-ExpectedSha256FromSums -SumsContent $sumsLf -FileName 'missing.exe' } 'SHA256SUMS missing entry throws'
    Assert-Throws { Get-ExpectedSha256FromSums -SumsContent '' -FileName 'winupdate2hook-windows-arm64.exe' } 'SHA256SUMS empty content throws'
    $conflictingSums = "$realHash  winupdate2hook-windows-arm64.exe`n$otherHash  winupdate2hook-windows-arm64.exe`n"
    Assert-Throws { Get-ExpectedSha256FromSums -SumsContent $conflictingSums -FileName 'winupdate2hook-windows-arm64.exe' } 'SHA256SUMS conflicting duplicates throw'

    $script:checks++
    try {
        Assert-FileSha256Match -FilePath $fakeExe -ExpectedHash $realHashUpper
    }
    catch {
        $failures.Add("Assert-FileSha256Match valid hash failed: $($_.Exception.Message)")
    }
    Assert-Throws { Assert-FileSha256Match -FilePath $fakeExe -ExpectedHash ('0' * 64) } 'Assert-FileSha256Match wrong hash throws'

    # 4. Test-OfficialDiscordWebhookURL
    $validHooks = @(
        'https://discord.com/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://discordapp.com/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://ptb.discord.com/api/v10/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://canary.discord.com/api/v10/webhooks/123456789012345678/FakeValidToken_0123456789abcdef'
    )
    foreach ($hook in $validHooks) {
        $script:checks++
        try {
            Test-OfficialDiscordWebhookURL -Url $hook
        }
        catch {
            $failures.Add("Valid Discord webhook rejected '$hook': $($_.Exception.Message)")
        }
    }

    $invalidHooks = @(
        'http://discord.com/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://evil.example/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://discord.com.evil.example/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://discord.com/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef#frag',
        'https://user:pass@discord.com/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://discord.com:8443/api/webhooks/123456789012345678/FakeValidToken_0123456789abcdef',
        'https://discord.com/api/webhooks/123456789012345678/FakeValidToken 0123456789abcdef',
        'https://discord.com/channels/123/456'
    )
    foreach ($badHook in $invalidHooks) {
        Assert-Throws { Test-OfficialDiscordWebhookURL -Url $badHook } "Reject invalid webhook '$badHook'"
    }

    # 5. Resolve-BinarySourcePath
    Assert-Throws { Resolve-BinarySourcePath -ExplicitPath $fakeExe -Version 'v0.1.0-rc1' -NoDownload } 'Reject -BinaryPath and -Version together'

    $explicitRes = Resolve-BinarySourcePath -ExplicitPath $fakeExe -NoDownload
    Assert-Equal $explicitRes.Path (Resolve-Path -LiteralPath $fakeExe).Path 'Resolve-BinarySourcePath explicit path'
    Assert-Equal $explicitRes.TempDir '' 'Resolve-BinarySourcePath explicit path has empty TempDir'

    $localDir = Join-Path $tempWorkDir 'localbin'
    [void](New-Item -ItemType Directory -Path $localDir -Force)
    $localExe = Join-Path $localDir 'winupdate2hook.exe'
    [System.IO.File]::WriteAllText($localExe, "local-exe`n", $utf8NoBom)
    Set-Location -LiteralPath $localDir
    $localFound = Resolve-BinarySourcePath -NoDownload
    Assert-Equal $localFound.Path (Resolve-Path -LiteralPath $localExe).Path 'Resolve-BinarySourcePath finds local binary without network'
    Assert-Equal $localFound.TempDir '' 'Resolve-BinarySourcePath local binary has empty TempDir'
    Set-Location -LiteralPath $tempWorkDir

    Assert-Throws { Resolve-BinarySourcePath -Version 'v0.1.0-rc1' -NoDownload } 'Resolve-BinarySourcePath throws with -Version and -NoDownload'

    $emptyDir = Join-Path $tempWorkDir 'empty'
    [void](New-Item -ItemType Directory -Path $emptyDir -Force)
    $origScriptDir = $script:InstallerScriptDir
    try {
        Set-Location -LiteralPath $emptyDir
        $script:InstallerScriptDir = $emptyDir
        Assert-Throws { Resolve-BinarySourcePath -NoDownload } 'Resolve-BinarySourcePath throws in empty dir with -NoDownload'
    }
    finally {
        $script:InstallerScriptDir = $origScriptDir
        Set-Location -LiteralPath $tempWorkDir
    }
}
finally {
    Set-Location -LiteralPath $prevLocation
    Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) {
    Write-Host "FAIL: install.ps1 helper tests failed ($($failures.Count) error(s)):"
    foreach ($f in $failures) {
        Write-Host "  - $f"
    }
    exit 1
}

Write-Host "PASS: install.ps1 helper tests passed ($checks assertions)."
exit 0
