<#
.SYNOPSIS
    Unit tests for the scrubber functions inside scripts/collect.ps1 using fake data.

.DESCRIPTION
    Dot-sources scripts/collect.ps1 (verifying no collection output file is generated)
    and verifies that Protect-CollectedText removes personal/sensitive data while preserving
    Windows Update event schemas, titles, version/build numbers, error codes, and SDDL strings.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collectScript = Join-Path $scriptDir 'collect.ps1'

# Ensure dot-sourcing does not create a default output file in the current directory.
$tempWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("winupdate2hook-scrubtest-" + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tempWorkDir -Force)
$prevLocation = Get-Location

try {
    Set-Location -LiteralPath $tempWorkDir
    . $collectScript
    $defaultFile = Join-Path $tempWorkDir 'winupdate2hook-collected.txt'
    if (Test-Path -LiteralPath $defaultFile) {
        throw "Dot-sourcing collect.ps1 unexpectedly created $defaultFile"
    }
}
finally {
    Set-Location -LiteralPath $prevLocation
    Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

$ctx = New-ScrubContext `
    -SkipEnvironment `
    -HostNames @('FAKE-LAPTOP-01', 'fake-laptop-01.corp.contoso-test.internal') `
    -DeviceNames @('MY-CUSTOM-PC') `
    -DomainNames @('corp.contoso-test.internal', 'acme-private.org') `
    -UserNames @('jdoe', 'bob') `
    -UserDomain 'CORP' `
    -IPAddresses @('192.168.50.12', 'fe80::1a2b:3c4d:5e6f:7890%12')

$sample = @'
<Events>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <Provider Name='Microsoft-Windows-WindowsUpdateClient' Guid='{945a8954-c147-4acd-923f-40c45405a658}'/>
      <EventID>19</EventID>
      <TimeCreated SystemTime='2026-11-27T10:15:30.1234567Z'/>
      <EventRecordID>12345</EventRecordID>
      <Channel>System</Channel>
      <Computer>fake-laptop-01.corp.contoso-test.internal</Computer>
      <Security UserID='S-1-5-18'/>
    </System>
    <EventData>
      <Data Name='updateTitle'>2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5046617)</Data>
      <Data Name='updateGuid'>{12345678-1234-1234-1234-123456789abc}</Data>
      <Data Name='updateRevisionNumber'>1</Data>
      <Data Name='deviceName'>MY-CUSTOM-PC</Data>
      <Data Name='computerName'>FAKE-LAPTOP-01</Data>
      <Data Name='userName'>CORP\jdoe</Data>
      <Data Name='deviceId'>DEV-99887766</Data>
      <Data Name='appTitle'>9P7BP5VNWKX5-MicrosoftCorporationII.QuickAssist</Data>
    </EventData>
  </Event>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <Provider Name='Microsoft-Windows-WindowsUpdateClient'/>
      <EventID>20</EventID>
      <Computer>FAKE-LAPTOP-01</Computer>
      <Security UserID='S-1-5-21-111222333-444555666-777888999-1001'/>
    </System>
    <EventData>
      <Data Name='errorCode'>0x80070643</Data>
      <Data Name='updateTitle'>Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.105.0)</Data>
      <Data Name='note'>User bob tested kabob path C:\Users\jdoe\AppData\Local\Temp from 192.168.50.12 and 10.42.99.7:8530 via https://wsus.internal.acme.local:8531/ClientWebService and \\filesrv01.corp.contoso-test.internal\updates</Data>
    </EventData>
  </Event>
</Events>
Diagnostic context:
  Group SID preserved : UserID="S-1-5-32-544"
  Service SID preserved: UserID='S-1-5-19'
  Standalone user SID  : S-1-5-21-987654321-111111111-222222222-500
  Emails               : jane.doe@acme-private.org, alerts+win@myhome.io
  IPv6 endpoints       : fe80::1a2b:3c4d:5e6f:7890%12 and 2001:db8:85a3::8a2e:370:7334 and ::1
  MAC address          : aa:bb:cc:dd:ee:ff
  Private domain       : srv01.homelab.local and branch.ad.company.org
  Allowed Microsoft URL: https://catalog.update.microsoft.com/v7/site/Home.aspx
  Tools & build info   : wevtutil.exe wuaueng.dll System.evtx .NET Framework 4.8 OS Build 10.0.22631.4460
  Channel SDDL         : O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;LS)
'@

$scrubbed = Protect-CollectedText -Text $sample -ScrubContext $ctx

$failures = New-Object System.Collections.Generic.List[string]

$mustNotContain = @(
    'FAKE-LAPTOP-01',
    'fake-laptop-01.corp.contoso-test.internal',
    'corp.contoso-test.internal',
    'MY-CUSTOM-PC',
    'DEV-99887766',
    'jdoe',
    'CORP\jdoe',
    'S-1-5-21-111222333-444555666-777888999-1001',
    'S-1-5-21-987654321-111111111-222222222-500',
    '192.168.50.12',
    '10.42.99.7',
    'fe80::1a2b:3c4d:5e6f:7890',
    '2001:db8:85a3::8a2e:370:7334',
    'aa:bb:cc:dd:ee:ff',
    'jane.doe@acme-private.org',
    'alerts+win@myhome.io',
    'wsus.internal.acme.local',
    'filesrv01.corp.contoso-test.internal',
    'srv01.homelab.local',
    'branch.ad.company.org'
)

foreach ($needle in $mustNotContain) {
    if ($scrubbed.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $failures.Add("Sensitive string leaked after scrubbing: '$needle'")
    }
}

# Short 3-char username 'bob' must be scrubbed as whole word without touching 'kabob'.
if ($scrubbed -match '(?i)\bbob\b') {
    $failures.Add("Short 3-char username 'bob' leaked after scrubbing")
}
if ($scrubbed -notmatch 'kabob') {
    $failures.Add("Substring 'kabob' was corrupted by short username scrubbing")
}

# Well-known XML, schemas, titles, versions, error codes, and SDDL must remain intact.
$mustContain = @(
    '<Computer>REDACTED-HOST</Computer>',
    'http://schemas.microsoft.com/win/2004/08/events/event',
    'https://catalog.update.microsoft.com/v7/site/Home.aspx',
    'Microsoft-Windows-WindowsUpdateClient',
    "UserID='S-1-5-18'",
    "UserID='S-1-5-19'",
    'UserID="S-1-5-32-544"',
    'UserID="REDACTED-SID"',
    '2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5046617)',
    'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.105.0)',
    '9P7BP5VNWKX5-MicrosoftCorporationII.QuickAssist',
    '{12345678-1234-1234-1234-123456789abc}',
    '2026-11-27T10:15:30.1234567Z',
    '0x80070643',
    'wevtutil.exe',
    'wuaueng.dll',
    'System.evtx',
    '.NET Framework 4.8',
    '10.0.22631.4460',
    'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;LS)',
    "Name='deviceName'>[REDACTED-FIELD]</Data>",
    '[REDACTED-EMAIL]',
    '[REDACTED-IP]',
    '[REDACTED-MAC]'
)

foreach ($expected in $mustContain) {
    if (-not $scrubbed.Contains($expected)) {
        $failures.Add("Expected preserved content missing after scrubbing: '$expected'")
    }
}

if ($failures.Count -gt 0) {
    Write-Host "FAIL: collect.ps1 scrubber tests failed ($($failures.Count) error(s)):"
    foreach ($f in $failures) {
        Write-Host "  - $f"
    }
    exit 1
}

Write-Host "PASS: collect.ps1 scrubber tests passed ($($mustNotContain.Count) leak checks, $($mustContain.Count) preservation checks)."
exit 0
