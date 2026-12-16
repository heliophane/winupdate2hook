# winupdate2hook

Short-lived Windows utility in Go that watches Windows Update installation events (`19`, `20`, `43`) and pending-reboot flags, batches multi-update runs after a quiet period, and posts one Discord webhook summary per update run (plus a confirmed post-reboot `"Update complete"` follow-up).

## Features

- **Single static binary:** Cross-compiled (`CGO_ENABLED=0`) for `windows/amd64` and `windows/arm64`. No daemon, service, or listening port — Task Scheduler invokes `winupdate2hook.exe run`, it checks state, posts if ready, and exits.
- **Locale-independent XML event parsing:** Queries `wevtutil.exe` with `/f:xml /e:Events` and reads strictly from `<System>` and `<EventData>` (never localized `<RenderingInfo>` text).
- **Quiet-period batching & lifecycle tracking:**
  - Waits for an active install (`Event 43` without matching `19`/`20`) and a configurable quiet period (default `10m`) before posting one summary.
  - Detects pending reboots via `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired` and `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`.
  - Confirms a real reboot (boot-time change with clock-drift tolerance AND cleared reboot flags) before posting `"Update complete"` (including any failures logged at startup).
  - Handles reboots that occur before the quiet period ends, reboot flags triggered after `Event 43` with no `19`/`20` yet, additional updates arriving while awaiting reboot, one-time 24h reboot reminders, and orphan reboot flags with no update events.
- **Color priority:** Red (`0xED4245`) for any failure with its error code, Yellow (`0xFEE75C`) when reboot is required, Green (`0x57F287`) when complete. Red always wins.
- **Defender filtering:** Skips routine Microsoft Defender definition updates (`KB2267602`) by default while still reporting `KB2267602` failures (`Event 20`) and Defender platform updates (`KB4052623`). Configurable via `include_defender_updates`.
- **Safe delivery & state:** Stores state atomically in `%ProgramData%\winupdate2hook\state\state.json`, advances bookmarks only after Discord returns HTTP `2xx`, handles `429` rate limits and transient errors with backoff, ignores old history on first run, and prevents overlapping runs via an exclusive file lock (`LockFileEx`).

## Security Model

- **Official Discord hosts only over HTTPS:** Validates webhook URLs against `discord.com`, `discordapp.com`, `ptb.discord.com`, and `canary.discord.com`.
- **No CLI secrets:** Never passes or accepts the webhook URL on the command line or environment variables; `install.ps1` prompts with hidden input (`Read-Host -AsSecureString`), applies restrictive ACLs to `webhook.url` **before** writing the secret, and strips `Users` / `Authenticated Users` / `Everyone` access from `%ProgramData%\winupdate2hook`.
- **Least privilege:** Defaults to `NT AUTHORITY\LOCAL SERVICE` (`S-1-5-19`), which has read access to the `System` event log and both pending-reboot registry keys, and embeds an `asInvoker` Windows application manifest (`requestedExecutionLevel level="asInvoker"`) so Windows 10/11 UAC Installer Detection does not block `winupdate2hook.exe` under non-elevated service accounts.
- **Payload & error hygiene:** Sets `"allowed_mentions": {"parse": []}` on every message, sanitizes untrusted event titles, stays within Discord's 6000-character embed budget (prioritizing failures), disables HTTP redirects, and redacts webhook URLs/tokens from all logs, errors, `doctor` output, and `state.json`.
- **Read-only toward Windows Update:** Never alters Windows Update settings, triggers updates, or reboots the host.

## Configuration & Data Layout

All runtime files live under `%ProgramData%\winupdate2hook`:

- `webhook.url` — Discord webhook URL (readable only by `SYSTEM`, `Administrators`, and the task account).
- `config.json` — Non-secret JSON settings (optional; defaults apply when absent):

```json
{
  "quiet_period": "10m",
  "include_defender_updates": false,
  "reboot_reminder_after": "24h",
  "max_install_wait": "60m",
  "discord_username": "winupdate2hook",
  "http_timeout": "15s",
  "display_name": "",
  "log_channels": ["System"]
}
```

- `state\state.json` — Event bookmarks (`EventRecordID` per channel), pending reboot state, and redacted retry status.
- `state\run.lock` — Non-blocking exclusive lock file preventing overlapping runs.

## CLI Usage

```powershell
winupdate2hook.exe run [--dry-run] [--data-dir <path>]
winupdate2hook.exe doctor [--send-test] [--data-dir <path>]
winupdate2hook.exe version
```

- `run --dry-run` evaluates current events and prints the resulting action and Discord JSON payload without acquiring the lock, updating `state.json`, or posting to Discord.
- `doctor` prints a secret-free report covering OS version, config, redacted webhook ID, DACLs, `System` channel readability, pending reboot keys, state summary, and `\winupdate2hook\` scheduled tasks. Add `--send-test` to send one test embed.

## Installation & Uninstallation (Windows)

Run from an **elevated Administrator PowerShell** session.

### Install directly from a GitHub Release (recommended for servers & VMs)

Download `install.ps1` from a GitHub Release, then run it. When no local executable is alongside it, `install.ps1` detects `amd64` or `arm64` automatically, downloads the matching binary and `SHA256SUMS.txt` from GitHub Releases, verifies the SHA-256 checksum, and installs:

```powershell
# Download install.ps1 from the latest release (or replace latest/download with download/<tag> for a pinned release/prerelease)
Invoke-WebRequest -UseBasicParsing -Uri https://github.com/heliophane/winupdate2hook/releases/latest/download/install.ps1 -OutFile install.ps1

# Install (downloads & SHA-256 verifies the matching binary, then prompts for the Discord webhook URL)
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Optional overrides:
- **Pin a specific release or prerelease:** `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.1.0-rc1`
- **Install from a local binary (offline):** `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -BinaryPath .\winupdate2hook-windows-amd64.exe`

### Uninstall

```powershell
# Uninstall tasks and Program Files binary (keeps %ProgramData%\winupdate2hook)
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall

# Uninstall everything including %ProgramData%\winupdate2hook
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall -Purge
```

The installer registers three scheduled tasks under `\winupdate2hook\` configured to run on battery power and when a scheduled start is missed:
1. `OnUpdateEvent` — triggers on `Microsoft-Windows-WindowsUpdateClient` Event IDs `19` and `20` in `System` (`10m` delay).
2. `OnStartup` — triggers `2m` after boot to detect post-reboot completion or startup failures.
3. `PeriodicRetry` — triggers every `5m` to flush quiet periods and retry failed deliveries.

## Building & Testing Locally (Docker)

```sh
make check   # runs go vet (linux, windows/amd64, windows/arm64), go test -race, and Windows cross-builds
```

> **Note:** Local Docker runs on Linux (`golang:1.27` Debian image) and verifies cross-compilation and unit tests only; it does not verify Windows APIs or Task Scheduler behavior.

## Testing on a Real Windows PC or VM

1. **Install as Administrator** from GitHub Releases (or pass `-BinaryPath` to a local `winupdate2hook-windows-amd64.exe` / `arm64.exe`):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
   ```
2. **Verify permissions, scheduled tasks, and Discord delivery:**
   ```powershell
   & "$env:ProgramFiles\winupdate2hook\winupdate2hook.exe" doctor --send-test
   ```
   Confirm one blurple test embed arrives in Discord, `webhook.url` lists no `Users` / `Everyone` / `Authenticated Users` ACEs, and `%ProgramData%\winupdate2hook\state\state.json` was created by `LOCAL SERVICE`.
3. **Exercise a real Windows Update cycle:**
   - Install a real Windows Update or Microsoft Store update via **Settings → Windows Update** (or trigger a reboot-requiring cumulative update).
   - After the `10m` quiet period (or immediate check after the quiet period via `Start-ScheduledTask -TaskPath '\winupdate2hook\' -TaskName 'PeriodicRetry'`), confirm one summary embed arrives (green, yellow if reboot is required, or red with error code on failure).
   - If reboot was required, reboot the VM and verify the `OnStartup` task sends one `"Update complete"` follow-up after reboot flags clear.
4. **Clean up when done:**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall -Purge
   ```

## Windows Verification Status

### Verified on Windows (Real Windows 11 Pro 26H2 ARM64 VM & GitHub Actions `windows-latest`)
- **Real Windows 11 Pro 26H2 (`26300.10251`, native `windows/arm64`, `EnableInstallerDetection=1`):**
  - Native `windows/arm64` execution, `install.ps1` GitHub Releases self-download + `SHA256SUMS.txt` verification, strict DACLs, and `NT AUTHORITY\LOCAL SERVICE` scheduled task baseline initialization (`LastTaskResult=0`).
  - Live Discord webhook delivery from both `doctor --send-test` and `NT AUTHORITY\LOCAL SERVICE` scheduled tasks (`PeriodicRetry`), plus clean on-demand execution of `OnStartup` (`LastTaskResult=0`).
  - Real `System` channel Patch Tuesday event replay (`KB4052623`, `KB5007651`, `KB5137299`, and `Event 43`-staged `KB5143579`), `KB2267602` Defender definition filtering, and resilience to a `-1h` post-boot NTP clock step.
  - `WindowsUpdate\Auto Update\RebootRequired` detection (`awaiting_reboot: true`, yellow embed) followed by a real VM reboot, automatic post-reboot `PeriodicRetry` boot-time confirmation, state clearance, and green `"Update Complete"` Discord delivery.
- **Windows 11 Pro 26H2 (`collect.ps1`):** confirmed `System` channel holds Events `19`, `20`, `43`, verified exact `<EventData>` field names (`updateTitle`, `updateGuid`, `updateRevisionNumber`, `serviceGuid`, `errorCode`), zero-match `<Events>\r\n</Events>` output, `System` SDDL allowing `Service` (`SU`), and registry `ProductName="Windows 10 Pro"` quirk at build `26300`.
- **`windows-latest` CI (Windows Server 2025):** `go vet`, `go test -race`, `version`, `collect.ps1` + scrubber tests and `install.ps1` helper tests under both Windows PowerShell 5.1 and PowerShell 7, `run --dry-run`, `doctor`, end-to-end `install.ps1` under `NT AUTHORITY\LOCAL SERVICE`, `-Uninstall`, and `-Uninstall -Purge`.

### Not Yet Verified on Real Windows
- Live `Component Based Servicing\RebootPending` during an active mid-update window without a synthetic registry key.
- Automatic `OnStartup` `BootTrigger` fire on a host without a `-1h` post-boot NTP clock step (which shifted the VM's `PT2M` boot timer), and real-time `OnUpdateEvent` (`19`/`20`) firing during an unattended Windows Update run.
- Waiting a full 24 wall-clock hours in pending-reboot state for the one-time `24h` reminder embed.
