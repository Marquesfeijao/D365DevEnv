# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A collection of PowerShell scripts that automate provisioning and maintenance of a Dynamics 365 Finance & Operations (D365FO) development VM: Windows setup, tool/app installation, SQL Server/database setup, bacpac import, service control, database sync, and cleanup of local model folders. There is no build system, package manifest, or test framework — this is operational tooling meant to be run directly on a Windows Server D365FO dev box (observed here as Windows Server 2022). All scripts target **PowerShell 7** (`pwsh.exe`), not Windows PowerShell 5.

## Running scripts

- Entry point: `D365DevEnvMainMenu.ps1` — an interactive numbered menu that launches each task script in a new `pwsh.exe` window (`Start-Process pwsh.exe -ArgumentList "-NoProfile -File <script>"`). Run it with `pwsh.exe -NoProfile -File D365DevEnvMainMenu.ps1`, or run `D365DevEnvMainMenu.cmd` (a thin wrapper around the same command).
- The menu checks for `pwsh.exe` first and offers to install it (via `Modules\Install-Powershell7.psm1`) if missing.
- Individual scripts can also be run standalone, e.g. `pwsh.exe -NoProfile -File WindowsSetup.ps1 -SetStepNumber 3`.

| Menu | Script | Purpose |
|---|---|---|
| 1 | `WindowsSetup.ps1` | Windows setup/updates (steps 1–8) |
| 2 | `InstallUpdateApps.ps1` | PowerShell modules and apps (steps 9–12) |
| 3 | `InstallUpdateVisualStudio.ps1` | Update Visual Studio, install extensions/add-in (own steps 1–2) |
| 4 | `DBSetup.ps1` | SQL Server / database setup (steps 13–18) |
| 5 | `StartStopServices.ps1` | Start/stop D365FO services |
| 6 | `Download-FileSASLink.ps1` | Download files using an Azure SAS link |
| 7 | `Import-Bacpac.ps1` | Repair and import a bacpac |
| 8 | `DeletingModelFolders.ps1` | Delete model folders from `PackagesLocalDirectory` |
| 9 | `D365FODatabaseSync.ps1` | Full database sync |

## Verifying changes

There are no lint/build/test commands; real verification is running the script on a dev VM, so say plainly when that has not been done. What can be checked locally is a parse check, which the repo's PostToolUse hook already runs after every `.ps1`/`.psm1` edit:

```powershell
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$e); $e
```

## Step-driven scripts and reboot persistence

`WindowsSetup.ps1`, `InstallUpdateApps.ps1`, `DBSetup.ps1` and `InstallUpdateVisualStudio.ps1` share one convention: a single file divided into `#region`-wrapped numbered steps (`if ($SetStepNumber -eq N) { ... }`). The first three partition one continuous 1–18 provisioning sequence:

- `WindowsSetup.ps1` — steps 1–8 (default start: 1); only 1–3 are implemented so far, 4–8 are reserved
- `InstallUpdateApps.ps1` — steps 9–12 (default start: 9); only 9–10 are implemented, 11–12 are reserved (step 10 registers a reboot-resume task that points at 11)
- `DBSetup.ps1` — steps 13–18 (default start: 13)
- `InstallUpdateVisualStudio.ps1` — a **separate** sequence, steps 1–2, run from menu option 3. Its numbers deliberately overlap `WindowsSetup.ps1`'s; it is not part of the 1–18 chain.

Each script takes a `-RunTimestamp` string param (default `Get-Date -Format "yyyyMMdd_HHmmss"`, generated once at the top of the script if not supplied) and logs to `Logs\taskLog_<RunTimestamp>.txt` — a fresh file per run — via the shared `Write-Log` function (`Modules\Write-Log.psm1`). `$RunTimestamp` is threaded through every reboot-resume scheduled task so the resumed post-reboot invocation keeps appending to that same run's log file.

Each step body is passed as a scriptblock to `Invoke-SetupStep` (`Modules\Invoke-SetupStep.psm1`):
- On success it logs `StepStart`/`StepComplete` and returns `$StepNumber + 1`, which the caller assigns back to `$SetStepNumber` to fall through to the next region.
- On failure it logs `StepError` (with the exception message) and `Exit`s 1, leaving `$SetStepNumber` unchanged so a re-run retries that step.
- A step that must end the process itself (e.g. right after registering a reboot-resume task) calls `Exit` directly inside the `-Action` scriptblock.
- The same module's `Confirm-StepNumber` validates/defaults `-SetStepNumber` against the script's own min/max, and `Initialize-WorkDirectory` ensures a working directory exists (optionally clearing it first).

Because installs/updates often require a restart, `Set-ScheduledTask` (`Modules\Set-ScheduledTask.psm1`, mandatory `-RunTimestamp`) registers an `AtLogOn` task that re-invokes the same script with `-SetStepNumber <next> -RunTimestamp <same>`, then calls `Confirm-RestartNow`: in a non-interactive session it restarts right away; in an interactive one it gives the user 60 seconds to press `N` to cancel and defaults to restart if no key is pressed, so an unattended resume chain is never blocked.

When editing these scripts, preserve the pattern: keep steps idempotent/resumable, keep step numbers unique and sequential within the 1–18 chain, thread `$RunTimestamp` through every `Set-ScheduledTask` call, and drive each step through `Invoke-SetupStep` rather than an inline try/catch + `Write-Log` + step-increment block. The `add-setup-step` skill has the checklist and template.

## Script/module conventions

- Scripts resolve their own directory via `$CurrentPath = $PSScriptRoot` and build paths with `Join-Path` — never assume the current working directory. Task scripts live at the repo root; shared modules under `Modules\`; config/data files under `Config\` (both one level below `$PSScriptRoot` in every root-level script).
- Modules are imported with `Import-Module "$PSScriptRoot\Modules\X.psm1" -DisableNameChecking`:

| Module | Provides |
|---|---|
| `Set-ScheduledTask.psm1` | `Set-ScheduledTask` (reboot-resume task), `Confirm-RestartNow`, `Wait-ForKeyPress` |
| `Invoke-SetupStep.psm1` | `Invoke-SetupStep`, `Confirm-StepNumber`, `Initialize-WorkDirectory` |
| `Write-Log.psm1` | `Write-Log` step logging |
| `Invoke-WithRetry.psm1` | `Invoke-WithRetry` (default 3 attempts/15s, rethrows on final failure, optional `-LogPath`/`-FileName` logging); `Set-TlsSecurityProtocol` (adds TLS 1.2 by default without clobbering existing protocols) |
| `Install-OrUpdateModule.psm1` | `Install-OrUpdateModule -Name X [-Import]`: installs a Gallery module if missing, updates only if a newer version exists, wrapped in `Invoke-WithRetry`. Use instead of ad hoc `Install-Module`/`Update-Module`. |
| `Install-Powershell7.psm1` | `Install-PowerShell7`: installs pwsh 7 if missing, or updates in place if a newer GitHub release exists; registers a `PowerShellRestart` task via `Set-ScheduledTask` instead of restarting directly |
| `Clear-BCPTables.psm1` | Strips rows from specific tables inside a bacpac before import |
| `Register-MainMenuCommand.psm1` | Registers a global `D365DevEnvMainMenu` command (creates the `.cmd` shim, adds the repo to the user PATH; idempotent) |

- A module's own `$PSScriptRoot` is `Modules\`, not the repo root. Modules that need the root (`Set-ScheduledTask.psm1`, `Register-MainMenuCommand.psm1`) use `Split-Path -Parent $PSScriptRoot`. When one module imports another, use a sibling path (`$PSScriptRoot\Other.psm1`), not `$PSScriptRoot\Modules\Other.psm1`, which double-nests.
- Most scripts end by pausing so the `Start-Process` console window stays open — inline via `$host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") | Out-Null`, or via `Wait-ForKeyPress`, which no-ops in a non-interactive session or on a host without `RawUI.ReadKey` instead of hanging.
- Yes/no style prompts use `$host.UI.PromptForChoice(...)` (see `PromptChoice` in `StartStopServices.ps1`, `Import-Bacpac.ps1`, `DeletingModelFolders.ps1`), not `Read-Host`.
- D365-specific SQL/bacpac work depends on the `dbatools` and `d365fo.tools` modules (installed on demand, e.g. `Install-ModuleList` in `Import-Bacpac.ps1`). The SQL Server instance is generally `.` (local default), the database `AxDB`.
- `DBSetup.ps1` and `Import-Bacpac.ps1` both raise/lower `sql.connection.trustcert` and SQL Server max memory (`Set-DbaMaxMemory`, a percentage of physical memory) around heavy operations: raise before bulk import/index work, restore afterward, including in `catch`/`finally` blocks.
- `DBSetup.ps1` step 16 and `D365FODatabaseSync.ps1` contain destructive SQL (table truncation, purges, full DB sync). Treat changes with extra care and don't broaden what gets truncated/dropped without being asked.
- `D365FODatabaseSync.ps1` hardcodes SQL credentials (`SqlUser`/`SqlPassword`). It is a dev-VM-only script; don't replicate the pattern elsewhere.

## Bacpac model-repair JSON files

`Import-Bacpac.ps1` calls d365fo.tools' `Repair-D365BacpacModelFile` to strip elements from the bacpac model XML (`BCPModel.xml`) that are invalid on a local Tier1 SQL Server. The cmdlet takes up to three optional instruction files, each with its own shape (array of objects at the root, `"` escaped as `\"`):

- `-PathRepairSimple` — `{ "Search": ..., "End": ... }`. Both are `-like` wildcard patterns; when a line matches `Search`, that line and every following line are dropped until one matches `End` (block removal, e.g. a whole `<Element>...</Element>`).
- `-PathRepairReplace` — `{ "Search": ..., "Replace": ... }`. Literal `.Replace()` per line, no wildcards, e.g. blanking a single self-closing `<Property .../>`.
- `-PathRepairQualifier` — adds a `Qualifier` match condition on top of `Search`/`End`. Unused here; `Import-Bacpac.ps1` passes `''`.

Files in this repo (both under `Config\`, wired in `Import-Bacpac.ps1` as `$RepairSimple` / `$RepairReplace`):
- `RepairSimpleCustom.json` — three pairs removing `<Element Type="SqlPermissionStatement">` blocks that grant `KillDatabaseConnection.Database` to `ms_db_configreader`, `ms_db_configwriter` and `ms_uno_dev_writer`.
- `RepairReplaceCustom.json` — blanks `AutoDrop="True"`, `IsAutomaticIndexCompactionOn="True"` and `QueryStoreCaptureMode="4"` (Query Store capture mode `CUSTOM`; DacFx's on-prem plan generator rejects it with `"The option 4 for querystore query_capture_mode is not supported"` for bacpacs sourced from Azure SQL DB).

Put a new rule in whichever file matches its shape (block removal vs. single-line replace); never merge the shapes into one file again (an old `SimpleKillConnection.json` did, and only "worked" because the `Replace` entries were silently ignored). The `add-bacpac-repair-rule` skill covers this.

## Claude tooling in this repo (`.claude/`)

- Hooks (`.claude/settings.json`, scripts in `.claude/hooks/`, all run with `pwsh -NoProfile`):
  - `protect-runtime-files.ps1` (PreToolUse) blocks edits to runtime/binary/vendored paths: `Logs\`, `.vscode\Logs\`, `__blobstorage__\`, `__azurite_db_blob*`, `secedit.*`, `Addin\*.dll|exe|pdb`, `DeployablePackages\`, `dotnet-install.ps1`. Ask the user before touching these.
  - `check-ps-syntax.ps1` (PostToolUse) parse-checks edited `.ps1`/`.psm1`/`.psd1` files and feeds errors back.
  - `check-step-numbers.ps1` (PostToolUse) warns on duplicate or out-of-range step numbers in the 1–18 chain.
- Skills (`.claude/skills/`): `add-setup-step`, `add-bacpac-repair-rule`, `code-doc-comments` (X++ and PowerShell doc-comment style).

## Other things to know

- `DeletingModelFolders.ps1` deletes a hardcoded `$ModelDelete` list of model folders under `C:\AOSService\PackagesLocalDirectory` and stops/starts D365FO services around the deletion via `StartStopServices.ps1`.
- `TestScript.ps1` is a scratch script (a standalone copy of `Install-Addin`, invoked on run; listed in `.gitignore` but already tracked), not wired into the menu. `MarkedModels.xml` is unreferenced; both are leftovers from a removed WinForms model-marking UI.
- `Addin`, `DeployablePackages`, `Logs`, `__blobstorage__`, the `__azurite_db_blob__*` files and `secedit.*` are runtime/working state (local Azurite emulator, security-policy exports), not source. Some are tracked in git despite `.gitignore`; don't edit or add to them.
