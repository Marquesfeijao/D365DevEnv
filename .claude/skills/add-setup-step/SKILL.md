---
name: add-setup-step
description: Adds, edits, splits or renumbers a numbered step in the D365DevEnv provisioning scripts (WindowsSetup.ps1, InstallUpdateApps.ps1, InstallUpdateVisualStudio.ps1, DBSetup.ps1). Use whenever the user wants a new install/config step, wants a step to reboot and resume, or wants to move steps between scripts, so the Invoke-SetupStep / Set-ScheduledTask / $RunTimestamp conventions are followed.
---

# Add or change a setup step

Every provisioning script is one file of `#region`-wrapped numbered steps. Follow this checklist; skipping any item breaks resume-after-reboot or logging.

## 1. Pick the script and number
- Chain ranges: `WindowsSetup.ps1` 1-8, `InstallUpdateApps.ps1` 9-12, `DBSetup.ps1` 13-18. Numbers are unique and sequential **within this 1-18 chain**.
- `InstallUpdateVisualStudio.ps1` is a separate 1-2 sequence (its own `Confirm-StepNumber` range).
- Steps 4-8 (WindowsSetup) and 11-12 (InstallUpdateApps) are reserved/unimplemented; use them before widening a range.
- If you widen a range, update `-MinStep/-MaxStep` in that script's `Confirm-StepNumber` call and the ranges in CLAUDE.md.

## 2. Write the region (template)
```powershell
#region Step N - <name>
Write-Host ""
Write-Host ":: Executing step: N" -ForegroundColor Green
Write-Host "-------------------------------------------------" -ForegroundColor Green
if ($SetStepNumber -eq N) {
    $SetStepNumber = Invoke-SetupStep -StepNumber $SetStepNumber -StepName "<name>" -LogPath $LogPath -FileName $FileName -Action {
        # idempotent body: safe to re-run if the step failed or the box rebooted mid-way
    }
}
#endRegion
Write-Host ":: The step N is completed" -ForegroundColor Green
```
Copy the exact surrounding banner/`Write-Host` style from a neighbouring step in the same file; do not invent a new one.

- `Invoke-SetupStep` (`Modules\Invoke-SetupStep.psm1`) logs StepStart/StepComplete/StepError and returns `$StepNumber + 1`. On failure it `Exit 1`s and leaves `$SetStepNumber` unchanged so a re-run retries. **Do not** reintroduce an inline try/catch + `Write-Log` + increment.
- Make the step idempotent/resumable.
- Use `Install-OrUpdateModule` for gallery modules and `Invoke-WithRetry` for flaky downloads, not ad hoc `Install-Module`/`Invoke-WebRequest` loops.

## 3. If the step needs a reboot
Inside the `-Action` block, last thing:
```powershell
Write-Log -Level StepComplete -StepNum $SetStepNumber -Message "<name>" -LogPath $LogPath -FileName $FileName
Set-ScheduledTask -TaskName "D365DevEnv-<Unique-Name>" -StepNumber ($SetStepNumber + 1) -Description "<why>" -ScriptToRun "<ThisScript>.ps1" -RunTimestamp $RunTimestamp
Exit 0
```
`-RunTimestamp $RunTimestamp` is mandatory: it keeps the resumed run appending to the same `Logs\taskLog_<RunTimestamp>.txt`. The `Exit` ends the process itself, so the return value of `Invoke-SetupStep` is not used for that path (the trailing `$SetStepNumber = N+1` in existing scripts is only reached when no restart happens).

## 4. Verify
- The PostToolUse hooks parse-check the file and report duplicate/out-of-range step numbers; fix anything they report.
- Re-read the neighbouring steps: the previous step must fall through to or hand off to yours (scheduled task `-StepNumber` or `$SetStepNumber = N`).
- Update CLAUDE.md if ranges or step ownership changed.
- Real verification is manual on a D365FO dev VM: `pwsh.exe -NoProfile -File <Script>.ps1 -SetStepNumber N`.
