---
name: add-bacpac-repair-rule
description: Adds a rule to the bacpac model-repair JSON files (Config\RepairSimpleCustom.json or Config\RepairReplaceCustom.json) used by Import-Bacpac.ps1 / Repair-D365BacpacModelFile. Use when a bacpac import into local Tier1 SQL Server fails on an element or property in BCPModel.xml (e.g. "option X for querystore ... is not supported", an unsupported permission statement) and the offending XML must be stripped or blanked.
---

# Add a bacpac repair rule

`Import-Bacpac.ps1` passes two files to d365fo.tools' `Repair-D365BacpacModelFile`. Pick the file by the **shape of the fix**, never mix shapes in one file:

| Need | File | Parameter | Object shape |
|---|---|---|---|
| Remove a whole multi-line `<Element>...</Element>` block | `Config\RepairSimpleCustom.json` | `-PathRepairSimple` | `{ "Search": "<-like wildcard>", "End": "<-like wildcard>" }` |
| Blank/replace text within one line (e.g. a self-closing `<Property .../>`) | `Config\RepairReplaceCustom.json` | `-PathRepairReplace` | `{ "Search": "<literal text>", "Replace": "<text>" }` |

`-PathRepairQualifier` is intentionally unused (`''`); don't add a third file unless asked.

## Rules
- **Simple:** when a line matches `Search`, that line and all following lines are dropped until one matches `End`. `Search`/`End` use `-like` wildcards (`*`). Typical `End` is `*</Element>*`. Make `Search` specific (element type + the grant/name) so it cannot swallow unrelated blocks.
- **Replace:** literal `.Replace()` per line, **no wildcards**. Copy the exact property text from the error or from `BCPModel.xml`, including spacing (`<Property Name="X" Value="Y" />`). Use `""` to blank it.
- The file root is a JSON **array**; escape `"` as `\"`.
- Append new objects; do not reorder or delete existing rules (each fixes a known import failure: KillDatabaseConnection grants, `AutoDrop`, `IsAutomaticIndexCompactionOn`, `QueryStoreCaptureMode="4"`).
- No wiring change is needed in `Import-Bacpac.ps1`; both files are already passed.

## Verify
1. Validate JSON: `pwsh -NoProfile -Command "Get-Content Config\<file>.json -Raw | ConvertFrom-Json"`.
2. Say in the CLAUDE.md "Bacpac model-repair JSON files" section what the new rule removes and why, matching the existing entries' style.
3. Real verification is a bacpac import on a dev VM; tell the user that has not been run.
