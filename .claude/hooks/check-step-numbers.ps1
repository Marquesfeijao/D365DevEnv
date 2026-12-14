# PostToolUse hook (Edit|Write): sanity-check step numbering in the 1-18 provisioning chain.
# Non-blocking: reports duplicates / out-of-range steps as additionalContext (exit 0). Gaps are ignored (steps 4-8, 11-12 are reserved).
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json -ErrorAction SilentlyContinue
$file = $payload.tool_input.file_path
if (-not $file -or $file -notmatch '(WindowsSetup|InstallUpdateApps|DBSetup)\.ps1$') { exit 0 }

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$chain = 'WindowsSetup.ps1', 'InstallUpdateApps.ps1', 'DBSetup.ps1'
$seen = @{}
$warnings = @()

foreach ($name in $chain) {
    $path = Join-Path $root $name
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $text = Get-Content -LiteralPath $path -Raw
    $steps = [regex]::Matches($text, 'if\s*\(\s*\$SetStepNumber\s+-eq\s+(\d+)\s*\)') | ForEach-Object { [int]$_.Groups[1].Value }
    $range = [regex]::Match($text, 'Confirm-StepNumber[^\r\n]*-MinStep\s+(\d+)\s+-MaxStep\s+(\d+)')
    $min = [int]$range.Groups[1].Value; $max = [int]$range.Groups[2].Value

    foreach ($s in ($steps | Select-Object -Unique)) {
        if ($range.Success -and ($s -lt $min -or $s -gt $max)) { $warnings += "${name}: step $s is outside its declared range $min-$max." }
        if ($seen.ContainsKey($s)) { $warnings += "Step $s is used in both $($seen[$s]) and $name." } else { $seen[$s] = $name }
    }
}
if ($warnings) {
    @{ hookSpecificOutput = @{ hookEventName = "PostToolUse"; additionalContext = "Step-number check: " + ($warnings -join " ") } } | ConvertTo-Json -Depth 4 -Compress
}
exit 0
