# PostToolUse hook (Edit|Write): parse-check edited PowerShell files.
# Exit 2 + stderr feeds parse errors back to Claude; silent otherwise.
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json -ErrorAction SilentlyContinue
$file = $payload.tool_input.file_path
if (-not $file -or $file -notmatch '\.(ps1|psm1|psd1)$' -or -not (Test-Path -LiteralPath $file)) { exit 0 }

$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    [Console]::Error.WriteLine("PowerShell syntax errors in ${file}:")
    foreach ($e in $errors) {
        [Console]::Error.WriteLine("  line $($e.Extent.StartLineNumber): $($e.Message)")
    }
    exit 2
}
exit 0
