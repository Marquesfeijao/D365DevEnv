# PreToolUse hook (Edit|Write): block edits to runtime state, binaries and vendored scripts.
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json -ErrorAction SilentlyContinue
$file = $payload.tool_input.file_path
if (-not $file) { exit 0 }

$p = $file -replace '\\', '/'
$protected = @(
    '/Logs/',
    '/__blobstorage__/',
    '/__azurite_db_blob[^/]*$',
    '/secedit\.[^/]+$',
    '/Addin/[^/]+\.(dll|exe|pdb)$',
    '/DeployablePackages/',
    '/dotnet-install\.ps1$',
    '/\.vscode/Logs/'
)
foreach ($pattern in $protected) {
    if ($p -match $pattern) {
        [Console]::Error.WriteLine("Blocked: '$file' is runtime state, a binary or a vendored script (see CLAUDE.md). Ask the user before changing it.")
        exit 2
    }
}
exit 0
