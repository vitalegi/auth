# Esegue un comando esterno e si ferma se fallisce.
# $ErrorActionPreference = "Stop" non basta: non intercetta l'exit code dei programmi esterni (docker, mvn, pnpm, git, gh).
# Funziona anche con Windows PowerShell 5.1. Si include con: . "$PSScriptRoot/_invoke-checked.ps1"
function Invoke-Checked([scriptblock]$command) {
    & $command
    if ($LASTEXITCODE -ne 0) { throw "Comando fallito (exit $LASTEXITCODE): $command" }
}
