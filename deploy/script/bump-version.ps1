# Alza la versione dell'applicazione e la pubblica: aggiorna i moduli (pom.xml e package.json), genera l'elenco delle
# dipendenze, crea il commit e il tag annotato vX.Y.Z, li pubblica su origin e crea la release su GitHub con le note
# generate e l'elenco delle dipendenze in allegato. Il push del tag avvia il workflow Release (CI, immagini su GHCR).
# Script standard di tutte le applicazioni: cambia solo il blocco "Configurazione" (vedi platform-3, docs/architecture.md).
#
# Uso:        .\deploy\script\bump-version.ps1 X.Y.Z
#             .\deploy\script\bump-version.ps1 X.Y.Z -DryRun    (controlli, bump e dipendenze, poi annulla: non pubblica nulla)
# Requisiti: git, gh (autenticato con `gh auth login`), JDK 21 e Maven (o il wrapper mvnw del modulo).
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Version,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot/_invoke-checked.ps1"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Versione non valida: '$Version' (atteso X.Y.Z)"
}
$tag = "v$Version"

# --- Configurazione ---------------------------------------------------------------------------------------------
$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
# Dir: radice del repository; Maven e Npm: cartelle dei moduli rispetto alla radice
$repositories = @(
    @{ Dir = $root; Maven = @("."); Npm = @() }
)
# --- Fine della configurazione ----------------------------------------------------------------------------------

# Comando Maven di un modulo: il wrapper se c'e', altrimenti mvn
function Get-Maven([string]$moduleDir) {
    $onWindows = $env:OS -eq "Windows_NT"
    $wrapper = if ($onWindows) { "mvnw.cmd" } else { "mvnw" }
    if (Test-Path (Join-Path $moduleDir $wrapper)) {
        if ($onWindows) { return ".\mvnw.cmd" } else { return "./mvnw" }
    }
    return "mvn"
}

# Scrive la versione nel package.json (solo la riga "version", il resto del file resta com'e')
function Set-PackageVersion([string]$packageJson, [string]$newVersion) {
    $content = [System.IO.File]::ReadAllText($packageJson)
    $regex = New-Object System.Text.RegularExpressions.Regex('("version"\s*:\s*")[^"]*(")')
    $updated = $regex.Replace($content, '${1}' + $newVersion + '${2}', 1)
    [System.IO.File]::WriteAllText($packageJson, $updated, (New-Object System.Text.UTF8Encoding $false))
    if ((Get-Content $packageJson -Raw | ConvertFrom-Json).version -ne $newVersion) {
        throw "Versione non aggiornata in $packageJson"
    }
}

# Controlli prima di toccare qualcosa: ogni repository su main, pulito, allineato a origin e con il tag libero
foreach ($repo in $repositories) {
    Push-Location $repo.Dir
    try {
        $branch = git rev-parse --abbrev-ref HEAD
        if ($branch -ne "main") { throw "$($repo.Dir) non e' su main (branch: $branch)" }
        if (git status --porcelain) { throw "$($repo.Dir) ha modifiche non committate" }
        Invoke-Checked { git fetch --quiet --tags origin main }
        if ((git rev-parse HEAD) -ne (git rev-parse origin/main)) { throw "$($repo.Dir) non e' allineato a origin/main" }
        if (git tag --list $tag) { throw "Il tag $tag esiste gia' in $($repo.Dir)" }
        if (git ls-remote --tags origin "refs/tags/$tag") { throw "Il tag $tag esiste gia' su origin ($($repo.Dir))" }
    }
    finally { Pop-Location }
}

Write-Host "Versione: $Version"

foreach ($repo in $repositories) {
    Push-Location $repo.Dir
    try {
        $files = @()
        $assets = @()

        # Moduli Maven: versione nel pom e elenco delle dipendenze (in target/, non committato, da allegare alla release)
        foreach ($module in $repo.Maven) {
            $moduleDir = Join-Path $repo.Dir $module
            Push-Location $moduleDir
            try {
                $mvn = Get-Maven $moduleDir
                Invoke-Checked { & $mvn -q -B versions:set "-DnewVersion=$Version" "-DgenerateBackupPoms=false" }
                Invoke-Checked { & $mvn -q -B dependency:tree "-DoutputFile=target/release/dependencies-tree.txt" }
                Invoke-Checked { & $mvn -q -B dependency:list "-DoutputFile=target/release/dependencies-list.txt" "-Dsort=true" }
            }
            finally { Pop-Location }
            $files += (Join-Path $moduleDir "pom.xml")
            $assets += (Join-Path $moduleDir "target/release/dependencies-tree.txt")
            $assets += (Join-Path $moduleDir "target/release/dependencies-list.txt")
        }

        # Moduli npm: versione nel package.json
        foreach ($module in $repo.Npm) {
            $packageJson = Join-Path (Join-Path $repo.Dir $module) "package.json"
            Set-PackageVersion $packageJson $Version
            $files += $packageJson
        }

        if ($DryRun) {
            Write-Host "DryRun in $($repo.Dir): file modificati dal bump"
            Invoke-Checked { git diff --stat }
            Invoke-Checked { git checkout -- . }
            continue
        }

        foreach ($file in $files) { Invoke-Checked { git add $file } }
        Invoke-Checked { git commit -m $tag }
        Invoke-Checked { git tag -a $tag -m $tag }
        Invoke-Checked { git push origin main }
        Invoke-Checked { git push origin $tag }
        if ($assets.Count -gt 0) {
            Invoke-Checked { gh release create $tag --title $tag --generate-notes @assets }
        }
        else {
            Invoke-Checked { gh release create $tag --title $tag --generate-notes }
        }
    }
    finally { Pop-Location }
}

if ($DryRun) {
    Write-Host "DryRun terminato: nessuna modifica, nessun tag, nessuna release."
    return
}

Write-Host "Versione $Version pubblicata: commit, tag e release $tag."
Write-Host "Controllare che il workflow del tag sia verde."
