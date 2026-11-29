# =============================================================================
#  release.ps1 — pubblica una nuova versione dell'app su GitHub.
#
#  Uso:   .\release.ps1 2.2.0
#
#  1. aggiungi prima in CHANGELOG.md la sezione "## [2.2.0] - <data>"
#  2. lo script aggiorna <Version> nel .csproj, compila, fa commit,
#     crea il tag v2.2.0 e fa push di branch e tag.
#  Le app installate vedranno la nuova versione in «Aggiornamento app».
# =============================================================================
param(
  [Parameter(Mandatory = $true)][string]$Version
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Versione non valida '$Version': usa X.Y.Z" }
$tag = "v$Version"
if (git tag -l $tag) { throw "Il tag $tag esiste già." }

$changelog = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "CHANGELOG.md"))
if ($changelog -notmatch "(?m)^##\s*\[$([regex]::Escape($Version))\]") {
  throw "Aggiungi prima in CHANGELOG.md la sezione '## [$Version] - $(Get-Date -Format yyyy-MM-dd)'."
}

$proj = Join-Path $PSScriptRoot "TakUpdater.csproj"
$xml  = [IO.File]::ReadAllText($proj)
$xml  = [regex]::Replace($xml, '<Version>[^<]*</Version>', "<Version>$Version</Version>")
[IO.File]::WriteAllText($proj, $xml)

Write-Host "==> Build di verifica" -ForegroundColor Cyan
dotnet build -nologo -v q
if ($LASTEXITCODE -ne 0) { throw "Build fallita: rilascio annullato." }

Write-Host "==> Commit, tag $tag e push" -ForegroundColor Cyan
# git scrive avvisi (es. LF/CRLF) su stderr: con "Stop" PowerShell 5.1 li tratterebbe come errori.
# Da qui in poi contano solo i codici di uscita ($LASTEXITCODE).
$ErrorActionPreference = "Continue"
git add -A
git commit -m "Release $tag"
if ($LASTEXITCODE -ne 0) { throw "Commit fallito." }
git tag -a $tag -m "TAK Updater $Version"
git push origin HEAD
git push origin $tag
if ($LASTEXITCODE -ne 0) { throw "Push fallito." }

Write-Host "==> Pubblicata la versione $Version" -ForegroundColor Green
