# =============================================================================
#  deploy.ps1 — eseguito su WINDOWS.
#  Copia i sorgenti aggiornati sul server e lancia la pubblicazione + riavvio.
#
#  Uso:   .\deploy.ps1
#         .\deploy.ps1 -RemoteHost 10.147.19.5 -RemoteUser takadmin
#
#  Richiede il client OpenSSH (incluso in Windows 10/11: ssh, scp).
# =============================================================================
param(
  [string]$RemoteUser = "takadmin",
  [string]$RemoteHost = "10.147.19.5",
  [string]$RemoteDir  = "/home/takadmin/takupdater",
  [string]$LocalDir   = $PSScriptRoot
)

$ErrorActionPreference = "Stop"
$dest = "$RemoteUser@$RemoteHost"

# Solo i file sorgente (niente bin/obj/publish: si ricompila sul server).
$files = @("Program.cs", "ApkReader.cs", "AtakRepo.cs", "Certs.cs", "MapsRepo.cs", "TakPublish.cs", "Downloads.cs", "Diag.cs", "Iconset.cs", "Uploads.cs", "WhatsNew.cs", "TakUpdater.csproj", "takupdater.sh", "updateApp.sh", "logo.png", "README.md", "CHANGELOG.md")

Write-Host "==> Copia sorgenti su ${dest}:$RemoteDir" -ForegroundColor Cyan
# Un solo scp per tutti i file: la password SSH viene chiesta una volta sola.
$paths = @()
foreach ($f in $files) {
    $p = Join-Path $LocalDir $f
    if (Test-Path $p) { Write-Host "    - $f"; $paths += $p }
}
# cartella iconset/ (zip incluso nell'app come risorsa): copiata con lo stesso scp
$iconDir = Join-Path $LocalDir "iconset"
if (Test-Path $iconDir) { Write-Host "    - iconset/"; $paths += $iconDir }
scp -r @paths "${dest}:$RemoteDir/"
if ($LASTEXITCODE -ne 0) { throw "scp fallito" }

Write-Host "==> Pubblicazione + riavvio sul server" -ForegroundColor Cyan
# -t alloca un TTY: serve a 'sudo' (in updateApp.sh) per chiedere la password.
# Normalizza i fine-riga degli script (creati su Windows = CRLF) e lancia l'update.
ssh -t $dest "cd '$RemoteDir' && sed -i 's/\r`$//' updateApp.sh takupdater.sh && bash updateApp.sh"
if ($LASTEXITCODE -ne 0) { throw "Aggiornamento remoto fallito" }

Write-Host "==> Fatto. App: https://$RemoteHost/takupdater" -ForegroundColor Green
