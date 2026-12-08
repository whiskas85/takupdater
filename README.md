# TAK.gov Updater — Cross Platform

Versione corrente: vedi `<Version>` in `TakUpdater.csproj` e [CHANGELOG.md](CHANGELOG.md).

Funziona su **Linux (Ubuntu 22.04/24.04)** e **Windows 10/11**.
Il `.csproj` rileva automaticamente il sistema operativo e scarica
il runtime OpenCV corretto — non serve toccare nulla.

---

## Installazione .NET 8

### Linux (Ubuntu)
```bash
sudo apt-get update
sudo apt-get install -y dotnet-sdk-8.0 libopencv-dev
dotnet --version   # deve rispondere 8.0.x
```

### Windows
Scarica e installa da: https://dotnet.microsoft.com/download/dotnet/8.0
(scegli ".NET SDK 8.0 — Windows x64 Installer")

Verifica dal terminale (PowerShell o CMD):
```powershell
dotnet --version
```

---

## Setup progetto

```bash
mkdir ~/takupdater && cd ~/takupdater   # Linux
# oppure
mkdir C:\takupdater && cd C:\takupdater  # Windows

# Copia Program.cs e TakUpdater.csproj in questa cartella, poi:
dotnet restore
```

---

## Comandi disponibili

```bash
# Login + selezione pacchetto + download
dotnet run

# Importa seed TOTP da file immagine (screenshot del QR)
dotnet run -- --setup-totp /percorso/screenshot.png     # Linux
dotnet run -- --setup-totp C:\Users\utente\qr.png       # Windows

# Importa seed TOTP da webcam live
dotnet run -- --setup-totp --camera

# Webcam su indice specifico (se ne hai più di una)
dotnet run -- --setup-totp --camera 1

# Reset credenziali salvate
dotnet run -- --reset
```

---

## Dove viene salvata la config

| Sistema  | Percorso                                      |
|----------|-----------------------------------------------|
| Linux    | `~/.takupdater/config.json`                   |
| Windows  | `C:\Users\<utente>\.takupdater\config.json`   |

Le credenziali e il seed TOTP sono cifrati AES-256.
La chiave è derivata dall'ID univoco della macchina — il file
config è inutile su qualsiasi altro computer.

---

## Webcam non trovata?

```bash
# Linux — verifica indici disponibili
ls /dev/video*

# Prova indice alternativo
dotnet run -- --setup-totp --camera 1
```

Su Windows la webcam 0 è quasi sempre quella integrata/USB principale.

---

## Versioni e rilascio

La versione dell'app è `<Version>` in `TakUpdater.csproj`; ogni rilascio è un tag git `vX.Y.Z`
su GitHub. Per pubblicarne una nuova (da Windows):

```powershell
# 1. aggiungi in CHANGELOG.md la sezione "## [2.2.0] - <data>"
# 2. poi:
.\release.ps1 2.2.0
```

Lo script aggiorna il `.csproj`, compila, fa commit, crea il tag e fa push.

## Aggiornamento automatico dall'app

Scheda **Accesso → Aggiornamento app** (l'intestazione segnala quando c'è una versione nuova):

1. controlla i tag `vX.Y.Z` del repository GitHub (override con `TAK_UPDATE_REPO=utente/repo`);
2. **Scarica e installa**: scarica i sorgenti del tag, li compila sul server (`dotnet publish`),
   prova ad avviare la nuova versione (`--selftest`), salva un backup di quella attuale
   (`~/.takupdater/update/backup-<versione>`) e sostituisce i file dell'app;
3. l'app si chiude e systemd (`Restart=always` nel servizio) la riavvia con la nuova versione;
4. se la nuova versione va in errore all'avvio, ripristina da sola il backup e systemd riavvia
   la versione precedente.

Non servono root né password: basta che l'utente del servizio (es. `takadmin`) sia proprietario
della cartella dell'app (`/opt/takupdater`), come avviene pubblicando con `updateApp.sh`.
Se l'app non gira come servizio systemd i file vengono sostituiti ma il riavvio va fatto a mano.

## Plugin da ATAK (Update Server)

Il TAK Updater pubblica gli APK di ATAK ospitati (scheda ATAK-CIV) come repository leggibile
da ATAK, uno per versione: `https://<server>/takupdater/atak/<X.Y.Z>` (o `.../atak/latest`).
ATAK scarica `product.infz` (indice + icone) e poi gli APK.

**Configurazione automatica (consigliata):** dalla scheda ATAK-CIV scarica il data package di
configurazione (`/takupdater/api/atakrepo/config.zip?version=X.Y.Z`) e aprilo con ATAK: attiva
l'Update Server, imposta l'indirizzo e importa il certificato. Da sbloccati si può anche
pubblicarlo sul TAK Server, insieme al pacchetto delle mappe.

Configurazione manuale, in ATAK:

1. App Mgmt → **Update Server CA**: importa `https://<server>/takupdater/api/ca-truststore.p12`
   (password `atakatak`) — serve una volta, ATAK accetta l'Update Server solo in HTTPS;
2. abilita **Update Server** e inserisci l'indirizzo del repository;
3. aggiorna l'elenco dei plugin.

## Mappe (ATAK-Maps)

Scheda **Mappe**: sorgenti mappa di [ATAK-Maps](https://github.com/joshuafuller/ATAK-Maps) (MIT),
aggiornabili dall'ultima release (area riservata). Gli operatori le aggiungono ad ATAK con un
tocco (`tak://com.atakmap.app/import?url=...`), col QR code o scaricando il data package `.zip`.

## TAK Tracker

Scheda **TAK Tracker**: APK per Android (e guida utente) scaricati da `tak.gov/products/tak-tracker`,
come per TAKX (download diretti con verifica SHA256, cartella `TAKTRACKER/`).

## Novità delle versioni

Da sbloccato, «📰 Salva le novità di tutte le versioni (tak.gov)» (schede prodotto e TAK Server) legge
il riquadro «New in X.Y.Z» di ogni versione su tak.gov e lo salva in `~/.takupdater/whatsnew/<prodotto>/`
(HTML ripulito: solo formattazione e link). Le schede mostrano le novità della versione scelta.
TAK Tracker al momento non pubblica novità su tak.gov.
Aggiornamento automatico un minuto dopo l'avvio e poi ogni 12 ore. La scheda riservata **«📰 Novità»** raccoglie tutto
in un testo unico da copiare per uno strumento di IA (con una domanda modificabile).

## Iconset Softair

Iconset per ATAK/WinTAK/iTAK/TAKX (obiettivi, In/Out Obj, waypoint, recon, spotmap, ingresso,
esfiltrazione, parcheggio): **colore = da fare, grigio con ✓ = fatto**. Generato da
`iconset/make_iconset.py` (`python iconset/make_iconset.py`) e incluso nell'app come risorsa.
Scheda **ATAK**, per ora solo da sbloccato (gli operatori non la vedono): anteprima e download; «📡 Aggiorna il profilo iconset sul
TAK Server» lo pubblica nel Device Profile `TAK Updater - Iconset Softair` (tipo *Connection*,
tutti i gruppi), che il server invia a ogni dispositivo al collegamento.
L'UID dell'iconset è fisso: i marker condivisi puntano a `<UID>/<gruppo>/<file>.png`.

## Caricamento di pacchetti

Da sbloccato, in fondo alle schede ATAK/WinTAK/TAKX: «⬆ Carica nuovi pacchetti». I file finiscono
in `<prodotto>/Plugins/<versione>/` (o `Products/<versione>/`), senza limite di dimensione; per i
plugin di ATAK la versione, se lasciata vuota, si ricava dal plugin (`plugin-api`). Gli APK di
ATAK caricati compaiono anche nell'Update Server.

## Certificato HTTPS

Il certificato del server è firmato dalla CA privata del TAK Updater (`~/.takupdater/ca.pfx`).
Per non avere avvisi installa la CA (`/takupdater/api/ca.crt`) sui dispositivi.
