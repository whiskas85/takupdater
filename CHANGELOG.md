# Changelog

Formato: una sezione `## [X.Y.Z] - data` per versione (la stessa del tag `vX.Y.Z`).
L'app mostra la sezione della nuova versione come note di aggiornamento.

## [2.11.0] - 2026-12-08

### Aggiunto
- Le novità delle versioni si aggiornano **da sole**: un minuto dopo l'avvio dell'app e poi ogni 12 ore,
  per tutti i prodotti (se la sessione tak.gov è scaduta, l'app rifà l'accesso).
- Nuova scheda riservata **«📰 Novità»**: tutte le note di rilascio di tutti i software e di tutte le versioni,
  con le versioni in uso sul server, e un testo unico da copiare (con una domanda modificabile) per chiedere
  a uno strumento di intelligenza artificiale cosa c'è di interessante. Pulsante «🔄 Aggiorna ora da tak.gov».

## [2.10.0] - 2026-12-08

### Aggiunto
- **Novità delle versioni** («New in X.Y.Z» di tak.gov) salvate sul server per tutte le versioni di
  TAK Server, ATAK-CIV, WinTAK-CIV, TAKX-CIV e TAK Tracker (`~/.takupdater/whatsnew/`), ripulite e
  consultabili anche senza tak.gov.
- Schede ATAK, WinTAK, TAKX e TAK Tracker: riquadro «📰 Novità» della versione scelta, visibile anche
  agli operatori; da sbloccato, le novità delle altre versioni e il pulsante «📰 Salva le novità di
  tutte le versioni (tak.gov)».
- Scheda TAK Server: sezione «📰 Novità delle versioni TAK Server» con tutte le versioni salvate.

## [2.9.2] - 2026-12-08

### Modificato
- Se il servizio non può usare sudo, il messaggio indica anche il comando (da eseguire una volta sola via
  SSH) che toglie la riga `CapabilityBoundingSet` dal servizio, così «Installa sul sistema» funziona dal sito.

## [2.9.1] - 2026-12-08

### Corretto
- «Installa sul sistema» e il riavvio del TAK Server, quando l'app gira come servizio systemd con
  `CapabilityBoundingSet` ristretto, non fanno più andare in errore sudo («could not restore to saved
  user id»): l'app riconosce che sudo non può funzionare e mostra il comando da eseguire a mano via SSH.
- Il comando mostrato indica correttamente che tutta la riga gira come root (`sudo bash -c '…'`).

## [2.9.0] - 2026-12-01

### Aggiunto
- Nuova scheda **TAK Tracker**: gli operatori scaricano l'APK per Android (e la guida utente, quando
  tak.gov la pubblica); da sbloccato, «Gestione download TAK Tracker» cerca le versioni su tak.gov e
  scarica i file con verifica SHA256. Funzionano anche eliminazione e caricamento di pacchetti.

### Modificato
- I download diretti da tak.gov (TAKX, TAK Tracker) usano una procedura comune; i file senza versione
  nel nome (es. la guida PDF) vengono associati alla versione da cui sono stati scaricati.

## [2.8.2] - 2026-12-01

### Corretto
- Da bloccato, la versione nell'intestazione non segnala più gli aggiornamenti e non porta più alla
  scheda riservata Accesso: mostra solo il numero di versione.

## [2.8.1] - 2026-12-01

### Modificato
- Scheda ATAK: la sezione «Iconset Softair» per ora è visibile solo a sito sbloccato; gli
  operatori non la vedono. Il profilo iconset sul TAK Server funziona come prima.

## [2.8.0] - 2026-11-30

### Aggiunto
- **Iconset Softair** nella scheda ATAK: obiettivi, In Obj, Out Obj, waypoint, recon e spotmap in
  versione «da fare» (colore) e «fatto» (grigio con ✓), più ingresso, esfiltrazione,
  ingresso/esfiltrazione e parcheggio. Anteprima delle icone e download per tutti.
- Da sbloccato: «📡 Aggiorna il profilo iconset sul TAK Server» crea/aggiorna il Device Profile
  «TAK Updater - Iconset Softair», così ogni dispositivo che si collega riceve l'iconset.
- Da sbloccato: **caricamento di nuovi pacchetti** (plugin o prodotto) nelle schede ATAK, WinTAK e
  TAKX, con avanzamento, scelta della versione e conferma prima di sostituire un file esistente.
  Nessun limite di dimensione; per i plugin di ATAK la versione si ricava dal plugin stesso.

### Modificato
- La pubblicazione dei Device Profile sul TAK Server (mappe, iconset) usa una procedura comune.

## [2.7.12] - 2026-11-30

### Modificato
- Scheda ATAK: le icone di ATAK e dei plugin compaiono direttamente nell'elenco dei download.
- La sezione «Installa e aggiorna i plugin direttamente da ATAK» (configurazione dell'Update Server,
  QR, pubblicazione sul TAK Server) è visibile solo a sito sbloccato: per gli operatori la
  configurazione arriva con il pacchetto di onboarding.
- Pulsanti di download più grandi (blu, adatti al tocco) in tutti gli elenchi: prodotti, plugin,
  onboarding e mappe.

### Corretto
- Il riepilogo del repository conta ATAK come app e non come plugin.

## [2.7.11] - 2026-11-29

### Corretto
- **Installazione dei plugin da ATAK (causa vera)**: con i link assoluti introdotti nella 2.7.8, ATAK 5.8
  non scaricava l'APK con il suo client (okhttp, che si fida della «Update Server CA») ma con un
  downloader che usa i certificati di sistema di Android: l'handshake TLS veniva rifiutato
  («certificate unknown» nella diagnostica, nessuna richiesta dell'APK) e all'installer arrivava un
  file vuoto. Tornati ai link relativi (`apk/<nome>`); il percorso che ATAK costruisce
  (`/atak/5.8.0/5.8.0/apk/<nome>`) ora è servito correttamente.

## [2.7.10] - 2026-11-29

### Corretto
- **Plugin che da ATAK si scaricano ma non si installano**: dal codice di ATAK, il download
  (`GetApkOperation`) non verifica né la lunghezza né lo SHA256 del file ricevuto; se la connessione si
  chiude prima della fine, ATAK passa all'installer di Android un APK troncato («problema con il file
  dell'app»). Chrome invece si accorge dell'interruzione e mette il download «in pausa».
  Il server non chiude più i download lenti o a scatti (Kestrel li interrompeva sotto i 240 B/s,
  frequente con ZeroTier in relay o rete mobile).
- Nel repository ATAK stesso compare come *app* e non come plugin.

### Migliorato
- Diagnostica download: un trasferimento chiuso a metà è segnalato come «INCOMPLETO al N%», con
  l'avviso quando si tratta di un APK chiesto da ATAK.

## [2.7.9] - 2026-11-29

### Corretto
- **«Si è verificato un problema con il file dell'app» installando i plugin da ATAK**: ATAK salva
  gli APK in `atak/support/apks/remote/` e non cancella mai le copie vecchie; i tentativi falliti
  (404) avevano lasciato file rovinati con lo stesso nome, che ATAK continuava a passare
  all'installer. Ora nel repository ogni APK ha un nome legato al contenuto
  (`…-release-<inizio SHA256>.apk`): ATAK lo scarica sempre di nuovo e non riusa file vecchi.
- Il server accetta qualsiasi indirizzo costruito da ATAK sotto `/atak/<versione>/` che finisca con
  il nome di un APK (versione ripetuta, indirizzo assoluto concatenato, nome vecchio o nuovo).

## [2.7.8] - 2026-11-29

### Corretto
- **Installazione dei plugin da ATAK**: ATAK (client okhttp) risolveva male il percorso relativo
  degli APK e chiedeva `/atak/5.8.0/5.8.0/apk/...` (404), quindi l'installazione non partiva.
  Ora `product.inf` contiene l'indirizzo assoluto di ogni APK; il server accetta anche il percorso
  con la versione ripetuta, per i dispositivi che hanno ancora in cache l'indice vecchio.

## [2.7.7] - 2026-11-29

### Corretto
- **Download che restavano «in attesa» su Android**: se nei Download c'è già un file con lo stesso
  nome, Chrome prova `nome (1)`…`nome (100)` e, finiti i nomi, lascia il download in attesa per
  sempre. Ora ogni download degli operatori ha un nome unico con data e ora
  (es. `ATAK-Plugin-datasync-…-release_2026-11-29_132045.apk`): APK e installer, «Scarica tutto»,
  pacchetto mappe, configurazione dell'Update Server, pacchetti di onboarding. Restano invariati
  i nomi usati da ATAK (APK dell'Update Server, mappe XML) e dei certificati.

## [2.7.6] - 2026-11-29

### Aggiunto
- **Diagnostica download** (scheda Accesso): per ogni download mostra client e browser, richiesta
  (anche le riprese `Range`), risposta, byte inviati, durata e interruzioni; registra anche gli
  errori di connessione e di certificato (es. il telefono che rifiuta il certificato del server),
  che avvengono prima della richiesta. Le stesse righe sono nel log del servizio
  (`journalctl -u takupdater`).

## [2.7.5] - 2026-11-29

### Corretto
- **Download che si bloccavano «in pausa» sui telefoni**: il server non rispondeva alle richieste
  `HEAD` (405) e non permetteva di riprendere un download interrotto (`Range`). Ora tutti i download
  (onboarding, APK, «Scarica tutto», mappe, configurazione, certificati) supportano `HEAD`, la ripresa
  (`Range`/`If-Range`) e l'`ETag`.
- I file generati al volo (pacchetto di onboarding, mappe, configurazione, truststore) vengono generati
  una volta e riusati: una ripresa riceve esattamente gli stessi byte (prima cambiavano a ogni richiesta).
- Lo zip «Scarica tutto» non è più generato in streaming senza dimensione: viene costruito una volta in
  una cache su disco (`~/.takupdater/cache`) e servito come file normale, con dimensione e ripresa.

## [2.7.4] - 2026-11-29

### Modificato
- I pacchetti `.zip` della scheda ATAK Onboarding si scaricano con data e ora nel nome
  (es. `TAK_Server_2026-11-29_1032.zip`): sul telefono non si confondono con copie già
  scaricate. Il contenuto non cambia: ATAK riconosce il pacchetto dal manifest (UID e nome
  interni invariati) e un reimport sostituisce il precedente. `&raw=1` mantiene il nome originale.

## [2.7.3] - 2026-11-29

### Corretto
- Il pacchetto di onboarding ATAK attiva anche `deviceProfileEnableOnConnect`: senza questa
  opzione (spenta di default) ATAK non chiede al TAK Server i Device Profile di tipo
  «Connection», quindi le mappe del profilo «TAK Updater - Mappe» non arrivavano.

## [2.7.2] - 2026-11-29

### Corretto
- Collegamento al TAK Server con utente e password (porta 8446): il TAK Server 5.x lì non
  assegna i ruoli con l'autenticazione Basic diretta e risponde 403 con la pagina di login.
  Ora il TAK Updater fa il login come la pagina web (`POST /oauth/token`, grant `password`) e usa
  il token ottenuto (`Authorization: Bearer`), riusandolo fino alla scadenza. Con server senza
  OAuth resta l'autenticazione Basic.
- I reindirizzamenti del TAK Server non vengono più seguiti in silenzio (si perdevano le
  credenziali): l'errore mostra dove reindirizza.

## [2.7.1] - 2026-11-29

### Migliorato
- Errori con **dettaglio completo**: oltre al messaggio generico vengono mostrate tutte le cause
  (TLS, rete, timeout, codice e risposta HTTP). Per il TAK Server viene indicata anche la
  **causa probabile**: porta 8443 che richiede il certificato client (usare la 8446), servizio
  non in ascolto, credenziali errate (401), utente senza ruolo amministratore (403).
- Scheda Login TAK: indicazioni corrette su porta (8446) e ruolo `ROLE_ADMIN` (non il gruppo);
  indirizzo predefinito `https://localhost:8446`.

## [2.7.0] - 2026-11-29

### Aggiunto
- **Mappe inviate in automatico al collegamento**: la gestione mappe crea/aggiorna sul TAK Server
  il Device Profile «TAK Updater - Mappe» di tipo *Connection* per tutti i gruppi
  (`/Marti/api/device/profile`). Il TAK Server invia le mappe a ogni dispositivo che si collega,
  e di nuovo solo quando il profilo cambia.
- **Mappa predefinita** (OpenTopoMap, modificabile): un `.pref` incluso nel profilo e nel
  pacchetto «tutte le mappe» seleziona in ATAK la mappa all'import.

## [2.6.0] - 2026-11-29

### Aggiunto
- Il **pacchetto di collegamento al TAK Server** scaricato dalla scheda ATAK Onboarding include
  ora anche la configurazione dell'Update Server: alle preferenze già presenti vengono aggiunte
  al volo le chiavi dell'Update Server (indirizzo della versione ATAK più recente) e il
  certificato del TAK Updater. Un solo import collega il dispositivo al TAK Server e ai plugin.
  Il file nella cartella di onboarding non viene modificato; iTAK e WinTAK restano invariati;
  `?raw=1` scarica il pacchetto originale.

## [2.5.0] - 2026-11-28

### Aggiunto
- **Configurazione automatica dell'Update Server**: data package scaricabile (scheda ATAK-CIV)
  che, aperto con ATAK, attiva l'Update Server, ne imposta l'indirizzo e importa il certificato
  del TAK Updater in un colpo solo. Anche via link `tak://` e QR code.
- **Pubblicazione sul TAK Server** (area riservata): la configurazione dell'Update Server e il
  pacchetto con tutte le mappe vengono caricati come data package sul TAK Server
  (`/Marti/sync/missionupload`), così gli operatori li trovano in ATAK tra i data package del
  server. Una ripubblicazione sostituisce la precedente.

## [2.4.0] - 2026-11-28

### Aggiunto
- **Update Server per ATAK**: il TAK Updater pubblica i plugin e le app ATAK ospitate come
  repository che ATAK legge da App Mgmt → «Update Server», uno per versione:
  `https://<server>/takupdater/atak/<X.Y.Z>` (o `/atak/latest`). ATAK mostra i plugin, li
  installa e segnala gli aggiornamenti. Nome, package, versione, plugin-api, SDK minimo e icona
  sono letti direttamente dagli APK (nessuno strumento esterno), con SHA256 e cache.
- Scheda **Mappe**: le sorgenti mappa di github.com/joshuafuller/ATAK-Maps (MIT), aggiornabili
  dall'ultima release (riservato). Gli operatori aggiungono ad ATAK una mappa o tutte insieme
  (data package) con un tocco (link `tak://`) o col QR code, oppure scaricano il pacchetto .zip.
- **CA del TAK Updater**: il certificato HTTPS ora è firmato da una CA privata persistente
  (`~/.takupdater/ca.pfx`) invece di essere rigenerato a ogni avvio. Download pubblici della CA:
  truststore per ATAK (`/api/ca-truststore.p12`, password `atakatak`) e `.crt` per telefoni/PC.

### Nota
- Dopo l'aggiornamento il browser mostra una volta un nuovo avviso sul certificato (nuova CA).

## [2.3.0] - 2026-11-27

### Modificato
- Le schede **ATAK-CIV**, **WinTAK** e **TAKX** sono ora la pagina di download per gli operatori,
  libera anche a sito bloccato: mostrano la versione più recente ospitata sul server con il
  prodotto e l'elenco dei plugin (nomi leggibili, ricerca), più le altre versioni a scelta.
- Quando il sito è sbloccato, nella stessa scheda compare la **gestione**: ricerca e download da
  tak.gov, eliminazione di una versione o di tutte quelle vecchie, eliminazione dei singoli file.
- Rimossa la scheda «Prodotti & Plugin», sostituita dalle schede prodotto.

### Aggiunto
- **Scarica tutto**: prodotto + plugin di una versione in un unico file `.zip`.

## [2.2.1] - 2026-11-27

### Corretto
- L'aggiornamento automatico non usa più sudo: dentro il servizio sudo non può funzionare
  (`CapabilityBoundingSet` del servizio; sudo-rs andava in errore «could not restore to saved
  user id»). Ora l'app sostituisce da sé i propri file (atomicamente), poi si chiude e systemd
  la riavvia. Nessuna password richiesta.
- Prima della sostituzione la nuova versione viene avviata in prova (`--selftest`); se poi va in
  errore all'avvio, ripristina automaticamente la versione precedente.

## [2.2.0] - 2026-11-27

### Modificato
- Pagina **Prodotti & Plugin** riorganizzata: una scheda per prodotto (ATAK-CIV, WinTAK-CIV,
  TAKX-CIV) e, dentro, i file raggruppati per versione con i rispettivi prodotti e plugin.
  La versione più recente è aperta, quelle vecchie sono chiuse e segnalate.

### Aggiunto
- **Elimina versione**: cancella in un colpo tutti i file di una versione (prodotti e plugin).
- **Tieni solo l'ultima**: elimina tutte le versioni vecchie di un prodotto.
- La versione di ogni file è riconosciuta dal nome (es. `...-5.7.0-civ-release.apk`,
  `...-5.8.0.146.wpk`, cartelle `UAS_Tool_5.8.0/`); i plugin senza versione restano a parte.
  Le eliminazioni sono riservate (sito sbloccato).

## [2.1.2] - 2026-11-27

### Modificato
- Le pagine dell'app sono servite con `Cache-Control: no-store`: il browser mostra
  sempre la versione installata (niente pagine vecchie in cache dopo un aggiornamento).
- Release di prova dell'aggiornamento automatico da GitHub.

## [2.1.1] - 2026-11-27

### Corretto
- L'app parte anche su server con solo .NET 10 (`RollForward=Major`): prima il servizio
  andava in crash all'avvio con codice 150 (runtime .NET 8 non trovato).
- `deploy.ps1` copia tutti i file con un solo `scp` (password SSH chiesta una volta).

## [2.1.0] - 2026-11-27

### Aggiunto
- Scheda **TAKX**: scelta versione, download degli installer Windows/Linux e delle
  risorse SDK da tak.gov con verifica SHA256 (file in `<download>/TAKX`).
- Sezioni TAKX nella pagina «Prodotti & Plugin».
- **Aggiornamento automatico** dell'app da GitHub (scheda Accesso → «Aggiornamento app»):
  controlla i tag `vX.Y.Z`, scarica i sorgenti, li compila sul server, sostituisce l'app,
  riavvia il servizio e ripristina la versione precedente se la nuova non parte.
- Versione dell'app mostrata nell'intestazione, con avviso quando ne esiste una nuova.
- Versioning: `<Version>` nel `.csproj`, `CHANGELOG.md` e script `release.ps1`.

## [2.0.0]

- Prima versione pubblicata: download TAK Server, loadout ATAK-CIV e WinTAK,
  ATAK Onboarding, protezione sito, gestione login del TAK Server.
