// =============================================================================
//  TakPublish — data package di configurazione per ATAK e pubblicazione sul TAK Server.
//
//  • Configurazione automatica: data package con un file .pref che ATAK applica
//    all'import (abilita l'Update Server e ne imposta l'indirizzo) e con la CA del
//    TAK Updater (.p12), che ATAK importa da sé come «Update Server CA»
//    (chiavi updateServerCaLocation / updateServerCaPassword).
//  • TAK Server: carica i data package (configurazione, mappe) come
//    "Mission Package" (POST /Marti/sync/missionupload): gli operatori li trovano
//    in ATAK tra i data package del server, senza problemi di certificato.
//    Un pacchetto con lo stesso nome+autore viene prima eliminato (/Marti/sync/delete).
// =============================================================================
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

static partial class Engine
{
    const string TakCreatorUid = "takupdater";

    // Indirizzo con cui i dispositivi raggiungono il TAK Updater (quello usato dal browser).
    static string PublicBase(HttpContext ctx) => $"https://{ctx.Request.Host}/takupdater";

    static string Esc(string s) => System.Security.SecurityElement.Escape(s) ?? "";

    static byte[] BuildDataPackage(string uid, string name, bool importOnReceive, IEnumerable<(string entry, byte[] data)> files)
    {
        var list = files.ToList();
        using var ms = new MemoryStream();
        using (var za = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            var man = new StringBuilder();
            man.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<MissionPackageManifest version=\"2\">\n   <Configuration>\n")
               .Append($"      <Parameter name=\"uid\" value=\"{Esc(uid)}\"/>\n")
               .Append($"      <Parameter name=\"name\" value=\"{Esc(name)}\"/>\n")
               .Append(importOnReceive ? "      <Parameter name=\"onReceiveImport\" value=\"true\"/>\n" : "")
               .Append("      <Parameter name=\"onReceiveDelete\" value=\"false\"/>\n   </Configuration>\n   <Contents>\n");
            foreach (var (entry, _) in list) man.Append($"      <Content ignore=\"false\" zipEntry=\"{Esc(entry)}\"/>\n");
            man.Append("   </Contents>\n</MissionPackageManifest>\n");
            using (var w = new StreamWriter(za.CreateEntry("MANIFEST/manifest.xml").Open(), new UTF8Encoding(false))) w.Write(man.ToString());
            foreach (var (entry, data) in list) { using var s = za.CreateEntry(entry).Open(); s.Write(data); }
        }
        return ms.ToArray();
    }

    // Data package che configura l'Update Server di ATAK (URL + certificato).
    static byte[] BuildUpdateConfigPackage(string repoUrl, string ver)
    {
        var p12 = new X509Certificate2Collection(new X509Certificate2(LoadOrCreateCa().RawData))
                      .Export(X509ContentType.Pkcs12, TruststorePassword)!;
        var pref =
            "<?xml version='1.0' standalone='yes'?>\n<preferences>\n" +
            "  <preference version=\"1\" name=\"com.atakmap.app_preferences\">\n" +
            "    <entry key=\"appMgmtEnableUpdateServer\" class=\"class java.lang.Boolean\">true</entry>\n" +
            $"    <entry key=\"atakUpdateServerUrl\" class=\"class java.lang.String\">{Esc(repoUrl)}</entry>\n" +
            "    <entry key=\"updateServerCaLocation\" class=\"class java.lang.String\">cert/takupdater-ca.p12</entry>\n" +
            $"    <entry key=\"updateServerCaPassword\" class=\"class java.lang.String\">{TruststorePassword}</entry>\n" +
            "  </preference>\n</preferences>\n";
        // UID stabile per versione: reimportandolo si sostituisce il precedente.
        var uid = new Guid(MD5.HashData(Encoding.UTF8.GetBytes("takupdater-updateserver-" + ver))).ToString();
        return BuildDataPackage(uid, $"TAK Updater - Update Server ATAK {ver}", false, new[]
        {
            ("certs/takupdater-ca.p12", p12),
            ("certs/takupdater-updateserver.pref", new UTF8Encoding(false).GetBytes(pref)),
        });
    }

    // ── Pacchetto di collegamento al TAK Server (onboarding) + Update Server ──────
    // Sezioni di onboarding per ATAK (Android); iTAK e WinTAK restano invariati.
    static bool IsAtakSection(string? section)
    {
        var s = (section ?? "").ToLowerInvariant();
        return s.Contains("atak") || s.Contains("android");
    }

    static string ReadEntryText(ZipArchiveEntry e)
    {
        using var r = new StreamReader(e.Open(), Encoding.UTF8);
        return r.ReadToEnd();
    }

    // Aggiunge alle preferenze ATAK le chiavi dell'Update Server (sostituendo quelle presenti).
    static string? InjectUpdateServerPrefs(string xml, string repoUrl)
    {
        System.Xml.Linq.XDocument doc;
        try { doc = System.Xml.Linq.XDocument.Parse(xml); } catch { return null; }
        var root = doc.Root;
        if (root is null || root.Name.LocalName != "preferences") return null;
        var app = root.Elements("preference").FirstOrDefault(e =>
            (string?)e.Attribute("name") is "com.atakmap.app_preferences" or "com.atakmap.civ_preferences");
        if (app is null)
        {
            app = new System.Xml.Linq.XElement("preference",
                new System.Xml.Linq.XAttribute("version", "1"), new System.Xml.Linq.XAttribute("name", "com.atakmap.app_preferences"));
            root.Add(app);
        }
        void Set(string key, string cls, string val)
        {
            app.Elements("entry").Where(e => (string?)e.Attribute("key") == key).Remove();
            app.Add(new System.Xml.Linq.XElement("entry",
                new System.Xml.Linq.XAttribute("key", key), new System.Xml.Linq.XAttribute("class", cls), val));
        }
        Set("appMgmtEnableUpdateServer", "class java.lang.Boolean", "true");
        Set("atakUpdateServerUrl", "class java.lang.String", repoUrl);
        Set("updateServerCaLocation", "class java.lang.String", "cert/takupdater-ca.p12");
        Set("updateServerCaPassword", "class java.lang.String", TruststorePassword);
        // ATAK chiede i Device Profile "Connection" (es. mappe) solo se questa opzione è attiva (default: no)
        Set("deviceProfileEnableOnConnect", "class java.lang.Boolean", "true");
        return "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\n" + root.ToString() + "\n";
    }

    // Copia del pacchetto di onboarding con la configurazione dell'Update Server aggiunta:
    // chiavi nel .pref esistente + CA del TAK Updater (certs/takupdater-ca.p12) nel manifest.
    // null = pacchetto non riconosciuto o nessun APK da offrire (si serve l'originale).
    static async Task<byte[]?> InjectUpdateServerAsync(string zipPath, string baseUrl)
    {
        var (ver, _, _) = await RepoSetAsync("latest");
        if (ver is null) return null;

        using var src = ZipFile.OpenRead(zipPath);
        static string N(ZipArchiveEntry e) => e.FullName.Replace('\\', '/');
        var man = src.Entries.FirstOrDefault(e => N(e).EndsWith("MANIFEST/manifest.xml", StringComparison.OrdinalIgnoreCase));
        if (man is null) return null;
        var rootDir = N(man)[..^"MANIFEST/manifest.xml".Length];          // es. "ATAK/" o ""
        var pref = src.Entries.FirstOrDefault(e => N(e).StartsWith(rootDir, StringComparison.Ordinal)
                                                && e.Name.EndsWith(".pref", StringComparison.OrdinalIgnoreCase)
                                                && ReadEntryText(e).Contains("<preferences"));
        if (pref is null) return null;

        var manText = ReadEntryText(man);
        var close = manText.LastIndexOf("</Contents>", StringComparison.Ordinal);
        if (close < 0) return null;
        const string caRel = "certs/takupdater-ca.p12";
        if (!manText.Contains(caRel))
            manText = manText[..close] + $"  <Content ignore=\"false\" zipEntry=\"{caRel}\"/>\n  " + manText[close..];
        var prefText = InjectUpdateServerPrefs(ReadEntryText(pref), $"{baseUrl}/atak/{ver}");
        if (prefText is null) return null;
        var p12 = new X509Certificate2Collection(new X509Certificate2(LoadOrCreateCa().RawData))
                      .Export(X509ContentType.Pkcs12, TruststorePassword)!;

        using var ms = new MemoryStream();
        using (var dst = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            foreach (var e in src.Entries)
            {
                var name = N(e);
                if (name == rootDir + caRel) continue;                       // la riscriviamo sotto
                var ne = dst.CreateEntry(e.FullName);
                ne.LastWriteTime = e.LastWriteTime;
                if (e.Name.Length == 0) continue;                            // cartella
                using var w = ne.Open();
                if (e == man || e == pref)
                {
                    var bytes = new UTF8Encoding(false).GetBytes(e == man ? manText : prefText);
                    w.Write(bytes);
                }
                else { using var r = e.Open(); r.CopyTo(w); }
            }
            using (var w = dst.CreateEntry(rootDir + caRel).Open()) w.Write(p12);
        }
        return ms.ToArray();
    }

    // Download pubblico per gli operatori: /api/atakrepo/config.zip?version=5.8.0
    public static async Task<IResult> RepoConfigPackageAsync(HttpContext ctx, string? version)
    {
        var ver = string.IsNullOrEmpty(version) ? "latest" : version!;
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (v, _, _) = await RepoSetAsync(ver);
        if (v is null) return Results.NotFound();
        var data = Generated($"cfg|{v}|{PublicBase(ctx)}", () => BuildUpdateConfigPackage($"{PublicBase(ctx)}/atak/{v}", v));
        return DownloadBytes(data, "application/zip", Stamped($"TAKUpdater-UpdateServer-ATAK-{v}.zip"));
    }

    // ── Pubblicazione sul TAK Server ──────────────────────────────────────────────
    static async Task<(bool ok, string message)> TakUploadPackageAsync(string filename, byte[] data)
    {
        if (TakAdminCreds().user is null) return (false, "Configura prima la connessione al TAK Server (scheda «Login TAK»).");

        // 1) elimina la versione precedente pubblicata da noi (stesso nome): il server rifiuta i duplicati
        var removed = 0;
        try
        {
            var q = $"/Marti/sync/search?keywords=missionpackage&name={Uri.EscapeDataString(filename)}";
            using var sr = await TakHttp.SendAsync(TakReq(HttpMethod.Get, q));
            if (sr.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await sr.Content.ReadAsStringAsync());
                if (doc.RootElement.TryGetProperty("results", out var results) && results.ValueKind == JsonValueKind.Array)
                    foreach (var r in results.EnumerateArray())
                    {
                        string? Get(string k) => r.EnumerateObject().FirstOrDefault(p => p.Name.Equals(k, StringComparison.OrdinalIgnoreCase)).Value is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;
                        if (Get("Name") != filename || Get("CreatorUid") != TakCreatorUid || Get("Hash") is not { Length: > 0 } hash) continue;
                        using var dr = await TakHttp.SendAsync(TakReq(HttpMethod.Get, $"/Marti/sync/delete?hash={Uri.EscapeDataString(hash)}"));
                        if (dr.IsSuccessStatusCode) removed++;
                    }
            }
        }
        catch { /* se la ricerca fallisce proviamo comunque il caricamento */ }

        // 2) carica il nuovo pacchetto
        var sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var req = TakReq(HttpMethod.Post,
            $"/Marti/sync/missionupload?hash={sha}&filename={Uri.EscapeDataString(filename)}&creatorUid={TakCreatorUid}");
        var form = new MultipartFormDataContent();
        var part = new ByteArrayContent(data);
        part.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-zip-compressed");
        form.Add(part, "assetfile", filename);
        req.Content = form;
        try
        {
            using var resp = await TakHttp.SendAsync(req);
            var body = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return (false, "TAK Server: " + TakHttpErr(resp, body));
            return (true, (removed > 0 ? "Sostituito" : "Pubblicato") + $" «{filename}» sul TAK Server.");
        }
        catch (Exception ex) { return (false, TakErr(ex)); }
    }

    // ── Mappa predefinita ─────────────────────────────────────────────────────────
    static string MapsDefaultPath => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "maps-default.txt");
    public static string MapsDefault()
    {
        try { if (File.Exists(MapsDefaultPath)) { var v = File.ReadAllText(MapsDefaultPath).Trim(); if (v.Length > 0) return v; } } catch { }
        return "OpenTopoMap";
    }
    public static IResult SetMapsDefault(TextDto? dto)
    {
        var name = (dto?.Text ?? "").Trim();
        if (name.Length == 0 || name.Length > 200) return Results.Json(new { ok = false, error = "Nome mappa non valido." });
        File.WriteAllText(MapsDefaultPath, name);
        return Results.Json(new { ok = true, name });
    }

    // .pref che seleziona la mappa predefinita: ATAK, alla modifica di
    // MobileLayerSelectionAdapter.selected, passa al layer "Mobile" e seleziona la
    // mappa (con un breve ritardo, pensato proprio per le sorgenti appena importate).
    static byte[] DefaultMapPref(string mapName) => new UTF8Encoding(false).GetBytes(
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\n<preferences>\n" +
        "  <preference version=\"1\" name=\"com.atakmap.app_preferences\">\n" +
        $"    <entry key=\"MobileLayerSelectionAdapter.selected\" class=\"class java.lang.String\">{Esc(mapName)}</entry>\n" +
        "    <entry key=\"lastViewedLayer.active\" class=\"class java.lang.String\">Mobile</entry>\n" +
        $"    <entry key=\"lastViewedLayer.name\" class=\"class java.lang.String\">{Esc(mapName)}</entry>\n" +
        "    <entry key=\"lastViewedLayer.autoselect\" class=\"class java.lang.Boolean\">false</entry>\n" +
        "  </preference>\n</preferences>\n");

    // ── Device Profile del TAK Server: mappe inviate ai dispositivi al collegamento ─
    // Profilo di tipo "Connection" per tutti i gruppi: il TAK Server lo invia a ogni
    // dispositivo che si collega (e di nuovo solo quando il profilo cambia).
    const string MapsProfileName = "TAK Updater - Mappe";

    static async Task<JsonDocument?> TakJsonAsync(HttpMethod m, string path)
    {
        using var r = await TakHttp.SendAsync(TakReq(m, path));
        if (!r.IsSuccessStatusCode) return null;
        var txt = await r.Content.ReadAsStringAsync();
        try { return JsonDocument.Parse(txt); } catch { return null; }
    }

    public static async Task<IResult> TakMapsProfileAsync()
    {
        if (TakAdminCreds().user is null)
            return Results.Json(new { ok = false, error = "Configura prima la connessione al TAK Server (scheda «Login TAK»)." });
        var maps = MapList();
        if (maps.Count == 0) return Results.Json(new { ok = false, error = "Nessuna mappa: aggiornale prima da GitHub." });
        var def = MapsDefault();
        var defMap = maps.FirstOrDefault(m => m.Name.Equals(def, StringComparison.OrdinalIgnoreCase));
        var uploads = new List<(string name, byte[] data)>();
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in maps)
        {
            var fn = Path.GetFileName(m.Rel);
            if (!used.Add(fn)) { fn = m.Group + "_" + fn; used.Add(fn); }
            uploads.Add((fn, File.ReadAllBytes(Path.Combine(MapsDir, m.Rel))));
        }
        if (defMap is not null) uploads.Add(("takupdater-mappa-predefinita.pref", DefaultMapPref(defMap.Name)));

        var (ok, errors, fatal) = await TakProfilePushAsync(MapsProfileName, uploads);
        if (fatal is not null) return Results.Json(new { ok = false, error = fatal });
        var msg = $"Profilo «{MapsProfileName}» aggiornato: {ok - (defMap is null ? 0 : 1)} mappe"
                + (defMap is null ? $" (mappa predefinita «{def}» non trovata tra le mappe)" : $", predefinita «{defMap.Name}»")
                + ". Verrà inviato ai dispositivi al prossimo collegamento.";
        return Results.Json(new { ok = errors.Count == 0, message = msg, error = errors.Count > 0 ? string.Join("; ", errors.Take(5)) : null });
    }

    // Crea/aggiorna sul TAK Server un Device Profile di tipo "Connection" (attivo, tutti i gruppi)
    // e ne sostituisce i file: il server li invia come data package ai dispositivi che si collegano.
    // Ritorna i file caricati, gli errori per file e l'eventuale errore bloccante.
    static async Task<(int ok, List<string> errors, string? fatal)> TakProfilePushAsync(string profile, List<(string name, byte[] data)> uploads)
    {
        var p = "/Marti/api/device/profile/" + Uri.EscapeDataString(profile);
        var errors = new List<string>();
        try
        {
            // 1) crea il profilo (se esiste già il server risponde 200)
            using (var cr = await TakHttp.SendAsync(TakReq(HttpMethod.Post, p)))
                if (!cr.IsSuccessStatusCode)
                    return (0, errors, "TAK Server, creazione profilo: " + TakHttpErr(cr, await cr.Content.ReadAsStringAsync()));

            // 2) tipo "Connection", attivo, per tutti i gruppi
            using (var doc = await TakJsonAsync(HttpMethod.Get, p))
            {
                if (doc is null || !doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object)
                    return (0, errors, "TAK Server: profilo non leggibile dopo la creazione.");
                var node = System.Text.Json.Nodes.JsonNode.Parse(data.GetRawText())!.AsObject();
                node["type"] = "Connection";
                node["active"] = true;
                node["applyOnConnect"] = true;
                node["applyOnEnrollment"] = false;
                node["groupNames"] = new System.Text.Json.Nodes.JsonArray("APPLY_TO_ALL_GROUPS");
                var put = TakReq(HttpMethod.Put, p);
                put.Content = new StringContent(node.ToJsonString(), Encoding.UTF8, "application/json");
                using var ur = await TakHttp.SendAsync(put);
                if (!ur.IsSuccessStatusCode)
                    return (0, errors, "TAK Server, aggiornamento profilo: " + TakHttpErr(ur, await ur.Content.ReadAsStringAsync()));
            }

            // 3) sostituisce i file del profilo
            using (var files = await TakJsonAsync(HttpMethod.Get, p + "/files"))
                if (files is not null && files.RootElement.TryGetProperty("data", out var arr) && arr.ValueKind == JsonValueKind.Array)
                    foreach (var f in arr.EnumerateArray())
                        if (f.TryGetProperty("id", out var id))
                            using (await TakHttp.SendAsync(TakReq(HttpMethod.Delete, $"{p}/file/{id.GetRawText().Trim('"')}"))) { }

            int ok = 0;
            foreach (var (name, data) in uploads)
            {
                var req = TakReq(HttpMethod.Put, $"{p}/file?filename={Uri.EscapeDataString(name)}");
                req.Content = new ByteArrayContent(data);
                req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                using var r = await TakHttp.SendAsync(req);
                if (r.IsSuccessStatusCode) ok++; else errors.Add($"{name}: HTTP {(int)r.StatusCode}");
            }
            return (ok, errors, null);
        }
        catch (Exception ex) { return (0, errors, TakErr(ex)); }
    }

    // POST /api/tak/publish {what:"maps"|"config", version?}  (riservato)
    public static async Task<IResult> TakPublishAsync(HttpContext ctx, PublishDto? dto)
    {
        switch (dto?.What)
        {
            case "maps":
            {
                var data = BuildMapsPackage();
                if (data is null) return Results.Json(new { ok = false, error = "Nessuna mappa da pubblicare: aggiornale prima da GitHub." });
                var (ok, m) = await TakUploadPackageAsync("TAKUpdater-Mappe.zip", data);
                return Results.Json(new { ok, message = ok ? m : null, error = ok ? null : m });
            }
            case "config":
            {
                var ver = string.IsNullOrEmpty(dto.Version) ? "latest" : dto.Version!;
                if (!ValidRepoVer(ver)) return Results.Json(new { ok = false, error = "Versione non valida." });
                var (v, _, _) = await RepoSetAsync(ver);
                if (v is null) return Results.Json(new { ok = false, error = "Nessun APK ATAK per questa versione." });
                var data = BuildUpdateConfigPackage($"{PublicBase(ctx)}/atak/{v}", v);
                var (ok, m) = await TakUploadPackageAsync($"TAKUpdater-UpdateServer-ATAK-{v}.zip", data);
                return Results.Json(new { ok, message = ok ? m : null, error = ok ? null : m });
            }
            default:
                return Results.Json(new { ok = false, error = "Cosa pubblicare? (maps | config)" });
        }
    }
}

record PublishDto(string? What, string? Version);

// =============================================================================
//  TakTokenHandler — autenticazione verso il TAK Server con utente e password.
//
//  Sulla porta 8446 (senza certificato client) il TAK Server 5.x non assegna i ruoli
//  con l'autenticazione Basic diretta: la pagina web fa POST /oauth/token
//  (grant_type=password) e usa il token ottenuto ("Authorization: Bearer ...").
//  Questo handler fa lo stesso: trasforma le richieste Basic in Bearer, tiene il token
//  fino alla scadenza e, se il server non supporta /oauth/token, lascia la Basic.
// =============================================================================
sealed class TakTokenHandler : DelegatingHandler
{
    sealed record Tok(string Value, DateTime Expires);
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, Tok> _tokens = new();
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _noOauth = new();
    readonly SemaphoreSlim _lock = new(1, 1);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var auth = request.Headers.Authorization;
        if (auth?.Scheme != "Basic" || auth.Parameter is null || request.RequestUri is null)
            return await base.SendAsync(request, ct);

        var baseUrl = request.RequestUri.GetLeftPart(UriPartial.Authority);
        if (_noOauth.TryGetValue(baseUrl, out var until) && until > DateTime.UtcNow)
            return await base.SendAsync(request, ct);                       // server senza OAuth: Basic

        var key = baseUrl + "|" + auth.Parameter;
        if (!_tokens.TryGetValue(key, out var tok) || tok.Expires <= DateTime.UtcNow)
        {
            await _lock.WaitAsync(ct);
            try
            {
                if (!_tokens.TryGetValue(key, out tok) || tok.Expires <= DateTime.UtcNow)
                {
                    var (t, failure) = await LoginAsync(baseUrl, auth.Parameter, ct);
                    if (failure is not null) return failure;                // credenziali rifiutate: mostra la risposta
                    if (t is null) { _noOauth[baseUrl] = DateTime.UtcNow.AddMinutes(10); return await base.SendAsync(request, ct); }
                    _tokens[key] = tok = t;
                }
            }
            finally { _lock.Release(); }
        }

        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tok!.Value);
        var resp = await base.SendAsync(request, ct);
        if ((int)resp.StatusCode is 401) _tokens.TryRemove(key, out _);        // token scaduto/revocato: rifallo alla prossima
        return resp;
    }

    // (token, null) = ok · (null, null) = OAuth non disponibile · (null, risposta) = login rifiutato
    async Task<(Tok?, HttpResponseMessage?)> LoginAsync(string baseUrl, string basicParam, CancellationToken ct)
    {
        string user, pass;
        try
        {
            var raw = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(basicParam));
            var i = raw.IndexOf(':');
            user = i < 0 ? raw : raw[..i]; pass = i < 0 ? "" : raw[(i + 1)..];
        }
        catch { return (null, null); }

        using var req = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password", ["username"] = user, ["password"] = pass,
            }),
        };
        HttpResponseMessage resp;
        try { resp = await base.SendAsync(req, ct); }
        catch { return (null, null); }

        var body = await resp.Content.ReadAsStringAsync(ct);
        if (resp.IsSuccessStatusCode)
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                var token = doc.RootElement.GetProperty("access_token").GetString();
                var exp = doc.RootElement.TryGetProperty("expires_in", out var e) && e.TryGetInt64(out var s) ? s : 3600;
                resp.Dispose();
                if (string.IsNullOrEmpty(token)) return (null, null);
                return (new Tok(token, DateTime.UtcNow.AddSeconds(Math.Max(60, exp - 60))), null);
            }
            catch { resp.Dispose(); return (null, null); }
        }
        // 400/401 con errore OAuth = utente o password rifiutati; altro (404, pagina HTML…) = OAuth assente
        if ((int)resp.StatusCode is 400 or 401 && body.Contains("error", StringComparison.OrdinalIgnoreCase)
                                             && !body.Contains("<html", StringComparison.OrdinalIgnoreCase))
        {
            var r = new HttpResponseMessage(System.Net.HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("Login OAuth rifiutato dal TAK Server: " + body.Trim()),
                ReasonPhrase = "Unauthorized",
            };
            resp.Dispose();
            return (null, r);
        }
        resp.Dispose();
        return (null, null);
    }
}
