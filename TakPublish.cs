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

    // Download pubblico per gli operatori: /api/atakrepo/config.zip?version=5.8.0
    public static async Task<IResult> RepoConfigPackageAsync(HttpContext ctx, string? version)
    {
        var ver = string.IsNullOrEmpty(version) ? "latest" : version!;
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (v, _, _) = await RepoSetAsync(ver);
        if (v is null) return Results.NotFound();
        var data = BuildUpdateConfigPackage($"{PublicBase(ctx)}/atak/{v}", v);
        return Results.File(data, "application/zip", $"TAKUpdater-UpdateServer-ATAK-{v}.zip");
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
            if (!resp.IsSuccessStatusCode) return (false, $"TAK Server: HTTP {(int)resp.StatusCode} {Trunc(body)}");
            return (true, (removed > 0 ? "Sostituito" : "Pubblicato") + $" «{filename}» sul TAK Server.");
        }
        catch (Exception ex) { return (false, "TAK Server non raggiungibile: " + ex.Message); }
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
