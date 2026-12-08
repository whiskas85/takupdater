// =============================================================================
//  WhatsNew — novità («New in X.Y.Z») di ogni versione dei prodotti tak.gov.
//
//  Ogni pagina /products/<prodotto>?product_version=<id> ha un riquadro
//  #newChangeLog con le note di rilascio (HTML dell'editor del sito). Le salviamo
//  per tutte le versioni in ~/.takupdater/whatsnew/<prodotto>/<id>.json, ripulite
//  (solo tag di formattazione), così restano consultabili anche senza tak.gov.
//
//  POST /api/whatsnew/sync?product=atak-civ   (riservato) scarica tutte le versioni
//  POST /api/whatsnew/sync-all                (riservato) tutti i prodotti
//  GET  /api/whatsnew?product=atak-civ        (libero)    elenco salvato
//  GET  /api/whatsnew/all                     (riservato) tutto, anche come testo per un'IA
//  Aggiornamento automatico: un minuto dopo l'avvio, poi ogni 12 ore.
// =============================================================================
using System.Text.Json;
using System.Text.RegularExpressions;
using HtmlAgilityPack;

static partial class Engine
{
    // prodotti tak.gov con pagina di versione (slug = id del prodotto nell'app)
    static readonly Dictionary<string, string> WhatsNewProducts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["tak-server"]  = "TAK Server",
        ["atak-civ"]    = "ATAK-CIV",
        ["wintak-civ"]  = "WinTAK-CIV",
        ["takx-civ"]    = "TAKX-CIV",
        ["tak-tracker"] = "TAK Tracker",
    };

    record WhatsNewEntry(string Product, string Id, string Version, string Title, string Html, DateTime Fetched);

    static string WhatsNewDir(string product) =>
        Path.Combine(Path.GetDirectoryName(ConfigPath)!, "whatsnew", product.ToLowerInvariant());

    // Id delle versioni elencate nella pagina del prodotto: menu «productVersionSelect»,
    // menu della barra in alto (data-value="<slug>-…") e link "?product_version=…".
    static List<string> ProductVersionIds(HtmlDocument doc, string slug)
    {
        var ids = new List<string>();
        void Add(string id)
        {
            id = id.Trim();
            if (Regex.IsMatch(id, @"^[a-z0-9.\-]+$", RegexOptions.IgnoreCase) && Regex.IsMatch(id, @"\d")
                && !ids.Contains(id, StringComparer.OrdinalIgnoreCase)) ids.Add(id);
        }
        foreach (var o in doc.DocumentNode.SelectNodes("//select[@id='productVersionSelect']/option") ?? Enumerable.Empty<HtmlNode>())
            Add(o.GetAttributeValue("value", ""));
        foreach (var a in doc.DocumentNode.SelectNodes("//a[@data-value]") ?? Enumerable.Empty<HtmlNode>())
        {
            var dv = a.GetAttributeValue("data-value", "");
            if (dv.StartsWith(slug + "-", StringComparison.OrdinalIgnoreCase)) Add(dv);
        }
        foreach (var a in doc.DocumentNode.SelectNodes("//a[@href]") ?? Enumerable.Empty<HtmlNode>())
        {
            var m = Regex.Match(HtmlEntity.DeEntitize(a.GetAttributeValue("href", "")),
                                $@"/products/{Regex.Escape(slug)}(?:/[^?]*)?\?(?:.*&)?product_version=([a-z0-9.\-]+)", RegexOptions.IgnoreCase);
            if (m.Success) Add(m.Groups[1].Value);
        }
        return ids;
    }

    // Estrae titolo e contenuto del riquadro «New in …» da una pagina di versione.
    static (string title, string html)? ExtractWhatsNew(HtmlDocument doc)
    {
        var body = doc.DocumentNode.SelectSingleNode("//div[@id='newChangeLog']//div[contains(@class,'ck-content')]")
                ?? doc.DocumentNode.SelectSingleNode("//div[@id='newChangeLog']//div[contains(@class,'accordion-body')]");
        if (body is null) return null;
        var title = CleanText(doc.DocumentNode.SelectSingleNode("//*[@id='changeLogNew']")?.InnerText);
        var html = SanitizeHtml(body.InnerHtml);
        if (html.Trim().Length == 0) return null;
        return (title.Length > 0 ? title : "Novità", html);
    }

    // HTML ripulito: solo tag di formattazione, nessun attributo (tranne href http/https nei link).
    static readonly HashSet<string> SafeTags = new(StringComparer.OrdinalIgnoreCase)
    { "p","br","ul","ol","li","strong","b","em","i","u","s","h1","h2","h3","h4","h5","h6","code","pre",
      "blockquote","table","thead","tbody","tr","td","th","hr","sub","sup","a","figure","figcaption" };
    static readonly HashSet<string> DropTags = new(StringComparer.OrdinalIgnoreCase)
    { "script","style","iframe","object","embed","form","input","button","select","textarea","img","svg","video","audio","link","meta" };

    static string SanitizeHtml(string html)
    {
        var doc = new HtmlDocument(); doc.LoadHtml(html);
        void Clean(HtmlNode n)
        {
            foreach (var c in n.ChildNodes.ToList())
            {
                if (c.NodeType == HtmlNodeType.Comment) { c.Remove(); continue; }
                if (c.NodeType != HtmlNodeType.Element) continue;
                if (DropTags.Contains(c.Name)) { c.Remove(); continue; }
                Clean(c);
                if (!SafeTags.Contains(c.Name))
                {   // tag non ammesso (div, span…): resta il contenuto
                    foreach (var g in c.ChildNodes.ToList()) c.ParentNode.InsertBefore(g, c);
                    c.Remove();
                    continue;
                }
                var href = c.Name == "a" ? HtmlEntity.DeEntitize(c.GetAttributeValue("href", "")) : "";
                c.Attributes.RemoveAll();
                if (c.Name == "a" && Regex.IsMatch(href, @"^https?://", RegexOptions.IgnoreCase))
                {
                    c.SetAttributeValue("href", href);
                    c.SetAttributeValue("target", "_blank");
                    c.SetAttributeValue("rel", "noopener noreferrer");
                }
            }
        }
        Clean(doc.DocumentNode);
        return doc.DocumentNode.InnerHtml.Replace("&nbsp;", " ").Trim();
    }

    // Versione X.Y.Z: dal titolo («New in 5.9.0») o dall'id («atak-civ-5-8-0»).
    static string WhatsNewVersion(string title, string id)
    {
        var m = Regex.Match(title, @"\d+\.\d+(?:\.\d+)?");
        if (m.Success) return m.Value.Count(ch => ch == '.') == 1 ? m.Value + ".0" : m.Value;
        m = Regex.Match(id, @"(\d+)-(\d+)-(\d+)");
        return m.Success ? $"{m.Groups[1].Value}.{m.Groups[2].Value}.{m.Groups[3].Value}" : id;
    }

    record WnSyncResult(bool Ok, string Message, List<string> Saved, List<string> Missing, List<string> Errors, string? Error);

    // Pagina tak.gov con sessione valida: se si viene rimandati al login, rifà l'accesso e riprova.
    static async Task<(HttpResponseMessage resp, bool auth)> TakGovGetAsync(string url)
    {
        var resp = await HttpProduct.GetAsync(url);
        if (resp.RequestMessage?.RequestUri?.Host.Contains("auth.tak.gov") == true)
        {
            _loggedIn = false;
            await EnsureAuthAsync();
            if (!_loggedIn) return (resp, false);
            resp = await HttpProduct.GetAsync(url);
            if (resp.RequestMessage?.RequestUri?.Host.Contains("auth.tak.gov") == true) return (resp, false);
        }
        return (resp, true);
    }

    static readonly SemaphoreSlim _wnLock = new(1, 1);

    static async Task<WnSyncResult> WhatsNewSyncCoreAsync(string product)
    {
        var label = WhatsNewProducts[product];
        var slug = product.ToLowerInvariant();
        WnSyncResult Fail(string e) => new(false, $"{label}: {e}", new(), new(), new(), e);
        await EnsureAuthAsync();
        if (!_loggedIn) return Fail("accesso a tak.gov non riuscito: controlla credenziali e seed nella scheda Accesso.");
        await _wnLock.WaitAsync();
        try
        {
            var url = $"{BASE_URL}/products/{slug}";
            var (resp, auth) = await TakGovGetAsync(url);
            if (!auth) return Fail("sessione tak.gov scaduta e nuovo accesso non riuscito.");
            if (!resp.IsSuccessStatusCode) return Fail(HttpDiag(label, resp, url));
            var doc = new HtmlDocument(); doc.LoadHtml(await resp.Content.ReadAsStringAsync());
            var ids = ProductVersionIds(doc, slug);

            var dir = WhatsNewDir(slug);
            Directory.CreateDirectory(dir);
            var saved = new List<string>(); var missing = new List<string>(); var errors = new List<string>();

            async Task Save(string id, HtmlDocument page)
            {
                if (ExtractWhatsNew(page) is not { } wn) { missing.Add(id); return; }
                var e = new WhatsNewEntry(slug, id, WhatsNewVersion(wn.title, id), wn.title, wn.html, DateTime.UtcNow);
                await File.WriteAllTextAsync(Path.Combine(dir, id + ".json"), JsonSerializer.Serialize(e));
                saved.Add(e.Version + (e.Version == id ? "" : $" ({id})"));
            }

            if (ids.Count == 0) await Save("latest", doc);   // una sola versione: la pagina stessa
            foreach (var id in ids)
            {
                try
                {
                    var (r, ok) = await TakGovGetAsync($"{BASE_URL}/products/{slug}?product_version={Uri.EscapeDataString(id)}");
                    if (!ok) { errors.Add($"{id}: sessione tak.gov scaduta"); continue; }
                    if (!r.IsSuccessStatusCode) { errors.Add($"{id}: HTTP {(int)r.StatusCode}"); continue; }
                    var d = new HtmlDocument(); d.LoadHtml(await r.Content.ReadAsStringAsync());
                    await Save(id, d);
                }
                catch (Exception ex) { errors.Add($"{id}: {ErrDetail(ex)}"); }
            }
            Console.WriteLine($"[whatsnew] {slug}: {saved.Count} salvate, {missing.Count} senza novità, {errors.Count} errori");
            var msg = $"{label}: novità salvate per {saved.Count} versioni"
                    + (missing.Count > 0 ? $"; {missing.Count} senza novità pubblicate" : "")
                    + (errors.Count > 0 ? $"; {errors.Count} non lette" : "") + ".";
            return new(errors.Count == 0 || saved.Count > 0, msg, saved, missing, errors,
                       saved.Count == 0 && errors.Count > 0 ? string.Join("; ", errors.Take(3)) : null);
        }
        catch (Exception ex) { return Fail(ErrDetail(ex)); }
        finally { _wnLock.Release(); }
    }

    public static async Task<IResult> WhatsNewSyncAsync(string? product)
    {
        if (product is null || !WhatsNewProducts.ContainsKey(product))
            return Results.Json(new { ok = false, error = "Prodotto non valido." });
        var r = await WhatsNewSyncCoreAsync(product.ToLowerInvariant());
        return Results.Json(new { ok = r.Ok, message = r.Message, saved = r.Saved, missing = r.Missing, errors = r.Errors, error = r.Error });
    }

    // ── Salvataggio automatico: all'avvio (dopo 1 minuto) e poi ogni 12 ore ──────────
    static DateTime? _wnLastAuto;
    static List<string> _wnLastAutoMsg = new();

    public static async Task<IResult> WhatsNewSyncAllAsync()
    {
        await WhatsNewSyncAllCoreAsync();
        return Results.Json(new { ok = true, last = _wnLastAuto, messages = _wnLastAutoMsg });
    }

    static async Task WhatsNewSyncAllCoreAsync()
    {
        var msgs = new List<string>();
        var (user, pass, _) = LoadCreds();
        if (user is null || pass is null) msgs.Add("Credenziali tak.gov non configurate: novità non aggiornate.");
        else
            foreach (var p in WhatsNewProducts.Keys)
            {
                var r = await WhatsNewSyncCoreAsync(p);
                msgs.Add((r.Ok ? "✓ " : "✗ ") + r.Message);
            }
        _wnLastAuto = DateTime.UtcNow;
        _wnLastAutoMsg = msgs;
    }

    public static async Task WhatsNewAutoLoopAsync()
    {
        await Task.Delay(TimeSpan.FromMinutes(1));
        while (true)
        {
            try { await WhatsNewSyncAllCoreAsync(); }
            catch (Exception ex) { Console.WriteLine("[whatsnew] aggiornamento automatico: " + ErrDetail(ex)); }
            await Task.Delay(TimeSpan.FromHours(12));
        }
    }

    static List<WhatsNewEntry> WhatsNewEntries(string product)
    {
        var dir = WhatsNewDir(product);
        var list = new List<WhatsNewEntry>();
        if (Directory.Exists(dir))
            foreach (var f in Directory.GetFiles(dir, "*.json"))
                try { if (JsonSerializer.Deserialize<WhatsNewEntry>(File.ReadAllText(f)) is { } e) list.Add(e); } catch { }
        static Version V(string s) => Version.TryParse(Regex.Match(s, @"^\d+(\.\d+){1,3}").Value, out var v) ? v : new Version(0, 0);
        return list.OrderByDescending(e => V(e.Version)).ThenByDescending(e => e.Id, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static object WhatsNewList(string? product)
    {
        if (product is null || !WhatsNewProducts.ContainsKey(product)) return new { error = "Prodotto non valido." };
        return new
        {
            entries = WhatsNewEntries(product)
                .Select(e => new { id = e.Id, version = e.Version, title = e.Title, html = e.Html, fetched = e.Fetched }).ToList(),
        };
    }

    // Versioni X.Y.Z dei file presenti sul server per un prodotto (cartella Products).
    static List<string> LocalProductVersions(string product)
    {
        if (!Products.ContainsKey(product)) return new();
        var d = Path.Combine(DownloadDir(), Products[product].folder, "Products");
        if (!Directory.Exists(d)) return new();
        return new DirectoryInfo(d).GetFiles("*", SearchOption.AllDirectories)
            .Select(f => HostVersion(Path.GetRelativePath(d, f.FullName), true)).OfType<string>()
            .Distinct().OrderByDescending(v => Version.TryParse(v, out var x) ? x : new Version(0, 0)).ToList();
    }

    // HTML ripulito → testo Markdown semplice (per copiarlo in uno strumento di IA).
    static string HtmlToMarkdown(string html)
    {
        var doc = new HtmlDocument(); doc.LoadHtml(html);
        var sb = new System.Text.StringBuilder();
        void Walk(HtmlNode n, int depth)
        {
            foreach (var c in n.ChildNodes)
            {
                if (c.NodeType == HtmlNodeType.Text) { sb.Append(Regex.Replace(HtmlEntity.DeEntitize(c.InnerText), @"\s+", " ")); continue; }
                if (c.NodeType != HtmlNodeType.Element) continue;
                switch (c.Name)
                {
                    case "br": sb.Append('\n'); break;
                    case "p": case "h1": case "h2": case "h3": case "h4": case "h5": case "h6": case "pre": case "blockquote":
                        Trim(); sb.Append("\n\n");   // riga vuota prima di un nuovo blocco (anche dopo un elenco)
                        if (c.Name.StartsWith('h')) sb.Append("#### ");
                        Walk(c, depth); Trim(); sb.Append('\n'); break;
                    case "ul": case "ol":
                        Walk(c, depth + 1); break;
                    case "li":
                        Trim(); sb.Append('\n').Append(new string(' ', Math.Max(0, depth - 1) * 2)).Append("- ");
                        Walk(c, depth); break;
                    case "strong": case "b":
                        var t = CleanText(c.InnerText); if (t.Length > 0) sb.Append("**").Append(t).Append("**"); break;
                    case "code":
                        sb.Append('`').Append(CleanText(c.InnerText)).Append('`'); break;
                    default: Walk(c, depth); break;
                }
            }
        }
        void Trim() { while (sb.Length > 0 && sb[^1] == ' ') sb.Length--; }
        Walk(doc.DocumentNode, 0);
        var s = Regex.Replace(sb.ToString(), @"[ \t]+\n", "\n");
        return Regex.Replace(s, @"\n{3,}", "\n\n").Trim();
    }

    // Tutte le novità di tutti i prodotti (pagina riservata «Novità»), anche come testo unico.
    public static object WhatsNewAll()
    {
        var (instVer, _) = ResolveInstalled();
        var sb = new System.Text.StringBuilder();
        sb.Append($"# Note di rilascio dei prodotti TAK (da tak.gov) — aggiornate al {DateTime.Now:dd/MM/yyyy HH:mm}\n\n");
        sb.Append("Situazione del nostro server:\n");
        sb.Append($"- TAK Server installato: {instVer ?? "non rilevato"}\n");
        foreach (var p in WhatsNewProducts.Keys.Where(Products.ContainsKey))
        {
            var lv = LocalProductVersions(p);
            sb.Append($"- {WhatsNewProducts[p]} disponibile per i nostri operatori: {(lv.Count > 0 ? string.Join(", ", lv) : "nessuna versione scaricata")}\n");
        }
        var products = new List<object>();
        foreach (var (p, label) in WhatsNewProducts)
        {
            var entries = WhatsNewEntries(p);
            sb.Append($"\n\n## {label}\n");
            if (entries.Count == 0) sb.Append("\nNessuna novità pubblicata su tak.gov.\n");
            foreach (var e in entries)
                sb.Append($"\n### {label} — {e.Title}{(e.Title.Contains(e.Version) ? "" : $" ({e.Version})")}\n\n{HtmlToMarkdown(e.Html)}\n");
            products.Add(new
            {
                id = p, label,
                entries = entries.Select(e => new { id = e.Id, version = e.Version, title = e.Title, html = e.Html, fetched = e.Fetched }).ToList(),
            });
        }
        return new { installed = instVer, lastAuto = _wnLastAuto, autoMessages = _wnLastAutoMsg, products, text = sb.ToString().Trim() };
    }
}
