// =============================================================================
//  WhatsNew — novità («New in X.Y.Z») di ogni versione dei prodotti tak.gov.
//
//  Ogni pagina /products/<prodotto>?product_version=<id> ha un riquadro
//  #newChangeLog con le note di rilascio (HTML dell'editor del sito). Le salviamo
//  per tutte le versioni in ~/.takupdater/whatsnew/<prodotto>/<id>.json, ripulite
//  (solo tag di formattazione), così restano consultabili anche senza tak.gov.
//
//  POST /api/whatsnew/sync?product=atak-civ   (riservato) scarica tutte le versioni
//  GET  /api/whatsnew?product=atak-civ        (libero)    elenco salvato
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

    public static async Task<IResult> WhatsNewSyncAsync(string? product)
    {
        if (product is null || !WhatsNewProducts.TryGetValue(product, out var label))
            return Results.Json(new { ok = false, error = "Prodotto non valido." });
        var slug = product.ToLowerInvariant();
        await EnsureAuthAsync();
        if (!_loggedIn) return Results.Json(new { ok = false, error = "Accesso a tak.gov richiesto: configura credenziali (e seed) nella scheda Accesso." });
        try
        {
            var url  = $"{BASE_URL}/products/{slug}";
            var resp = await HttpProduct.GetAsync(url);
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = HttpDiag(label, resp, url) });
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
                    var u = $"{BASE_URL}/products/{slug}?product_version={Uri.EscapeDataString(id)}";
                    var r = await HttpProduct.GetAsync(u);
                    if (!r.IsSuccessStatusCode) { errors.Add($"{id}: HTTP {(int)r.StatusCode}"); continue; }
                    var d = new HtmlDocument(); d.LoadHtml(await r.Content.ReadAsStringAsync());
                    await Save(id, d);
                }
                catch (Exception ex) { errors.Add($"{id}: {ErrDetail(ex)}"); }
            }
            Console.WriteLine($"[whatsnew] {slug}: {saved.Count} salvate, {missing.Count} senza novità, {errors.Count} errori");
            return Results.Json(new
            {
                ok = errors.Count == 0 || saved.Count > 0,
                message = $"{label}: novità salvate per {saved.Count} versioni"
                        + (missing.Count > 0 ? $"; {missing.Count} senza novità pubblicate" : "")
                        + (errors.Count > 0 ? $"; {errors.Count} non lette" : "") + ".",
                saved, missing, errors,
                error = saved.Count == 0 && errors.Count > 0 ? string.Join("; ", errors.Take(3)) : null,
            });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ErrDetail(ex) }); }
    }

    public static object WhatsNewList(string? product)
    {
        if (product is null || !WhatsNewProducts.ContainsKey(product)) return new { error = "Prodotto non valido." };
        var dir = WhatsNewDir(product);
        var list = new List<WhatsNewEntry>();
        if (Directory.Exists(dir))
            foreach (var f in Directory.GetFiles(dir, "*.json"))
                try { if (JsonSerializer.Deserialize<WhatsNewEntry>(File.ReadAllText(f)) is { } e) list.Add(e); } catch { }
        static Version V(string s) => Version.TryParse(Regex.Match(s, @"^\d+(\.\d+){1,3}").Value, out var v) ? v : new Version(0, 0);
        return new
        {
            entries = list.OrderByDescending(e => V(e.Version)).ThenByDescending(e => e.Id, StringComparer.OrdinalIgnoreCase)
                          .Select(e => new { id = e.Id, version = e.Version, title = e.Title, html = e.Html, fetched = e.Fetched })
                          .ToList(),
        };
    }
}
