// =============================================================================
//  MapsRepo — sorgenti mappa per ATAK da github.com/joshuafuller/ATAK-Maps (MIT).
//
//  • Sync (riservato): scarica atak-maps.zip dall'ultima release e lo estrae in
//    <download>/MAPPE (base/<provider>/*.xml, overlays/*.xml).
//  • Operatori: ogni mappa è servita come application/xml (ATAK la riconosce come
//    sorgente mappa) e si importa con tak://com.atakmap.app/import?url=<url>;
//    "tutte le mappe" è un data package ATAK (MANIFEST/manifest.xml + XML).
// =============================================================================
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

static partial class Engine
{
    const string MapsRepoName = "joshuafuller/ATAK-Maps";
    static string MapsDir => Path.Combine(DownloadDir(), "MAPPE");
    static string MapsVersionFile => Path.Combine(MapsDir, ".version");

    record MapItem(string Rel, string Group, string Name, bool Overlay, bool NeedsKey);

    static List<MapItem> MapList()
    {
        var list = new List<MapItem>();
        if (!Directory.Exists(MapsDir)) return list;
        foreach (var f in Directory.EnumerateFiles(MapsDir, "*.xml", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(MapsDir, f).Replace('\\', '/');
            var overlay = rel.StartsWith("overlays/", StringComparison.OrdinalIgnoreCase);
            var parts = rel.Split('/');
            var group = overlay ? "Overlay" : parts.Length >= 3 ? parts[^2] : "Mappe";
            string name = Path.GetFileNameWithoutExtension(f);
            var needsKey = false;
            try
            {
                var doc = new XmlDocument { XmlResolver = null };
                using (var xr = XmlReader.Create(f, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                    doc.Load(xr);
                var n = doc.SelectSingleNode("//*[local-name()='name']")?.InnerText?.Trim();
                if (!string.IsNullOrEmpty(n)) name = n;
                needsKey = doc.OuterXml.Contains("API_KEY_HERE", StringComparison.Ordinal);
            }
            catch { }
            list.Add(new MapItem(rel, group, name, overlay, needsKey));
        }
        return list.OrderBy(m => m.Overlay).ThenBy(m => m.Group, StringComparer.OrdinalIgnoreCase)
                   .ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static object MapsInfo()
    {
        string? ver = null; DateTime? when = null;
        if (File.Exists(MapsVersionFile)) { ver = File.ReadAllText(MapsVersionFile).Trim(); when = File.GetLastWriteTime(MapsVersionFile); }
        return new
        {
            version = ver, updated = when, source = $"https://github.com/{MapsRepoName}",
            maps = MapList().Select(m => new { rel = m.Rel, group = m.Group, name = m.Name, overlay = m.Overlay, needsKey = m.NeedsKey }),
        };
    }

    // Scarica l'ultima release di ATAK-Maps (riservato).
    public static async Task<IResult> MapsSyncAsync()
    {
        try
        {
            using var rel = await GhHttp.GetAsync($"https://api.github.com/repos/{MapsRepoName}/releases/latest");
            if (!rel.IsSuccessStatusCode) return Results.Json(new { ok = false, error = $"GitHub: HTTP {(int)rel.StatusCode}" });
            using var doc = JsonDocument.Parse(await rel.Content.ReadAsStringAsync());
            var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
            var asset = doc.RootElement.GetProperty("assets").EnumerateArray()
                .FirstOrDefault(a => (a.GetProperty("name").GetString() ?? "").EndsWith(".zip", StringComparison.OrdinalIgnoreCase));
            if (asset.ValueKind != JsonValueKind.Object) return Results.Json(new { ok = false, error = $"Nessuno zip nella release {tag}." });
            var url = asset.GetProperty("browser_download_url").GetString()!;
            var bytes = await GhHttp.GetByteArrayAsync(url);

            // Estrae solo file .xml con percorsi sicuri in una cartella nuova, poi sostituisce.
            var tmp = MapsDir + ".new";
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
            Directory.CreateDirectory(tmp);
            int n = 0;
            using (var za = new ZipArchive(new MemoryStream(bytes)))
            {
                foreach (var e in za.Entries)
                {
                    var p = e.FullName.Replace('\\', '/');
                    if (!p.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) || p.Contains("..") || p.StartsWith('/')) continue;
                    var dest = Path.GetFullPath(Path.Combine(tmp, p));
                    if (!dest.StartsWith(Path.GetFullPath(tmp) + Path.DirectorySeparatorChar)) continue;
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    e.ExtractToFile(dest, true);
                    n++;
                }
            }
            if (n == 0) { Directory.Delete(tmp, true); return Results.Json(new { ok = false, error = "Lo zip non contiene mappe XML." }); }
            File.WriteAllText(Path.Combine(tmp, ".version"), tag);
            if (Directory.Exists(MapsDir)) Directory.Delete(MapsDir, true);
            Directory.Move(tmp, MapsDir);
            return Results.Json(new { ok = true, version = tag, count = n });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ex.Message }); }
    }

    // Singola sorgente mappa (application/xml: con text/plain ATAK non la riconosce).
    public static IResult MapsSource(string rel)
    {
        rel = (rel ?? "").Replace('\\', '/');
        if (rel.Length == 0 || rel.Contains("..") || !rel.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
        var baseDir = Path.GetFullPath(MapsDir);
        var full = Path.GetFullPath(Path.Combine(baseDir, rel));
        if (!full.StartsWith(baseDir + Path.DirectorySeparatorChar) || !File.Exists(full)) return Results.NotFound();
        return Results.File(full, "application/xml", Path.GetFileName(full));
    }

    // Data package ATAK con tutte le mappe (UID fisso: reimportandolo sostituisce il precedente).
    public static IResult MapsPackage() =>
        BuildMapsPackage() is { } data ? Results.File(data, "application/zip", "Mappe-ATAK.zip") : Results.NotFound();

    static byte[]? BuildMapsPackage()
    {
        var maps = MapList();
        if (maps.Count == 0) return null;
        using var ms = new MemoryStream();
        using (var za = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            var entries = maps.Select(m => (m, entry: (m.Overlay ? "GRG" : m.Group) + "/" + Path.GetFileName(m.Rel))).ToList();
            var man = new StringBuilder();
            man.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<MissionPackageManifest version=\"2\">\n   <Configuration>\n")
               .Append("      <Parameter name=\"uid\" value=\"7d0f3a52-1b6e-4f0e-9c1a-74616b6d6170\"/>\n")
               .Append("      <Parameter name=\"name\" value=\"Mappe TAK Updater\"/>\n")
               .Append("      <Parameter name=\"onReceiveImport\" value=\"true\"/>\n")
               .Append("      <Parameter name=\"onReceiveDelete\" value=\"false\"/>\n   </Configuration>\n   <Contents>\n");
            foreach (var (_, entry) in entries.OrderBy(x => x.entry))
                man.Append($"      <Content ignore=\"false\" zipEntry=\"{System.Security.SecurityElement.Escape(entry)}\"/>\n");
            man.Append("   </Contents>\n</MissionPackageManifest>\n");
            using (var w = new StreamWriter(za.CreateEntry("MANIFEST/manifest.xml").Open(), new UTF8Encoding(false))) w.Write(man.ToString());
            foreach (var (m, entry) in entries)
            {
                using var s = za.CreateEntry(entry).Open();
                using var fs = File.OpenRead(Path.Combine(MapsDir, m.Rel));
                fs.CopyTo(s);
            }
        }
        return ms.ToArray();
    }

    // QR code (PNG) di un testo, es. il link tak:// di import.
    public static IResult QrPng(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 1500) return Results.BadRequest();
        var writer = new ZXing.BarcodeWriterPixelData
        {
            Format  = ZXing.BarcodeFormat.QR_CODE,
            Options = new ZXing.Common.EncodingOptions { Width = 360, Height = 360, Margin = 2 },
        };
        var px = writer.Write(text);
        using var img = SixLabors.ImageSharp.Image.LoadPixelData<SixLabors.ImageSharp.PixelFormats.Bgra32>(px.Pixels, px.Width, px.Height);
        using var ms = new MemoryStream();
        SixLabors.ImageSharp.ImageExtensions.SaveAsPng(img, ms);
        return Results.File(ms.ToArray(), "image/png");
    }
}
