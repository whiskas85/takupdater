// =============================================================================
//  Iconset — iconset «Softair» per ATAK/WinTAK/iTAK/TAKX (scheda ATAK).
//
//  Lo zip è incluso nell'app (iconset/Softair-iconset.zip, generato da
//  iconset/make_iconset.py). Si scarica dalla scheda ATAK e viene distribuito dal
//  TAK Server con il Device Profile «TAK Updater - Iconset Softair»: ATAK lo
//  importa al collegamento (il data package del profilo passa dagli stessi
//  importatori di Importa → file, che riconoscono gli zip con iconset.xml).
//  I marker condivisi indicano l'icona come <UID iconset>/<gruppo>/<file>: tutti
//  i dispositivi devono avere lo stesso iconset, ed è il profilo a garantirlo.
// =============================================================================
using System.IO.Compression;
using System.Xml.Linq;

static partial class Engine
{
    const string IconsetProfileName = "TAK Updater - Iconset Softair";
    const string IconsetFileName = "Softair-iconset.zip";
    static byte[]? _iconset;

    static byte[]? IconsetZip()
    {
        if (_iconset is not null) return _iconset;
        using var s = typeof(Engine).Assembly.GetManifestResourceStream(IconsetFileName);
        if (s is null) return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return _iconset = ms.ToArray();
    }

    // Etichetta leggibile dal nome file: "in_obj_da_fare.png" -> "In Obj · da fare"
    static string IconLabel(string file)
    {
        var n = Path.GetFileNameWithoutExtension(file);
        string? state = null;
        if (n.EndsWith("_da_fare")) { state = "da fare"; n = n[..^8]; }
        else if (n.EndsWith("_fatto")) { state = "fatto"; n = n[..^6]; }
        var words = n.Split('_', StringSplitOptions.RemoveEmptyEntries)
                     .Select(w => w is "obj" ? "Obj" : char.ToUpperInvariant(w[0]) + w[1..]);
        var label = string.Join(" ", words).Replace("Ingresso Esfiltrazione", "Ingresso / Esfiltrazione");
        return state is null ? label : label + " · " + state;
    }

    // GET /api/iconset: nome, UID e icone (gruppo, file, etichetta)
    public static object IconsetInfo()
    {
        var data = IconsetZip();
        if (data is null) return new { error = "Iconset non incluso in questa build." };
        using var za = new ZipArchive(new MemoryStream(data), ZipArchiveMode.Read);
        string? name = null, uid = null;
        var xmlEntry = za.GetEntry("iconset.xml");
        if (xmlEntry is not null)
            try
            {
                using var xs = xmlEntry.Open();
                var root = XDocument.Load(xs).Root;
                name = root?.Attribute("name")?.Value; uid = root?.Attribute("uid")?.Value;
            }
            catch { }
        var icons = za.Entries
            .Where(e => e.FullName.EndsWith(".png", StringComparison.OrdinalIgnoreCase) && e.FullName.Contains('/'))
            .Select(e => new { group = e.FullName[..e.FullName.IndexOf('/')], file = e.FullName, label = IconLabel(e.Name) })
            .ToList();
        return new { name, uid, size = data.Length, icons };
    }

    // GET /api/iconset/zip: download dello zip (nome con data e ora, come gli altri download)
    public static IResult IconsetDownload()
    {
        var data = IconsetZip();
        return data is null ? Results.NotFound() : DownloadBytes(data, "application/zip", Stamped(IconsetFileName));
    }

    // GET /api/iconset/png?f=Gruppo/file.png: una singola icona (anteprima nella pagina)
    public static IResult IconsetPng(string? f)
    {
        var data = IconsetZip();
        if (data is null || string.IsNullOrEmpty(f) || !f.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
        using var za = new ZipArchive(new MemoryStream(data), ZipArchiveMode.Read);
        var e = za.GetEntry(f);
        if (e is null) return Results.NotFound();
        using var s = e.Open(); using var ms = new MemoryStream(); s.CopyTo(ms);
        return Results.File(ms.ToArray(), "image/png");
    }

    // POST /api/tak/iconset-profile (riservato): pubblica l'iconset nel suo Device Profile
    public static async Task<IResult> TakIconsetProfileAsync()
    {
        if (TakAdminCreds().user is null)
            return Results.Json(new { ok = false, error = "Configura prima la connessione al TAK Server (scheda «Login TAK»)." });
        var data = IconsetZip();
        if (data is null) return Results.Json(new { ok = false, error = "Iconset non incluso in questa build." });
        var (ok, errors, fatal) = await TakProfilePushAsync(IconsetProfileName, new() { (IconsetFileName, data) });
        if (fatal is not null) return Results.Json(new { ok = false, error = fatal });
        return Results.Json(new
        {
            ok = errors.Count == 0 && ok == 1,
            message = $"Profilo «{IconsetProfileName}» aggiornato: l'iconset arriverà ai dispositivi al prossimo collegamento.",
            error = errors.Count > 0 ? string.Join("; ", errors) : null,
        });
    }
}
