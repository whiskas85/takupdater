// =============================================================================
//  Uploads — caricamento di nuovi pacchetti (prodotti/plugin) dalla pagina (riservato).
//
//  POST /api/loadout/upload?product=atak-civ&kind=plug|prod&version=5.8.0&name=file.apk[&overwrite=1]
//  Corpo = il file (stream, senza multipart): nessun limite di dimensione (UAS Tool ~400 MB).
//  Il file va in <prodotto>/<Plugins|Products>/<versione>/<nome>: la cartella con la
//  versione lo associa a quella versione (vista operatori, «Scarica tutto», Update Server).
//  Per gli APK di ATAK la versione, se non indicata, si ricava dal plugin (plugin-api).
// =============================================================================
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

static partial class Engine
{
    static readonly string[] UploadExts =
        { ".apk", ".zip", ".exe", ".msi", ".wpk", ".tar.gz", ".tgz", ".sh", ".jar", ".aar", ".7z", ".dmg", ".pkg", ".deb", ".appimage" };

    public static async Task<IResult> LoadoutUploadAsync(HttpContext ctx, string? product, string? kind, string? version, string? name, string? overwrite)
    {
        // niente limite di dimensione né di velocità minima per questo upload
        if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } max) max.MaxRequestBodySize = null;
        if (ctx.Features.Get<IHttpMinRequestBodyDataRateFeature>() is { } rate) rate.MinDataRate = null;

        if (!ValidProduct(product)) return Results.Json(new { ok = false, error = "Prodotto non valido." }, statusCode: 400);
        var sub = kind == "prod" ? "Products" : "Plugins";
        var file = Path.GetFileName((name ?? "").Replace('\\', '/').Trim());
        if (file.Length == 0 || file.StartsWith('.') || file.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || file.Length > 200)
            return Results.Json(new { ok = false, error = "Nome file non valido." }, statusCode: 400);
        if (!UploadExts.Any(x => file.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
            return Results.Json(new { ok = false, error = "Tipo di file non ammesso: " + string.Join(", ", UploadExts) }, statusCode: 400);
        var ver = string.IsNullOrWhiteSpace(version) ? null : version.Trim();
        if (ver is not null && !Regex.IsMatch(ver, @"^\d+\.\d+\.\d+$"))
            return Results.Json(new { ok = false, error = "Versione non valida: usa X.Y.Z (es. 5.8.0)." }, statusCode: 400);

        // 1) riceve il file in una cartella temporanea
        Directory.CreateDirectory(DownloadCacheDir);
        var tmp = Path.Combine(DownloadCacheDir, "upload-" + Guid.NewGuid().ToString("N") + ".part");
        long size;
        try
        {
            await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, true))
                await ctx.Request.Body.CopyToAsync(fs, ctx.RequestAborted);
            size = new FileInfo(tmp).Length;
            if (size == 0) { File.Delete(tmp); return Results.Json(new { ok = false, error = "File vuoto." }, statusCode: 400); }
        }
        catch (Exception ex)
        {
            try { File.Delete(tmp); } catch { }
            return Results.Json(new { ok = false, error = "Caricamento interrotto: " + ErrDetail(ex) }, statusCode: 400);
        }

        // 2) APK: lettura del manifest (pacchetto, versione, ATAK di destinazione)
        string? info = null, warn = null;
        if (file.EndsWith(".apk", StringComparison.OrdinalIgnoreCase))
        {
            ApkMeta? meta = null;
            try { meta = ApkReader.Read(tmp); } catch { }
            if (meta is null)
                warn = "APK non leggibile: il file è salvato, ma ATAK non lo vedrà nell'Update Server.";
            else
            {
                info = $"{(meta.Label.Length > 0 ? meta.Label : meta.Package)} {meta.VersionName} ({meta.Package})";
                if (ver is null && product == "atak-civ")
                {
                    if (meta.AtakVersion is { } av) ver = av;   // plugin: versione di ATAK richiesta
                    else if (IsAtakCore(meta.Package) && Regex.Match(meta.VersionName, @"^\d+\.\d+\.\d+") is { Success: true } m) ver = m.Value;
                }
                if (meta.AtakVersion is { } need && ver is not null && need != ver)
                    warn = $"Attenzione: il plugin è per ATAK {need}, caricato nella versione {ver}.";
            }
        }

        // 3) sposta nella cartella del prodotto (con la versione, se nota)
        var dir = Path.Combine(LoadoutDir(product!), sub);
        if (ver is not null) dir = Path.Combine(dir, ver);
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, file);
        if (File.Exists(dest) && overwrite is not ("1" or "true"))
        {
            File.Delete(tmp);
            return Results.Json(new { ok = false, exists = true, error = $"Esiste già «{Path.GetRelativePath(LoadoutDir(product!), dest).Replace('\\', '/')}»." }, statusCode: 409);
        }
        File.Move(tmp, dest, true);
        var rel = Path.GetRelativePath(Path.Combine(LoadoutDir(product!), sub), dest).Replace('\\', '/');
        Console.WriteLine($"[upload] {product}/{sub}/{rel} ({size} byte)");
        return Results.Json(new { ok = true, path = sub + "/" + rel, version = ver, size, info, warn });
    }
}
