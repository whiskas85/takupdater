// =============================================================================
//  Downloads — risposte di download robuste per telefoni e download manager.
//
//  • HEAD e Range/If-Range (ripresa dopo un'interruzione) su tutti i download.
//  • ETag: la ripresa avviene solo se il file non è cambiato.
//  • I contenuti generati al volo (pacchetti, certificati) sono generati una volta e
//    tenuti in memoria: una ripresa riceve esattamente gli stessi byte.
//  • Lo zip "Scarica tutto" è costruito in una cache su disco e servito come file.
// =============================================================================
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Net.Http.Headers;

static partial class Engine
{
    static readonly ConcurrentDictionary<string, byte[]> _genCache = new();

    static byte[] Generated(string key, Func<byte[]> make)
    {
        if (_genCache.TryGetValue(key, out var d)) return d;
        if (_genCache.Count > 40) _genCache.Clear();
        return _genCache[key] = make();
    }

    static async Task<byte[]?> GeneratedAsync(string key, Func<Task<byte[]?>> make)
    {
        if (_genCache.TryGetValue(key, out var d)) return d;
        var data = await make();
        if (data is null) return null;
        if (_genCache.Count > 40) _genCache.Clear();
        return _genCache[key] = data;
    }

    // Nome unico per ogni download degli operatori: "nome_2026-11-29_132045.apk".
    // Chrome su Android, se il nome esiste già, prova "nome (1)".."nome (100)" e poi resta
    // in attesa per sempre: con un nome sempre nuovo il problema non si presenta.
    public static string Stamped(string name)
    {
        var ext = name.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase) ? ".tar.gz" : Path.GetExtension(name);
        var stem = name[..^ext.Length];
        return $"{stem}_{DateTime.Now:yyyy-MM-dd_HHmmss}{ext}";
    }

    static EntityTagHeaderValue ETagOf(byte[] d) => new("\"" + Convert.ToHexString(SHA256.HashData(d))[..24] + "\"");

    public static IResult DownloadBytes(byte[] data, string contentType, string? name) =>
        Results.File(data, contentType, name, enableRangeProcessing: true, entityTag: ETagOf(data));

    public static IResult DownloadFile(string path, string contentType, string? name)
    {
        var fi = new FileInfo(path);
        var tag = new EntityTagHeaderValue($"\"{fi.Length:x}-{fi.LastWriteTimeUtc.Ticks:x}\"");
        return Results.File(path, contentType, name, lastModified: fi.LastWriteTimeUtc, entityTag: tag, enableRangeProcessing: true);
    }

    // ── "Scarica tutto": prodotto + plugin di una versione, zip in cache su disco ──
    static readonly SemaphoreSlim _zipLock = new(1, 1);
    static string DownloadCacheDir => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "cache");

    public static async Task<IResult> LoadoutZipAsync(string? product, string? version)
    {
        if (!ValidProduct(product) || !System.Text.RegularExpressions.Regex.IsMatch(version ?? "", @"^\d+\.\d+\.\d+$"))
            return Results.BadRequest();
        var baseDir = LoadoutDir(product!);
        var files = new List<(FileInfo f, string entry)>();
        foreach (var sub in new[] { "Products", "Plugins" })
        {
            var d = Path.Combine(baseDir, sub);
            if (!Directory.Exists(d)) continue;
            foreach (var f in new DirectoryInfo(d).GetFiles("*", SearchOption.AllDirectories).OrderBy(f => f.FullName))
            {
                var rel = Path.GetRelativePath(d, f.FullName).Replace('\\', '/');
                if (HostVersion(rel, sub != "Plugins") == version) files.Add((f, sub + "/" + rel));
            }
        }
        if (files.Count == 0) return Results.NotFound();

        // Chiave dal contenuto (nomi, dimensioni, date): cambia se cambiano i file.
        var sig = string.Join("|", files.Select(x => $"{x.entry}:{x.f.Length}:{x.f.LastWriteTimeUtc.Ticks}"));
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sig)))[..16].ToLowerInvariant();
        Directory.CreateDirectory(DownloadCacheDir);
        var path = Path.Combine(DownloadCacheDir, $"{product}-{version}-{key}.zip");

        if (!File.Exists(path))
        {
            await _zipLock.WaitAsync();
            try
            {
                if (!File.Exists(path))
                {
                    var tmp = path + ".tmp";
                    await Task.Run(() =>
                    {
                        using (var fs = File.Create(tmp))
                        using (var za = new ZipArchive(fs, ZipArchiveMode.Create))
                            foreach (var (f, entry) in files)
                            {
                                var e = za.CreateEntry(entry, CompressionLevel.NoCompression);   // apk/exe già compressi
                                e.LastWriteTime = f.LastWriteTime;
                                using var es = e.Open();
                                using var src = f.OpenRead();
                                src.CopyTo(es);
                            }
                        File.Move(tmp, path, true);
                    });
                    // elimina gli zip vecchi dello stesso prodotto/versione
                    foreach (var old in Directory.GetFiles(DownloadCacheDir, $"{product}-{version}-*.zip"))
                        if (old != path) try { File.Delete(old); } catch { }
                }
            }
            finally { _zipLock.Release(); }
        }
        return DownloadFile(path, "application/zip", Stamped($"{Products[product!].label}-{version}.zip"));
    }
}
