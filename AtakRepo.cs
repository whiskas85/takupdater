// =============================================================================
//  AtakRepo — "Update Server" per ATAK (App Mgmt → Update Server).
//
//  ATAK scarica <url>/product.infz (zip con product.inf + icone) e poi gli APK
//  con link relativi. Formato di ogni riga di product.inf (13 colonne):
//    platform,type,package,label,version,versionCode,apk,icon,description,sha256,minSdk,plugin-api,size
//  Serviamo un repository per ogni versione di ATAK presente sul server:
//    https://<host>/takupdater/atak/<X.Y.Z>/     (oppure .../atak/latest/)
//  ATAK richiede HTTPS: il certificato del server è firmato dalla CA del TAK Updater
//  (vedi Certs.cs), da importare in ATAK come «Update Server CA».
// =============================================================================
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

static partial class Engine
{
    record ApkEntry(string Full, string FileName, long Size, DateTime Mtime, string Sha256, string Package, string Label,
                    string VersionName, int VersionCode, int MinSdk, string? PluginApi, string? AtakVersion,
                    string? HostVer, bool IsProduct, string? IconB64);

    static readonly ConcurrentDictionary<string, ApkEntry> _apkIndex = new();
    static readonly SemaphoreSlim _apkIndexLock = new(1, 1);
    static bool _apkIndexLoaded;
    static string ApkIndexPath => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "apk-index.json");

    // Tutti gli APK di ATAK (prodotti + plugin) con i metadati; la cache evita di
    // ricalcolare SHA256 e manifest se il file non è cambiato (dimensione + data).
    static async Task<List<ApkEntry>> AtakApksAsync()
    {
        await _apkIndexLock.WaitAsync();
        try
        {
            if (!_apkIndexLoaded)
            {
                _apkIndexLoaded = true;
                try
                {
                    if (File.Exists(ApkIndexPath))
                        foreach (var e in JsonSerializer.Deserialize<List<ApkEntry>>(File.ReadAllText(ApkIndexPath)) ?? new())
                            _apkIndex[e.Full] = e;
                }
                catch { }
            }
            var baseDir = LoadoutDir("atak-civ");
            var seen = new HashSet<string>();
            var changed = false;
            var list = new List<ApkEntry>();
            foreach (var sub in new[] { "Products", "Plugins" })
            {
                var d = Path.Combine(baseDir, sub);
                if (!Directory.Exists(d)) continue;
                foreach (var f in new DirectoryInfo(d).GetFiles("*.apk", SearchOption.AllDirectories))
                {
                    seen.Add(f.FullName);
                    if (_apkIndex.TryGetValue(f.FullName, out var c) && c.Size == f.Length && c.Mtime == f.LastWriteTimeUtc)
                    { list.Add(c); continue; }
                    var e = await Task.Run(() => IndexApk(f, Path.GetRelativePath(d, f.FullName).Replace('\\', '/'), sub == "Products"));
                    if (e is null) continue;
                    _apkIndex[f.FullName] = e; list.Add(e); changed = true;
                }
            }
            foreach (var k in _apkIndex.Keys.Where(k => !seen.Contains(k)).ToList()) { _apkIndex.TryRemove(k, out _); changed = true; }
            if (changed)
                try { File.WriteAllText(ApkIndexPath, JsonSerializer.Serialize(_apkIndex.Values.ToList())); } catch { }
            return list;
        }
        finally { _apkIndexLock.Release(); }
    }

    static ApkEntry? IndexApk(FileInfo f, string rel, bool isProduct)
    {
        try
        {
            var meta = ApkReader.Read(f.FullName);
            if (meta is null) return null;
            string sha;
            using (var fs = f.OpenRead()) sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            var label = meta.Label.Length > 0 ? meta.Label : meta.Package;
            return new ApkEntry(f.FullName, f.Name, f.Length, f.LastWriteTimeUtc, sha, meta.Package, label,
                                meta.VersionName.Length > 0 ? meta.VersionName : meta.VersionCode.ToString(),
                                meta.VersionCode, meta.MinSdk, meta.PluginApi, meta.AtakVersion,
                                HostVersion(rel, isProduct), isProduct,
                                meta.Icon is null ? null : Convert.ToBase64String(meta.Icon));
        }
        catch { return null; }
    }

    // Versione di ATAK a cui appartiene l'APK: quella richiesta dal plugin (plugin-api),
    // altrimenti quella indicata da nome/cartella; null = app generica (vale per tutte).
    static string? RepoVersionOf(ApkEntry e) => e.AtakVersion ?? e.HostVer;

    static async Task<(string? ver, List<ApkEntry> items, List<string> versions)> RepoSetAsync(string ver)
    {
        var all = await AtakApksAsync();
        var versions = all.Select(RepoVersionOf).Where(v => v is not null).Select(v => v!).Distinct()
                          .OrderByDescending(v => Version.Parse(v)).ToList();
        if (ver == "latest") ver = versions.FirstOrDefault() ?? "";
        if (!versions.Contains(ver)) return (null, new(), versions);
        var items = all
            .Where(e => RepoVersionOf(e) == ver || (RepoVersionOf(e) is null && e.PluginApi is null))
            // stesso package una volta sola: versionCode più alto, preferendo la build "piena" (non Small)
            .GroupBy(e => e.Package)
            .Select(g => g.OrderByDescending(e => e.VersionCode)
                          .ThenBy(e => e.FileName.Contains("Small", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                          .ThenByDescending(e => e.Size).First())
            .OrderBy(e => e.IsProduct ? 0 : 1).ThenBy(e => e.Label, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return (ver, items, versions);
    }

    // Nome dell'APK nel repository: nome originale + inizio dello SHA256 (es. ...-release-0d46e565.apk).
    // ATAK salva l'APK in atak/support/apks/remote/ con questo nome e non cancella mai le copie
    // vecchie: con un nome legato al contenuto non riusa file vecchi o rovinati da tentativi falliti.
    static string RepoApkName(ApkEntry e) => Path.GetFileNameWithoutExtension(e.FileName) + "-" + e.Sha256[..8] + ".apk";

    // ATAK stesso dichiara "plugin-api" nel manifest ma è un'app, non un plugin.
    static bool IsAtakCore(string pkg) => Regex.IsMatch(pkg, @"^com\.atakmap\.app(\.[a-z]+)?$");

    static string InfClean(string? s) => Regex.Replace((s ?? "").Replace(',', ' '), @"\s+", " ").Trim();
    static string IconName(ApkEntry e) => "icons/" + Regex.Replace(e.Package, @"[^A-Za-z0-9._-]", "_") + ".png";

    // apkBase: prefisso del link agli APK (relativo, "apk/": vedi RepoIndexAsync).
    // ATAK 5.8 risolve i link relativi raddoppiando la versione (/atak/5.8.0/5.8.0/apk/...):
    // le route di Program.cs servono anche quel percorso.
    static string BuildProductInf(string ver, List<ApkEntry> items, string apkBase)
    {
        var sb = new StringBuilder();
        sb.Append("#platform (Android Windows or iOS), type (app or plugin), full package name, display/label, version, ")
          .Append("revision code (integer), relative path to APK file, relative path to icon file, description, apk hash, ")
          .Append("os requirement, tak prereq (e.g. plugin-api), apk size\n");
        foreach (var e in items)
        {
            var isCore = IsAtakCore(e.Package);
            var type = e.PluginApi is null || isCore ? "app" : "plugin";
            var desc = $"{e.Label} {e.VersionName}" + (e.PluginApi is null ? "" : $" — ATAK {ver}") + " (TAK Updater)";
            sb.Append(string.Join(",", new[]
            {
                "Android", type, InfClean(e.Package), InfClean(e.Label), InfClean(e.VersionName), e.VersionCode.ToString(),
                apkBase + Uri.EscapeDataString(RepoApkName(e)), IconName(e), InfClean(desc), e.Sha256,
                e.MinSdk.ToString(), isCore ? "" : InfClean(e.PluginApi ?? ""), e.Size.ToString(),
            })).Append('\n');
        }
        return sb.ToString();
    }

    static byte[]? _defaultIcon;
    static byte[] DefaultIcon()
    {
        if (_defaultIcon is not null) return _defaultIcon;
        try
        {
            var logo = new[] { Path.Combine(AppContext.BaseDirectory, "logo.png"), "logo.png" }.FirstOrDefault(File.Exists);
            if (logo is not null)
            {
                using var img = SixLabors.ImageSharp.Image.Load(logo);
                SixLabors.ImageSharp.Processing.ProcessingExtensions.Mutate(img,
                    x => SixLabors.ImageSharp.Processing.ResizeExtensions.Resize(x, 96, 96));
                using var ms = new MemoryStream();
                SixLabors.ImageSharp.ImageExtensions.SaveAsPng(img, ms);
                return _defaultIcon = ms.ToArray();
            }
        }
        catch { }
        // PNG 1×1 trasparente
        return _defaultIcon = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==");
    }

    static readonly ConcurrentDictionary<string, byte[]> _infzCache = new();

    static async Task<(byte[]? data, string? inf)> RepoIndexAsync(string ver, string baseUrl)
    {
        var (v, items, _) = await RepoSetAsync(ver);
        if (v is null) return (null, null);
        // Link RELATIVI ("apk/<nome>"): ATAK 5.8 li scarica con il suo client (okhttp con la
        // «Update Server CA») e chiede /atak/<v>/<v>/apk/<nome>, servito dalle route tolleranti.
        // Con link assoluti ATAK usa invece un downloader con i certificati di sistema di Android,
        // che rifiuta la CA del TAK Updater (handshake TLS «certificate unknown», nessun download)
        // e poi passa all'installer un file vuoto: «problema con il file dell'app».
        var inf = BuildProductInf(v, items, "apk/");
        var key = v + "|" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(inf)));
        if (_infzCache.TryGetValue(key, out var cached)) return (cached, inf);
        using var ms = new MemoryStream();
        using (var za = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            using (var w = new StreamWriter(za.CreateEntry("product.inf").Open(), new UTF8Encoding(false))) w.Write(inf);
            foreach (var e in items)
            {
                var icon = e.IconB64 is null ? DefaultIcon() : Convert.FromBase64String(e.IconB64);
                using var s = za.CreateEntry(IconName(e)).Open();
                s.Write(icon);
            }
        }
        var data = ms.ToArray();
        _infzCache.Clear();
        _infzCache[key] = data;
        return (data, inf);
    }

    static bool ValidRepoVer(string? v) => v == "latest" || Regex.IsMatch(v ?? "", @"^\d+\.\d+\.\d+$");

    // ── Endpoint pubblici letti da ATAK ───────────────────────────────────────
    public static async Task<IResult> RepoInfzAsync(HttpContext ctx, string ver)
    {
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (data, _) = await RepoIndexAsync(ver, PublicBase(ctx));
        return data is null ? Results.NotFound() : Results.File(data, "application/zip", "product.infz");
    }

    public static async Task<IResult> RepoInfAsync(HttpContext ctx, string ver)
    {
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (_, inf) = await RepoIndexAsync(ver, PublicBase(ctx));
        return inf is null ? Results.NotFound() : Results.Text(inf, "text/plain; charset=utf-8");
    }

    public static async Task<IResult> RepoApkAsync(string ver, string file)
    {
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (_, items, _) = await RepoSetAsync(ver);
        var e = items.FirstOrDefault(x => RepoApkName(x) == file) ?? items.FirstOrDefault(x => x.FileName == file);
        return e is null || !File.Exists(e.Full)
            ? Results.NotFound()
            : Results.File(e.Full, "application/vnd.android.package-archive", RepoApkName(e), enableRangeProcessing: true);
    }

    public static async Task<IResult> RepoIconAsync(string ver, string pkg)
    {
        if (!ValidRepoVer(ver)) return Results.NotFound();
        var (_, items, _) = await RepoSetAsync(ver);
        var e = items.FirstOrDefault(x => x.Package == pkg);
        if (e is null) return Results.NotFound();
        return Results.File(e.IconB64 is null ? DefaultIcon() : Convert.FromBase64String(e.IconB64), "image/png");
    }

    // Riepilogo per l'interfaccia (cosa vede ATAK per quella versione).
    public static async Task<IResult> RepoSummaryAsync(string? version)
    {
        var ver = string.IsNullOrEmpty(version) ? "latest" : version!;
        if (!ValidRepoVer(ver)) return Results.Json(new { error = "Versione non valida." });
        var (v, items, versions) = await RepoSetAsync(ver);
        var all = await AtakApksAsync();
        return Results.Json(new
        {
            version = v, latest = versions.FirstOrDefault(), versions,
            unreadable = Directory.Exists(LoadoutDir("atak-civ"))
                ? new DirectoryInfo(LoadoutDir("atak-civ")).GetFiles("*.apk", SearchOption.AllDirectories).Length - all.Count : 0,
            items = items.Select(e => new
            {
                package = e.Package, label = e.Label, versionName = e.VersionName, versionCode = e.VersionCode,
                type = e.PluginApi is null || IsAtakCore(e.Package) ? "app" : "plugin", pluginApi = e.PluginApi, file = e.FileName,
                size = e.Size, hasIcon = e.IconB64 is not null,
            }),
        });
    }
}
