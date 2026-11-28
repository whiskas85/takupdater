// =============================================================================
//  ApkReader — legge i metadati di un APK senza strumenti esterni (niente aapt):
//  AndroidManifest.xml (XML binario) + resources.arsc per risolvere nome e icona.
// =============================================================================
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

sealed class ApkMeta
{
    public string Package = "", VersionName = "", Label = "";
    public int VersionCode;
    public int MinSdk = 21;
    public string? PluginApi;          // meta-data "plugin-api", es. "com.atakmap.app@5.8.0.CIV"
    public byte[]? Icon;               // PNG/WebP dell'icona (null se non trovata)

    // Versione ATAK richiesta dal plugin ("5.8.0"), dal valore plugin-api.
    public string? AtakVersion =>
        PluginApi is null ? null : Regex.Match(PluginApi, @"@(\d+\.\d+\.\d+)") is { Success: true } m ? m.Groups[1].Value : null;
}

static class ApkReader
{
    const int AttrLabel = 0x01010001, AttrIcon = 0x01010002, AttrName = 0x01010003, AttrValue = 0x01010024,
              AttrMinSdk = 0x0101020c, AttrVersionCode = 0x0101021b, AttrVersionName = 0x0101021c;

    public static ApkMeta? Read(string path)
    {
        using var za = ZipFile.OpenRead(path);
        var man = za.GetEntry("AndroidManifest.xml");
        if (man is null) return null;
        var elements = Axml.Parse(ReadAll(man));
        if (elements.Count == 0) return null;
        var arscEntry = za.GetEntry("resources.arsc");
        Arsc? arsc = null;
        if (arscEntry is not null) { try { arsc = new Arsc(ReadAll(arscEntry)); } catch { arsc = null; } }

        var meta = new ApkMeta();
        int labelRef = 0, iconRef = 0; string? labelLit = null;
        foreach (var el in elements)
        {
            switch (el.Name)
            {
                case "manifest":
                    meta.Package     = el.Str(0, "package") ?? "";
                    meta.VersionCode = el.Int(AttrVersionCode, "versionCode") ?? 0;
                    meta.VersionName = el.Str(AttrVersionName, "versionName")
                                    ?? (arsc?.ResolveString(el.Ref(AttrVersionName, "versionName")) ?? "");
                    break;
                case "uses-sdk":
                    meta.MinSdk = el.Int(AttrMinSdk, "minSdkVersion") ?? meta.MinSdk;
                    break;
                case "application":
                    labelRef = el.Ref(AttrLabel, "label"); labelLit = el.Str(AttrLabel, "label");
                    iconRef  = el.Ref(AttrIcon, "icon");
                    break;
                case "meta-data":
                    if (el.Str(AttrName, "name") == "plugin-api")
                        meta.PluginApi = el.Str(AttrValue, "value") ?? arsc?.ResolveString(el.Ref(AttrValue, "value"));
                    break;
            }
        }
        if (meta.Package.Length == 0) return null;
        meta.Label = labelLit ?? arsc?.ResolveString(labelRef) ?? "";

        // Icona: percorso risolto da resources.arsc (densità più alta, solo bitmap),
        // altrimenti euristica sui nomi tipici (ic_launcher*).
        string? iconPath = arsc?.ResolveBitmapPath(iconRef);
        iconPath ??= za.Entries
            .Where(e => e.FullName.StartsWith("res/") && Regex.IsMatch(e.Name, @"^ic_launcher[^/]*\.(png|webp)$", RegexOptions.IgnoreCase))
            .OrderByDescending(e => e.Length).FirstOrDefault()?.FullName;
        if (iconPath is not null && za.GetEntry(iconPath) is { } ie && ie.Length < 2_000_000)
            meta.Icon = ReadAll(ie);
        return meta;
    }

    static byte[] ReadAll(ZipArchiveEntry e)
    {
        using var s = e.Open();
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    // ── utilità binarie (little endian) ──────────────────────────────────────
    internal static int U16(byte[] b, int p) => p + 2 <= b.Length ? b[p] | (b[p + 1] << 8) : 0;
    internal static int I32(byte[] b, int p) => p + 4 <= b.Length ? BitConverter.ToInt32(b, p) : 0;

    internal static string[] ReadStringPool(byte[] b, int pos)
    {
        int hsz = U16(b, pos + 2), count = I32(b, pos + 8), flags = I32(b, pos + 16), start = I32(b, pos + 20);
        if (count < 0 || count > 1_000_000) return Array.Empty<string>();
        bool utf8 = (flags & 0x100) != 0;
        var res = new string[count];
        for (int i = 0; i < count; i++)
        {
            try
            {
                int p = pos + start + I32(b, pos + hsz + 4 * i);
                if (utf8)
                {
                    int l = b[p++]; if ((l & 0x80) != 0) p++;                 // lunghezza in UTF-16 (ignorata)
                    int n = b[p++]; if ((n & 0x80) != 0) n = ((n & 0x7f) << 8) | b[p++];
                    res[i] = Encoding.UTF8.GetString(b, p, Math.Min(n, b.Length - p));
                }
                else
                {
                    int n = U16(b, p); p += 2;
                    if ((n & 0x8000) != 0) { n = ((n & 0x7fff) << 16) | U16(b, p); p += 2; }
                    res[i] = Encoding.Unicode.GetString(b, p, Math.Min(n * 2, b.Length - p));
                }
            }
            catch { res[i] = ""; }
        }
        return res;
    }
}

// ── XML binario di Android (AndroidManifest.xml compilato) ──────────────────────
sealed class AxmlAttr { public string Name = ""; public int ResId; public string? Raw; public byte Type; public int Data; }

sealed class AxmlEl
{
    public string Name = "";
    public readonly List<AxmlAttr> Attrs = new();

    AxmlAttr? Find(int resId, string name) =>
        (resId != 0 ? Attrs.FirstOrDefault(a => a.ResId == resId) : null) ?? Attrs.FirstOrDefault(a => a.Name == name);

    public string? Str(int resId, string name)
    {
        var a = Find(resId, name);
        if (a is null) return null;
        if (a.Raw is not null) return a.Raw;
        return a.Type switch { 0x10 => a.Data.ToString(), 0x11 => "0x" + a.Data.ToString("x"), 0x12 => a.Data != 0 ? "true" : "false", _ => null };
    }
    public int? Int(int resId, string name)
    {
        var a = Find(resId, name);
        if (a is null) return null;
        if (a.Type is 0x10 or 0x11) return a.Data;
        return a.Raw is not null && int.TryParse(a.Raw, out var v) ? v : null;
    }
    public int Ref(int resId, string name) => Find(resId, name) is { Type: 0x01 } a ? a.Data : 0;
}

static class Axml
{
    public static List<AxmlEl> Parse(byte[] b)
    {
        var list = new List<AxmlEl>();
        if (b.Length < 8 || ApkReader.U16(b, 0) != 0x0003) return list;
        var strings = Array.Empty<string>();
        var resIds  = Array.Empty<int>();
        string S(int i) => i >= 0 && i < strings.Length ? strings[i] : "";

        int pos = ApkReader.U16(b, 2);
        while (pos + 8 <= b.Length)
        {
            int type = ApkReader.U16(b, pos), hsz = ApkReader.U16(b, pos + 2), size = ApkReader.I32(b, pos + 4);
            if (size < 8 || pos + size > b.Length) break;
            if (type == 0x0001) strings = ApkReader.ReadStringPool(b, pos);
            else if (type == 0x0180)
            {
                int n = (size - hsz) / 4; resIds = new int[n];
                for (int i = 0; i < n; i++) resIds[i] = ApkReader.I32(b, pos + hsz + 4 * i);
            }
            else if (type == 0x0102)   // inizio elemento
            {
                int ext = pos + hsz;
                var el = new AxmlEl { Name = S(ApkReader.I32(b, ext + 4)) };
                int attrStart = ApkReader.U16(b, ext + 8), attrSize = ApkReader.U16(b, ext + 10), count = ApkReader.U16(b, ext + 12);
                for (int i = 0; i < count; i++)
                {
                    int a = ext + attrStart + i * attrSize;
                    int name = ApkReader.I32(b, a + 4), raw = ApkReader.I32(b, a + 8);
                    var at = new AxmlAttr
                    {
                        Name  = S(name),
                        ResId = name >= 0 && name < resIds.Length ? resIds[name] : 0,
                        Raw   = raw >= 0 ? S(raw) : null,
                        Type  = a + 15 < b.Length ? b[a + 15] : (byte)0,
                        Data  = ApkReader.I32(b, a + 16),
                    };
                    if (at.Raw is null && at.Type == 0x03) at.Raw = S(at.Data);
                    el.Attrs.Add(at);
                }
                list.Add(el);
            }
            pos += size;
        }
        return list;
    }
}

// ── resources.arsc: risoluzione minima di stringhe e percorsi di file ──────────
sealed class Arsc
{
    readonly byte[] _b;
    readonly string[] _global = Array.Empty<string>();
    // (package id, type id, posizione del chunk "type")
    readonly List<(int pkg, int type, int pos)> _types = new();

    public Arsc(byte[] b)
    {
        _b = b;
        if (ApkReader.U16(b, 0) != 0x0002) return;
        int pos = ApkReader.U16(b, 2);
        while (pos + 8 <= b.Length)
        {
            int type = ApkReader.U16(b, pos), size = ApkReader.I32(b, pos + 4);
            if (size < 8 || pos + size > b.Length) break;
            if (type == 0x0001 && _global.Length == 0) _global = ApkReader.ReadStringPool(b, pos);
            else if (type == 0x0200) ReadPackage(pos, size);
            pos += size;
        }
    }

    void ReadPackage(int start, int size)
    {
        int pkgId = ApkReader.I32(_b, start + 8);
        int pos = start + ApkReader.U16(_b, start + 2), end = start + size;
        while (pos + 8 <= end)
        {
            int type = ApkReader.U16(_b, pos), sz = ApkReader.I32(_b, pos + 4);
            if (sz < 8 || pos + sz > end) break;
            if (type == 0x0201) _types.Add((pkgId, _b[pos + 8], pos));
            pos += sz;
        }
    }

    // Valori (lingua, densità, tipo, dato) della risorsa in tutte le configurazioni.
    IEnumerable<(int lang, int density, byte dt, int data)> Values(int resId)
    {
        int pkg = (resId >> 24) & 0xff, typeId = (resId >> 16) & 0xff, entry = resId & 0xffff;
        foreach (var t in _types.Where(t => t.pkg == pkg && t.type == typeId))
        {
            int p = t.pos, hsz = ApkReader.U16(_b, p + 2);
            int flags = _b[p + 9], count = ApkReader.I32(_b, p + 12), entriesStart = ApkReader.I32(_b, p + 16);
            int cfg = p + 20, lang = ApkReader.U16(_b, cfg + 8), density = ApkReader.U16(_b, cfg + 14);
            int off = -1;
            if ((flags & 0x01) != 0)          // sparse: coppie (indice, offset/4)
            {
                for (int i = 0; i < count; i++)
                    if (ApkReader.U16(_b, p + hsz + 4 * i) == entry) { off = ApkReader.U16(_b, p + hsz + 4 * i + 2) * 4; break; }
            }
            else if (entry < count)
            {
                if ((flags & 0x02) != 0) { int o = ApkReader.U16(_b, p + hsz + 2 * entry); off = o == 0xffff ? -1 : o * 4; }
                else off = ApkReader.I32(_b, p + hsz + 4 * entry);
            }
            if (off < 0) continue;
            int e = p + entriesStart + off;
            if (e + 8 > _b.Length) continue;
            int eSize = ApkReader.U16(_b, e), eFlags = ApkReader.U16(_b, e + 2);
            if ((eFlags & 0x0008) != 0) { yield return (lang, density, (byte)(eFlags >> 8), ApkReader.I32(_b, e + 4)); continue; }  // compatta
            if ((eFlags & 0x0001) != 0) continue;                                                                                  // complessa
            int v = e + eSize;
            if (v + 8 > _b.Length) continue;
            yield return (lang, density, _b[v + 3], ApkReader.I32(_b, v + 4));
        }
    }

    public string? ResolveString(int resId, int depth = 0)
    {
        if (resId == 0 || depth > 5) return null;
        var vals = Values(resId).OrderBy(v => v.lang == 0 ? 0 : 1).ToList();
        foreach (var v in vals)
        {
            if (v.dt == 0x03 && v.data >= 0 && v.data < _global.Length) return _global[v.data];
            if (v.dt == 0x01) { var r = ResolveString(v.data, depth + 1); if (r is not null) return r; }
        }
        return null;
    }

    public string? ResolveBitmapPath(int resId, int depth = 0)
    {
        if (resId == 0 || depth > 5) return null;
        string? best = null; int bestDensity = -1;
        foreach (var v in Values(resId))
        {
            string? path = null;
            if (v.dt == 0x03 && v.data >= 0 && v.data < _global.Length) path = _global[v.data];
            else if (v.dt == 0x01) path = ResolveBitmapPath(v.data, depth + 1);
            if (path is null || !Regex.IsMatch(path, @"\.(png|webp)$", RegexOptions.IgnoreCase)) continue;
            int d = v.density is 0xfffe or 0xffff ? 0 : v.density;
            if (d > bestDensity) { bestDensity = d; best = path; }
        }
        return best;
    }
}
