// =============================================================================
//  Diag — diagnostica dei download e delle connessioni (scheda Accesso).
//
//  Registra per ogni download: client, richiesta (Range), risposta, byte inviati,
//  durata e interruzioni; registra anche gli errori di connessione/TLS di Kestrel
//  (es. il telefono che rifiuta il certificato), che avvengono prima della richiesta.
//  Ultime 300 righe in memoria + console (journalctl -u takupdater).
// =============================================================================
using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

static class DiagLog
{
    static readonly ConcurrentQueue<string> _lines = new();

    public static void Add(string line)
    {
        var l = $"{DateTime.Now:HH:mm:ss} {line}";
        _lines.Enqueue(l);
        while (_lines.Count > 300 && _lines.TryDequeue(out _)) { }
        Console.WriteLine("[diag] " + l);
    }

    public static object Get() => new { lines = _lines.Reverse().ToList() };

    public static bool IsDownloadPath(string p) =>
        p.StartsWith("/api/onboard/file") || p.StartsWith("/api/loadout/file") || p.StartsWith("/api/loadout/zip")
        || p.StartsWith("/maps/") || p.StartsWith("/atak/") || p.StartsWith("/api/atakrepo/config.zip")
        || p.StartsWith("/api/ca.crt") || p.StartsWith("/api/iconset/zip") || p.StartsWith("/api/ca-truststore.p12");

    static string Short(string? ua)
    {
        if (string.IsNullOrEmpty(ua)) return "-";
        var m = System.Text.RegularExpressions.Regex.Match(ua, @"(SamsungBrowser|Firefox|EdgA?|OPR|Chrome|Safari|TAK|okhttp|Dalvik)[/ ]?[\d.]*");
        var os = ua.Contains("Android") ? "Android" : ua.Contains("Windows") ? "Windows" : ua.Contains("iPhone") ? "iOS" : ua.Contains("Linux") ? "Linux" : "";
        return (m.Success ? m.Value : ua.Length > 40 ? ua[..40] : ua) + (os.Length > 0 ? " " + os : "");
    }

    // Middleware: una riga all'inizio e una alla fine di ogni download.
    public static async Task Middleware(HttpContext ctx, Func<Task> next)
    {
        var path = ctx.Request.Path.Value ?? "";
        if (!IsDownloadPath(path)) { await next(); return; }

        var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "?";
        var range = ctx.Request.Headers.Range.ToString();
        var name = path + (ctx.Request.QueryString.HasValue ? ctx.Request.QueryString.Value : "");
        if (name.Length > 110) name = name[..110] + "…";
        Add($"→ {ip} {ctx.Request.Method} {name}{(range.Length > 0 ? " Range=" + range : "")} [{Short(ctx.Request.Headers.UserAgent)}] HTTP/{ctx.Request.Protocol.Replace("HTTP/", "")}");

        var counter = new CountingStream(ctx.Response.Body);
        ctx.Response.Body = counter;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Exception? error = null;
        try { await next(); }
        catch (Exception ex) { error = ex; throw; }
        finally
        {
            var total = ctx.Response.ContentLength;
            var aborted = ctx.RequestAborted.IsCancellationRequested;
            var head = HttpMethods.IsHead(ctx.Request.Method);
            var partial = !head && total is long t && counter.Bytes < t;
            var pct = partial && total > 0 ? $" al {100.0 * counter.Bytes / total!.Value:F0}%" : "";
            var state = error is not null && !aborted ? "ERRORE " + Engine.ErrDetail(error)
                      : partial ? $"INCOMPLETO{pct}: connessione chiusa prima della fine"
                                  + (aborted ? " (dal dispositivo o dalla rete)" : "")
                                  + (path.StartsWith("/atak/") ? " ⇒ ATAK installerebbe un APK troncato" : "")
                      : aborted ? "INTERROTTO dal client"
                      : "ok";
            Add($"← {ip} {ctx.Response.StatusCode} {Fmt(counter.Bytes)}{(total is long tt ? " / " + Fmt(tt) : "")} in {sw.Elapsed.TotalSeconds:F1}s {state}");
        }
    }

    static string Fmt(long b) => b < 1024 ? $"{b} B" : b < 1048576 ? $"{b / 1024.0:F1} KB" : $"{b / 1048576.0:F1} MB";

    sealed class CountingStream : Stream
    {
        readonly Stream _inner;
        public long Bytes;
        public CountingStream(Stream inner) => _inner = inner;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => Bytes; set => throw new NotSupportedException(); }
        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); Bytes += count; }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        { await _inner.WriteAsync(buffer, ct); Bytes += buffer.Length; }
        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        { await _inner.WriteAsync(buffer.AsMemory(offset, count), ct); Bytes += count; }
    }
}

// Log di Kestrel (solo connessioni/TLS e interruzioni) dentro la diagnostica.
sealed class DiagLoggerProvider : ILoggerProvider
{
    public ILogger CreateLogger(string category) => new L(category);
    public void Dispose() { }

    sealed class L : ILogger
    {
        readonly string _cat;
        public L(string cat) => _cat = cat;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => level >= LogLevel.Debug && _cat.StartsWith("Microsoft.AspNetCore.Server.Kestrel");
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> fmt)
        {
            if (!IsEnabled(level)) return;
            var msg = fmt(state, ex);
            if (msg.Contains("established using the following protocol")) return;   // connessione riuscita: rumore
            var text = msg + (ex is null ? "" : " — " + Engine.ErrDetail(ex));
            if (msg.Contains("Failed to authenticate HTTPS connection"))
                text += "  ⇒ il dispositivo ha rifiutato il certificato del server: installa la CA del TAK Updater (/takupdater/api/ca.crt) sul dispositivo.";
            if (msg.Contains("minimum data rate"))
                text += "  ⇒ il dispositivo riceveva troppo lentamente: la rete (es. ZeroTier in relay) è lenta o a scatti.";
            // solo ciò che serve: handshake TLS falliti, connessioni chiuse/interrotte, errori
            if (level >= LogLevel.Warning
                || System.Text.RegularExpressions.Regex.IsMatch(text, "HTTPS|TLS|SSL|handshake|certificat|authenticate|abort|reset|timed out|timeout|EOF",
                                                                 System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                DiagLog.Add($"[conn] {text}");
        }
    }
}
