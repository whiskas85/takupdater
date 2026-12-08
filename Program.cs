using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using HtmlAgilityPack;
using OtpNet;
using ZXing;

// ─────────────────────────────────────────────────────────────────────────────
//  TAK.gov Updater — app web (Linux / Windows). Versione: <Version> in TakUpdater.csproj
//
//  `dotnet run`             → avvia il server HTTPS (LAN, porta 8770) e apre il browser
//  `dotnet run -- --no-auth`→ avvia senza login/token (usa quando sei già dietro VPN)
//  `dotnet run -- --port N` → usa una porta HTTPS diversa (default 8770)
//  `dotnet run -- --reset`  → elimina la configurazione salvata
//
//  Accessibile dalle macchine della LAN via HTTPS (certificato autofirmato),
//  protetta da un token/password d'accesso (salvo --no-auth).
//  Nessuna dipendenza nativa: solo runtime .NET + browser.
// ─────────────────────────────────────────────────────────────────────────────

// Prova di avvio usata dall'aggiornamento automatico: carica il motore e termina.
if (args.Contains("--selftest"))
{
    _ = Engine.AppVersionInfo();
    Console.WriteLine($"selftest ok {Engine.AppVersion}");
    return;
}

// Se una versione appena installata va in errore all'avvio, ripristina la precedente
// ed esce: systemd (Restart=) riavvia la versione ripristinata.
AppDomain.CurrentDomain.UnhandledException += (_, e) =>
{
    if (Engine.RollbackPendingUpdate(e.ExceptionObject as Exception)) Environment.Exit(75);
};

if (args.Contains("--reset"))
{
    Engine.Reset();
    Console.WriteLine("[✓] Configurazione eliminata.");
    return;
}

Engine.PrintBanner();
// L'app parte SENZA protezione globale. L'accesso all'area riservata è gestito
// dal nuovo sistema di "Protezione sito" (password + sblocco). Il vecchio token
// di rete resta opt-in con --auth (raramente serve).
Engine.AuthEnabled = args.Contains("--auth");

// Porta HTTPS: default 8770 (evita la 8443 del TAK Server). Override con --port <n>.
int preferredPort = 8770;
var portIdx = Array.IndexOf(args, "--port");
if (portIdx >= 0 && portIdx + 1 < args.Length && int.TryParse(args[portIdx + 1], out var pArg))
    preferredPort = pArg;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();           // niente log di Kestrel/Hosting…
// …tranne connessioni/TLS di Kestrel, raccolti nella diagnostica dei download (Diag.cs)
builder.Logging.AddProvider(new DiagLoggerProvider());
builder.Logging.AddFilter<DiagLoggerProvider>("Microsoft.AspNetCore.Server.Kestrel", LogLevel.Debug);
var (port, cert) = Engine.SetupHttps(preferredPort);
builder.WebHost.ConfigureKestrel(o =>
{
    o.Listen(System.Net.IPAddress.Any, port, lo => lo.UseHttps(cert));
    // Niente "velocità minima" di lettura: su reti lente o a scatti (ZeroTier in relay, 4G)
    // Kestrel chiudeva a metà i download (< 240 B/s per 5 s). ATAK non controlla la
    // lunghezza del file ricevuto e passava un APK troncato all'installer di Android.
    o.Limits.MinResponseDataRate = null;
    o.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(5);
});

var app = builder.Build();

// L'app è servita sotto il prefisso /takupdater (es. https://host/takupdater).
// UsePathBase rimuove il prefisso dalle richieste, così le route /api/... restano invariate.
app.UsePathBase("/takupdater");
app.Use(DiagLog.Middleware);   // diagnostica dei download (Diag.cs)

// L'app risponde SOLO sotto /takupdater. La radice "/" è una pagina "hub" separata
// (futuro menu dei servizi); gli altri percorsi senza prefisso danno 404.
app.Use(async (ctx, next) =>
{
    if (ctx.Request.PathBase != "/takupdater")
    {
        var p = ctx.Request.Path.Value ?? "/";
        if (p == "/" || p.Length == 0)
        {
            ctx.Response.ContentType = "text/html; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-store";
            await ctx.Response.WriteAsync(Engine.HubHtml());
        }
        else ctx.Response.StatusCode = 404;
        return;
    }
    await next();
});

// Autenticazione (disattivabile con --no-auth, es. quando l'accesso è già protetto da VPN):
// cookie di sessione, oppure ?token=... (chiave di servizio) per il primo accesso.
if (Engine.AuthEnabled)
    app.Use(async (ctx, next) =>
    {
        var path   = ctx.Request.Path.Value ?? "/";
        var qToken = ctx.Request.Query["token"].FirstOrDefault();

        if (qToken == Engine.AccessToken)
            ctx.Response.Cookies.Append("tak_auth", Engine.AccessToken,
                new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });

        var authed = qToken == Engine.AccessToken || ctx.Request.Cookies["tak_auth"] == Engine.AccessToken;
        if (authed || path == "/login" || path == "/api/auth" || path == "/logo.png") { await next(); return; }

        if (path.StartsWith("/api"))
        {
            ctx.Response.StatusCode  = 401;
            ctx.Response.ContentType = "application/json";
            await ctx.Response.WriteAsync("{\"error\":\"non autenticato\"}");
        }
        else
        {
            ctx.Response.Redirect("/takupdater/login");
        }
    });

// Gate dell'area riservata: se il sito è protetto e la sessione non è sbloccata,
// blocca gli endpoint riservati. Le pagine "aperte" (Onboarding, Prodotti) restano
// accessibili a tutti.
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "/";
    if (Engine.IsRestrictedPath(path) && !Engine.IsUnlocked(ctx))
    {
        ctx.Response.StatusCode  = 403;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync("{\"error\":\"Area riservata: sblocca con la password.\",\"locked\":true}");
        return;
    }
    await next();
});

app.MapGet ("/logo.png",        () => Engine.ServeLogo());
app.MapGet ("/login",           () => Results.Content(Engine.LoginHtml(), "text/html; charset=utf-8"));
app.MapPost("/api/auth",        (HttpContext ctx, AuthDto dto) => Engine.Authenticate(ctx, dto));
app.MapPost("/api/access",      (AuthDto dto) => Engine.SetAccessPassword(dto));
app.MapGet ("/",                (HttpContext c) => { c.Response.Headers.CacheControl = "no-store"; return Results.Content(Engine.IndexHtml(), "text/html; charset=utf-8"); });
app.MapGet ("/api/state",       () => Results.Json(Engine.GetState()));
app.MapPost("/api/credentials", (CredsDto dto) => Engine.SaveCredentials(dto));
app.MapPost("/api/seed",        (TextDto dto)  => Engine.SaveSeed(dto));
app.MapGet ("/api/seed/reveal", () => Results.Json(Engine.RevealSeed()));
app.MapPost("/api/login",       () => Engine.LoginAsync());
app.MapPost("/api/otp",         (OtpDto dto)   => Engine.SubmitOtpAsync(dto));
app.MapGet ("/api/installed",   () => Results.Json(Engine.GetInstalled()));
app.MapPost("/api/installed",   (InstalledDto dto) => Engine.SetInstalled(dto));
app.MapGet ("/api/packages",    () => Engine.GetPackagesAsync());
app.MapGet ("/api/download",    (HttpContext c, int index) => Engine.DownloadSseAsync(c, index));
app.MapGet ("/api/local",       () => Results.Json(Engine.LocalFiles()));
app.MapGet ("/api/diag/downloads", () => Results.Json(DiagLog.Get()));
app.MapGet ("/api/loadout/versions",(string product) => Engine.LoadoutVersionsAsync(product));
app.MapGet ("/api/loadout/download",(HttpContext c, string product, string version) => Engine.LoadoutDownloadSseAsync(c, product, version));
app.MapGet ("/api/loadout/list",    (string product) => Results.Json(Engine.LoadoutList(product)));
app.MapPost("/api/loadout/delete",  (LoadoutDelDto dto) => Engine.LoadoutDelete(dto));
app.MapPost("/api/loadout/delete-version", (LoadoutVerDelDto dto) => Engine.LoadoutDeleteVersion(dto));
app.MapPost("/api/loadout/upload", (HttpContext c, string? product, string? kind, string? version, string? name, string? overwrite)
    => Engine.LoadoutUploadAsync(c, product, kind, version, name, overwrite));   // Uploads.cs (riservato)
// Repository plugin per ATAK (Update Server) e mappe: pubblici, letti da ATAK.
string[] getHead = { "GET", "HEAD" };
app.MapMethods("/atak/{ver}/product.infz", getHead, (HttpContext c, string ver) => Engine.RepoInfzAsync(c, ver));
app.MapMethods("/atak/{ver}/product.inf",  getHead, (HttpContext c, string ver) => Engine.RepoInfAsync(c, ver));
app.MapMethods("/atak/{ver}/apk/{file}",   getHead, (string ver, string file) => Engine.RepoApkAsync(ver, file));
// percorso con la versione ripetuta (/atak/5.8.0/5.8.0/apk/...): indici vecchi già in cache su ATAK
app.MapMethods("/atak/{ver}/{ver2}/apk/{file}", getHead, (string ver, string ver2, string file) => Engine.RepoApkAsync(ver, file));
// qualsiasi altro indirizzo costruito da ATAK sotto /atak/<versione>/ che finisce con un .apk
// (es. URL assoluto concatenato al percorso): si serve l'APK con quel nome
app.MapMethods("/atak/{ver}/{**rest}", getHead, (string ver, string rest) =>
{
    var last = Uri.UnescapeDataString((rest ?? "").TrimEnd('/').Split('/').Last());
    return last.EndsWith(".apk", StringComparison.OrdinalIgnoreCase)
        ? Engine.RepoApkAsync(ver, last)
        : Task.FromResult(Results.NotFound());
});
app.MapGet ("/api/atakrepo",        (string? version) => Engine.RepoSummaryAsync(version));
app.MapMethods("/api/atakrepo/config.zip", getHead, (HttpContext c, string? version) => Engine.RepoConfigPackageAsync(c, version));
app.MapPost("/api/tak/publish",    (HttpContext c, PublishDto dto) => Engine.TakPublishAsync(c, dto));
app.MapGet ("/api/atakrepo/icon",   (string version, string pkg) => Engine.RepoIconAsync(version, pkg));
app.MapMethods("/api/ca.crt", getHead, () => Engine.CaCertPem());
app.MapMethods("/api/ca-truststore.p12", getHead, () => Engine.CaTruststore());
app.MapGet ("/api/maps",            () => Results.Json(Engine.MapsInfo()));
app.MapPost("/api/maps/sync",       () => Engine.MapsSyncAsync());
app.MapPost("/api/maps/default",    (TextDto dto) => Engine.SetMapsDefault(dto));
app.MapPost("/api/tak/maps-profile", () => Engine.TakMapsProfileAsync());
// Iconset Softair (Iconset.cs): pubblico il download, riservata la pubblicazione nel profilo
app.MapGet ("/api/iconset",         () => Results.Json(Engine.IconsetInfo()));
app.MapMethods("/api/iconset/zip", getHead, () => Engine.IconsetDownload());
app.MapGet ("/api/iconset/png",     (string? f) => Engine.IconsetPng(f));
app.MapPost("/api/tak/iconset-profile", () => Engine.TakIconsetProfileAsync());
app.MapMethods("/maps/src/{**rel}", getHead, (string rel) => Engine.MapsSource(rel));
app.MapMethods("/maps/pack.zip", getHead, () => Engine.MapsPackage());
app.MapGet ("/api/qr",              (string? text) => Engine.QrPng(text));
app.MapMethods("/api/loadout/zip", getHead, (string? product, string? version) => Engine.LoadoutZipAsync(product, version));
app.MapMethods("/api/loadout/file", getHead, (string product, string name) => Engine.ServeLoadoutFile(product, name));
app.MapGet ("/api/version",         () => Results.Json(Engine.AppVersionInfo()));
app.MapGet ("/api/update/check",    (bool? force) => Engine.UpdateCheckAsync(force == true));
app.MapGet ("/api/update/install",  (HttpContext c) => Engine.UpdateInstallSseAsync(c));
// Prodotti a download diretto (TAKX, TAK Tracker): ?product=takx-civ (predefinito) | tak-tracker
app.MapGet ("/api/takx/versions",    (string? product) => Engine.TakxVersionsAsync(product));
app.MapGet ("/api/takx/files",       (string? product, string? version) => Engine.TakxFilesAsync(product, version));
app.MapGet ("/api/takx/download",    (HttpContext c, string? product, string? version, string? file) => Engine.TakxDownloadSseAsync(c, product, version, file));
app.MapGet ("/api/dldir",           () => Results.Json(Engine.GetDlDir()));
app.MapPost("/api/dldir",           (TextDto dto) => Engine.SetDlDir(dto));
app.MapGet ("/api/browse",          (string? path) => Results.Json(Engine.Browse(path)));
app.MapGet ("/api/onboard/dir",      () => Results.Json(Engine.GetOnboardDir()));
app.MapPost("/api/onboard/dir",      (TextDto dto) => Engine.SetOnboardDir(dto));
app.MapGet ("/api/onboard/sections", () => Results.Json(Engine.OnboardSections()));
app.MapGet ("/api/whatsnew",         (string? product) => Results.Json(Engine.WhatsNewList(product)));
app.MapPost("/api/whatsnew/sync",    (string? product) => Engine.WhatsNewSyncAsync(product));
app.MapPost("/api/whatsnew/sync-all", () => Engine.WhatsNewSyncAllAsync());
app.MapGet ("/api/whatsnew/all",     () => Results.Json(Engine.WhatsNewAll()));
app.MapMethods("/api/onboard/file", getHead, (HttpContext c, string section, string name, string? raw) => Engine.ServeOnboardFileAsync(c, section, name, raw is "1" or "true"));
app.MapGet ("/api/protect/state",          (HttpContext c) => Results.Json(Engine.ProtectState(c)));
app.MapPost("/api/protect/enable",         (HttpContext c, ProtectDto dto) => Engine.ProtectEnable(c, dto));
app.MapPost("/api/protect/disable",        (HttpContext c) => Engine.ProtectDisable(c));
app.MapPost("/api/unlock",                 (HttpContext c, ProtectDto dto) => Engine.Unlock(c, dto));
app.MapPost("/api/lock",                   (HttpContext c) => Engine.Lock(c));
app.MapPost("/api/protect/reset/request",  () => Engine.ResetRequest());
app.MapPost("/api/protect/reset/confirm",  (HttpContext c, ResetDto dto) => Engine.ResetConfirm(c, dto));
app.MapGet ("/api/tak/state",    () => Results.Json(Engine.TakState()));
app.MapPost("/api/tak/config",   (TakConfigDto dto) => Engine.TakSaveConfig(dto));
app.MapGet ("/api/tak/version",  () => Engine.TakVersionAsync());
app.MapGet ("/api/tak/users",    () => Engine.TakListUsersAsync());
app.MapGet ("/api/tak/groups",   () => Engine.TakGroupsAsync());
app.MapPost("/api/tak/user",     (TakUserDto dto) => Engine.TakNewUserAsync(dto));
app.MapPut ("/api/tak/password", (TakUserDto dto) => Engine.TakChangePasswordAsync(dto));
app.MapPost("/api/tak/delete",   (NameDto dto) => Engine.TakDeleteUserAsync(dto.Name));
app.MapGet ("/api/install",     (HttpContext c, string file) => Engine.InstallSseAsync(c, file));
app.MapGet ("/api/restart",     (HttpContext c) => Engine.RestartSseAsync(c));
app.MapPost("/api/delete",      (NameDto dto) => Engine.DeletePackage(dto));
app.MapPost("/api/sudo",        (AuthDto dto) => Engine.SetSudo(dto));
app.MapPost("/api/quit",        () => { Engine.Shutdown(app); return Results.Json(new { ok = true }); });

app.Lifetime.ApplicationStarted.Register(() =>
{
    Engine.ConfirmPendingUpdate();
    Engine.PrintAccessInfo(port);
    Engine.OpenBrowser(Engine.AuthEnabled
        ? $"https://localhost:{port}/takupdater/?token={Engine.AccessToken}"
        : $"https://localhost:{port}/takupdater/");
});

// Novità delle versioni da tak.gov: aggiornamento automatico (dopo 1 minuto, poi ogni 12 ore)
_ = Task.Run(Engine.WhatsNewAutoLoopAsync);

app.Run();


// =============================================================================
//  MOTORE — logica TAK.gov + endpoint
// =============================================================================
static partial class Engine
{
    const string BASE_URL    = "https://tak.gov";
    const string PRODUCT_URL = BASE_URL + "/products/tak-server";

    static readonly string ConfigPath;
    static readonly System.Net.CookieContainer Cookies = new();
    static readonly HttpClient Http;          // flusso di login/auth (tak.gov ↔ auth.tak.gov)
    static readonly HttpClient HttpProduct;   // richieste a tak.gov: pool separato anti-coalescing HTTP/2
    static readonly JsonSerializerOptions JsonWeb = new(JsonSerializerDefaults.Web);

    static string? _otpFormHtml;
    static List<Package> _packages = new();
    static bool _loggedIn;
    static string? _sudoPw;   // password sudo in RAM (non persistita)

    static Engine()
    {
        ConfigPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".takupdater", "config.json");
        Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
        Http        = MakeClient();
        HttpProduct = MakeClient();
    }

    static HttpClient MakeClient()
    {
        var handler = new SocketsHttpHandler
        {
            CookieContainer          = Cookies,   // cookie condivisi tra i due client
            UseCookies               = true,
            AllowAutoRedirect        = true,
            MaxAutomaticRedirections = 10,
            AutomaticDecompression   = System.Net.DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        var c = new HttpClient(handler)
        {
            DefaultRequestVersion = System.Net.HttpVersion.Version20,   // tak.gov richiede HTTP/2
            DefaultVersionPolicy  = HttpVersionPolicy.RequestVersionOrLower,
            Timeout               = TimeSpan.FromMinutes(20),           // zip loadout generati on-demand
        };
        var h = c.DefaultRequestHeaders;
        h.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
        h.Add("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8");
        h.Add("Accept-Language", "it-IT,it;q=0.9,en;q=0.8");
        return c;
    }

    // ── Stato ────────────────────────────────────────────────────────────────
    public static object GetState()
    {
        var (user, hasSeed) = PeekConfig();
        return new
        {
            hasConfig = user is not null,
            username  = user ?? "",
            hasSeed,
            loggedIn  = _loggedIn,
            isRoot    = Environment.IsPrivilegedProcess,
            authEnabled = AuthEnabled,
            hasAccessPassword = !string.IsNullOrEmpty(ReadEnc()?.AccessPasswordHash),
        };
    }

    // ── Credenziali ────────────────────────────────────────────────────────────
    public static IResult SaveCredentials(CredsDto? dto)
    {
        var user = (dto?.Username ?? "").Trim();
        if (user.Length == 0) return Results.Json(new { ok = false, error = "Username obbligatorio." });

        var existing = ReadEnc();
        var key      = GetMachineKey();
        var pass     = dto?.Password ?? "";

        if (pass.Length == 0)
        {
            // Mantieni la password salvata se non ne è stata inserita una nuova.
            if (existing is not null && !string.IsNullOrEmpty(existing.Password))
                pass = Decrypt(existing.Password, key);
            else
                return Results.Json(new { ok = false, error = "Password obbligatoria." });
        }

        Save(new EncryptedConfig(Encrypt(user, key), Encrypt(pass, key), existing?.TotpSeed));
        return Results.Json(new { ok = true });
    }

    // ── Seed TOTP (dal QR letto nel browser) ────────────────────────────────────
    public static IResult SaveSeed(TextDto? dto)
    {
        var (seed, error) = ExtractSeed(dto?.Text ?? "");
        if (seed is null)               return Results.Json(new { ok = false, error });
        if (!IsValidBase32Seed(seed))   return Results.Json(new { ok = false, error = "Seed non valido (base32)." });

        var existing = ReadEnc();
        var key      = GetMachineKey();
        var enc = existing is not null
            ? existing with { TotpSeed = Encrypt(seed, key) }
            : new EncryptedConfig("", "", Encrypt(seed, key));
        Save(enc);
        return Results.Json(new { ok = true });
    }

    // ── Mostra il seed salvato + il codice OTP corrente (dati locali) ──────────────
    public static object RevealSeed()
    {
        var (_, _, seed) = LoadCreds();
        if (string.IsNullOrEmpty(seed)) return new { ok = false };
        try
        {
            var code      = new Totp(Base32Encoding.ToBytes(seed.Replace(" ", "").ToUpper())).ComputeTotp();
            var remaining = 30 - (int)(DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 30);
            return new { ok = true, seed, code, remaining };
        }
        catch { return new { ok = true, seed, code = "", remaining = 0 }; }
    }

    // ── Login Keycloak ──────────────────────────────────────────────────────────
    public static async Task<IResult> LoginAsync() => Results.Json(await DoLoginCoreAsync());

    // Garantisce l'autenticazione prima di un'azione che la richiede (auto-login con seed).
    public static async Task EnsureAuthAsync()
    {
        if (_loggedIn) return;
        try { await DoLoginCoreAsync(); } catch { }
    }

    static async Task<object> DoLoginCoreAsync()
    {
        var (user, pass, seed) = LoadCreds();
        if (user is null || pass is null)
            return new { status = "error", message = "Credenziali non configurate." };

        try
        {
            var resp     = await Http.GetAsync(PRODUCT_URL);
            var finalUrl = resp.RequestMessage!.RequestUri!.ToString();
            if (!resp.IsSuccessStatusCode)
                return new { status = "error", message = HttpDiag("Apertura tak.gov", resp, finalUrl) };
            var html = await resp.Content.ReadAsStringAsync();

            if (!finalUrl.Contains("auth.tak.gov"))
            {
                _loggedIn = true;
                return new { status = "ok" };
            }

            var postResp = await Http.PostAsync(ParseFormAction(html),
                new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["username"] = user, ["password"] = pass, ["credentialId"] = ""
                }));
            var postUrl = postResp.RequestMessage!.RequestUri!.ToString();
            if (!postResp.IsSuccessStatusCode)
                return new { status = "error", message = HttpDiag("Invio credenziali", postResp, postUrl) };
            var postHtml = await postResp.Content.ReadAsStringAsync();

            if (postUrl.Contains("auth.tak.gov"))
            {
                // È richiesto l'OTP.
                if (!string.IsNullOrEmpty(seed))
                {
                    var otp = new Totp(Base32Encoding.ToBytes(seed.Replace(" ", "").ToUpper())).ComputeTotp();
                    var (ok, freshHtml, kcErr) = await TryOtpAsync(postHtml, otp);
                    if (ok) return new { status = "ok" };

                    // OTP automatico rifiutato: passa al manuale come fallback/diagnosi.
                    _otpFormHtml = freshHtml;
                    var why = kcErr is not null ? $" Server: «{kcErr}»." : "";
                    return new
                    {
                        status  = "otp",
                        message = $"OTP automatico ({otp}) rifiutato.{why} Inserisci il codice corrente dall'authenticator qui sotto."
                    };
                }
                _otpFormHtml = postHtml;
                return new { status = "otp" };
            }

            var check = await Http.GetAsync(PRODUCT_URL);
            if (check.RequestMessage!.RequestUri!.ToString().Contains("auth.tak.gov"))
                return new { status = "error", message = "Login fallito — controlla username e password." };

            _loggedIn = true;
            return new { status = "ok" };
        }
        catch (Exception ex)
        {
            return new { status = "error", message = ErrDetail(ex) };
        }
    }

    public static async Task<IResult> SubmitOtpAsync(OtpDto? dto)
    {
        var code = (dto?.Code ?? "").Trim();
        if (_otpFormHtml is null) return Results.Json(new { status = "error", message = "Sessione di login scaduta, riprova l'accesso." });
        if (code.Length == 0)     return Results.Json(new { status = "error", message = "Codice OTP vuoto." });

        try
        {
            var (ok, freshHtml, kcErr) = await TryOtpAsync(_otpFormHtml, code);
            if (ok) return Results.Json(new { status = "ok" });
            _otpFormHtml = freshHtml;   // form aggiornato per un nuovo tentativo
            return Results.Json(new { status = "error",
                message = kcErr is not null ? $"Server: «{kcErr}»" : "OTP non valido o scaduto. Riprova con un codice fresco." });
        }
        catch (Exception ex)
        {
            return Results.Json(new { status = "error", message = $"Errore invio OTP: {ErrDetail(ex)}" });
        }
    }

    // Invia l'OTP rilevando dinamicamente campo OTP e campi nascosti del form Keycloak.
    // Ritorna (riuscito, html ricevuto, messaggio d'errore del server se presente).
    static async Task<(bool ok, string html, string? error)> TryOtpAsync(string formHtml, string otp)
    {
        var doc = new HtmlDocument(); doc.LoadHtml(formHtml);
        var form = doc.DocumentNode.SelectSingleNode("//form[@method='post']")
                   ?? throw new Exception("Form OTP non trovato nella pagina.");
        var action = form.GetAttributeValue("action", "");
        if (string.IsNullOrEmpty(action)) throw new Exception("Action del form OTP vuota.");

        var fields = new Dictionary<string, string>();
        string? otpField = null;
        foreach (var inp in form.SelectNodes(".//input[@name]") ?? Enumerable.Empty<HtmlNode>())
        {
            var name = inp.GetAttributeValue("name", "");
            var type = inp.GetAttributeValue("type", "text").ToLowerInvariant();
            var val  = HtmlEntity.DeEntitize(inp.GetAttributeValue("value", ""));
            if (type == "hidden") fields[name] = val;
            else if (type == "submit") fields[name] = val;
            else if (otpField is null && type is "text" or "tel" or "number" or "password") otpField = name;
        }
        otpField ??= "otp";
        fields[otpField] = otp;
        if (!fields.ContainsKey("login")) fields["login"] = "Log In";

        Console.WriteLine($"[i] OTP → action: {action}");
        Console.WriteLine($"[i] OTP → campi: {string.Join(", ", fields.Keys)}  (campo codice: {otpField})");

        var otpResp = await Http.PostAsync(action, new FormUrlEncodedContent(fields));
        var url  = otpResp.RequestMessage!.RequestUri!.ToString();
        var html = await otpResp.Content.ReadAsStringAsync();

        if (!url.Contains("auth.tak.gov"))
        {
            var check = await Http.GetAsync(PRODUCT_URL);
            if (!check.RequestMessage!.RequestUri!.ToString().Contains("auth.tak.gov"))
            {
                _loggedIn    = true;
                _otpFormHtml = null;
                return (true, html, null);
            }
        }

        var kcErr = ExtractKcError(html);
        if (kcErr is not null) Console.WriteLine($"[✗] Keycloak: {kcErr}");
        return (false, html, kcErr);
    }

    // Estrae il messaggio d'errore/feedback dalla pagina Keycloak (vari temi).
    static string? ExtractKcError(string html)
    {
        var doc = new HtmlDocument(); doc.LoadHtml(html);
        string[] selectors =
        {
            "//*[contains(@class,'kc-feedback-text')]",
            "//*[contains(@class,'pf-c-alert__title')]",
            "//*[@id='input-error-otp-code']",
            "//*[@id='input-error']",
            "//*[contains(@class,'alert-error')]",
            "//*[contains(@class,'instruction')]",
        };
        foreach (var xp in selectors)
        {
            var n = doc.DocumentNode.SelectSingleNode(xp);
            var t = n is null ? null : HtmlEntity.DeEntitize(n.InnerText).Trim();
            if (!string.IsNullOrWhiteSpace(t)) return Regex.Replace(t, @"\s+", " ");
        }
        return null;
    }

    // ── Pacchetti ────────────────────────────────────────────────────────────────
    public static async Task<IResult> GetPackagesAsync()
    {
        await EnsureAuthAsync();
        if (!_loggedIn) return Results.Json(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda TAK Server." });
        try
        {
            var resp = await HttpProduct.GetAsync(PRODUCT_URL);
            var finalUrl = resp.RequestMessage!.RequestUri!.ToString();
            if (!resp.IsSuccessStatusCode)
                return Results.Json(new { error = HttpDiag("Lista pacchetti", resp, finalUrl) });
            var doc = new HtmlDocument();
            doc.LoadHtml(await resp.Content.ReadAsStringAsync());
            _packages = new List<Package>();
            foreach (var link in doc.DocumentNode.SelectNodes("//a[@href]") ?? Enumerable.Empty<HtmlNode>())
            {
                var href = link.GetAttributeValue("href", "");
                if (!href.Contains("active_storage")) continue;
                var fn = System.Net.WebUtility.UrlDecode(Path.GetFileName(href.Split('?')[0]));
                if (!new[] { ".rpm", ".deb", ".zip", ".tar.gz", ".run" }
                    .Any(e => fn.EndsWith(e, StringComparison.OrdinalIgnoreCase))) continue;
                _packages.Add(new Package(fn, href.StartsWith("http") ? href : $"{BASE_URL}{href}"));
            }
            // "Consigliato": il pacchetto Debian principale takserver_<ver>_all.deb
            // (esclude -core, -database, -fed-hub, ecc.).
            bool IsRecommended(string f) => Regex.IsMatch(f, @"^takserver_\d.*_all\.deb$", RegexOptions.IgnoreCase);

            // Confronto con la versione installata → flag "isNew".
            var (instVer, _) = ResolveInstalled();
            var instTuple = instVer is null ? null : ParseVer(instVer);
            var hostExt   = HostPkgExt();   // ".deb" / ".rpm" / "" (es. Windows)
            var dlDir     = DownloadDir();

            var list = _packages
                .Select((p, i) =>
                {
                    var pv    = ParseVer(p.Filename);
                    var isNew = instTuple.HasValue && pv.HasValue && CompareVer(pv.Value, instTuple.Value) > 0;
                    var compatible = hostExt.Length == 0 || p.Filename.EndsWith(hostExt, StringComparison.OrdinalIgnoreCase);
                    var path  = Path.Combine(dlDir, p.Filename);
                    var info  = new FileInfo(path);
                    return new
                    {
                        index       = i,
                        filename    = p.Filename,
                        recommended = IsRecommended(p.Filename),
                        isNew,
                        compatible,
                        installable = hostExt.Length > 0 && p.Filename.EndsWith(hostExt, StringComparison.OrdinalIgnoreCase),
                        downloaded     = info.Exists,
                        downloadedSize = info.Exists ? info.Length : 0,
                        version     = pv.HasValue ? $"{pv.Value.maj}.{pv.Value.min}-RELEASE{pv.Value.rel}" : "",
                    };
                })
                .OrderByDescending(p => p.recommended)
                .ThenByDescending(p => p.isNew)
                .ToList();
            return Results.Json(new { packages = list, installed = instVer ?? "", hostExt });
        }
        catch (Exception ex) { return Results.Json(new { error = ErrDetail(ex) }); }
    }

    // Home dell'utente reale (se avviato via sudo dall'app, NON quella di root).
    static string UserHome()
    {
        var sudo = Environment.GetEnvironmentVariable("SUDO_USER");
        if (OperatingSystem.IsLinux() && !string.IsNullOrEmpty(sudo)) return $"/home/{sudo}";
        return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    // Cartella dei download: config UI → env TAK_DL_DIR → ~/Scaricati.
    public static string DownloadDir()
    {
        var cfg = ReadEnc()?.DlDir;
        var env = Environment.GetEnvironmentVariable("TAK_DL_DIR");
        var dir = !string.IsNullOrEmpty(cfg) ? cfg!
                : !string.IsNullOrEmpty(env) ? env
                : Path.Combine(UserHome(), "Scaricati");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static object GetDlDir() => new { path = DownloadDir() };

    // Elenca le sottocartelle di un percorso (per il modal di scelta cartella).
    public static object Browse(string? path)
    {
        string cur;
        try { cur = string.IsNullOrWhiteSpace(path) ? DownloadDir() : Path.GetFullPath(path); }
        catch { cur = DownloadDir(); }
        if (!Directory.Exists(cur)) cur = DownloadDir();
        string? parent = Directory.GetParent(cur)?.FullName;
        var dirs = new List<string>();
        try
        {
            dirs = new DirectoryInfo(cur).GetDirectories()
                .Where(d => !d.Attributes.HasFlag(FileAttributes.Hidden) && !d.Attributes.HasFlag(FileAttributes.System))
                .Select(d => d.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        }
        catch { }
        return new { path = cur, parent, dirs };
    }

    public static IResult SetDlDir(TextDto? dto)
    {
        var path = (dto?.Text ?? "").Trim();
        var enc  = ReadEnc() ?? new EncryptedConfig("", "", null);
        try
        {
            if (path.Length > 0) Directory.CreateDirectory(path);   // verifica che sia creabile/scrivibile
            Save(enc with { DlDir = path.Length == 0 ? null : path });
            return Results.Json(new { ok = true, path = DownloadDir() });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ErrDetail(ex) }); }
    }

    // ── ATAK Onboarding ────────────────────────────────────────────────────────
    // Cartella base dell'onboarding: config UI → env TAK_ONBOARD_DIR → <download>/Onboarding.
    public static string OnboardingDir()
    {
        var cfg = ReadEnc()?.OnboardDir;
        var env = Environment.GetEnvironmentVariable("TAK_ONBOARD_DIR");
        var dir = !string.IsNullOrEmpty(cfg) ? cfg!
                : !string.IsNullOrEmpty(env) ? env
                : Path.Combine(DownloadDir(), "Onboarding");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static object GetOnboardDir() => new { path = OnboardingDir() };

    public static IResult SetOnboardDir(TextDto? dto)
    {
        var path = (dto?.Text ?? "").Trim();
        var enc  = ReadEnc() ?? new EncryptedConfig("", "", null);
        try
        {
            if (path.Length > 0) Directory.CreateDirectory(path);   // verifica creabile/scrivibile
            Save(enc with { OnboardDir = path.Length == 0 ? null : path });
            return Results.Json(new { ok = true, path = OnboardingDir() });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ErrDetail(ex) }); }
    }

    // Una sezione per ogni sottocartella della cartella base. In ciascuna:
    // il primo file .md (struttura della pagina) + tutti gli altri file (scaricabili).
    public static object OnboardSections()
    {
        var baseDir = OnboardingDir();
        var sections = new List<object>();
        try
        {
            foreach (var dir in new DirectoryInfo(baseDir).GetDirectories()
                         .Where(d => !d.Attributes.HasFlag(FileAttributes.Hidden) && !d.Attributes.HasFlag(FileAttributes.System))
                         .OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                var mdFile = dir.GetFiles("*.md", SearchOption.TopDirectoryOnly)
                                .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
                string? md = null;
                if (mdFile is not null) { try { md = File.ReadAllText(mdFile.FullName); } catch { } }

                var files = dir.GetFiles("*", SearchOption.AllDirectories)
                    .Where(f => !f.Name.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
                    .Where(f => !f.Attributes.HasFlag(FileAttributes.Hidden))
                    .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
                    .Select(f => (object)new { name = Path.GetRelativePath(dir.FullName, f.FullName).Replace('\\', '/'), size = f.Length })
                    .ToList();

                sections.Add(new { name = dir.Name, md, files });
            }
        }
        catch (Exception ex) { return new { error = ErrDetail(ex), sections, @base = baseDir }; }
        return new { sections, @base = baseDir };
    }

    // Serve al browser un singolo file di onboarding (download). Ai pacchetti di
    // collegamento delle sezioni ATAK aggiunge al volo la configurazione dell'Update
    // Server (vedi TakPublish.cs); ?raw=1 scarica il file originale, col nome originale.
    // Gli zip vengono scaricati con data e ora nel nome (es. TAK_Server_2026-11-29_1032.zip):
    // sul telefono non si confondono con copie vecchie. ATAK riconosce il pacchetto dal
    // manifest (UID e "name" interni restano invariati), non dal nome del file.
    public static async Task<IResult> ServeOnboardFileAsync(HttpContext ctx, string section, string name, bool raw)
    {
        var r = ServeOnboardFile(section, name);
        if (raw || r is not Microsoft.AspNetCore.Http.HttpResults.PhysicalFileHttpResult pf
            || !pf.FileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) return r;
        var stamped = Stamped(Path.GetFileName(pf.FileName));
        if (IsAtakSection(section))
        {
            try
            {
                var fi = new FileInfo(pf.FileName);
                var (ver, _, _) = await RepoSetAsync("latest");
                var key = $"onb|{fi.FullName}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}|{PublicBase(ctx)}|{ver}";
                var data = await GeneratedAsync(key, () => InjectUpdateServerAsync(pf.FileName, PublicBase(ctx)));
                if (data is not null) return DownloadBytes(data, "application/zip", stamped);
            }
            catch { /* in caso di problemi si serve il pacchetto originale */ }
        }
        return DownloadFile(pf.FileName, "application/zip", stamped);
    }

    public static IResult ServeOnboardFile(string section, string name)
    {
        var sec = (section ?? "").Trim();
        if (sec.Length == 0 || sec.Contains("..") || sec.Contains('/') || sec.Contains('\\')) return Results.BadRequest();
        var rel = (name ?? "").Replace('\\', '/');
        if (rel.Length == 0 || rel.Contains("..")) return Results.BadRequest();
        var baseDir = Path.GetFullPath(OnboardingDir());
        var secDir  = Path.GetFullPath(Path.Combine(baseDir, sec));
        if (!secDir.StartsWith(baseDir + Path.DirectorySeparatorChar)) return Results.NotFound();
        var full = Path.GetFullPath(Path.Combine(secDir, rel));
        if (!full.StartsWith(secDir + Path.DirectorySeparatorChar) || !File.Exists(full)) return Results.NotFound();
        return DownloadFile(full, "application/octet-stream", Path.GetFileName(full));
    }

    // Serve al browser un file estratto (download del singolo APK).
    public static IResult ServeLoadoutFile(string product, string name)
    {
        if (!ValidProduct(product)) return Results.NotFound();
        var rel = (name ?? "").Replace('\\', '/');
        if (rel.Length == 0 || rel.Contains("..")) return Results.BadRequest();
        var baseDir = Path.GetFullPath(LoadoutDir(product));
        var full = Path.GetFullPath(Path.Combine(baseDir, rel));
        if (!full.StartsWith(baseDir + Path.DirectorySeparatorChar) || !File.Exists(full)) return Results.NotFound();
        return DownloadFile(full, "application/octet-stream", Stamped(Path.GetFileName(full)));
    }

    // Rimuove dal Cestino (XDG Trash) eventuali copie del file (anche con suffisso .2, ecc.).
    static void PurgeFromTrash(string filename)
    {
        if (!OperatingSystem.IsLinux()) return;
        try
        {
            var filesDir = Path.Combine(UserHome(), ".local/share/Trash/files");
            var infoDir  = Path.Combine(UserHome(), ".local/share/Trash/info");
            if (Directory.Exists(filesDir))
                foreach (var p in Directory.EnumerateFiles(filesDir).Where(x => Path.GetFileName(x).StartsWith(filename)))
                    File.Delete(p);
            if (Directory.Exists(infoDir))
                foreach (var p in Directory.EnumerateFiles(infoDir).Where(x => Path.GetFileName(x).StartsWith(filename)))
                    File.Delete(p);
        }
        catch { }
    }

    public static IResult SetSudo(AuthDto? dto)
    {
        _sudoPw = string.IsNullOrEmpty(dto?.Password) ? null : dto!.Password;
        return Results.Json(new { ok = true });
    }

    // Pacchetti già scaricati in ~/Scaricati (indipendente dal login tak.gov).
    public static object LocalFiles()
    {
        var dir     = DownloadDir();
        var hostExt = HostPkgExt();
        var files = new DirectoryInfo(dir).GetFiles()
            .Where(f => f.Name.StartsWith("takserver", StringComparison.OrdinalIgnoreCase)
                     && (f.Name.EndsWith(".deb", StringComparison.OrdinalIgnoreCase)
                      || f.Name.EndsWith(".rpm", StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .Select(f => new
            {
                name        = f.Name,
                size        = f.Length,
                installable = hostExt.Length > 0 && f.Name.EndsWith(hostExt, StringComparison.OrdinalIgnoreCase),
            })
            .ToList();
        return new { files };
    }

    // ── ATAK-CIV: loadout (plugin + prodotti) ──────────────────────────────────────
    // Prodotti con loadout (cartella di destinazione + etichetta).
    static readonly Dictionary<string, (string folder, string label)> Products = new(StringComparer.OrdinalIgnoreCase)
    {
        ["atak-civ"]   = ("ATAK",   "ATAK-CIV"),
        ["wintak-civ"] = ("WINTAK", "WinTAK-CIV"),
        ["takx-civ"]   = ("TAKX",   "TAKX-CIV"),    // niente loadout: installer diretti (vedi sezione TAKX)
        ["tak-tracker"] = ("TAKTRACKER", "TAK Tracker"),   // idem: APK diretto da /products/tak-tracker
    };
    static bool ValidProduct(string? p) => p is not null && Products.ContainsKey(p);

    static string LoadoutDir(string product)
    {
        var d = Path.Combine(DownloadDir(), Products[product].folder);
        Directory.CreateDirectory(d);
        return d;
    }

    static string PrettyLoadout(string product, string id)   // "atak-civ-5-7-0" → "ATAK-CIV 5.7.0"
    {
        var prefix = product + "-";
        var v = id.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? id[prefix.Length..] : id;
        return Products[product].label + " " + v.Replace('-', '.');
    }

    // Elenca le versioni (dai link "loadouts/new?product_version=...") di un prodotto.
    public static async Task<IResult> LoadoutVersionsAsync(string product)
    {
        if (!ValidProduct(product)) return Results.Json(new { error = "Prodotto non valido." });
        await EnsureAuthAsync();
        if (!_loggedIn) return Results.Json(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda Accesso." });
        try
        {
            var resp = await HttpProduct.GetAsync($"{BASE_URL}/products/{product}");
            var finalUrl = resp.RequestMessage!.RequestUri!.ToString();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { error = HttpDiag(product, resp, finalUrl) });
            var doc = new HtmlDocument(); doc.LoadHtml(await resp.Content.ReadAsStringAsync());

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var versions = new List<object>();
            foreach (var a in doc.DocumentNode.SelectNodes("//a[@href]") ?? Enumerable.Empty<HtmlNode>())
            {
                var m = Regex.Match(a.GetAttributeValue("href", ""), @"product_version=([a-z0-9.\-]+)", RegexOptions.IgnoreCase);
                if (!m.Success) continue;
                var id = m.Groups[1].Value;
                if (seen.Add(id)) versions.Add(new { id, label = PrettyLoadout(product, id) });
            }
            return Results.Json(new { versions });
        }
        catch (Exception ex) { return Results.Json(new { error = ErrDetail(ex) }); }
    }

    // Scarica lo zip del loadout per una versione ed estrae Plugins/Products in ~/Scaricati/ATAK.
    public static async Task LoadoutDownloadSseAsync(HttpContext ctx, string product, string version)
    {
        var send = BeginSse(ctx);
        if (!ValidProduct(product)) { await send(new { error = "Prodotto non valido." }); return; }
        await EnsureAuthAsync();
        if (!_loggedIn) { await send(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda Accesso." }); return; }
        var ver = Regex.IsMatch(version ?? "", @"^[a-z0-9.\-]+$", RegexOptions.IgnoreCase) ? version! : "";
        if (ver.Length == 0) { await send(new { error = "Versione non valida." }); return; }

        var token = ctx.RequestAborted;   // si attiva se il client preme Stop
        string? partialZip = null;
        try
        {
            var pageUrl = $"{BASE_URL}/products/{product}/loadouts/new?product_version={ver}";
            await send(new { line = $"Apro {pageUrl}" });
            var page = await HttpProduct.GetAsync(pageUrl);
            if (!page.IsSuccessStatusCode) { await send(new { error = HttpDiag("Loadout", page, pageUrl) }); return; }
            await send(new { line = $"(pagina loadout OK: HTTP/{page.Version}, URL {page.RequestMessage?.RequestUri})" });
            var doc = new HtmlDocument(); doc.LoadHtml(await page.Content.ReadAsStringAsync());

            // Individua il download: prima un anchor, poi un form (Rails button_to).
            string? href = null;
            var anchors = doc.DocumentNode.SelectNodes("//a[@href]")?.ToList() ?? new();
            href ??= anchors.FirstOrDefault(a =>
                { var t = a.InnerText.ToLowerInvariant(); return t.Contains("download") && (t.Contains("plugin") || t.Contains("product")); })?.GetAttributeValue("href", null);
            href ??= anchors.FirstOrDefault(a => a.GetAttributeValue("href", "").Contains("active_storage"))?.GetAttributeValue("href", null);
            href ??= anchors.FirstOrDefault(a => a.GetAttributeValue("href", "").EndsWith(".zip", StringComparison.OrdinalIgnoreCase))?.GetAttributeValue("href", null);

            HttpResponseMessage dl;
            long estTotal = 0;   // dimensione stimata = somma dei file selezionati (come la stima del sito)
            if (href is not null)
            {
                var zipUrl = href.StartsWith("http") ? href : $"{BASE_URL}{href}";
                await send(new { line = $"Scarico (link): {zipUrl}" });
                dl = await SendResilientAsync(() => new HttpRequestMessage(HttpMethod.Get, zipUrl));
            }
            else
            {
                var forms = doc.DocumentNode.SelectNodes("//form")?.ToList() ?? new();
                HtmlNode? form = null;
                foreach (var fm in forms)
                {
                    var btn = string.Join(" ", (fm.SelectNodes(".//button|.//input") ?? Enumerable.Empty<HtmlNode>())
                                  .Select(b => b.InnerText + " " + b.GetAttributeValue("value", ""))).ToLowerInvariant();
                    var act = fm.GetAttributeValue("action", "");
                    if ((btn.Contains("download") && (btn.Contains("plugin") || btn.Contains("product") || btn.Contains("version")))
                        || act.Contains("loadout")) { form = fm; break; }
                }
                if (form is null)
                {
                    await send(new { line = "Download non trovato. Anchor della pagina:" });
                    foreach (var a in anchors.Take(30)) await send(new { line = "  a " + a.GetAttributeValue("href", "") });
                    await send(new { line = "Form della pagina:" });
                    foreach (var fm in forms) await send(new { line = "  form " + fm.GetAttributeValue("method", "get") + " " + fm.GetAttributeValue("action", "") });
                    await send(new { error = "Impossibile individuare lo zip del loadout (vedi anchor/form sopra)." });
                    return;
                }
                var action    = form.GetAttributeValue("action", "");
                var absAction = action.StartsWith("http") ? action : $"{BASE_URL}{action}";
                var fields    = CollectForm(form, ver);

                // Somma le dimensioni (data-resource-file-size) dei checkbox selezionati.
                foreach (var inp in form.SelectNodes(".//input[@data-resource-file-size]") ?? Enumerable.Empty<HtmlNode>())
                {
                    var nm = inp.GetAttributeValue("name", "");
                    var ty = inp.GetAttributeValue("type", "").ToLowerInvariant();
                    var included = (ty is "checkbox" or "radio") && (nm.EndsWith("[]") || inp.Attributes.Contains("checked"));
                    if (included && long.TryParse(inp.GetAttributeValue("data-resource-file-size", "0"), out var sz)) estTotal += sz;
                }
                await send(new { line = $"Invio form POST {absAction} ({fields.Count} campi, stima ~{estTotal / 1048576.0:F0} MB)" });
                dl = await SendResilientAsync(() =>
                {
                    var r = new HttpRequestMessage(HttpMethod.Post, absAction) { Content = new FormUrlEncodedContent(fields) };
                    r.Headers.TryAddWithoutValidation("Origin", BASE_URL);            // come un submit da browser
                    r.Headers.Referrer = new Uri(pageUrl);
                    r.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
                    return r;
                });
            }

            if (!dl.IsSuccessStatusCode)
            {
                await send(new { line = $"HTTP {(int)dl.StatusCode} {dl.StatusCode} — HTTP/{dl.Version} — {dl.RequestMessage?.RequestUri}" });
                await send(new { error = $"Download fallito: HTTP {(int)dl.StatusCode} {dl.StatusCode}." });
                dl.Dispose(); return;
            }

            // La POST crea il loadout e fa 302 → /products/atak-civ?...&zfs=<TOKEN>.
            // Lo zip completo si scarica da https://zfs.tak.gov/stream/<TOKEN>.
            var ct = dl.Content.Headers.ContentType?.MediaType ?? "";
            if (ct.Contains("html"))
            {
                var finalUrl = dl.RequestMessage?.RequestUri;
                dl.Dispose();
                var zfs = finalUrl is not null
                    ? System.Web.HttpUtility.ParseQueryString(finalUrl.Query)["zfs"] : null;
                if (string.IsNullOrEmpty(zfs))
                {
                    await send(new { error = $"Token 'zfs' non trovato nel redirect ({finalUrl}). Impossibile scaricare lo zip." });
                    return;
                }
                var zipUrl2 = $"https://zfs.tak.gov/stream/{zfs}";
                await send(new { line = $"Loadout creato (zfs={zfs}). Scarico zip: {zipUrl2}" });
                dl = await SendResilientAsync(() => new HttpRequestMessage(HttpMethod.Get, zipUrl2));
                ct = dl.Content.Headers.ContentType?.MediaType ?? "";
                if (!dl.IsSuccessStatusCode)
                {
                    await send(new { error = $"Download zip fallito: HTTP {(int)dl.StatusCode} (HTTP/{dl.Version}) — {zipUrl2}" });
                    dl.Dispose(); return;
                }
                if (ct.Contains("html"))
                {
                    await send(new { error = $"zfs stream ha risposto HTML ({ct}) invece dello zip." });
                    dl.Dispose(); return;
                }
            }

            var tmp = Path.Combine(Path.GetTempPath(), $"atak-{ver}-{Guid.NewGuid():N}.zip");
            partialZip = tmp;
            using (dl)
            {
                var total = dl.Content.Headers.ContentLength ?? -1L;
                if (total <= 0) total = estTotal;   // lo zip on-demand non manda Content-Length → usa la stima
                var buf = new byte[65536]; long done = 0, last = 0, lastB = 0;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                double lastT = 0, ema = 0; bool emaInit = false;
                await using var s = await dl.Content.ReadAsStreamAsync(token);
                await using var fs = File.Create(tmp);
                int r;
                while ((r = await s.ReadAsync(buf, token)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, r), token); done += r;
                    if (done - last > 524288 || done == total)
                    {
                        last = done;
                        var now  = sw.Elapsed.TotalSeconds;
                        var inst = now > lastT ? (done - lastB) / (now - lastT) : 0;     // istantanea (ultima finestra)
                        ema = emaInit ? ema * 0.6 + inst * 0.4 : inst; emaInit = true;   // media mobile (stabile)
                        lastT = now; lastB = done;
                        var eta = ema > 0 && total > done ? (long)((total - done) / ema) : -1;
                        await send(new { dl = true, done, total, pct = total > 0 ? Math.Min((double)done / total, 1.0) : 0, speed = ema, eta });
                    }
                }
            }

            await send(new { line = "Estrazione…" });
            var atak = LoadoutDir(product);
            int nPlug = 0, nProd = 0, nOther = 0;
            using (var za = ZipFile.OpenRead(tmp))
            {
                var entries = za.Entries.Where(e => !string.IsNullOrEmpty(e.Name)).ToList();
                await send(new { line = $"Zip: {entries.Count} file totali" });

                // Rimuovi un'eventuale cartella wrapper comune in cima.
                var tops = entries.Select(e => e.FullName.Replace('\\', '/').Split('/')[0]).Distinct().ToList();
                var commonTop = (tops.Count == 1 && entries.All(e => e.FullName.Replace('\\', '/').Contains('/')))
                    ? tops[0] + "/" : "";

                var n = entries.Count; var idx = 0;
                foreach (var e in entries)
                {
                    var rel = e.FullName.Replace('\\', '/');
                    if (commonTop.Length > 0 && rel.StartsWith(commonTop, StringComparison.OrdinalIgnoreCase))
                        rel = rel[commonTop.Length..];
                    idx++;
                    if (rel.Length == 0) continue;

                    var outPath = Path.Combine(atak, rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
                    e.ExtractToFile(outPath, true);

                    if (rel.StartsWith("Plugins/", StringComparison.OrdinalIgnoreCase)) nPlug++;
                    else if (rel.StartsWith("Products/", StringComparison.OrdinalIgnoreCase)) nProd++;
                    else nOther++;
                    await send(new { ex = true, file = rel, size = e.Length, i = idx, n });
                }
            }
            File.Delete(tmp);
            await send(new { line = $"Estratti: {nProd} prodotti, {nPlug} plugin" + (nOther > 0 ? $", {nOther} altri" : "") });
            await send(new { finished = true, products = nProd, plugins = nPlug });
        }
        catch (OperationCanceledException) { try { if (partialZip is not null && File.Exists(partialZip)) File.Delete(partialZip); } catch { } }
        catch (Exception ex) { try { await send(new { error = ErrDetail(ex) }); } catch { } }
    }

    // Raccoglie i campi di un form HTML. I campi array (nome che finisce con []) vengono
    // inclusi TUTTI (così scarichiamo tutti i prodotti/plugin compatibili); gli altri
    // checkbox/radio solo se selezionati. Ammette valori multipli per la stessa chiave.
    static List<KeyValuePair<string, string>> CollectForm(HtmlNode form, string ver)
    {
        var list = new List<KeyValuePair<string, string>>();
        var submitDone = false;
        foreach (var inp in form.SelectNodes(".//input[@name]") ?? Enumerable.Empty<HtmlNode>())
        {
            var name = inp.GetAttributeValue("name", "");
            if (name.Length == 0) continue;
            var type = inp.GetAttributeValue("type", "text").ToLowerInvariant();
            var val  = HtmlEntity.DeEntitize(inp.GetAttributeValue("value", ""));
            if (type is "checkbox" or "radio")
            {
                // Array (es. loadout[...][]) → seleziona TUTTO; altri checkbox → solo se già checked.
                if (name.EndsWith("[]") || inp.Attributes.Contains("checked"))
                    list.Add(new(name, val));
            }
            else if (type is "submit" or "button")
            {
                if (!submitDone) { list.Add(new(name, val)); submitDone = true; }
            }
            else list.Add(new(name, val));
        }
        foreach (var sel in form.SelectNodes(".//select[@name]") ?? Enumerable.Empty<HtmlNode>())
        {
            var name = sel.GetAttributeValue("name", "");
            var opt  = sel.SelectSingleNode(".//option[@selected]") ?? sel.SelectSingleNode(".//option");
            if (name.Length > 0 && opt is not null)
                list.Add(new(name, HtmlEntity.DeEntitize(opt.GetAttributeValue("value", opt.InnerText.Trim()))));
        }
        if (!list.Any(k => k.Key == "product_version")) list.Add(new("product_version", ver));
        return list;
    }

    // Invio richieste forzando HTTP/2 (tak.gov risponde 421 all'HTTP/1.1): i messaggi
    // costruiti a mano altrimenti partono in 1.1. Ritenta su 421 transitori.
    static async Task<HttpResponseMessage> SendResilientAsync(Func<HttpRequestMessage> make)
    {
        HttpResponseMessage resp = null!;
        for (int i = 0; i < 4; i++)
        {
            var req = make();
            req.Version       = System.Net.HttpVersion.Version20;            // FORZA HTTP/2
            req.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
            resp = await HttpProduct.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
            if ((int)resp.StatusCode != 421) return resp;
            resp.Dispose();
            await Task.Delay(300 * (i + 1));
        }
        return resp;
    }

    // Riconduce un percorso dello zip a "Plugins/..." o "Products/...", altrimenti null.
    static string? RemapAtak(string full)
    {
        foreach (var key in new[] { "Plugins/", "Products/" })
        {
            var i = full.IndexOf(key, StringComparison.OrdinalIgnoreCase);
            if (i >= 0) return key + full[(i + key.Length)..];
        }
        return null;
    }

    // Elenco di prodotti e plugin estratti in ~/Scaricati/<PRODOTTO>.
    public static object LoadoutList(string product)
    {
        if (!ValidProduct(product)) return new { products = new List<object>(), plugins = new List<object>() };
        List<object> Listing(string sub)
        {
            var d = Path.Combine(LoadoutDir(product), sub);
            if (!Directory.Exists(d)) return new();
            return new DirectoryInfo(d).GetFiles("*", SearchOption.AllDirectories)
                .OrderBy(f => f.Name)
                .Select(f =>
                {
                    var rel = Path.GetRelativePath(d, f.FullName).Replace('\\', '/');
                    return (object)new { name = rel, size = f.Length, version = HostVersion(rel, sub != "Plugins") };
                })
                .ToList();
        }
        return new { products = Listing("Products"), plugins = Listing("Plugins"), sdk = Listing("SDK") };
    }

    // Versione del prodotto (ATAK/WinTAK/TAKX "X.Y.Z") a cui appartiene un file, dal suo percorso:
    //   UAS_Tool_5.8.0/...                         → 5.8.0  (cartella con versione)
    //   ATAK-Plugin-x-7.0-3b6321b0-5.7.0-civ-...   → 5.7.0  (versione prima di "-civ")
    //   ATAK-5.8.0.11-716f73b-civ-release.apk      → 5.8.0  (prodotto)
    //   DataSync-1.2.0.0-5.8.0.146.wpk / takx-...-5.8.0.exe → 5.8.0 (versione prima dell'estensione)
    // null = non determinabile (es. plugin generici "camera-6.2.2-...apk").
    static string? HostVersion(string rel, bool isProduct)
    {
        rel = rel.Replace('\\', '/');
        var cut  = rel.LastIndexOf('/');
        var dir  = cut >= 0 ? rel[..cut] : "";
        var name = cut >= 0 ? rel[(cut + 1)..] : rel;
        Match m;
        if ((m = Regex.Match(dir, @"(?:^|[_\-/ ])(\d+\.\d+\.\d+)(?=[_\-/ ]|$)")).Success) return m.Groups[1].Value;
        var civ = Regex.Matches(name, @"(\d+\.\d+\.\d+)(?:\.\d+)?-civ", RegexOptions.IgnoreCase);
        if (civ.Count > 0) return civ[^1].Groups[1].Value;
        if ((m = Regex.Match(name, @"^(?:ATAK|WinTAK|TAKX|TakTracker)[-_](?:CIV[-_])?(\d+\.\d+\.\d+)", RegexOptions.IgnoreCase)).Success) return m.Groups[1].Value;
        if ((m = Regex.Match(name, @"(\d+\.\d+\.\d+)(?:\.\d+)?\.(?:wpk|exe|msi|sh|zip|jar)$", RegexOptions.IgnoreCase)).Success) return m.Groups[1].Value;
        if (isProduct && (m = Regex.Match(name, @"[_\-](\d+\.\d+\.\d+)[_\-.]")).Success) return m.Groups[1].Value;
        return null;
    }

    // Elimina tutti i file (prodotti, plugin, SDK) di una versione; con KeepLatest=true
    // elimina invece tutte le versioni tranne la più recente. I file senza versione restano.
    public static IResult LoadoutDeleteVersion(LoadoutVerDelDto? dto)
    {
        if (!ValidProduct(dto?.Product)) return Results.Json(new { ok = false, error = "Prodotto non valido." });
        var baseDir = LoadoutDir(dto!.Product!);
        var subs = new[] { "Products", "Plugins", "SDK" };
        var files = new List<(FileInfo f, string ver)>();
        foreach (var sub in subs)
        {
            var d = Path.Combine(baseDir, sub);
            if (!Directory.Exists(d)) continue;
            foreach (var f in new DirectoryInfo(d).GetFiles("*", SearchOption.AllDirectories))
                if (HostVersion(Path.GetRelativePath(d, f.FullName), sub != "Plugins") is { } v)
                    files.Add((f, v));
        }
        HashSet<string> targets;
        if (dto.KeepLatest == true)
        {
            var latest = files.Select(x => x.ver).Distinct().OrderByDescending(v => Version.Parse(v)).FirstOrDefault();
            targets = files.Select(x => x.ver).Where(v => v != latest).ToHashSet();
        }
        else
        {
            if (string.IsNullOrEmpty(dto.Version) || !Regex.IsMatch(dto.Version, @"^\d+\.\d+\.\d+$"))
                return Results.Json(new { ok = false, error = "Versione non valida." });
            targets = new() { dto.Version };
        }
        int n = 0; long bytes = 0; var errors = new List<string>();
        foreach (var (f, _) in files.Where(x => targets.Contains(x.ver)))
        {
            try { var len = f.Length; f.Delete(); n++; bytes += len; }
            catch (Exception ex) { errors.Add($"{f.Name}: {ErrDetail(ex)}"); }
        }
        // Rimuove le cartelle rimaste vuote (es. UAS_Tool_5.7.0/).
        foreach (var sub in subs)
        {
            var d = Path.Combine(baseDir, sub);
            if (!Directory.Exists(d)) continue;
            foreach (var dir in Directory.GetDirectories(d, "*", SearchOption.AllDirectories).OrderByDescending(x => x.Length))
                try { if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); } catch { }
        }
        return Results.Json(new { ok = errors.Count == 0, deleted = n, bytes, versions = targets.OrderBy(v => Version.Parse(v)).ToList(),
                                  error = errors.Count > 0 ? string.Join("; ", errors.Take(5)) : null });
    }

    // ── Prodotti a download diretto (TAKX-CIV, TAK Tracker): file per versione, niente loadout ──
    // La pagina /products/<prodotto>?product_version=<id> espone i file come link
    // active_storage: installer (a.resource-file-button, con piattaforma e SHA256; o per
    // estensione: .exe .msi .sh .apk …) e risorse sviluppatore (javadoc, Offline SDK).
    // Installer → <PRODOTTO>/Products, resto → <PRODOTTO>/SDK.
    // Se la pagina non elenca versioni si usa la versione "latest" = pagina senza product_version.
    const string TAKX = "takx-civ";
    static readonly string[] DirectProducts = { TAKX, "tak-tracker" };
    record TakxFile(string Name, string Url, string Platform, string Size, string? Sha256, string Kind);
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, List<TakxFile>> _takxCache = new(StringComparer.OrdinalIgnoreCase);

    static string? DirectProduct(string? p) =>
        string.IsNullOrEmpty(p) ? TAKX : DirectProducts.FirstOrDefault(x => x.Equals(p, StringComparison.OrdinalIgnoreCase));
    // Percorso locale di un file: se il nome non contiene la versione (es. "TAK_Tracker_User_Guide.pdf")
    // va in una sottocartella con la versione (dall'id "tak-tracker-8-1-0" → 8.1.0), così la vista
    // operatori lo associa alla versione giusta.
    static string TakxRel(string ver, TakxFile f)
    {
        var sub = f.Kind == "installer" ? "Products" : "SDK";
        var m = Regex.Match(ver, @"(\d+)-(\d+)-(\d+)$");
        return HostVersion(f.Name, true) is null && m.Success
            ? $"{sub}/{m.Groups[1].Value}.{m.Groups[2].Value}.{m.Groups[3].Value}/{f.Name}"
            : $"{sub}/{f.Name}";
    }
    static string CleanText(string? s) => Regex.Replace(HtmlEntity.DeEntitize(s ?? ""), @"\s+", " ").Trim();

    public static async Task<IResult> TakxVersionsAsync(string? product)
    {
        if (DirectProduct(product) is not { } prod) return Results.Json(new { error = "Prodotto non valido." });
        var label = Products[prod].label;
        await EnsureAuthAsync();
        if (!_loggedIn) return Results.Json(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda Accesso." });
        try
        {
            var url  = $"{BASE_URL}/products/{prod}";
            var resp = await HttpProduct.GetAsync(url);
            if (!resp.IsSuccessStatusCode) return Results.Json(new { error = HttpDiag(label, resp, url) });
            var doc = new HtmlDocument(); doc.LoadHtml(await resp.Content.ReadAsStringAsync());

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var versions = new List<object>();
            void Add(string id, string text)
            {
                if (!Regex.IsMatch(id, @"^[a-z0-9.\-]+$", RegexOptions.IgnoreCase) || !seen.Add(id)) return;
                versions.Add(new { id, label = text.Length > 0 ? text : PrettyLoadout(prod, id) });
            }
            foreach (var o in doc.DocumentNode.SelectNodes("//select[@id='productVersionSelect']/option") ?? Enumerable.Empty<HtmlNode>())
                Add(o.GetAttributeValue("value", ""), CleanText(o.InnerText));
            // Fallback: menu a tendina della barra in alto (data-value="takx-civ-5-8-0").
            foreach (var a in doc.DocumentNode.SelectNodes("//a[@data-value]") ?? Enumerable.Empty<HtmlNode>())
            {
                var dv = a.GetAttributeValue("data-value", "");
                if (dv.StartsWith(prod + "-", StringComparison.OrdinalIgnoreCase)) Add(dv, label + " " + CleanText(a.InnerText));
            }
            foreach (var a in doc.DocumentNode.SelectNodes("//a[@href]") ?? Enumerable.Empty<HtmlNode>())
            {
                var m = Regex.Match(HtmlEntity.DeEntitize(a.GetAttributeValue("href", "")), $@"/products/{Regex.Escape(prod)}\?(?:.*&)?product_version=([a-z0-9.\-]+)", RegexOptions.IgnoreCase);
                if (m.Success) Add(m.Groups[1].Value, "");
            }
            // Nessuna versione elencata (prodotto con una sola versione): la pagina stessa.
            if (versions.Count == 0) versions.Add(new { id = "latest", label = label + " (versione attuale su tak.gov)" });
            return Results.Json(new { versions });
        }
        catch (Exception ex) { return Results.Json(new { error = ErrDetail(ex) }); }
    }

    static async Task<(List<TakxFile>? files, string? error)> FetchTakxFilesAsync(string prod, string ver)
    {
        var url  = ver == "latest" ? $"{BASE_URL}/products/{prod}" : $"{BASE_URL}/products/{prod}?product_version={ver}";
        var resp = await HttpProduct.GetAsync(url);
        if (!resp.IsSuccessStatusCode) return (null, HttpDiag(Products[prod].label, resp, url));
        var doc = new HtmlDocument(); doc.LoadHtml(await resp.Content.ReadAsStringAsync());

        var list = new List<TakxFile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in doc.DocumentNode.SelectNodes("//a[@href]") ?? Enumerable.Empty<HtmlNode>())
        {
            var href = HtmlEntity.DeEntitize(a.GetAttributeValue("href", ""));
            if (!href.Contains("/rails/active_storage/")) continue;
            var fn = Path.GetFileName(System.Net.WebUtility.UrlDecode(href.Split('?')[0]));
            if (fn.Length == 0 || fn.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) continue;
            if (Regex.IsMatch(fn, @"\.(jpe?g|png|gif|svg|webp)$", RegexOptions.IgnoreCase)) continue;
            if (!seen.Add(fn)) continue;

            var installer = a.GetAttributeValue("class", "").Contains("resource-file-button")
                            || Regex.IsMatch(fn, @"\.(apk|exe|msi|sh|dmg|pkg|deb|rpm|appimage)$", RegexOptions.IgnoreCase);
            // Contenitore del file: per gli installer il genitore (anchor + riga checksum),
            // per le risorse sviluppatore il riquadro due livelli sopra (nome + dimensione).
            var box = installer ? a.ParentNode : a.ParentNode?.ParentNode;

            var platform = installer ? CleanText(a.SelectSingleNode(".//strong")?.InnerText) : "";
            if (platform.Length == 0)
                platform = fn.EndsWith(".apk", StringComparison.OrdinalIgnoreCase) ? "Android"
                         : fn.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ? "Windows"
                         : Regex.IsMatch(fn, @"\.(sh|deb|rpm|run)$", RegexOptions.IgnoreCase) ? "Linux"
                         : Regex.IsMatch(fn, @"\.(dmg|pkg)$", RegexOptions.IgnoreCase) ? "macOS"
                         : fn.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase) ? "Documentazione"
                         : installer ? "" : "Sviluppatori";

            var small = CleanText((box ?? a).SelectSingleNode(".//small")?.InnerText);
            var mSize = Regex.Match(small, @"\[([^\]]+)\]");
            if (!mSize.Success) mSize = Regex.Match(small, @"([\d.,]+\s*[KMGT]?B)\b");
            var size = mSize.Success ? mSize.Groups[1].Value : "";

            string? sha = null;
            foreach (var sp in box?.SelectNodes(".//span[@title]") ?? Enumerable.Empty<HtmlNode>())
            {
                var t = sp.GetAttributeValue("title", "").Trim();
                if (Regex.IsMatch(t, "^[0-9a-fA-F]{64}$")) { sha = t.ToLowerInvariant(); break; }
            }
            list.Add(new TakxFile(fn, href.StartsWith("http") ? href : $"{BASE_URL}{href}",
                                  platform, size, sha, installer ? "installer" : "sdk"));
        }
        _takxCache[prod + "|" + ver] = list;
        return (list, null);
    }

    public static async Task<IResult> TakxFilesAsync(string? product, string? version)
    {
        if (DirectProduct(product) is not { } prod) return Results.Json(new { error = "Prodotto non valido." });
        var ver = Regex.IsMatch(version ?? "", @"^[a-z0-9.\-]+$", RegexOptions.IgnoreCase) ? version! : "";
        if (ver.Length == 0) return Results.Json(new { error = "Versione non valida." });
        await EnsureAuthAsync();
        if (!_loggedIn) return Results.Json(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda Accesso." });
        try
        {
            var (files, err) = await FetchTakxFilesAsync(prod, ver);
            if (err is not null) return Results.Json(new { error = err });
            var hostPlatform = OperatingSystem.IsWindows() ? "Windows" : OperatingSystem.IsLinux() ? "Linux" : OperatingSystem.IsMacOS() ? "macOS" : "";
            return Results.Json(new
            {
                files = files!.Select(f =>
                {
                    var rel = TakxRel(ver, f);
                    var fi  = new FileInfo(Path.Combine(LoadoutDir(prod), rel));
                    return new
                    {
                        name = f.Name, platform = f.Platform, size = f.Size, sha256 = f.Sha256, kind = f.Kind,
                        rel,
                        downloaded = fi.Exists, localSize = fi.Exists ? fi.Length : 0,
                        host       = f.Platform.Equals(hostPlatform, StringComparison.OrdinalIgnoreCase),
                    };
                })
                .OrderByDescending(f => f.kind == "installer").ThenByDescending(f => f.host)
                .ToList(),
            });
        }
        catch (Exception ex) { return Results.Json(new { error = ErrDetail(ex) }); }
    }

    // Scarica un file (installer o risorsa) di un prodotto diretto con avanzamento SSE e verifica SHA256.
    public static async Task TakxDownloadSseAsync(HttpContext ctx, string? product, string? version, string? file)
    {
        var send = BeginSse(ctx);
        if (DirectProduct(product) is not { } prod) { await send(new { error = "Prodotto non valido." }); return; }
        var ver = Regex.IsMatch(version ?? "", @"^[a-z0-9.\-]+$", RegexOptions.IgnoreCase) ? version! : "";
        if (ver.Length == 0) { await send(new { error = "Versione non valida." }); return; }
        await EnsureAuthAsync();
        if (!_loggedIn) { await send(new { error = "Accesso richiesto: configura credenziali (e seed) nella scheda Accesso." }); return; }

        string? part = null;
        var token = ctx.RequestAborted;   // si attiva se il client preme Stop
        try
        {
            if (!_takxCache.TryGetValue(prod + "|" + ver, out var files))
            {
                (files, var err) = await FetchTakxFilesAsync(prod, ver);
                if (err is not null) { await send(new { error = err }); return; }
            }
            // Solo file elencati da tak.gov per quella versione (niente URL arbitrari).
            var f = files!.FirstOrDefault(x => x.Name == file);
            if (f is null) { await send(new { error = "File non presente per questa versione." }); return; }

            var dest = Path.GetFullPath(Path.Combine(LoadoutDir(prod), TakxRel(ver, f)));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            part = dest + ".part";
            await send(new { line = $"Scarico {f.Name}" + (f.Sha256 is null ? "" : " (verifica SHA256)") });

            using var resp = await HttpProduct.GetAsync(f.Url, HttpCompletionOption.ResponseHeadersRead, token);
            if (!resp.IsSuccessStatusCode) { await send(new { error = HttpDiag("Download " + Products[prod].label, resp, f.Url) }); return; }
            var ct = resp.Content.Headers.ContentType?.MediaType ?? "";
            if (ct.Contains("html")) { await send(new { error = $"tak.gov ha risposto HTML ({ct}) invece del file: sessione scaduta?" }); return; }

            var total = resp.Content.Headers.ContentLength ?? -1L;
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long done = 0;
            await using (var s = await resp.Content.ReadAsStreamAsync(token))
            await using (var fs = File.Create(part))
            {
                var buf = new byte[65536]; long last = 0, lastB = 0;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                double lastT = 0, ema = 0; bool emaInit = false;
                int r;
                while ((r = await s.ReadAsync(buf, token)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, r), token);
                    sha.AppendData(buf, 0, r);
                    done += r;
                    if (done - last > 524288 || done == total)
                    {
                        last = done;
                        var now  = sw.Elapsed.TotalSeconds;
                        var inst = now > lastT ? (done - lastB) / (now - lastT) : 0;
                        ema = emaInit ? ema * 0.6 + inst * 0.4 : inst; emaInit = true;
                        lastT = now; lastB = done;
                        var eta = ema > 0 && total > done ? (long)((total - done) / ema) : -1;
                        await send(new { dl = true, done, total, pct = total > 0 ? Math.Min((double)done / total, 1.0) : 0, speed = ema, eta });
                    }
                }
            }

            var hex = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            if (f.Sha256 is not null && hex != f.Sha256)
            {
                File.Delete(part);
                await send(new { error = $"SHA256 non corrisponde (atteso {f.Sha256}, ottenuto {hex}): file eliminato." });
                return;
            }
            File.Move(part, dest, true);
            part = null;
            if (!OperatingSystem.IsWindows() && f.Name.EndsWith(".sh", StringComparison.OrdinalIgnoreCase))
                try { File.SetUnixFileMode(dest, File.GetUnixFileMode(dest) | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute); } catch { }
            await send(new { line = f.Sha256 is null ? $"SHA256: {hex} (nessun checksum pubblicato)" : $"✓ SHA256 verificato: {hex}" });
            await send(new { finished = true, path = dest, size = done, sha256 = hex, verified = f.Sha256 is not null });
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { try { await send(new { error = ErrDetail(ex) }); } catch { } }
        finally { try { if (part is not null && File.Exists(part)) File.Delete(part); } catch { } }
    }

    // ── Aggiornamento dell'app da GitHub ──────────────────────────────────────────
    // Le versioni sono i tag "vX.Y.Z" del repository (versione dell'app = <Version> del .csproj).
    // Installazione (solo Linux, senza root): scarica i sorgenti del tag, `dotnet publish`,
    // prova di avvio (--selftest), backup, sostituzione atomica dei file nella cartella dell'app
    // (di proprietà dell'utente del servizio), poi l'app esce e systemd (Restart=) la riavvia.
    // Se la nuova versione va in errore all'avvio, ripristina il backup ed esce di nuovo.
    public static readonly string AppBuild =
        System.Reflection.CustomAttributeExtensions.GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(Engine).Assembly)
            ?.InformationalVersion ?? typeof(Engine).Assembly.GetName().Version?.ToString() ?? "0.0.0";
    public static readonly string AppVersion = AppBuild.Split('+')[0];
    static string UpdateRepo =>
        Environment.GetEnvironmentVariable("TAK_UPDATE_REPO") is { Length: > 0 } r ? r : "whiskas85/takupdater";
    static readonly HttpClient GhHttp = MakeGhClient();
    static HttpClient MakeGhClient()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("takupdater/" + AppVersion);
        return c;
    }

    record UpdateInfo(string Tag, string Version, string Notes, DateTime CheckedUtc);
    static UpdateInfo? _latest;
    static int _updating;

    static Version? ParseSemVer(string? s)
    {
        var m = Regex.Match(s ?? "", @"^v?(\d+)\.(\d+)(?:\.(\d+))?$");
        return m.Success ? new Version(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value),
                                       m.Groups[3].Success ? int.Parse(m.Groups[3].Value) : 0) : null;
    }
    static bool IsNewer(string latest, string current) =>
        ParseSemVer(latest) is { } l && (ParseSemVer(current) is not { } c || l > c);

    static async Task<UpdateInfo?> FetchLatestAsync(bool force)
    {
        if (!force && _latest is not null && DateTime.UtcNow - _latest.CheckedUtc < TimeSpan.FromMinutes(15)) return _latest;
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.github.com/repos/{UpdateRepo}/tags?per_page=100");
        req.Headers.Accept.ParseAdd("application/vnd.github+json");
        using var resp = await GhHttp.SendAsync(req);
        if (!resp.IsSuccessStatusCode) throw new Exception($"GitHub: HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}");
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var best = doc.RootElement.EnumerateArray()
            .Select(t => t.GetProperty("name").GetString() ?? "")
            .Select(n => (tag: n, ver: ParseSemVer(n)))
            .Where(x => x.ver is not null)
            .OrderByDescending(x => x.ver)
            .FirstOrDefault();
        if (best.ver is null) { _latest = null; return null; }
        var ver = $"{best.ver.Major}.{best.ver.Minor}.{best.ver.Build}";
        _latest = new UpdateInfo(best.tag, ver, await FetchNotesAsync(best.tag, ver), DateTime.UtcNow);
        return _latest;
    }

    // Note di versione: sezione "## [X.Y.Z]" del CHANGELOG.md di quel tag.
    static async Task<string> FetchNotesAsync(string tag, string ver)
    {
        try
        {
            var md = await GhHttp.GetStringAsync($"https://raw.githubusercontent.com/{UpdateRepo}/{tag}/CHANGELOG.md");
            var sb = new StringBuilder(); var inSec = false;
            foreach (var line in md.Replace("\r", "").Split('\n'))
            {
                if (line.StartsWith("## "))
                {
                    if (inSec) break;
                    inSec = Regex.IsMatch(line, @"^##\s*\[?v?" + Regex.Escape(ver) + @"\]?(\s|$)");
                    continue;
                }
                if (inSec) sb.AppendLine(line);
            }
            return sb.ToString().Trim();
        }
        catch { return ""; }
    }

    static string? FindDotnet()
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (dir.Length == 0) continue;
            var p = Path.Combine(dir, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
            if (File.Exists(p)) return p;
        }
        foreach (var p in new[] { "/usr/bin/dotnet", "/usr/share/dotnet/dotnet", "/usr/lib/dotnet/dotnet",
                                  "/snap/bin/dotnet", Path.Combine(UserHome(), ".dotnet", "dotnet") })
            if (File.Exists(p)) return p;
        return null;
    }

    // Nome dell'unità systemd che esegue l'app (null se non avviata come servizio).
    static string? SystemdUnit()
    {
        if (!OperatingSystem.IsLinux() || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("INVOCATION_ID"))) return null;
        try
        {
            foreach (var l in File.ReadAllLines("/proc/self/cgroup"))
            {
                var m = Regex.Match(l, @"/([A-Za-z0-9@_.\-]+)\.service$");
                if (m.Success) return m.Groups[1].Value;
            }
        }
        catch { }
        return null;
    }

    static string InstallDir() => Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);

    static string? InstallBlocker()
    {
        if (!OperatingSystem.IsLinux()) return "Installazione automatica disponibile solo sul server Linux (da Windows usa deploy.ps1).";
        if (FindDotnet() is null) return "SDK .NET 8 non trovato sul server (serve per compilare la nuova versione).";
        if (!File.Exists(Path.Combine(InstallDir(), "takupdater.dll"))) return $"Cartella dell'app non riconosciuta: {InstallDir()}";
        try
        {
            var probe = Path.Combine(InstallDir(), ".write-test~");
            File.WriteAllText(probe, ""); File.Delete(probe);
        }
        catch
        {
            return $"L'utente «{Environment.UserName}» non può scrivere in {InstallDir()}: sul server esegui "
                 + $"sudo chown -R {Environment.UserName} {InstallDir()}";
        }
        return null;
    }

    public static object AppVersionInfo() => new { version = AppVersion, build = AppBuild };

    public static async Task<IResult> UpdateCheckAsync(bool force)
    {
        var blocker = InstallBlocker();
        var unit    = SystemdUnit();
        var common  = new
        {
            current = AppVersion, build = AppBuild, repo = UpdateRepo,
            canInstall = blocker is null, reason = blocker,
            mode = unit is null ? "manuale" : $"servizio systemd «{unit}»",
            running = _updating == 1,
        };
        try
        {
            var info = await FetchLatestAsync(force);
            if (info is null)
                return Results.Json(new { common.current, common.build, common.repo, common.canInstall, common.reason, common.mode, common.running,
                                          available = false, error = $"Nessuna versione (tag vX.Y.Z) pubblicata su github.com/{UpdateRepo}." });
            return Results.Json(new
            {
                common.current, common.build, common.repo, common.canInstall, common.reason, common.mode, common.running,
                latest = info.Version, tag = info.Tag, notes = info.Notes,
                url = $"https://github.com/{UpdateRepo}/tree/{info.Tag}",
                available = IsNewer(info.Version, AppVersion),
            });
        }
        catch (Exception ex)
        {
            return Results.Json(new { common.current, common.build, common.repo, common.canInstall, common.reason, common.mode, common.running,
                                      available = false, error = "Controllo aggiornamenti non riuscito: " + ErrDetail(ex) });
        }
    }

    // Esegue un processo inoltrando l'output (stdout+stderr) in SSE; restituisce l'exit code.
    static async Task<int> RunProcAsync(Func<object, Task> send, string file, IEnumerable<string> args, string? cwd = null,
                                        Dictionary<string, string>? env = null, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(file)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (cwd is not null) psi.WorkingDirectory = cwd;
        if (env is not null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        using var proc = System.Diagnostics.Process.Start(psi)!;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (timeout is not null) cts.CancelAfter(timeout.Value);
        using var reg = cts.Token.Register(() => { try { proc.Kill(true); } catch { } });
        var gate = new SemaphoreSlim(1, 1);
        async Task Pump(StreamReader r)
        {
            string? line;
            while ((line = await r.ReadLineAsync()) is not null)
            {
                await gate.WaitAsync();
                try { await send(new { line }); } catch { } finally { gate.Release(); }
            }
        }
        await Task.WhenAll(Pump(proc.StandardOutput), Pump(proc.StandardError));
        await proc.WaitForExitAsync();
        return cts.IsCancellationRequested && !ct.IsCancellationRequested ? -1 : proc.ExitCode;
    }

    static string PendingPath => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "update-pending.json");
    record PendingUpdate(string From, string To, string Backup, string Dir, DateTime Utc);

    // Copia i file di `src` in `dst` sostituendoli con un rename atomico (nuovo inode):
    // il processo in esecuzione continua a usare i vecchi file finché non si riavvia.
    static int ReplaceFiles(string src, string dst)
    {
        var n = 0;
        foreach (var f in Directory.EnumerateFiles(src, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(dst, Path.GetRelativePath(src, f));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            var tmp = target + ".upd~";
            File.Copy(f, tmp, true);
            File.Move(tmp, target, true);
            n++;
        }
        return n;
    }

    // All'avvio: se l'ultimo aggiornamento è partito correttamente, conferma e pulisce.
    public static void ConfirmPendingUpdate()
    {
        try
        {
            if (!File.Exists(PendingPath)) return;
            var pu = JsonSerializer.Deserialize<PendingUpdate>(File.ReadAllText(PendingPath));
            File.Delete(PendingPath);
            if (pu is not null) Console.WriteLine($"[✓] Aggiornamento {pu.From} → {pu.To} completato (backup in {pu.Backup}).");
        }
        catch { }
    }

    // Se la nuova versione va in errore all'avvio, ripristina i file della precedente.
    // Restituisce true se ha ripristinato (il chiamante esce: systemd riavvia la vecchia versione).
    public static bool RollbackPendingUpdate(Exception? ex)
    {
        try
        {
            if (!File.Exists(PendingPath)) return false;
            var pu = JsonSerializer.Deserialize<PendingUpdate>(File.ReadAllText(PendingPath));
            File.Delete(PendingPath);   // un solo tentativo: niente cicli
            if (pu is null || !Directory.Exists(pu.Backup)) return false;
            Console.Error.WriteLine($"[!] La versione {pu.To} non parte ({ex?.Message}): ripristino la {pu.From}.");
            ReplaceFiles(pu.Backup, pu.Dir);
            return true;
        }
        catch (Exception e2) { Console.Error.WriteLine("[!] Ripristino fallito: " + e2.Message); return false; }
    }

    // Politica di riavvio dell'unità systemd ("always", "on-failure", "no", …).
    static string? SystemdRestartPolicy(string unit)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("systemctl") { RedirectStandardOutput = true, UseShellExecute = false };
            foreach (var a in new[] { "show", unit, "-p", "Restart", "--value" }) psi.ArgumentList.Add(a);
            using var p = System.Diagnostics.Process.Start(psi)!;
            var v = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit(5000);
            return v.Length > 0 ? v : null;
        }
        catch { return null; }
    }

    // Aggiornamento senza root: l'utente del servizio è proprietario della cartella dell'app,
    // quindi sostituisce i file da sé e poi esce; systemd (Restart=) riavvia la nuova versione.
    public static async Task UpdateInstallSseAsync(HttpContext ctx)
    {
        var send = BeginSse(ctx);
        var blocker = InstallBlocker();
        if (blocker is not null) { await send(new { error = blocker }); return; }
        if (Interlocked.Exchange(ref _updating, 1) == 1) { await send(new { error = "Aggiornamento già in corso." }); return; }

        var exiting = false;
        var ct = ctx.RequestAborted;
        try
        {
            var info = await FetchLatestAsync(true);
            if (info is null) { await send(new { error = "Nessuna versione pubblicata su GitHub." }); return; }
            if (!IsNewer(info.Version, AppVersion)) { await send(new { error = $"L'app è già alla versione più recente ({AppVersion})." }); return; }

            var work = Path.Combine(Path.GetDirectoryName(ConfigPath)!, "update");
            if (Directory.Exists(work)) Directory.Delete(work, true);
            Directory.CreateDirectory(work);

            // 1) Download dei sorgenti del tag
            var zipUrl = $"https://codeload.github.com/{UpdateRepo}/zip/refs/tags/{info.Tag}";
            var zip    = Path.Combine(work, "src.zip");
            await send(new { line = $"Scarico {info.Tag} da {zipUrl}" });
            using (var resp = await GhHttp.GetAsync(zipUrl, HttpCompletionOption.ResponseHeadersRead, ct))
            {
                if (!resp.IsSuccessStatusCode) { await send(new { error = $"Download sorgenti fallito: HTTP {(int)resp.StatusCode}" }); return; }
                var total = resp.Content.Headers.ContentLength ?? -1L;
                await using var st = await resp.Content.ReadAsStreamAsync(ct);
                await using var fs = File.Create(zip);
                var buf = new byte[65536]; long done = 0, last = 0; int r;
                while ((r = await st.ReadAsync(buf, ct)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, r), ct); done += r;
                    if (done - last > 131072) { last = done; await send(new { dl = true, done, total }); }
                }
                await send(new { dl = true, done, total });
            }

            // 2) Estrazione
            var src = Path.Combine(work, "src");
            ZipFile.ExtractToDirectory(zip, src);
            var csproj = Directory.EnumerateFiles(src, "*.csproj", SearchOption.AllDirectories).FirstOrDefault();
            if (csproj is null) { await send(new { error = "Progetto .csproj non trovato nei sorgenti scaricati." }); return; }

            // 3) Compilazione (dotnet publish), come fa updateApp.sh
            var pub = Path.Combine(work, "publish");
            var dotnet = FindDotnet()!;
            await send(new { phase = "build", line = $"Compilo con {dotnet} publish -c Release…" });
            var env = new Dictionary<string, string> { ["DOTNET_NOLOGO"] = "1", ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1" };
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("HOME")))
                env["HOME"] = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var rc = await RunProcAsync(send, dotnet, new[] { "publish", csproj, "-c", "Release", "-o", pub, "--nologo" },
                                        Path.GetDirectoryName(csproj), env, TimeSpan.FromMinutes(10), ct);
            var newDll = Path.Combine(pub, "takupdater.dll");
            if (rc != 0 || !File.Exists(newDll)) { await send(new { error = $"Compilazione fallita (exit {rc})." }); return; }
            var built = System.Reflection.AssemblyName.GetAssemblyName(newDll).Version;
            var builtVer = built is null ? info.Version : $"{built.Major}.{built.Minor}.{built.Build}";
            if (builtVer != info.Version)
                await send(new { line = $"⚠ Il tag {info.Tag} contiene la versione {builtVer} (csproj non aggiornato?)." });

            // 4) Prova di avvio della nuova versione (runtime .NET presente, nessun errore all'avvio)
            await send(new { phase = "apply", line = "Verifico che la nuova versione si avvii (--selftest)…" });
            var outLines = new List<string>();
            rc = await RunProcAsync(o => { if (o.GetType().GetProperty("line")?.GetValue(o) is string l) outLines.Add(l); return send(o); },
                                    dotnet, new[] { newDll, "--selftest" }, pub, null, TimeSpan.FromMinutes(1), ct);
            if (rc != 0 || !outLines.Any(l => l.Contains("selftest ok " + builtVer)))
            {
                await send(new { error = $"La nuova versione non si avvia (selftest exit {rc}): aggiornamento annullato, nulla è stato modificato." });
                return;
            }

            // 5) Backup della versione attuale e sostituzione dei file
            var dst = InstallDir();
            var backup = Path.Combine(work, "backup-" + AppVersion);
            await send(new { line = $"Backup della versione {AppVersion} in {backup}" });
            ReplaceFiles(dst, backup);
            File.WriteAllText(PendingPath, JsonSerializer.Serialize(new PendingUpdate(AppVersion, builtVer, backup, dst, DateTime.UtcNow)));
            int n;
            try { n = ReplaceFiles(pub, dst); }
            catch (Exception ex)
            {
                try { ReplaceFiles(backup, dst); File.Delete(PendingPath); } catch { }
                await send(new { error = $"Sostituzione dei file fallita ({ErrDetail(ex)}): ripristinata la versione {AppVersion}." });
                return;
            }
            await send(new { line = $"Sostituiti {n} file in {dst}." });

            // 6) Riavvio: l'app esce e systemd la riavvia con la nuova versione
            var unit = SystemdUnit();
            var policy = unit is null ? null : SystemdRestartPolicy(unit);
            if (unit is not null && policy is not null && policy != "no")
            {
                await send(new { line = $"Riavvio: l'app si chiude e systemd («{unit}», Restart={policy}) la riavvia con la {builtVer}." });
                await send(new { finished = true, restarting = true, version = builtVer, log = backup });
                exiting = true;
                _ = Task.Run(async () => { await Task.Delay(1500); Environment.Exit(75); });
            }
            else
            {
                await send(new { finished = true, restarting = false, version = builtVer, log = backup });
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { try { await send(new { error = ErrDetail(ex) }); } catch { } }
        finally { if (!exiting) Interlocked.Exchange(ref _updating, 0); }
    }

    // Elimina un file estratto in ~/Scaricati/<PRODOTTO> (es. "Plugins/...apk").
    public static IResult LoadoutDelete(LoadoutDelDto? dto)
    {
        if (!ValidProduct(dto?.Product)) return Results.Json(new { ok = false, error = "Prodotto non valido." });
        var rel = (dto!.Name ?? "").Replace('\\', '/').Trim();
        if (rel.Length == 0 || rel.Contains("..")) return Results.Json(new { ok = false, error = "Percorso non valido." });
        var baseDir = Path.GetFullPath(LoadoutDir(dto.Product!));
        var full = Path.GetFullPath(Path.Combine(baseDir, rel));
        if (!full.StartsWith(baseDir + Path.DirectorySeparatorChar))
            return Results.Json(new { ok = false, error = "Percorso fuori dalla cartella prodotto." });
        try
        {
            var existed = File.Exists(full);
            if (existed) File.Delete(full);
            return Results.Json(new { ok = true, deleted = existed });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ErrDetail(ex) }); }
    }

    // Elimina il pacchetto scaricato e lo rimuove anche dal Cestino.
    public static IResult DeletePackage(NameDto? dto)
    {
        var name = Path.GetFileName(dto?.Name ?? "");
        if (string.IsNullOrEmpty(name)) return Results.Json(new { ok = false, error = "Nome file non valido." });
        var dest = Path.Combine(DownloadDir(), name);
        try
        {
            var existed = File.Exists(dest);
            if (existed) File.Delete(dest);
            PurgeFromTrash(name);
            return Results.Json(new { ok = true, deleted = existed });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = ErrDetail(ex) }); }
    }

    // Tipo di pacchetto installabile su questo host (.deb su Debian/Ubuntu, .rpm su RHEL).
    static string HostPkgExt()
    {
        if (OperatingSystem.IsLinux())
        {
            if (File.Exists("/usr/bin/dpkg") || File.Exists("/bin/dpkg")) return ".deb";
            if (File.Exists("/usr/bin/rpm")  || File.Exists("/bin/rpm"))  return ".rpm";
        }
        return "";
    }

    // Inizializza una risposta SSE e restituisce la funzione per inviare eventi.
    static Func<object, Task> BeginSse(HttpContext ctx)
    {
        ctx.Response.Headers.Append("Content-Type", "text/event-stream");
        ctx.Response.Headers.Append("Cache-Control", "no-cache");
        return async o =>
        {
            await ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(o, JsonWeb)}\n\n");
            await ctx.Response.Body.FlushAsync();
        };
    }

    // CAP_SETUID (bit 7) nel bounding set del processo: senza, nemmeno sudo può diventare root.
    static bool CanGainRoot()
    {
        try
        {
            var l = File.ReadLines("/proc/self/status").FirstOrDefault(x => x.StartsWith("CapBnd:"));
            if (l is null) return true;
            var bnd = Convert.ToUInt64(l["CapBnd:".Length..].Trim(), 16);
            return (bnd & (1UL << 7)) != 0;
        }
        catch { return true; }
    }

    // Esegue un comando shell come root (diretto se root, altrimenti sudo -S con password
    // da stdin) e ne trasmette l'output riga per riga in SSE.
    static async Task RunShellAsync(Func<object, Task> send, string payload)
    {
        var root = Environment.IsPrivilegedProcess;
        // Servizio systemd con CapabilityBoundingSet ristretto: sudo non può diventare root
        // (sudo-rs: «could not restore to saved user id»). Inutile provarci: spiega cosa fare.
        if (!root && OperatingSystem.IsLinux() && !CanGainRoot())
        {
            await send(new { error = "Il servizio del TAK Updater non può usare sudo (la riga CapabilityBoundingSet del servizio "
                                   + "systemd gli toglie i privilegi). Per abilitarlo, una volta sola da SSH sul server:  "
                                   + "sudo sed -i '/^CapabilityBoundingSet=/d' /etc/systemd/system/takupdater.service && sudo systemctl daemon-reload && sudo systemctl restart takupdater"
                                   + "  — poi ricarica la pagina e reinserisci la password sudo. In alternativa esegui il comando a mano:  "
                                   + $"sudo bash -c '{payload.Replace("'", @"'\''")}'" });
            return;
        }
        if (!root && _sudoPw is null && !OperatingSystem.IsWindows())
        {
            await send(new { error = "Permessi insufficienti: inserisci la password sudo nel pannello, "
                                   + "oppure avvia l'app come root (./takupdater.sh)." });
            return;
        }

        await send(new { line = root || OperatingSystem.IsWindows() ? "$ " + payload : $"$ sudo bash -c '{payload}'" });
        var wrapped   = $"({payload}) 2>&1";
        var needStdin = !OperatingSystem.IsWindows() && !root;
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                RedirectStandardInput  = needStdin,
                UseShellExecute        = false,
            };
            if (OperatingSystem.IsWindows())
            { psi.FileName = "cmd.exe"; psi.ArgumentList.Add("/c"); psi.ArgumentList.Add(payload); }
            else if (root)
            { psi.FileName = "/bin/bash"; psi.ArgumentList.Add("-c"); psi.ArgumentList.Add(wrapped); }
            else
            { psi.FileName = "sudo"; foreach (var a in new[] { "-S", "-p", "", "/bin/bash", "-c", wrapped }) psi.ArgumentList.Add(a); }

            using var proc = System.Diagnostics.Process.Start(psi)!;
            if (needStdin)
            {
                if (_sudoPw is not null) await proc.StandardInput.WriteLineAsync(_sudoPw);
                proc.StandardInput.Close();
            }

            string? line;
            while ((line = await proc.StandardOutput.ReadLineAsync()) is not null)
                await send(new { line });
            var errTail = await proc.StandardError.ReadToEndAsync();
            if (!string.IsNullOrWhiteSpace(errTail))
                foreach (var l in errTail.Replace("\r", "").Split('\n'))
                    if (l.Length > 0) await send(new { line = l });
            await proc.WaitForExitAsync();
            await send(new { finished = true, exit = proc.ExitCode });
        }
        catch (Exception ex) { await send(new { error = ErrDetail(ex) }); }
    }

    // ── Installazione del pacchetto scaricato, con output shell in streaming (SSE) ──
    public static async Task InstallSseAsync(HttpContext ctx, string file)
    {
        var send = BeginSse(ctx);
        var name = Path.GetFileName(file ?? "");
        if (string.IsNullOrEmpty(name) || name != file) { await send(new { error = "Nome file non valido." }); return; }
        var dest = Path.Combine(DownloadDir(), name);
        if (!File.Exists(dest)) { await send(new { error = "File non trovato in ~/Scaricati." }); return; }

        var f = name.ToLowerInvariant();
        if (!f.EndsWith(".deb") && !f.EndsWith(".rpm"))
        { await send(new { error = "Tipo non installabile automaticamente (solo .deb/.rpm)." }); return; }

        var payload = f.EndsWith(".deb")
            ? $"apt-get update || true; apt-get install -y -- \"{dest}\""
            : $"dnf install -y -- \"{dest}\"";
        await RunShellAsync(send, payload);
    }

    // ── Riavvio del servizio TAK Server (poi l'utente rilegge la versione) ──────────
    public static async Task RestartSseAsync(HttpContext ctx)
    {
        var send    = BeginSse(ctx);
        var service = Environment.GetEnvironmentVariable("TAK_SERVICE");
        if (string.IsNullOrEmpty(service)) service = "takserver";
        await RunShellAsync(send, $"systemctl restart {service}");
    }

    // ── Download con avanzamento (SSE) ────────────────────────────────────────────
    public static async Task DownloadSseAsync(HttpContext ctx, int index)
    {
        var res = ctx.Response;
        res.Headers.Append("Content-Type", "text/event-stream");
        res.Headers.Append("Cache-Control", "no-cache");

        async Task Send(object o)
        {
            await res.WriteAsync($"data: {JsonSerializer.Serialize(o, JsonWeb)}\n\n");
            await res.Body.FlushAsync();
        }

        if (!_loggedIn)                         { await Send(new { error = "Non autenticato." }); return; }
        if (index < 0 || index >= _packages.Count) { await Send(new { error = "Pacchetto non valido." }); return; }

        var pkg   = _packages[index];
        var dest  = Path.Combine(DownloadDir(), pkg.Filename);
        var token = ctx.RequestAborted;   // si attiva se il client preme Stop (chiude la connessione)
        try
        {
            using var resp = await HttpProduct.GetAsync(pkg.Url, HttpCompletionOption.ResponseHeadersRead, token);
            resp.EnsureSuccessStatusCode();
            var total = resp.Content.Headers.ContentLength ?? -1L;
            var buf   = new byte[65536];
            long done = 0, lastReport = 0, lastB = 0;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            double lastT = 0, ema = 0; bool emaInit = false;

            await using var stream = await resp.Content.ReadAsStreamAsync(token);
            await using var file   = File.Create(dest);
            int read;
            while ((read = await stream.ReadAsync(buf, token)) > 0)
            {
                await file.WriteAsync(buf.AsMemory(0, read), token);
                done += read;
                if (done - lastReport > 262144 || done == total)
                {
                    lastReport = done;
                    var now  = sw.Elapsed.TotalSeconds;
                    var inst = now > lastT ? (done - lastB) / (now - lastT) : 0;
                    ema = emaInit ? ema * 0.6 + inst * 0.4 : inst; emaInit = true;
                    lastT = now; lastB = done;
                    var eta = ema > 0 && total > done ? (long)((total - done) / ema) : -1;
                    await Send(new { done, total, pct = total > 0 ? (double)done / total : 0, speed = ema, eta });
                }
            }
            await Send(new { finished = true, path = dest, size = done });
        }
        catch (OperationCanceledException) { try { if (File.Exists(dest)) File.Delete(dest); } catch { } }
        catch (Exception ex) { try { await Send(new { error = ErrDetail(ex) }); } catch { } }
    }

    // ── Estrazione seed dal testo del QR (senza interazione console) ───────────────
    static (string? seed, string? error) ExtractSeed(string qrText)
    {
        if (qrText.StartsWith("otpauth-migration://"))
        {
            var entries = ParseGoogleAuthMigration(qrText);
            if (entries.Count == 0) return (null, "Nessun account trovato nel QR.");
            var e = entries.FirstOrDefault(x =>
                x.Issuer.Contains("TAK", StringComparison.OrdinalIgnoreCase) ||
                x.Name.Contains("tak.gov", StringComparison.OrdinalIgnoreCase));
            if (e is null)
            {
                if (entries.Count == 1) e = entries[0];
                else return (null, "Il QR contiene più account: esporta solo quello di tak.gov.");
            }
            return (e.Secret, null);
        }
        if (qrText.StartsWith("otpauth://totp/"))
        {
            var s = ExtractSeedFromOtpauth(qrText);
            return s is not null ? (s, null) : (null, "Seed non trovato nel QR.");
        }
        return (null, "QR non riconosciuto (atteso un account/migrazione Google Authenticator).");
    }

    static bool IsValidBase32Seed(string seed)
    {
        try { _ = new Totp(Base32Encoding.ToBytes(seed.Replace(" ", "").ToUpper())).ComputeTotp(); return true; }
        catch { return false; }
    }

    // ── Parsing protobuf migrazione Google Authenticator ───────────────────────────
    static List<OtpEntry> ParseGoogleAuthMigration(string url)
    {
        var dataB64 = System.Web.HttpUtility.ParseQueryString(new Uri(url).Query)["data"] ?? "";
        var raw     = Convert.FromBase64String(dataB64);
        var entries = new List<OtpEntry>();
        int pos = 0;
        while (pos < raw.Length)
        {
            var (tag, p1) = ReadVarint(raw, pos); pos = p1;
            int field = tag >> 3, wire = tag & 0x7;
            if (wire == 2)
            {
                var (val, p2) = ReadLenDelim(raw, pos); pos = p2;
                if (field == 1)
                {
                    var (secret, name, issuer) = ParseOtpParams(val);
                    if (secret is not null)
                        entries.Add(new OtpEntry(Base32Encoding.ToString(secret).TrimEnd('='), name ?? "", issuer ?? ""));
                }
            }
            else if (wire == 0) { var (_, p2) = ReadVarint(raw, pos); pos = p2; }
            else break;
        }
        return entries;
    }

    static (byte[]? secret, string? name, string? issuer) ParseOtpParams(byte[] data)
    {
        byte[]? secret = null; string? name = null, issuer = null;
        int pos = 0;
        while (pos < data.Length)
        {
            var (tag, p1) = ReadVarint(data, pos); pos = p1;
            int field = tag >> 3, wire = tag & 0x7;
            if (wire == 2)
            {
                var (val, p2) = ReadLenDelim(data, pos); pos = p2;
                if (field == 1) secret = val;
                else if (field == 2) name   = Encoding.UTF8.GetString(val);
                else if (field == 3) issuer = Encoding.UTF8.GetString(val);
            }
            else if (wire == 0) { var (_, p2) = ReadVarint(data, pos); pos = p2; }
            else break;
        }
        return (secret, name, issuer);
    }

    static (int val, int pos) ReadVarint(byte[] d, int p)
    {
        int result = 0, shift = 0;
        while (p < d.Length) { byte b = d[p++]; result |= (b & 0x7F) << shift; if ((b & 0x80) == 0) break; shift += 7; }
        return (result, p);
    }

    static (byte[] val, int pos) ReadLenDelim(byte[] d, int p)
    { var (len, p2) = ReadVarint(d, p); return (d[p2..(p2 + len)], p2 + len); }

    static string? ExtractSeedFromOtpauth(string url)
    {
        var m = Regex.Match(url, @"secret=([A-Z2-7]+)", RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value : null;
    }

    static string HttpDiag(string step, HttpResponseMessage resp, string url)
    {
        Console.WriteLine($"[✗] {step}: HTTP {(int)resp.StatusCode} {resp.StatusCode} (HTTP/{resp.Version}) → {url}");
        return $"{step}: tak.gov ha risposto {(int)resp.StatusCode} {resp.StatusCode} (HTTP/{resp.Version}).";
    }

    static string ParseFormAction(string html)
    {
        var doc = new HtmlDocument(); doc.LoadHtml(html);
        var form = doc.DocumentNode.SelectSingleNode("//form[@method='post']")
                   ?? throw new Exception("Form di login non trovato.");
        var action = form.GetAttributeValue("action", "");
        return string.IsNullOrEmpty(action) ? throw new Exception("Action del form vuota.") : action;
    }

    // ── Configurazione cifrata ─────────────────────────────────────────────────────
    static EncryptedConfig? ReadEnc()
    {
        if (!File.Exists(ConfigPath)) return null;
        try { return JsonSerializer.Deserialize<EncryptedConfig>(File.ReadAllText(ConfigPath)); }
        catch { return null; }
    }

    static void Save(EncryptedConfig enc) =>
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(enc, new JsonSerializerOptions { WriteIndented = true }));

    static (string? user, bool hasSeed) PeekConfig()
    {
        var enc = ReadEnc();
        if (enc is null) return (null, false);
        try
        {
            var key = GetMachineKey();
            var u   = string.IsNullOrEmpty(enc.Username) ? null : Decrypt(enc.Username, key);
            return (u, !string.IsNullOrEmpty(enc.TotpSeed));
        }
        catch { return (null, false); }
    }

    static (string? user, string? pass, string? seed) LoadCreds()
    {
        var enc = ReadEnc();
        if (enc is null) return (null, null, null);
        try
        {
            var key = GetMachineKey();
            var u = string.IsNullOrEmpty(enc.Username) ? null : Decrypt(enc.Username, key);
            var p = string.IsNullOrEmpty(enc.Password) ? null : Decrypt(enc.Password, key);
            var s = string.IsNullOrEmpty(enc.TotpSeed) ? null : Decrypt(enc.TotpSeed, key);
            return (u, p, s);
        }
        catch { return (null, null, null); }
    }

    // ── Versione installata e confronto ────────────────────────────────────────────
    public static object GetInstalled()
    {
        var (v, src) = ResolveInstalled();
        return new { version = v ?? "", source = src };
    }

    public static IResult SetInstalled(InstalledDto? dto)
    {
        var enc    = ReadEnc() ?? new EncryptedConfig("", "", null);
        var manual = dto?.Version?.Trim();
        var path   = dto?.Path?.Trim();
        enc = enc with
        {
            VersionManual = string.IsNullOrEmpty(manual) ? null : manual,
            VersionFile   = string.IsNullOrEmpty(path) ? enc.VersionFile : path,
        };
        Save(enc);
        var (v, src) = ResolveInstalled();
        return Results.Json(new { ok = true, version = v ?? "", source = src });
    }

    static (string? version, string source) ResolveInstalled()
    {
        var enc = ReadEnc();
        // 1) Override manuale
        if (!string.IsNullOrEmpty(enc?.VersionManual)) return (enc!.VersionManual, "manuale");

        // 2) version.txt (default /opt/tak/version.txt o percorso configurato)
        var vfile = string.IsNullOrEmpty(enc?.VersionFile) ? "/opt/tak/version.txt" : enc!.VersionFile!;
        try
        {
            if (File.Exists(vfile))
            {
                var line = File.ReadLines(vfile).FirstOrDefault()?.Trim();
                if (!string.IsNullOrEmpty(line)) return (line, vfile);
            }
        }
        catch { }

        // 3) Fallback: grep dei log TAK per "TAK Server version"
        var baseDir = string.IsNullOrEmpty(enc?.VersionFile)
            ? "/opt/tak"
            : (Path.GetDirectoryName(enc!.VersionFile!) ?? "/opt/tak");
        var logsDir  = Path.Combine(baseDir, "logs");
        var fromLog  = ScanLogsForVersion(logsDir);
        if (fromLog is not null) return (fromLog, logsDir + " (log)");

        return (null, "non rilevata");
    }

    // Cerca "TAK Server version" nei log e restituisce la versione della riga col
    // timestamp PIÙ RECENTE (a ogni avvio TAK la riscrive, quindi serve l'ultima).
    static string? ScanLogsForVersion(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return null;
            var bestTime = DateTime.MinValue;
            string? bestVer = null;
            foreach (var fi in new DirectoryInfo(dir).GetFiles("*.log", SearchOption.AllDirectories))
            {
                foreach (var line in File.ReadLines(fi.FullName))
                {
                    if (line.IndexOf("TAK Server version", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    var pv = ParseVer(line);
                    if (!pv.HasValue) continue;

                    // Timestamp a inizio riga, es. "2026-06-17-06:15:35.010"
                    var tok = line.Split(' ', 2)[0];
                    if (!DateTime.TryParseExact(tok, "yyyy-MM-dd-HH:mm:ss.fff",
                            System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.None, out var ts))
                        ts = fi.LastWriteTime;   // fallback se il formato del log cambia

                    if (ts >= bestTime) { bestTime = ts; bestVer = $"{pv.Value.maj}.{pv.Value.min}-RELEASE{pv.Value.rel}"; }
                }
            }
            return bestVer;
        }
        catch { return null; }
    }

    // Estrae (major, minor, release) da stringhe tipo "5.7-RELEASE-14" o "...RELEASE43...".
    static (int maj, int min, int rel)? ParseVer(string s)
    {
        var m = Regex.Match(s, @"(\d+)\.(\d+)\D*RELEASE\D*?(\d+)", RegexOptions.IgnoreCase);
        return m.Success
            ? (int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value))
            : null;
    }

    static int CompareVer((int maj, int min, int rel) a, (int maj, int min, int rel) b)
    {
        if (a.maj != b.maj) return a.maj.CompareTo(b.maj);
        if (a.min != b.min) return a.min.CompareTo(b.min);
        return a.rel.CompareTo(b.rel);
    }

    public static void Reset()
    {
        var path = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".takupdater", "config.json");
        if (File.Exists(path)) File.Delete(path);
    }

    static byte[] GetMachineKey()
    {
        string id = "";
        foreach (var p in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
            if (File.Exists(p)) { id = File.ReadAllText(p).Trim(); break; }
        if (string.IsNullOrEmpty(id)) id = Environment.MachineName + Environment.UserName;
        return SHA256.HashData(Encoding.UTF8.GetBytes(id + "takupdater-salt-v1"));
    }

    static string Encrypt(string text, byte[] key)
    {
        using var aes = Aes.Create(); aes.Key = key; aes.GenerateIV();
        using var enc = aes.CreateEncryptor();
        var plain  = Encoding.UTF8.GetBytes(text);
        var cipher = enc.TransformFinalBlock(plain, 0, plain.Length);
        var result = new byte[aes.IV.Length + cipher.Length];
        aes.IV.CopyTo(result, 0); cipher.CopyTo(result, aes.IV.Length);
        return Convert.ToBase64String(result);
    }

    static string Decrypt(string b64, byte[] key)
    {
        var data = Convert.FromBase64String(b64);
        using var aes = Aes.Create(); aes.Key = key; aes.IV = data[..16];
        using var dec = aes.CreateDecryptor();
        return Encoding.UTF8.GetString(dec.TransformFinalBlock(data[16..], 0, data.Length - 16));
    }

    // ── Sicurezza: token d'accesso + HTTPS self-signed ──────────────────────────────
    public static bool AuthEnabled = true;
    public static string AccessToken { get; } =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

    public static IResult Authenticate(HttpContext ctx, AuthDto? dto)
    {
        var pw  = dto?.Password ?? "";
        var enc = ReadEnc();
        var ok  = pw == AccessToken
                  || (!string.IsNullOrEmpty(enc?.AccessPasswordHash) && Sha256Hex(pw) == enc!.AccessPasswordHash);
        if (!ok) return Results.Json(new { ok = false });
        ctx.Response.Cookies.Append("tak_auth", AccessToken,
            new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });
        return Results.Json(new { ok = true });
    }

    public static IResult SetAccessPassword(AuthDto? dto)
    {
        var pw = (dto?.Password ?? "").Trim();
        if (pw.Length < 4) return Results.Json(new { ok = false, error = "Password troppo corta (minimo 4 caratteri)." });
        var enc = ReadEnc() ?? new EncryptedConfig("", "", null);
        Save(enc with { AccessPasswordHash = Sha256Hex(pw) });
        return Results.Json(new { ok = true });
    }

    static string Sha256Hex(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    // ── Protezione area riservata ────────────────────────────────────────────────
    // File separato dalla config: per il reset di emergenza basta eliminarlo, senza
    // perdere credenziali tak.gov / seed. Contiene solo un hash salato (PBKDF2),
    // quindi è sicuro anche in chiaro.
    static string ProtectPath => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "protect.json");
    static readonly HashSet<string> _unlockTokens = new();   // sessioni sbloccate (in RAM)

    // Endpoint riservati (prefisso path). Tutto il resto è pubblico.
    static readonly string[] RestrictedPrefixes =
    {
        "/api/credentials", "/api/seed", "/api/login", "/api/otp", "/api/installed",
        "/api/packages", "/api/download", "/api/local", "/api/loadout/versions",
        "/api/loadout/download", "/api/loadout/delete", "/api/loadout/upload", "/api/takx", "/api/update/install", "/api/maps/sync", "/api/maps/default", "/api/install", "/api/restart",
        "/api/delete", "/api/sudo", "/api/access", "/api/dldir", "/api/onboard/dir",
        "/api/tak", "/api/quit", "/api/diag", "/api/whatsnew/sync", "/api/whatsnew/all",
    };
    public static bool IsRestrictedPath(string path) =>
        RestrictedPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    static Protection? ReadProtection()
    {
        if (!File.Exists(ProtectPath)) return null;
        try { return JsonSerializer.Deserialize<Protection>(File.ReadAllText(ProtectPath)); }
        catch { return null; }
    }
    static void WriteProtection(Protection p) =>
        File.WriteAllText(ProtectPath, JsonSerializer.Serialize(p, new JsonSerializerOptions { WriteIndented = true }));
    static void DeleteProtection() { try { if (File.Exists(ProtectPath)) File.Delete(ProtectPath); } catch { } }

    static (string salt, string hash) HashPw(string pw, string? saltB64 = null)
    {
        var salt = saltB64 is not null ? Convert.FromBase64String(saltB64) : RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(pw), salt, 200_000, HashAlgorithmName.SHA256, 32);
        return (Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }
    static bool VerifyPw(string pw, string? saltB64, string? hashB64)
    {
        if (string.IsNullOrEmpty(saltB64) || string.IsNullOrEmpty(hashB64)) return false;
        try
        {
            var (_, h) = HashPw(pw, saltB64);
            return CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(h), Convert.FromBase64String(hashB64));
        }
        catch { return false; }
    }

    static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    static void SetUnlockCookie(HttpContext ctx, string tok) =>
        ctx.Response.Cookies.Append("tak_unlock", tok,
            new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });

    public static bool IsUnlocked(HttpContext ctx)
    {
        if (ReadProtection() is null) return true;   // sito non protetto → tutto aperto
        var c = ctx.Request.Cookies["tak_unlock"];
        return c is not null && _unlockTokens.Contains(c);
    }

    static string? MaskEmail(string? e)
    {
        if (string.IsNullOrEmpty(e) || !e.Contains('@')) return null;
        var parts = e.Split('@'); var n = parts[0];
        var masked = n.Length <= 2 ? n[..1] + "*" : n[..1] + new string('*', n.Length - 2) + n[^1..];
        return masked + "@" + parts[1];
    }

    public static object ProtectState(HttpContext ctx)
    {
        var p = ReadProtection();
        return new
        {
            isProtected = p is not null,
            unlocked    = IsUnlocked(ctx),
            hasEmail    = !string.IsNullOrEmpty(p?.Email),
            email       = MaskEmail(p?.Email),
            mailConfigured = SmtpConfigured(),
            file        = ProtectPath,
        };
    }

    public static IResult ProtectEnable(HttpContext ctx, ProtectDto? dto)
    {
        var pw = (dto?.Password ?? "").Trim();
        if (pw.Length < 4) return Results.Json(new { ok = false, error = "Password troppo corta (minimo 4 caratteri)." });
        var existing = ReadProtection();
        if (existing is not null && !IsUnlocked(ctx))
            return Results.Json(new { ok = false, error = "Sblocca prima di modificare la protezione." });

        var (salt, hash) = HashPw(pw);
        var email = (dto?.Email ?? "").Trim();
        var keepEmail = email.Length == 0 ? existing?.Email : email;
        WriteProtection(new Protection(salt, hash, 200_000, string.IsNullOrEmpty(keepEmail) ? null : keepEmail, null, null, 0));

        var tok = NewToken(); _unlockTokens.Add(tok); SetUnlockCookie(ctx, tok);   // auto-sblocco
        return Results.Json(new { ok = true });
    }

    public static IResult ProtectDisable(HttpContext ctx)
    {
        if (ReadProtection() is null) return Results.Json(new { ok = true });
        if (!IsUnlocked(ctx)) return Results.Json(new { ok = false, error = "Sblocca prima di rimuovere la protezione." });
        DeleteProtection(); _unlockTokens.Clear();
        return Results.Json(new { ok = true });
    }

    public static IResult Unlock(HttpContext ctx, ProtectDto? dto)
    {
        var p = ReadProtection();
        if (p is null) return Results.Json(new { ok = true });   // non protetto
        if (!VerifyPw(dto?.Password ?? "", p.Salt, p.Hash))
            return Results.Json(new { ok = false, error = "Password errata." });
        var tok = NewToken(); _unlockTokens.Add(tok); SetUnlockCookie(ctx, tok);
        return Results.Json(new { ok = true });
    }

    public static IResult Lock(HttpContext ctx)
    {
        var c = ctx.Request.Cookies["tak_unlock"];
        if (c is not null) _unlockTokens.Remove(c);
        ctx.Response.Cookies.Delete("tak_unlock");
        return Results.Json(new { ok = true });
    }

    // Reset: genera un codice (8 esadecimali), lo mostra sulla console del server e lo
    // scrive in reset-code.txt; lo invia via email se SMTP è configurato.
    public static IResult ResetRequest()
    {
        var p = ReadProtection();
        if (p is null) return Results.Json(new { ok = false, error = "Il sito non è protetto." });

        var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(4));   // 8 caratteri
        var (salt, hash) = HashPw(code);
        var expires = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeSeconds();
        WriteProtection(p with { ResetSalt = salt, ResetHash = hash, ResetExpiresUnix = expires });

        var codeFile = Path.Combine(Path.GetDirectoryName(ConfigPath)!, "reset-code.txt");
        try { File.WriteAllText(codeFile, $"Codice di reset TAK Updater: {code}\nValido fino a: {DateTimeOffset.FromUnixTimeSeconds(expires).LocalDateTime}\n"); } catch { }
        Console.WriteLine($"[RESET] Codice di reset password: {code} (valido 30 minuti). Scritto anche in {codeFile}");

        string? sentTo = null, mailErr = null;
        if (!string.IsNullOrEmpty(p.Email)) (sentTo, mailErr) = TrySendEmail(p.Email!, code);
        return Results.Json(new { ok = true, sentTo, mailConfigured = SmtpConfigured(), file = codeFile, mailErr });
    }

    public static IResult ResetConfirm(HttpContext ctx, ResetDto? dto)
    {
        var p = ReadProtection();
        if (p is null) return Results.Json(new { ok = false, error = "Il sito non è protetto." });
        if (string.IsNullOrEmpty(p.ResetHash) || p.ResetExpiresUnix < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            return Results.Json(new { ok = false, error = "Nessun reset in corso o codice scaduto. Richiedine uno nuovo." });
        if (!VerifyPw((dto?.Code ?? "").Trim(), p.ResetSalt, p.ResetHash))
            return Results.Json(new { ok = false, error = "Codice di reset errato." });
        var np = (dto?.NewPassword ?? "").Trim();
        if (np.Length < 4) return Results.Json(new { ok = false, error = "Nuova password troppo corta (minimo 4 caratteri)." });

        var (salt, hash) = HashPw(np);
        WriteProtection(p with { Salt = salt, Hash = hash, ResetSalt = null, ResetHash = null, ResetExpiresUnix = 0 });
        _unlockTokens.Clear();
        var tok = NewToken(); _unlockTokens.Add(tok); SetUnlockCookie(ctx, tok);
        return Results.Json(new { ok = true });
    }

    static bool SmtpConfigured() => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TAK_SMTP_HOST"));
    static (string? sentTo, string? err) TrySendEmail(string to, string code)
    {
        if (!SmtpConfigured()) return (null, "SMTP non configurato");
        try
        {
            var host = Environment.GetEnvironmentVariable("TAK_SMTP_HOST")!;
            var port = int.TryParse(Environment.GetEnvironmentVariable("TAK_SMTP_PORT"), out var pp) ? pp : 587;
            var user = Environment.GetEnvironmentVariable("TAK_SMTP_USER");
            var pass = Environment.GetEnvironmentVariable("TAK_SMTP_PASS");
            var from = Environment.GetEnvironmentVariable("TAK_SMTP_FROM") ?? user ?? "noreply@takupdater.local";
            using var msg = new System.Net.Mail.MailMessage(from, to,
                "Codice reset TAK Updater", $"Il tuo codice di reset è: {code}\nValido per 30 minuti.");
            using var cli = new System.Net.Mail.SmtpClient(host, port) { EnableSsl = true };
            if (!string.IsNullOrEmpty(user)) cli.Credentials = new System.Net.NetworkCredential(user, pass);
            cli.Send(msg);
            return (MaskEmail(to), null);
        }
        catch (Exception ex) { return (null, ErrDetail(ex)); }
    }

    // ── Gestione login TAK Server (API admin :8443) ──────────────────────────────
    // Client con bypass del certificato server (LAN/ZeroTier). Auth: HTTP Basic
    // con un utente file-based ROLE_ADMIN. Credenziali salvate cifrate AES-256.
    static readonly HttpClient TakHttp = MakeTakClient();
    static HttpClient MakeTakClient()
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
            AllowAutoRedirect = false,   // un redirect perderebbe le credenziali: meglio vedere la risposta vera
        };
        // TakTokenHandler: login OAuth (/oauth/token) come la pagina web del TAK Server, poi Bearer.
        return new HttpClient(new TakTokenHandler { InnerHandler = handler }) { Timeout = TimeSpan.FromSeconds(60) };
    }

    static string TakBaseUrl()
    {
        var u = ReadEnc()?.TakApiUrl;
        return string.IsNullOrWhiteSpace(u) ? "https://localhost:8446" : u!.TrimEnd('/');
    }
    static (string? user, string? pass) TakAdminCreds()
    {
        var enc = ReadEnc();
        if (string.IsNullOrEmpty(enc?.TakAdminUser)) return (null, null);
        try
        {
            var key = GetMachineKey();
            return (Decrypt(enc!.TakAdminUser!, key),
                    string.IsNullOrEmpty(enc.TakAdminPass) ? "" : Decrypt(enc.TakAdminPass!, key));
        }
        catch { return (null, null); }
    }
    static HttpRequestMessage TakReq(HttpMethod m, string path, object? body = null)
    {
        var req = new HttpRequestMessage(m, TakBaseUrl() + path);
        var (u, p) = TakAdminCreds();
        if (u is not null)
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{u}:{p}")));
        if (body is not null)
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return req;
    }
    static string Trunc(string s) => string.IsNullOrEmpty(s) ? "" : (s.Length > 300 ? s[..300] + "…" : s);

    // Messaggio d'errore completo: eccezione + tutte le cause interne (TLS, rete, timeout…).
    public static string ErrDetail(Exception ex)
    {
        var parts = new List<string>();
        for (var e = ex; e is not null; e = e.InnerException)
        {
            var m = e.Message.Trim();
            if (e is System.Net.Sockets.SocketException se) m += $" [socket: {se.SocketErrorCode}]";
            if (e is HttpRequestException he && he.HttpRequestError != HttpRequestError.Unknown) m += $" [{he.HttpRequestError}]";
            if (e is TaskCanceledException && e.InnerException is TimeoutException) m = "Tempo scaduto: nessuna risposta dal server";
            if (m.Length > 0 && !parts.Contains(m)) parts.Add(m);
        }
        return parts.Count == 0 ? ex.GetType().Name : string.Join(" → ", parts);
    }

    // Errore di rete verso il TAK Server: dettaglio completo + causa probabile.
    static string TakErr(Exception ex)
    {
        var d = ErrDetail(ex); var url = TakBaseUrl();
        bool Has(string k) => d.Contains(k, StringComparison.OrdinalIgnoreCase);
        string? hint = null;
        if (Has("ConnectionRefused") || Has("refused") || Has("rifiutat"))
            hint = $"nessun servizio in ascolto su {url}: controlla indirizzo e porta (con utente e password si usa la 8446).";
        else if (url.Contains(":8443"))
            // con TLS 1.3 il server chiude la connessione se manca il certificato client:
            // l'errore appare come "connessione interrotta/reset", non come errore TLS esplicito
            hint = "la porta 8443 richiede il certificato client: con utente e password usa la 8446 (es. https://localhost:8446).";
        else if (Has("Tempo scaduto") || Has("timed out") || Has("TimedOut"))
            hint = $"nessuna risposta da {url}: controlla indirizzo, porta e firewall.";
        else if (Has("SSL") || Has("TLS") || Has("certificat") || Has("handshake") || Has("SecureConnection") || Has("Authentication failed"))
            hint = "connessione TLS non riuscita con il TAK Server (porta giusta? HTTPS attivo?).";
        else if (Has("NameResolution") || Has("No such host") || Has("nome"))
            hint = $"indirizzo non risolto: {url}.";
        return $"{d} — {url}" + (hint is null ? "" : $"\nCausa probabile: {hint}");
    }

    // Risposta HTTP di errore dal TAK Server: codice + corpo + causa probabile.
    static string TakHttpErr(HttpResponseMessage resp, string body)
    {
        var code = (int)resp.StatusCode;
        var hint = code switch
        {
            401 => "credenziali non accettate (username o password errati, oppure la porta non accetta utente e password: usa la 8446).",
            403 => "utente senza permessi di amministratore: serve role=\"ROLE_ADMIN\" (UserManager.jar usermod -A <utente>), non il gruppo ROLE_ADMIN.",
            404 => "API non trovata: controlla l'URL (es. https://localhost:8446, senza /Marti in fondo).",
            >= 300 and < 400 => $"il server reindirizza a {resp.Headers.Location}: probabilmente al login, autenticazione non accettata.",
            _ when body.Contains("<html", StringComparison.OrdinalIgnoreCase) && body.Contains("login", StringComparison.OrdinalIgnoreCase)
                 => "il server ha risposto con la pagina di login: autenticazione non accettata su questa porta.",
            _ => null,
        };
        return $"HTTP {code} {resp.ReasonPhrase}" + (string.IsNullOrWhiteSpace(body) ? "" : $": {Trunc(body.Trim())}")
             + (hint is null ? "" : $"\nCausa probabile: {hint}");
    }

    public static object TakState()
    {
        var (u, _) = TakAdminCreds();
        return new { configured = u is not null, url = TakBaseUrl(), user = u ?? "" };
    }

    public static IResult TakSaveConfig(TakConfigDto? dto)
    {
        var enc  = ReadEnc() ?? new EncryptedConfig("", "", null);
        var key  = GetMachineKey();
        var url  = (dto?.Url ?? "").Trim();
        var user = (dto?.User ?? "").Trim();
        var pass = dto?.Pass ?? "";

        var encUser = user.Length > 0 ? Encrypt(user, key) : enc.TakAdminUser;
        var encPass = pass.Length > 0 ? Encrypt(pass, key) : enc.TakAdminPass;
        if (string.IsNullOrEmpty(encUser)) return Results.Json(new { ok = false, error = "Username admin obbligatorio." });
        if (string.IsNullOrEmpty(encPass)) return Results.Json(new { ok = false, error = "Password admin obbligatoria." });

        Save(enc with
        {
            TakApiUrl    = url.Length > 0 ? url : enc.TakApiUrl,
            TakAdminUser = encUser,
            TakAdminPass = encPass,
        });
        return Results.Json(new { ok = true });
    }

    public static async Task<IResult> TakVersionAsync()
    {
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Get, "/Marti/api/version"));
            var txt  = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = TakHttpErr(resp, txt) });
            return Results.Json(new { ok = true, version = txt.Trim() });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = TakErr(ex) }); }
    }

    public static async Task<IResult> TakListUsersAsync()
    {
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Get, "/Marti/api/user-management/api/list-users"));
            var txt  = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = TakHttpErr(resp, txt) });
            return Results.Json(new { ok = true, users = ExtractUsernames(txt) });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = TakErr(ex) }); }
    }

    public static async Task<IResult> TakGroupsAsync()
    {
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Get, "/Marti/api/user-management/api/list-groupnames"));
            var txt  = await resp.Content.ReadAsStringAsync();
            var groups = resp.IsSuccessStatusCode ? ExtractStringArray(txt) : new List<string>();
            if (!groups.Contains("__ANON__")) groups.Insert(0, "__ANON__");
            return Results.Json(new { ok = true, groups });
        }
        catch { return Results.Json(new { ok = true, groups = new[] { "__ANON__" } }); }
    }

    public static async Task<IResult> TakNewUserAsync(TakUserDto? dto)
    {
        var username = (dto?.Username ?? "").Trim();
        if (username.Length == 0) return Results.Json(new { ok = false, error = "Username obbligatorio." });
        var password = (dto?.Password ?? "").Trim();
        if (password.Length == 0) password = GenTakPassword();
        var perr = TakPasswordError(password);
        if (perr is not null) return Results.Json(new { ok = false, error = perr });
        var groups = dto?.Groups is { Length: > 0 } ? dto!.Groups! : new[] { "__ANON__" };
        var body = new { username, password, groupList = groups, groupListIN = Array.Empty<string>(), groupListOUT = Array.Empty<string>() };
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Post, "/Marti/api/user-management/api/new-user", body));
            var txt  = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = TakHttpErr(resp, txt) });
            return Results.Json(new { ok = true, username, password, groups });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = TakErr(ex) }); }
    }

    public static async Task<IResult> TakChangePasswordAsync(TakUserDto? dto)
    {
        var username = (dto?.Username ?? "").Trim();
        if (username.Length == 0) return Results.Json(new { ok = false, error = "Username obbligatorio." });
        var password = (dto?.Password ?? "").Trim();
        if (password.Length == 0) password = GenTakPassword();
        var perr = TakPasswordError(password);
        if (perr is not null) return Results.Json(new { ok = false, error = perr });
        var body = new { username, password };
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Put, "/Marti/api/user-management/api/change-user-password", body));
            var txt  = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = TakHttpErr(resp, txt) });
            return Results.Json(new { ok = true, username, password });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = TakErr(ex) }); }
    }

    public static async Task<IResult> TakDeleteUserAsync(string? username)
    {
        var u = (username ?? "").Trim();
        if (u.Length == 0) return Results.Json(new { ok = false, error = "Username obbligatorio." });
        try
        {
            var resp = await TakHttp.SendAsync(TakReq(HttpMethod.Delete,
                "/Marti/api/user-management/api/delete-user/" + Uri.EscapeDataString(u)));
            var txt  = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Results.Json(new { ok = false, error = TakHttpErr(resp, txt) });
            return Results.Json(new { ok = true });
        }
        catch (Exception ex) { return Results.Json(new { ok = false, error = TakErr(ex) }); }
    }

    // Genera una password conforme alla policy TAK (≥15, maiusc/minusc/numero/speciale, no apici/spazi).
    static string GenTakPassword()
    {
        const string lower = "abcdefghijkmnpqrstuvwxyz", upper = "ABCDEFGHJKLMNPQRSTUVWXYZ",
                     digit = "23456789", special = "-_!@#$%^&*()+=";
        var all = lower + upper + digit + special;
        var chars = new List<char>
        {
            lower[RandomNumberGenerator.GetInt32(lower.Length)],
            upper[RandomNumberGenerator.GetInt32(upper.Length)],
            digit[RandomNumberGenerator.GetInt32(digit.Length)],
            special[RandomNumberGenerator.GetInt32(special.Length)],
        };
        while (chars.Count < 18) chars.Add(all[RandomNumberGenerator.GetInt32(all.Length)]);
        for (int i = chars.Count - 1; i > 0; i--) { int j = RandomNumberGenerator.GetInt32(i + 1); (chars[i], chars[j]) = (chars[j], chars[i]); }
        return new string(chars.ToArray());
    }

    static string? TakPasswordError(string pw)
    {
        if (pw.Length < 15)            return "La password deve avere almeno 15 caratteri.";
        if (!pw.Any(char.IsUpper))     return "Manca una lettera maiuscola.";
        if (!pw.Any(char.IsLower))     return "Manca una lettera minuscola.";
        if (!pw.Any(char.IsDigit))     return "Manca un numero.";
        const string special = "-_!@#$%^&*(){}+=~`|:;<>,./?[]\\";
        if (!pw.Any(special.Contains)) return "Manca un carattere speciale.";
        if (pw.Contains('\'') || pw.Contains('"')) return "Non può contenere apici ' o \".";
        if (pw.Any(char.IsWhiteSpace)) return "Non può contenere spazi.";
        return null;
    }

    static List<string> ExtractUsernames(string json)
    {
        var r = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var data)) root = data;
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in root.EnumerateArray())
                {
                    if (el.ValueKind == JsonValueKind.String) r.Add(el.GetString()!);
                    else if (el.ValueKind == JsonValueKind.Object)
                        foreach (var name in new[] { "identifier", "username", "userName", "login", "name" })
                            if (el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String) { r.Add(v.GetString()!); break; }
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
                foreach (var prop in root.EnumerateObject()) r.Add(prop.Name);
        }
        catch { }
        return r.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
    }

    static List<string> ExtractStringArray(string json)
    {
        var r = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var d)) root = d;
            if (root.ValueKind == JsonValueKind.Array)
                foreach (var el in root.EnumerateArray())
                {
                    if (el.ValueKind == JsonValueKind.String) r.Add(el.GetString()!);
                    else if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String) r.Add(n.GetString()!);
                }
        }
        catch { }
        return r.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static (int port, X509Certificate2 cert) SetupHttps(int preferred)
    {
        int port = preferred;
        for (; port < preferred + 50; port++)
        {
            try { var l = new TcpListener(System.Net.IPAddress.Any, port); l.Start(); l.Stop(); break; }
            catch { }
        }
        return (port, BuildServerCert());   // firmato dalla CA persistente (Certs.cs)
    }

    static List<System.Net.IPAddress> LocalIPv4()
    {
        var list = new List<System.Net.IPAddress>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !System.Net.IPAddress.IsLoopback(ua.Address))
                        list.Add(ua.Address);
            }
        }
        catch { }
        return list;
    }

    public static void PrintAccessInfo(int port)
    {
        var q = AuthEnabled ? $"/takupdater/?token={AccessToken}" : "/takupdater/";
        Console.WriteLine();
        Console.WriteLine(AuthEnabled
            ? "[→] App accessibile via HTTPS (LAN) — richiede il token/password d'accesso:"
            : "[→] App accessibile via HTTPS (LAN):");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"    Locale : https://localhost:{port}{q}");
        foreach (var ip in LocalIPv4())
            Console.WriteLine($"    LAN    : https://{ip}:{port}{q}");
        Console.ResetColor();
        Console.WriteLine("    Certificato firmato dalla CA del TAK Updater: per evitare l'avviso installa la CA (…/takupdater/api/ca.crt).");
        Console.WriteLine("    Ctrl+C per uscire.");
    }

    public static void OpenBrowser(string url)
    {
        if (Environment.GetEnvironmentVariable("TAKUPDATER_NO_OPEN") == "1") return;  // headless / SSH
        try
        {
            if (OperatingSystem.IsWindows())
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
            else if (OperatingSystem.IsLinux())
                System.Diagnostics.Process.Start("xdg-open", url);
            else if (OperatingSystem.IsMacOS())
                System.Diagnostics.Process.Start("open", url);
        }
        catch { /* l'utente può aprire l'URL manualmente */ }
    }

    public static void Shutdown(WebApplication app)
    {
        _ = Task.Run(async () => { await Task.Delay(300); app.Lifetime.StopApplication(); });
    }

    // Serve il logo se presente accanto all'eseguibile o nella cartella di lavoro.
    public static IResult ServeLogo()
    {
        foreach (var p in new[] { Path.Combine(AppContext.BaseDirectory, "logo.png"), "logo.png" })
            if (File.Exists(p)) return Results.File(p, "image/png");
        return Results.NotFound();
    }

    public static void PrintBanner()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine(@"
╔════════════════════════════════════════╗
║         TAK Updater v" + AppVersion.PadRight(18) + @"║
║          interfaccia web locale        ║
╚════════════════════════════════════════╝");
        Console.ResetColor();
    }

    // ── Pagina di login ──────────────────────────────────────────────────────────
    public static string LoginHtml() => """
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TAK Updater — Accesso</title>
<base href="/takupdater/">
<link rel="icon" type="image/png" href="logo.png">
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family: system-ui, sans-serif; background:#0f1419; color:#e6e6e6; }
  .box { width:min(92vw,360px); background:#161c24; border:1px solid #2a3441; border-radius:12px; padding:1.4rem; }
  h1 { font-size:1.1rem; margin:0 0 1rem; color:#4da3ff; }
  input { width:100%; padding:.6rem .7rem; border-radius:8px; border:1px solid #2a3441;
          background:#0f1419; color:#e6e6e6; font-size:1rem; }
  button { width:100%; margin-top:.8rem; background:#1f6feb; color:#fff; border:0; padding:.6rem;
           border-radius:8px; font-size:1rem; cursor:pointer; }
  #m { min-height:1.2em; margin-top:.6rem; font-size:.9rem; color:#ff6b6b; }
</style>
</head>
<body>
  <div class="box">
    <h1>TAK Updater — Accesso</h1>
    <label>Password d'accesso</label>
    <input id="pw" type="password" autofocus>
    <button id="go">Entra</button>
    <div id="m"></div>
  </div>
<script>
async function login(){
  const r = await fetch('api/auth',{method:'POST',headers:{'Content-Type':'application/json'},
                  body:JSON.stringify({password:document.getElementById('pw').value})});
  const j = await r.json();
  if(j.ok) location.href='/takupdater/';
  else document.getElementById('m').textContent='Password errata.';
}
document.getElementById('go').onclick=login;
document.getElementById('pw').addEventListener('keydown',e=>{ if(e.key==='Enter') login(); });
</script>
</body>
</html>
""";

    // ── Pagina "hub" alla radice (menu dei servizi) ─────────────────────────────────
    // Indipendente dall'app TAK Updater (che vive sotto /takupdater). Qui in futuro
    // aggiungi altri servizi: basta un'altra <a class="card" href="/altro/">.
    public static string HubHtml() => """
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Servizi</title>
<link rel="icon" type="image/png" href="/takupdater/logo.png">
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:flex; flex-direction:column; align-items:center; justify-content:center;
         font-family: system-ui, sans-serif; background:#0f1419; color:#e6e6e6; }
  h1 { color:#4da3ff; font-size:1.4rem; margin:.2rem; }
  .sub { color:#9aa6b2; margin-bottom:1.6rem; font-size:.9rem; }
  .grid { display:flex; flex-wrap:wrap; gap:1rem; justify-content:center; max-width:760px; }
  a.card { display:block; min-width:230px; background:#161c24; border:1px solid #2a3441; border-radius:12px;
           padding:1.2rem 1.4rem; text-decoration:none; color:#e6e6e6; transition:border-color .15s, background .15s; }
  a.card:hover { border-color:#1f6feb; background:#1b222c; }
  a.card h2 { margin:.1rem 0 .35rem; font-size:1.05rem; color:#cfe2ff; }
  a.card p { margin:0; font-size:.82rem; color:#9aa6b2; }
</style>
</head>
<body>
  <h1>Servizi</h1>
  <div class="sub">Seleziona un servizio</div>
  <div class="grid">
    <a class="card" href="/takupdater/">
      <h2>⬇ TAK Updater</h2>
      <p>Download e onboarding TAK Server / ATAK-CIV / WinTAK / TAKX</p>
    </a>
  </div>
</body>
</html>
""";

    // ── Pagina web (SPA) ───────────────────────────────────────────────────────────
    public static string IndexHtml() => """
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TAK Updater</title>
<base href="/takupdater/">
<link rel="icon" type="image/png" href="logo.png">
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, sans-serif; background:#0f1419; color:#e6e6e6;
         display:flex; flex-direction:column; align-items:center; padding:1.5rem 1rem 3rem; }
  h1 { font-size:1.3rem; margin:.2rem 0; color:#4da3ff; }
  .sub { color:#9aa6b2; margin:.1rem 0 1.2rem; font-size:.9rem; }
  .cols { width:min(96vw,1100px); display:grid; grid-template-columns:1fr 1fr; gap:1rem; align-items:start; }
  .col { display:flex; flex-direction:column; min-width:0; }
  @media (max-width:820px){ .cols { grid-template-columns:1fr; } }
  .card { width:100%; background:#161c24; border:1px solid #2a3441; border-radius:12px;
          padding:1rem 1.2rem; margin:0 0 1rem; }
  .card h2 { font-size:1rem; margin:.1rem 0 .8rem; color:#cfe2ff; }
  .mdbody { font-size:.9rem; line-height:1.5; color:#c7d2de; }
  .mdbody h1 { font-size:1.15rem; color:#cfe2ff; margin:.6rem 0 .4rem; }
  .mdbody h2 { font-size:1.02rem; color:#cfe2ff; margin:.6rem 0 .4rem; }
  .mdbody h3 { font-size:.95rem; color:#cfe2ff; margin:.5rem 0 .3rem; }
  .mdbody p { margin:.4rem 0; }
  .wnbox { margin:.6rem 0; }
  .newsta { width:100%; box-sizing:border-box; background:#0f1419; color:#e6e6e6; border:1px solid #2a3441; border-radius:8px; padding:.5rem; font-family:ui-monospace,Consolas,monospace; font-size:.8rem; }
  .newsbar { display:flex; flex-wrap:wrap; gap:.5rem; align-items:center; margin:.5rem 0; }
  .wnbox > summary { cursor:pointer; color:#cfe2ff; font-weight:600; }
  .wnbox .mdbody { background:#12171e; border:1px solid #1c2530; border-radius:8px; padding:.4rem .8rem; margin-top:.4rem; max-height:420px; overflow:auto; }
  .wnbox .mdbody ul { margin:.2rem 0 .5rem 1.1rem; padding:0; }
  .wnbox .mdbody a { color:#7fb3ff; }
  .mdbody ul, .mdbody ol { margin:.3rem 0 .3rem 1.2rem; padding:0; }
  .mdbody li { margin:.15rem 0; }
  .mdbody a { color:#4da3ff; }
  .mdbody code { background:#0b0e12; padding:.05rem .3rem; border-radius:5px; font-size:.85em; }
  .mdbody hr { border:none; border-top:1px solid #2a3441; margin:.6rem 0; }
  #instOut { background:#0b0e12; border:1px solid #2a3441; border-radius:8px; padding:.6rem; margin-top:.5rem;
             max-height:340px; overflow:auto; font-family:ui-monospace,Consolas,monospace; font-size:.78rem;
             white-space:pre-wrap; word-break:break-word; color:#cfe2ff; }
  label { display:block; font-size:.82rem; color:#9aa6b2; margin:.5rem 0 .2rem; }
  input[type=text], input[type=password] { width:100%; padding:.55rem .7rem; border-radius:8px;
          border:1px solid #2a3441; background:#0f1419; color:#e6e6e6; font-size:.95rem; }
  button { background:#1f6feb; color:#fff; border:0; padding:.55rem 1.1rem; border-radius:8px;
           font-size:.95rem; cursor:pointer; margin:.5rem .4rem .1rem 0; }
  button.secondary { background:#2a3441; }
  button:disabled { opacity:.5; cursor:default; }
  .ok { color:#5ed17a; } .err { color:#ff6b6b; white-space:pre-wrap; } .muted { color:#9aa6b2; }
  #msg { min-height:1.3em; margin:.4rem 0; font-size:.9rem; }
  .pill { font-size:.8rem; padding:.15rem .5rem; border-radius:999px; background:#2a3441; }
  #wrap { position:relative; width:min(80vw,360px); aspect-ratio:1/1; margin:.6rem 0;
          border-radius:12px; overflow:hidden; background:#000; }
  video { width:100%; height:100%; object-fit:cover; }
  #frame { position:absolute; inset:12%; border:3px solid #4da3ff; border-radius:12px; pointer-events:none; }
  .pkg { display:block; width:100%; text-align:left; background:#0f1419; border:1px solid #2a3441;
         margin:.3rem 0; }
  .pkg:hover { border-color:#4da3ff; }
  .pkgrow { display:flex; align-items:center; gap:.15rem; }
  .pkgrow .pkg { flex:1; min-width:0; }
  .pkg.rec { border-color:#5ed17a; background:#13251a; font-weight:600; }
  .pkg.new { border-color:#e3a008; }
  .pkg .tag { float:right; font-size:.72rem; color:#5ed17a; font-weight:600; margin-left:.5rem; }
  .pkg .tag.new { color:#e3a008; }
  .pkg .tag.dl { color:#4da3ff; }
  .pkg.dl { border-color:#4da3ff; }
  .barOuter { width:100%; height:14px; background:#0f1419; border-radius:8px; overflow:hidden; border:1px solid #2a3441; }
  .barInner { height:100%; width:0; background:#1f6feb; transition:width .15s; }
  .barInner.indet { width:100% !important; transition:none;
    background:linear-gradient(90deg,rgba(31,111,235,.15),#1f6feb,rgba(31,111,235,.15));
    background-size:200% 100%; animation:indet 1.1s linear infinite; }
  @keyframes indet { from{background-position:200% 0} to{background-position:-200% 0} }
  .hidden { display:none; }
  .brand { display:flex; align-items:center; gap:.8rem; margin:.2rem 0 .4rem; }
  .appver { color:#9aa6b2; text-decoration:none; }
  .appver.upd { color:#e3a008; font-weight:600; }
  .appver.nolink { cursor:default; pointer-events:none; }
  .updnotes { white-space:pre-wrap; font-size:.82rem; background:#0f1419; border:1px solid #2a3441; border-radius:8px; padding:.5rem; margin-top:.4rem; max-height:200px; overflow:auto; }
  .brand img { height:60px; width:auto; filter:drop-shadow(0 2px 6px rgba(0,0,0,.5)); }
  .brand h1 { margin:0; }
  #nav { display:flex; gap:.3rem; margin:.6rem 0 1.2rem; flex-wrap:wrap; justify-content:center;
         background:#11161d; padding:.35rem; border:1px solid #2a3441; border-radius:12px; }
  .navbtn { background:transparent; color:#9aa6b2; border-radius:8px; padding:.5rem 1rem; font-weight:600;
            transition:background .15s,color .15s; margin:0; }
  .navbtn:hover { background:#1b222c; color:#e6e6e6; }
  .navbtn.active { background:#1f6feb; color:#fff; }
  .subnav { display:flex; gap:.3rem; flex-wrap:wrap; background:#11161d; padding:.35rem;
            border:1px solid #2a3441; border-radius:12px; margin:0 0 1rem; }
  .lockbtn { margin-left:auto; background:#3a2330; color:#ffb4b4; }
  .lockbtn:hover { background:#4a2a3c; color:#fff; }
  .linklike { background:none; border:none; color:#4da3ff; text-decoration:underline;
              cursor:pointer; padding:.3rem 0; font-size:.85rem; margin-top:.4rem; }
  .prodhdr { font-size:.95rem; color:#cfe2ff; margin:.8rem 0 .3rem; border-bottom:1px solid #2a3441; padding-bottom:.2rem; }
  .flist { border:1px solid #2a3441; border-radius:8px; overflow:hidden; }
  .flist > div { padding:.3rem .6rem; border-bottom:1px solid #1c2530; font-size:.85rem; }
  .flist > div:last-child { border-bottom:0; }
  .flist > div:nth-child(even) { background:#12171e; }
  .frow { display:grid; grid-template-columns:1fr 84px 46px 46px; align-items:center; gap:.4rem; }
  .frow .fname.withicon { display:flex; align-items:center; gap:.55rem; }
  .frow .fname.withicon > span.ftxt { min-width:0; overflow:hidden; text-overflow:ellipsis; }
  .frow .ficon { width:30px; height:30px; flex:0 0 30px; border-radius:6px; object-fit:contain; }
  .flist.big .frow .ficon { width:38px; height:38px; flex-basis:38px; }
  .frow .fname { min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#cfe2ff; text-decoration:none; }
  .frow .fname:hover { text-decoration:underline; }
  .frow .sz { text-align:right; color:#9aa6b2; font-size:.78rem; }
  .frow .iconbtn { margin:0; text-align:center; width:42px; height:36px; font-size:1.15rem; border-radius:8px; padding:0;
                   display:inline-flex; align-items:center; justify-content:center; }
  .frow .iconbtn.dl { background:#1f6feb; color:#fff; font-size:1.3rem; }
  .frow .iconbtn.dl:hover { background:#388bfd; color:#fff; }
  .frow .iconbtn:not(.dl) { border:1px solid #4a2a2a; }
  @media (max-width:600px){ .frow { grid-template-columns:1fr 62px 46px 46px; } .flist > div { padding:.45rem .5rem; } }
  .prodsearch { width:100%; max-width:340px; margin:.4rem 0 .2rem; }
  .prodtools { display:flex; gap:.4rem; align-items:center; flex-wrap:wrap; }
  .vhead { display:flex; align-items:center; gap:.7rem; flex-wrap:wrap; margin-bottom:.3rem; }
  .vhead h2 { margin:0; }
  .vhead select { background:#0f1419; color:#e6e6e6; border:1px solid #2a3441; border-radius:8px; padding:.3rem .5rem; width:auto; margin:0; }
  .vhead .vbadge { font-size:.75rem; padding:.12rem .55rem; border-radius:999px; background:#13251a; color:#5ed17a; }
  .vhead .vbadge.old { background:#2a2212; color:#e3a008; }
  a.bigdl { display:block; text-align:center; background:#1f6feb; color:#fff; border-radius:10px; padding:.75rem 1rem; font-weight:700; text-decoration:none; margin:.7rem 0 .3rem; }
  a.bigdl:hover { background:#388bfd; }
  a.bigdl small { display:block; font-weight:400; opacity:.85; font-size:.78rem; margin-top:.15rem; }
  .flist.big .frow .fname { font-size:.95rem; font-weight:600; }
  .frow .fsub { display:block; color:#7d8a97; font-size:.72rem; font-weight:400; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .vsearch { width:100%; max-width:300px; margin:0 0 .4rem; }
  .icgrid { display:grid; grid-template-columns:repeat(auto-fill,minmax(170px,1fr)); gap:.35rem; margin:.5rem 0; }
  .icell { display:flex; align-items:center; gap:.5rem; font-size:.8rem; background:#12171e; border:1px solid #1c2530; border-radius:8px; padding:.3rem .45rem; }
  .icell img { width:32px; height:32px; flex:0 0 32px; }
  .icell small { display:block; color:#7d8a97; font-size:.7rem; }
  .upbox .uprow { display:flex; flex-wrap:wrap; gap:.45rem; align-items:center; margin-top:.5rem; }
  .upbox .uprow select, .upbox .uprow input { width:auto; margin:0; }
  .upbox .uprow input.upver { max-width:150px; }
  .upbox .uplog > div { font-size:.82rem; margin-top:.25rem; word-break:break-word; }
  details.more { margin-top:.8rem; }
  details.more > summary { cursor:pointer; color:#9aa6b2; font-size:.88rem; }
  .adminonly { border-top:1px dashed #3a4656; margin-top:1rem; padding-top:.6rem; }
  .repobox { margin-top:1rem; border:1px solid #2a3441; border-radius:10px; background:#141a22; }
  .repobox > summary { cursor:pointer; padding:.6rem .8rem; font-weight:700; color:#cfe2ff; }
  .repobox > .rb { padding:0 .8rem .8rem; font-size:.86rem; }
  .repobox ol { margin:.3rem 0 .5rem 1.1rem; padding:0; }
  .repobox li { margin:.25rem 0; }
  .urlrow { display:flex; gap:.4rem; align-items:center; flex-wrap:wrap; margin:.3rem 0; }
  .urlrow code { background:#0f1419; border:1px solid #2a3441; border-radius:6px; padding:.3rem .5rem; word-break:break-all; }
  .urlrow button { margin:0; padding:.25rem .6rem; font-size:.8rem; }
  .ritem { display:flex; align-items:center; gap:.5rem; padding:.25rem .3rem; border-bottom:1px solid #1c2530; font-size:.84rem; }
  .ritem img { width:24px; height:24px; border-radius:5px; background:#0f1419; }
  .ritem .rl { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .ritem .rt { color:#9aa6b2; font-size:.75rem; }
  .qrwrap { display:flex; gap:1rem; align-items:center; flex-wrap:wrap; margin:.3rem 0 .6rem; }
  .qrwrap img { width:150px; height:150px; background:#fff; border-radius:8px; padding:4px; }
  .tagkey { font-size:.68rem; padding:.05rem .4rem; border-radius:999px; background:#2a2212; color:#e3a008; margin-left:.3rem; }
  .admintitle { color:#e3a008; font-weight:700; font-size:.9rem; margin:.2rem 0 .5rem; }
  .vadmin { display:flex; gap:.4rem; flex-wrap:wrap; margin-top:.9rem; padding-top:.6rem; border-top:1px dashed #2a3441; }
  .vadmin button { margin:0; }
  .prodtools .prodsearch { flex:1; margin:0; }
  .prodtools button { margin:0; }
  .prodtabs { display:flex; gap:.4rem; flex-wrap:wrap; margin:.2rem 0 .7rem; }
  .prodtab { background:#0f1419; border:1px solid #2a3441; color:#cfe2ff; border-radius:999px; padding:.4rem 1rem; margin:0; font-weight:600; }
  .prodtab:hover { border-color:#4da3ff; }
  .prodtab.active { background:#1f6feb; border-color:#1f6feb; color:#fff; }
  .prodtab .cnt { opacity:.75; font-size:.78em; margin-left:.4rem; font-weight:400; }
  details.ver { border:1px solid #2a3441; border-radius:10px; margin:.7rem 0; background:#141a22; }
  details.ver > summary { cursor:pointer; padding:.55rem .8rem; display:flex; align-items:center; gap:.6rem; list-style:none; flex-wrap:wrap; }
  details.ver > summary::-webkit-details-marker { display:none; }
  details.ver > summary::before { content:"▸"; color:#9aa6b2; }
  details.ver[open] > summary::before { content:"▾"; }
  details.ver .vtitle { font-weight:700; color:#e6edf3; }
  details.ver .vmeta { color:#9aa6b2; font-size:.82rem; flex:1; }
  details.ver .vbadge { font-size:.72rem; padding:.1rem .5rem; border-radius:999px; background:#13251a; color:#5ed17a; }
  details.ver .vbadge.old { background:#2a2212; color:#e3a008; }
  details.ver .vbadge.none { background:#1c2530; color:#9aa6b2; }
  details.ver .vdel { margin:0; padding:.25rem .6rem; font-size:.8rem; }
  details.ver > .vbody { padding:0 .8rem .7rem; }
  .iconbtn { background:transparent; border:0; color:#ff6b6b; cursor:pointer; font-size:1rem; padding:0 .35rem; margin:0 .25rem 0 0; }
  .iconbtn:hover { color:#ff3b3b; }
  .iconbtn.dl { color:#4da3ff; } .iconbtn.dl:hover { color:#8cc4ff; }
  button.stop { background:#7a2532; }
</style>
</head>
<body>
  <div class="brand">
    <img src="logo.png" alt="TAK" onerror="this.style.display='none'">
    <div><h1>TAK Updater</h1><div class="sub">Downloader TAK Server / ATAK-CIV / WinTAK / TAKX · <a id="appVer" href="#" class="appver">v…</a></div></div>
  </div>
  <div id="nav">
    <button class="navbtn active" data-page="Login">Accesso</button>
    <button class="navbtn" data-page="Tak">TAK Server</button>
    <button class="navbtn" data-page="Atak">ATAK-CIV</button>
    <button class="navbtn" data-page="Wintak">WinTAK</button>
    <button class="navbtn" data-page="Takx">TAKX</button>
    <button class="navbtn" data-page="Tracker">TAK Tracker</button>
    <button class="navbtn" data-page="Maps">Mappe</button>
    <button class="navbtn" data-page="TakLogin">Login TAK</button>
    <button class="navbtn" data-page="Onboard">ATAK Onboarding</button>
    <button class="navbtn" data-page="News">📰 Novità</button>
    <button class="navbtn lockbtn" id="lockBtn" style="display:none;"></button>
  </div>
  <div id="msg"></div>

  <div id="pageLogin">
  <div class="cols">
    <div class="col">

  <!-- Credenziali -->
  <div class="card" id="credCard">
    <h2>Credenziali TAK <span class="pill" id="credStatus">—</span></h2>
    <label>Username (email)</label>
    <input id="username" type="text" autocomplete="username">
    <label>Password <span class="muted" id="passHint"></span></label>
    <input id="password" type="password" autocomplete="current-password">
    <button id="saveCreds">Salva credenziali</button>
  </div>

  <!-- TOTP -->
  <div class="card" id="totpCard">
    <h2>Autenticazione a due fattori (TOTP)</h2>
    <div>Seed: <span class="pill" id="seedStatus">—</span></div>
    <button id="scanBtn" class="secondary">Configura con QR (webcam)</button>
    <button id="revealBtn" class="secondary">Mostra seed e codice</button>
    <div id="revealPanel" class="hidden" style="margin-top:.5rem;">
      <div>Seed: <code id="revSeed">—</code></div>
      <div style="margin-top:.2rem;">Codice attuale: <b id="revCode" style="font-size:1.15rem; letter-spacing:.1em;">—</b> <span class="muted" id="revRem"></span></div>
      <div class="muted" style="font-size:.8rem; margin-top:.2rem;">Confronta «Codice attuale» con quello in Google Authenticator: se coincidono, il seed è corretto.</div>
    </div>
    <div id="scanPanel" class="hidden">
      <div id="wrap"><video id="video" playsinline></video><div id="frame"></div></div>
      <div id="scanStatus" class="muted">Avvio fotocamera…</div>
      <label style="display:inline-block; cursor:pointer; background:#2a3441; padding:.5rem .9rem; border-radius:8px; margin:.3rem .4rem 0 0;">
        Carica un'immagine del QR<input id="file" type="file" accept="image/*" hidden>
      </label>
      <button id="manualBtn" class="secondary">Inserisci seed a mano</button>
      <button id="closeScan" class="secondary">Chiudi</button>
    </div>
    <div id="manualPanel" class="hidden">
      <label>Seed TOTP (base32)</label>
      <input id="manualSeed" type="text" placeholder="es. JBSWY3DPEHPK3PXP">
      <button id="manualSave">Salva seed</button>
    </div>
  </div>

    </div><div class="col">

  <!-- Accesso (login + OTP) -->
  <div class="card" id="loginCard">
    <h2>Accesso TAK</h2>
    <button id="loginBtn">Accedi</button>
    <div id="otpRow" class="hidden">
      <label>Codice OTP (6 cifre)</label>
      <input id="otp" type="text" inputmode="numeric" maxlength="6" style="max-width:140px">
      <button id="otpBtn">Invia OTP</button>
      <div class="muted" style="font-size:.82rem; margin-top:.3rem;">Configura il seed qui accanto per evitare di digitarlo ogni volta.</div>
    </div>
    <div class="muted" id="loginState" style="margin-top:.5rem; font-size:.85rem;"></div>
  </div>

  <!-- Protezione sito (area riservata) -->
  <div class="card" id="protectCard">
    <h2>🔒 Protezione sito <span class="pill" id="protectStatus">—</span></h2>
    <div class="muted" style="font-size:.85rem;">
      Protegge l'area riservata (<b>Accesso</b>, <b>TAK Server</b>, <b>Login TAK</b> e la gestione dei download).
      Le schede <b>ATAK-CIV</b>, <b>WinTAK</b>, <b>TAKX</b>, <b>TAK Tracker</b> (download per gli operatori) e <b>ATAK Onboarding</b> restano libere per tutti.
      Lo sblocco avviene con il pulsante <b>🔒</b> in alto a destra.
    </div>
    <label>Password di protezione <span class="muted" id="protectPwHint"></span></label>
    <input id="protectPw" type="password" placeholder="minimo 4 caratteri">
    <label>Email di recupero (facoltativa)</label>
    <input id="protectEmail" type="text" placeholder="per ricevere il codice di reset (se SMTP configurato)">
    <div style="margin-top:.3rem;">
      <button id="protectEnable">Proteggi sito</button>
      <button id="protectDisable" class="secondary hidden">Rimuovi protezione</button>
    </div>
    <div class="muted" style="font-size:.78rem; margin-top:.5rem;">
      Password dimenticata: pulsante <b>🔒</b> → «Password dimenticata?». In ultima istanza,
      elimina sul server il file <code id="protectFileHint">protect.json</code> e ricarica.
    </div>
  </div>

  <!-- Password d'accesso (rete) -->
  <div class="card" id="accessCard">
    <h2>Password d'accesso (rete)</h2>
    <div>Stato: <span class="pill" id="accStatus">—</span></div>
    <label>Imposta/cambia la password con cui si accede dall'app</label>
    <input id="accPw" type="password" placeholder="minimo 4 caratteri" style="max-width:260px">
    <button id="accSave" class="secondary">Salva password</button>
    <div class="muted" style="font-size:.8rem; margin-top:.4rem;">
      Con una password impostata puoi condividere l'URL pulito (senza token): chi apre vede una pagina di login.
      Per uscire, cancella i cookie del sito nel browser.
    </div>
  </div>

  <!-- Aggiornamento app (GitHub) -->
  <div class="card" id="updCard">
    <h2>⬆ Aggiornamento app <span class="pill" id="updPill">—</span></h2>
    <div class="muted" style="font-size:.85rem;">
      Versione installata: <code id="updCurrent">—</code> · Sorgente: <a id="updRepo" href="#" target="_blank" rel="noopener">GitHub</a>
      <br>Modalità: <span id="updMode">—</span>
    </div>
    <div id="updState" class="muted" style="font-size:.85rem; margin-top:.4rem;"></div>
    <div id="updNotes" class="updnotes hidden"></div>
    <div style="margin-top:.5rem;">
      <button id="updCheck" class="secondary">Controlla aggiornamenti</button>
      <button id="updInstall" class="hidden">Scarica e installa</button>
    </div>
    <div id="updLogWrap" class="hidden" style="margin-top:.5rem;">
      <div id="updPhase" class="muted" style="font-size:.85rem;"></div>
      <div id="updLog" class="flist" style="max-height:220px; overflow:auto; font-family:monospace; font-size:.75rem;"></div>
    </div>
  </div>

  <!-- Diagnostica download -->
  <div class="card" id="diagCard">
    <h2>🩺 Diagnostica download</h2>
    <div class="muted" style="font-size:.85rem;">
      Ultimi download e connessioni: chi ha chiesto cosa, cosa ha risposto il server, quanti byte sono
      arrivati e gli errori di connessione/certificato. Riproduci il problema dal telefono e poi premi «Aggiorna».
    </div>
    <button id="diagRefresh" class="secondary" style="margin-top:.5rem;">Aggiorna</button>
    <pre id="diagLog" style="max-height:320px; overflow:auto; font-size:.72rem; background:#0f1419; border:1px solid #2a3441; border-radius:8px; padding:.5rem; white-space:pre-wrap; margin-top:.5rem;">—</pre>
  </div>

  <!-- Cartella download -->
  <div class="card" id="dlDirCard">
    <h2>Cartella download</h2>
    <div>Attuale: <code id="dlDirPath">—</code></div>
    <button id="dlDirBrowse" class="secondary" style="margin-top:.5rem;">📁 Scegli cartella…</button>
    <div class="muted" style="font-size:.8rem; margin-top:.4rem;">
      Pacchetti TAK, ATAK, WinTAK e TAKX vengono salvati qui (in <code>ATAK/</code>, <code>WINTAK/</code> e <code>TAKX/</code>) e i prodotti vengono letti da questa cartella.
    </div>
  </div>

  <!-- Cartella ATAK Onboarding -->
  <div class="card" id="onbDirCard">
    <h2>Cartella ATAK Onboarding</h2>
    <div>Attuale: <code id="onbDirPath">—</code></div>
    <button id="onbDirBrowse" class="secondary" style="margin-top:.5rem;">📁 Scegli cartella…</button>
    <div class="muted" style="font-size:.8rem; margin-top:.4rem;">
      Ogni <b>sottocartella</b> diventa una sezione nella scheda <b>ATAK Onboarding</b>
      (es. <code>iOS</code>, <code>Android</code>, <code>WinTAK</code>). Dentro ognuna metti un
      file <code>.md</code> (struttura della pagina) e i file da scaricare.
    </div>
  </div>

    </div>
  </div>
  </div><!-- /pageLogin -->

  <!-- PAGINA TAK SERVER -->
  <div id="pageTak" style="display:none;">
  <div class="cols">
    <div class="col">

  <!-- Versione installata -->
  <div class="card" id="verCard">
    <h2>Versione TAK installata</h2>
    <div>Rilevata: <span class="pill" id="instVer">—</span> <span class="muted" id="verSrc"></span></div>
    <button id="verRefresh" class="secondary">Rileva di nuovo</button>
    <div class="muted" style="font-size:.78rem; margin-top:.4rem;">
      Rilevata automaticamente da <code>/opt/tak/version.txt</code> o, in mancanza, dai log
      (<code>/opt/tak/logs/</code>, riga "TAK Server version"). I pacchetti più recenti dell'installato sono marcati <b style="color:#e3a008;">NEW</b>.
    </div>
  </div>

  <!-- Pacchetti -->
  <div class="card" id="pkgCard">
    <h2>Pacchetti TAK Server</h2>
    <button id="loadPkgBtn">Mostra / aggiorna pacchetti</button>
    <div id="updateStatus" style="margin:.5rem 0; font-size:1.05rem;"></div>
    <details id="pkgWrap" style="margin-top:.3rem;">
      <summary class="muted" style="cursor:pointer;">Pacchetti disponibili</summary>
      <div id="packages"></div>
    </details>
    <details id="otherWrap" class="hidden" style="margin-top:.4rem;">
      <summary class="muted" style="cursor:pointer;">Altri pacchetti (non installabili su questo sistema)</summary>
      <div id="otherPackages"></div>
    </details>
  </div>

  <!-- Novità delle versioni (What's new da tak.gov) -->
  <div class="card" id="wnTakCard">
    <h2>📰 Novità delle versioni TAK Server</h2>
    <div id="wnTak" class="muted" style="font-size:.88rem;">Caricamento…</div>
  </div>

    </div><div class="col">

  <!-- Download -->
  <div class="card hidden" id="dlCard">
    <h2>Download</h2>
    <div id="dlName" class="muted"></div>
    <div class="barOuter" style="margin:.5rem 0;"><div class="barInner" id="bar"></div></div>
    <div id="dlInfo" class="muted"></div>
    <button id="dlStop" class="stop hidden">■ Stop</button>
    <button id="installBtn" class="hidden">Installa sul sistema</button>
    <button id="dlDelete" class="secondary hidden">🗑 Elimina pacchetto</button>
  </div>

  <!-- Installazione -->
  <div class="card hidden" id="installCard">
    <h2>Installazione</h2>
    <div id="instCmd" class="muted"></div>
    <pre id="instOut"></pre>
    <div id="instDone" class="muted" style="margin-top:.4rem;"></div>
    <div id="postInstall" class="hidden" style="margin-top:.5rem;">
      <button id="restartBtn">Riavvia TAK Server e verifica</button>
      <button id="recheckBtn" class="secondary">Rileva versione</button>
      <button id="delPkgBtn" class="secondary">Elimina pacchetto</button>
      <div class="muted" style="font-size:.8rem; margin-top:.3rem;">
        "Riavvia e verifica" fa ripartire il servizio e rilegge la versione (il NEW sparisce se aggiornato). Poi elimina il pacchetto.
      </div>
    </div>
  </div>

    </div>
  </div>
  </div><!-- /pageTak -->

  <!-- PAGINA ATAK-CIV: vista operatori + gestione (se sbloccato) -->
  <div id="pageAtak" style="display:none;">
    <div class="card"><div id="atakView" class="muted">Caricamento…</div></div>
    <div class="adminonly">
      <div class="admintitle">🔧 Gestione download ATAK-CIV (riservata)</div>
      <div class="card">
        <div class="muted" style="font-size:.85rem;">
          Scarica da tak.gov il loadout di una versione (prodotto + plugin compatibili): i file
          compaiono subito nella scheda qui sopra, pronti per gli operatori.
        </div>
        <button id="atakLoad" style="margin-top:.6rem;">Cerca versioni ATAK-CIV</button>
        <div id="atakVersions" style="margin-top:.6rem;"></div>
      </div>
    <div class="card hidden" id="atakDlCard">
      <h2>Download &amp; estrazione</h2>
      <div id="atakCmd" class="muted"></div>
      <div id="atakPhase" class="muted" style="margin-top:.3rem;"></div>
      <div class="barOuter" style="margin:.4rem 0;"><div class="barInner" id="atakBar"></div></div>
      <button id="atakStop" class="stop hidden">■ Stop</button>
      <div id="atakFiles" class="flist" style="max-height:240px; overflow:auto;"></div>
      <div id="atakDone" class="muted" style="margin-top:.4rem;"></div>
    </div>
    </div>
  </div>

  <!-- PAGINA WinTAK: vista operatori + gestione (se sbloccato) -->
  <div id="pageWintak" style="display:none;">
    <div class="card"><div id="wintakView" class="muted">Caricamento…</div></div>
    <div class="adminonly">
      <div class="admintitle">🔧 Gestione download WinTAK-CIV (riservata)</div>
      <div class="card">
        <div class="muted" style="font-size:.85rem;">
          Scarica da tak.gov il loadout di una versione (installer + plugin): i file compaiono
          subito nella scheda qui sopra, pronti per gli operatori.
        </div>
        <button id="wintakLoad" style="margin-top:.6rem;">Cerca versioni WinTAK</button>
        <div id="wintakVersions" style="margin-top:.6rem;"></div>
      </div>
    <div class="card hidden" id="wintakDlCard">
      <h2>Download &amp; estrazione</h2>
      <div id="wintakCmd" class="muted"></div>
      <div id="wintakPhase" class="muted" style="margin-top:.3rem;"></div>
      <div class="barOuter" style="margin:.4rem 0;"><div class="barInner" id="wintakBar"></div></div>
      <button id="wintakStop" class="stop hidden">■ Stop</button>
      <div id="wintakFiles" class="flist" style="max-height:240px; overflow:auto;"></div>
      <div id="wintakDone" class="muted" style="margin-top:.4rem;"></div>
    </div>
    </div>
  </div>

  <!-- PAGINA TAKX: vista operatori + gestione (se sbloccato) -->
  <div id="pageTakx" style="display:none;">
    <div class="card"><div id="takxView" class="muted">Caricamento…</div></div>
    <div class="adminonly">
      <div class="admintitle">🔧 Gestione download TAKX-CIV (riservata)</div>
      <div class="card">
        <div class="muted" style="font-size:.85rem;">
          Scarica da tak.gov gli installer TAKX (Windows <code>.exe</code>, Linux <code>.sh</code>) e le risorse
          sviluppatore della versione scelta; ogni file è verificato con lo SHA256 pubblicato sul sito.
        </div>
        <button id="takxLoad" style="margin-top:.6rem;">Cerca versioni TAKX</button>
        <div id="takxVersions" style="margin-top:.6rem;"></div>
        <div id="takxAssets" style="margin-top:.6rem;"></div>
      </div>
    <div class="card hidden" id="takxDlCard">
      <h2>Download</h2>
      <div id="takxCmd" class="muted"></div>
      <div id="takxPhase" class="muted" style="margin-top:.3rem;"></div>
      <div class="barOuter" style="margin:.4rem 0;"><div class="barInner" id="takxBar"></div></div>
      <button id="takxStop" class="stop hidden">■ Stop</button>
      <div id="takxFiles" class="flist" style="max-height:240px; overflow:auto;"></div>
      <div id="takxDone" class="muted" style="margin-top:.4rem;"></div>
    </div>
    </div>
  </div>

  <!-- PAGINA TAK TRACKER: vista operatori + gestione (se sbloccato) -->
  <div id="pageTracker" style="display:none;">
    <div class="card"><div id="trackerView" class="muted">Caricamento…</div></div>
    <div class="adminonly">
      <div class="admintitle">🔧 Gestione download TAK Tracker (riservata)</div>
      <div class="card">
        <div class="muted" style="font-size:.85rem;">
          Scarica da tak.gov l'APK di TAK Tracker (Android) della versione scelta; se il sito pubblica lo SHA256,
          il file viene verificato.
        </div>
        <button id="trackerLoad" style="margin-top:.6rem;">Cerca versioni TAK Tracker</button>
        <div id="trackerVersions" style="margin-top:.6rem;"></div>
        <div id="trackerAssets" style="margin-top:.6rem;"></div>
      </div>
    <div class="card hidden" id="trackerDlCard">
      <h2>Download</h2>
      <div id="trackerCmd" class="muted"></div>
      <div id="trackerPhase" class="muted" style="margin-top:.3rem;"></div>
      <div class="barOuter" style="margin:.4rem 0;"><div class="barInner" id="trackerBar"></div></div>
      <button id="trackerStop" class="stop hidden">■ Stop</button>
      <div id="trackerFiles" class="flist" style="max-height:240px; overflow:auto;"></div>
      <div id="trackerDone" class="muted" style="margin-top:.4rem;"></div>
    </div>
    </div>
  </div>

  <!-- PAGINA MAPPE: sorgenti mappa per ATAK (operatori) + aggiornamento (riservato) -->
  <div id="pageMaps" style="display:none;">
    <div class="card"><div id="mapsView" class="muted">Caricamento…</div></div>
    <div class="adminonly">
      <div class="admintitle">🔧 Gestione mappe (riservata)</div>
      <div class="card">
        <div class="muted" style="font-size:.85rem;">
          Sorgenti mappa da <a href="https://github.com/joshuafuller/ATAK-Maps" target="_blank" rel="noopener">github.com/joshuafuller/ATAK-Maps</a>
          (licenza MIT): satellitari, topografiche, stradali, nautiche, aeronautiche e overlay.
          L'aggiornamento scarica l'ultima release e sostituisce le mappe ospitate.
        </div>
        <button id="mapsSync" style="margin-top:.6rem;">🔄 Aggiorna dall'ultima release</button>
        <span id="mapsSyncState" class="muted" style="font-size:.85rem; margin-left:.4rem;"></span>
        <h3 class="prodhdr">Mappa predefinita</h3>
        <div class="urlrow">
          <select id="mapsDefault" style="width:auto; margin:0; background:#0f1419; color:#e6e6e6; border:1px solid #2a3441; border-radius:8px; padding:.3rem .5rem;"></select>
          <span id="mapsDefState" class="muted" style="font-size:.82rem;"></span>
        </div>
        <div class="muted" style="font-size:.8rem;">Viene selezionata in ATAK quando le mappe vengono importate.</div>
        <h3 class="prodhdr">Invio automatico al collegamento (Device Profile)</h3>
        <div class="muted" style="font-size:.84rem;">
          Crea/aggiorna sul TAK Server il profilo <b>«TAK Updater - Mappe»</b> di tipo <i>Connection</i> per tutti i gruppi:
          il server invia mappe e mappa predefinita a ogni dispositivo che si collega (e di nuovo solo quando il profilo cambia).
        </div>
        <button id="mapsProfile" style="margin-top:.4rem;">📡 Aggiorna il profilo mappe sul TAK Server</button>
        <span id="mapsProfState" class="muted" style="font-size:.85rem; margin-left:.4rem;"></span>
        <h3 class="prodhdr">Data package sul TAK Server</h3>
        <div style="margin-top:.3rem;">
          <button id="mapsPublish" class="secondary">📤 Pubblica le mappe sul TAK Server</button>
          <span id="mapsPubState" class="muted" style="font-size:.85rem; margin-left:.4rem;"></span>
        </div>
        <div class="muted" style="font-size:.8rem; margin-top:.3rem;">
          Il pacchetto con tutte le mappe compare in ATAK tra i data package del TAK Server: niente problemi di certificato.
        </div>
      </div>
    </div>
  </div>

  <!-- PAGINA LOGIN TAK -->
  <div id="pageTakLogin" style="display:none;">
    <!-- Connessione al TAK Server -->
    <div class="card" id="takCfgCard">
      <h2>Connessione TAK Server <span class="pill" id="takCfgStatus">—</span></h2>
      <div class="muted" style="font-size:.85rem;">
        API admin del TAK Server con utente e password: porta <b>8446</b> (la 8443 richiede il certificato client).
        L'utente deve avere il <b>ruolo</b> di amministratore (<code>role="ROLE_ADMIN"</code> in <code>UserAuthenticationFile.xml</code>,
        impostato con <code>UserManager.jar usermod -A &lt;utente&gt;</code>): un <i>gruppo</i> chiamato ROLE_ADMIN non basta.
        Le credenziali sono salvate cifrate.
      </div>
      <label>URL API</label>
      <input id="takUrl" type="text" placeholder="https://localhost:8446">
      <label>Username admin</label>
      <input id="takUser" type="text" autocomplete="off">
      <label>Password admin <span class="muted" id="takPassHint"></span></label>
      <input id="takPass" type="password" autocomplete="new-password">
      <div style="margin-top:.3rem;">
        <button id="takSaveCfg">Salva</button>
        <button id="takVerify" class="secondary">Verifica connessione</button>
      </div>
      <div id="takVerState" class="muted" style="font-size:.85rem; margin-top:.4rem;"></div>
    </div>

    <!-- Esito creazione/reset (credenziali da consegnare) -->
    <div id="takActionResult"></div>

    <!-- Crea login -->
    <div class="card" id="takCreateCard">
      <h2>Crea login</h2>
      <label>Username</label>
      <input id="newUser" type="text" autocomplete="off" placeholder="es. mario.rossi">
      <label>Gruppi</label>
      <select id="newGroups" multiple size="3" style="width:100%; max-width:340px; background:#0f1419; color:#e6e6e6; border:1px solid #2a3441; border-radius:8px; padding:.4rem;"></select>
      <label style="margin-top:.5rem;"><input type="checkbox" id="autoPw" checked style="width:auto; margin-right:.4rem;">Genera password automaticamente (conforme)</label>
      <div id="manualPwWrap" class="hidden">
        <label>Password <button id="genPw" class="linklike" style="margin:0 0 0 .3rem;">genera</button></label>
        <input id="newPw" type="text" placeholder="≥15 char · maiusc/minusc/numero/speciale · no apici/spazi">
      </div>
      <button id="createUser" style="margin-top:.5rem;">Crea login</button>
    </div>

    <!-- Login esistenti -->
    <div class="card" id="takUsersCard">
      <h2>Login esistenti</h2>
      <button id="takUsersRefresh" class="secondary">Aggiorna elenco</button>
      <div id="takUsers" class="muted" style="margin-top:.5rem;">—</div>
    </div>
  </div>

  <!-- PAGINA NOVITÀ (riservata): tutte le note di rilascio, pronte da copiare per un'IA -->
  <div id="pageNews" style="display:none;">
    <div class="card">
      <h2>📰 Novità di tutti i software</h2>
      <div class="muted" style="font-size:.85rem;">
        Le note «New in X.Y.Z» di tak.gov per TAK Server, ATAK-CIV, WinTAK-CIV, TAKX-CIV e TAK Tracker, per tutte
        le versioni. Si aggiornano da sole all'avvio dell'app e poi ogni 12 ore.
      </div>
      <div id="newsStatus" class="muted" style="font-size:.82rem; margin-top:.4rem;"></div>
      <div class="newsbar"><button id="newsSync" class="secondary">🔄 Aggiorna ora da tak.gov</button><span id="newsSyncSt" class="muted" style="font-size:.82rem;"></span></div>
    </div>
    <div class="card">
      <h2>🤖 Testo per l'intelligenza artificiale</h2>
      <div class="muted" style="font-size:.85rem;">Domanda (modificabile, viene ricordata in questo browser):</div>
      <textarea id="newsPrompt" class="newsta" rows="5"></textarea>
      <div class="newsbar">
        <button id="newsCopy">📋 Copia tutto (domanda + note)</button>
        <button id="newsCopyNotes" class="secondary">Copia solo le note</button>
        <span id="newsCopySt" class="muted" style="font-size:.82rem;"></span>
      </div>
      <textarea id="newsText" class="newsta" rows="14" readonly></textarea>
    </div>
    <div id="newsProducts"></div>
  </div>

  <!-- PAGINA ATAK ONBOARDING -->
  <div id="pageOnboard" style="display:none;">
    <!-- Mostrata SOLO se la struttura di cartelle attesa non viene trovata. -->
    <div class="card hidden" id="onbIntro">
      <h2>ATAK Onboarding</h2>
      <div class="muted" style="font-size:.85rem;">
        Nessuna sottocartella trovata in <code id="onbBasePath">—</code>.<br>
        Imposta la cartella base dalla scheda <b>Accesso</b> → «Cartella ATAK Onboarding»,
        con una sottocartella per piattaforma (es. <code>iOS</code>, <code>Android</code>, <code>WinTAK</code>),
        ciascuna con un file <code>.md</code> e i file da scaricare.
      </div>
      <button id="onbRefresh" class="secondary" style="margin-top:.6rem;">Aggiorna</button>
    </div>
    <div id="onboardSections"></div>
  </div>

  <!-- Modal scelta cartella download -->
  <div id="dirModal" style="position:fixed; inset:0; background:rgba(0,0,0,.6);
       display:none; align-items:center; justify-content:center; z-index:50;">
    <div class="card" style="width:min(94vw,520px); margin:0;">
      <h2 id="dirModalTitle">📁 Scegli cartella download</h2>
      <input id="dirPath" type="text" style="width:100%;">
      <div id="dirList" class="flist" style="max-height:300px; overflow:auto; margin-top:.5rem;"></div>
      <div style="text-align:right; margin-top:.6rem;">
        <button id="dirCancel" class="secondary">Annulla</button>
        <button id="dirUse">Usa questa cartella</button>
      </div>
    </div>
  </div>

  <!-- Modal password sudo (richiesto al momento dell'installazione) -->
  <div id="sudoModal" style="position:fixed; inset:0; background:rgba(0,0,0,.6);
       display:none; align-items:center; justify-content:center; z-index:50;">
    <div class="card" style="width:min(92vw,360px); margin:0;">
      <h2>🔒 Autenticazione richiesta</h2>
      <div class="muted" style="font-size:.85rem;">È necessaria la password <b>sudo</b> per installare il pacchetto sul sistema.</div>
      <label>Password</label>
      <input id="sudoModalPw" type="password">
      <div id="sudoErr" class="err" style="font-size:.85rem; min-height:1.1em; margin-top:.3rem;"></div>
      <div style="text-align:right; margin-top:.4rem;">
        <button id="sudoCancel" class="secondary">Annulla</button>
        <button id="sudoOk">Autentica</button>
      </div>
    </div>
  </div>

  <!-- Modal sblocco / reset area riservata -->
  <div id="unlockModal" style="position:fixed; inset:0; background:rgba(0,0,0,.6);
       display:none; align-items:center; justify-content:center; z-index:50;">
    <div class="card" style="width:min(92vw,400px); margin:0;">
      <h2>🔒 Area riservata</h2>
      <!-- Sblocco -->
      <div id="unlockMain">
        <div class="muted" style="font-size:.85rem;">Inserisci la password per accedere all'area riservata.</div>
        <label>Password</label>
        <input id="unlockPw" type="password" autocomplete="current-password">
        <div id="unlockErr" class="err" style="font-size:.85rem; min-height:1.1em; margin-top:.3rem;"></div>
        <div style="text-align:right; margin-top:.4rem;">
          <button id="unlockCancel" class="secondary">Annulla</button>
          <button id="unlockOk">Sblocca</button>
        </div>
        <button id="forgotBtn" class="linklike">Password dimenticata?</button>
      </div>
      <!-- Reset -->
      <div id="resetMain" class="hidden">
        <div class="muted" style="font-size:.85rem;">
          Genera un codice di reset: verrà mostrato sul computer che esegue il server
          (console e file <code>reset-code.txt</code>)<span id="resetEmailHint"></span>.
        </div>
        <button id="resetReqBtn" style="margin-top:.5rem;">Genera codice di reset</button>
        <div id="resetReqState" class="muted" style="font-size:.82rem; margin:.3rem 0;"></div>
        <label>Codice di reset</label>
        <input id="resetCode" type="text" autocomplete="off">
        <label>Nuova password</label>
        <input id="resetNewPw" type="password" autocomplete="new-password">
        <div id="resetErr" class="err" style="font-size:.85rem; min-height:1.1em; margin-top:.3rem;"></div>
        <div style="text-align:right; margin-top:.4rem;">
          <button id="resetBack" class="secondary">Indietro</button>
          <button id="resetOk">Reimposta password</button>
        </div>
        <div class="muted" style="font-size:.76rem; margin-top:.5rem;">
          In caso di necessità, sul server elimina il file <code id="protectFilePath">protect.json</code> e ricarica la pagina.
        </div>
      </div>
    </div>
  </div>

<script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js"></script>
<script>
const $ = id => document.getElementById(id);
const show = (id,on) => $(id).classList.toggle('hidden', !on);
function msg(t,c){ const m=$('msg'); m.textContent=t||''; m.className=c||''; }
function fmt(b){ if(b<1024)return b+' B'; if(b<1048576)return (b/1024).toFixed(1)+' KB'; return (b/1048576).toFixed(1)+' MB'; }
function fmtEta(s){ if(s==null||s<0)return ''; s=Math.round(s); if(s<60)return s+'s'; if(s<3600)return Math.floor(s/60)+'m '+(s%60)+'s'; return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m'; }

let state = {};
async function refresh(){
  state = await (await fetch('api/state')).json();
  $('username').value = state.username || '';
  $('credStatus').textContent = state.hasConfig ? 'salvate ✓' : 'da inserire';
  $('credStatus').className = 'pill ' + (state.hasConfig ? 'ok' : 'err');
  $('passHint').textContent = state.hasConfig ? '(salvata — lascia vuoto per mantenerla)' : '';
  $('seedStatus').textContent = state.hasSeed ? 'configurato ✓' : 'non configurato';
  $('seedStatus').className = 'pill ' + (state.hasSeed ? 'ok' : 'err');
  $('loginBtn').disabled = !state.hasConfig;
  show('accessCard', state.authEnabled);
  $('accStatus').textContent = state.hasAccessPassword ? 'impostata ✓' : 'non impostata (si usa il token del terminale)';
  $('accStatus').className = 'pill ' + (state.hasAccessPassword ? 'ok' : 'err');
  await loadProtect();            // stato protezione + visibilità tab riservati
  loadInstalled();
  loadDlDir();
  loadOnbDir();
  loadOnboard();                  // onboarding: rilettura cartelle a ogni refresh pagina
  if(state.loggedIn && !(protect.isProtected && !protect.unlocked)) loadAll();
}

async function loadDlDir(){
  const j = await (await fetch('api/dldir')).json();
  $('dlDirPath').textContent = j.path || '—';
}
async function loadOnbDir(){
  const j = await (await fetch('api/onboard/dir')).json();
  $('onbDirPath').textContent = j.path || '—';
}
// Modal browser cartelle
async function dirBrowse(path){
  const j = await (await fetch('api/browse?path='+encodeURIComponent(path||''))).json();
  $('dirPath').value = j.path;
  const list=$('dirList'); list.innerHTML='';
  const sep = j.path.indexOf('\\')>=0 ? '\\' : '/';
  if(j.parent){ const up=document.createElement('div'); up.textContent='📁 ..  (cartella superiore)'; up.style.cursor='pointer';
    up.onclick=()=>dirBrowse(j.parent); list.appendChild(up); }
  (j.dirs||[]).forEach(d=>{ const row=document.createElement('div'); row.textContent='📁 '+d; row.style.cursor='pointer';
    row.onclick=()=>dirBrowse(j.path.replace(/[\\/]+$/,'')+sep+d); list.appendChild(row); });
  if(!(j.dirs||[]).length && !j.parent) list.innerHTML='<div class="muted">Nessuna sottocartella.</div>';
}
let dirTarget='dl';   // 'dl' = cartella download · 'onb' = cartella onboarding
$('dlDirBrowse').onclick = ()=>{ dirTarget='dl'; $('dirModalTitle').textContent='📁 Scegli cartella download';
  $('dirModal').style.display='flex'; dirBrowse($('dlDirPath').textContent); };
$('onbDirBrowse').onclick = ()=>{ dirTarget='onb'; $('dirModalTitle').textContent='📁 Scegli cartella ATAK Onboarding';
  $('dirModal').style.display='flex'; dirBrowse($('onbDirPath').textContent); };
$('dirCancel').onclick   = ()=>{ $('dirModal').style.display='none'; };
$('dirUse').onclick = async ()=>{
  const path=$('dirPath').value.trim();
  const url = dirTarget==='onb' ? 'api/onboard/dir' : 'api/dldir';
  const j = await (await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({text:path})})).json();
  if(!j.ok){ msg(j.error||'Errore cartella','err'); return; }
  $('dirModal').style.display='none';
  if(dirTarget==='onb'){ $('onbDirPath').textContent=j.path; msg(''); loadOnboard(); }
  else { $('dlDirPath').textContent=j.path; msg('Cartella download: '+j.path,'ok'); if(state.loggedIn) loadPackages(); }
};

$('accSave').onclick = async () => {
  const j = await (await fetch('api/access',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({password:$('accPw').value})})).json();
  if(j.ok){ $('accPw').value=''; msg('Password d\'accesso impostata.','ok'); refresh(); }
  else msg(j.error||'Errore','err');
};

async function loadInstalled(){
  const j = await (await fetch('api/installed')).json();
  $('instVer').textContent = j.version || 'non rilevata';
  $('instVer').className = 'pill ' + (j.version ? 'ok' : 'err');
  $('verSrc').textContent = j.source ? '(' + j.source + ')' : '';
}
$('verRefresh').onclick = async () => {
  await loadInstalled();
  msg('Versione riletta.','ok');
  if(state.loggedIn) loadPackages();
};

$('saveCreds').onclick = async () => {
  const username = $('username').value.trim(), password = $('password').value;
  msg('Salvataggio…');
  const j = await (await fetch('api/credentials',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({username,password})})).json();
  if(j.ok){ $('password').value=''; msg('Credenziali salvate.','ok'); refresh(); }
  else msg(j.error||'Errore','err');
};

// ---- Login (scheda Accesso) ----
// Dopo l'accesso (o al caricamento pagina se già autenticati) carica TUTTO in
// una volta: pacchetti TAK Server + versioni ATAK-CIV + versioni WinTAK, così
// non serve premere i pulsanti di ricerca su ogni scheda.
function loadAll(){
  loadPackages();
  if(!canModify()) return;   // ricerca versioni su tak.gov: solo per la gestione (sbloccato)
  loadoutVersions('atak','atak-civ')();
  loadoutVersions('wintak','wintak-civ')();
  takxVersions();
  trackerVersions();
}
function loginOk(){ $('loginState').textContent='✓ Accesso eseguito.'; $('loginState').className='ok'; show('otpRow',false); showPage('Tak'); loadAll(); }
$('loginBtn').onclick = async () => {
  $('loginState').textContent='Accesso in corso…'; $('loginState').className='muted';
  const j = await (await fetch('api/login',{method:'POST'})).json();
  if(j.status==='ok'){ loginOk(); }
  else if(j.status==='otp'){ show('otpRow',true); $('loginState').textContent=j.message||'Inserisci il codice OTP.'; $('loginState').className=j.message?'err':'muted'; }
  else { $('loginState').textContent=j.message||'Login fallito'; $('loginState').className='err'; }
};
$('otpBtn').onclick = async () => {
  const code = $('otp').value.trim();
  $('loginState').textContent='Verifica OTP…'; $('loginState').className='muted';
  const j = await (await fetch('api/otp',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({code})})).json();
  if(j.status==='ok'){ loginOk(); }
  else { $('loginState').textContent=j.message||'OTP non valido'; $('loginState').className='err'; }
};
$('loadPkgBtn').onclick = () => loadPackages();

// ---- Pacchetti ----
let pkgs = {};
let upToDate = false;
function pkgButton(p){
  const row=document.createElement('div'); row.className='pkgrow';
  const b=document.createElement('button');
  b.className='pkg'+(p.recommended?' rec':'')+(p.isNew?' new':'')+(p.downloaded?' dl':'');
  let tags='';
  if(p.isNew) tags+='<span class="tag new">NEW</span>';
  if(p.recommended) tags+='<span class="tag">consigliato</span>';
  if(p.downloaded) tags+='<span class="tag dl">scaricato</span>';
  const icon = p.downloaded?'✓ ':(p.isNew?'🆕 ':(p.recommended?'★ ':'⬇ '));
  b.innerHTML=icon+p.filename+tags;
  b.onclick=()=> p.downloaded ? ready(p.index) : download(p.index,p.filename);
  row.appendChild(b);
  if(p.downloaded){
    const del=document.createElement('button'); del.className='iconbtn'; del.textContent='🗑'; del.title='Elimina '+p.filename;
    del.onclick=(e)=>{ e.stopPropagation(); deletePkgFile(p.filename); };
    row.appendChild(del);
  }
  return row;
}
async function deletePkgFile(name){
  if(!confirm('Eliminare '+name+' ?')) return;
  const j = await (await fetch('api/delete',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({name})})).json();
  if(j.ok){
    msg(j.deleted ? 'Pacchetto eliminato.' : 'Pacchetto già assente.','ok');
    if(lastFile===name){ lastFile=null; show('dlCard',false); show('installCard',false); }
    loadPackages();
  } else msg(j.error||'Errore eliminazione','err');
}
// Pacchetto della lista già presente in ~/Scaricati: salta il download.
function ready(index){
  const p=pkgs[index]; if(!p) return;
  showReady(p.filename, p.downloadedSize, p.installable);
}
async function loadPackages(){
  const j = await (await fetch('api/packages')).json();
  if(j.error){ msg(j.error,'err'); return; }
  pkgs={};
  const main=$('packages'), other=$('otherPackages'); main.innerHTML=''; other.innerHTML='';
  // Se la versione installata non è rilevata, salta il filtro di sistema e
  // mostra TUTTI i pacchetti nella lista principale.
  const showAll = !j.installed;
  let updates=0, others=0;
  (j.packages||[]).forEach(p=>{
    pkgs[p.index]=p;
    if(p.compatible || showAll){ main.appendChild(pkgButton(p)); if(p.isNew) updates++; }
    else { other.appendChild(pkgButton(p)); others++; }
  });
  if(!main.children.length) main.innerHTML='<div class="muted">'+((j.packages||[]).length ? 'Nessun pacchetto compatibile con questo sistema.' : 'Nessun pacchetto disponibile dal portale.')+'</div>';
  show('otherWrap', others>0);

  const us=$('updateStatus');
  if(!j.installed){
    upToDate=false;
    us.innerHTML='<span class="muted">Versione installata non rilevata: confronto non disponibile.</span>';
    $('pkgWrap').open=true;
  } else if(updates>0){
    upToDate=false;
    us.innerHTML='<b style="color:#e3a008;">⬆ Aggiornamento disponibile</b> — '+updates+' più recente/i della 5.7 installata ('+j.installed+')';
    $('pkgWrap').open=true;
  } else {
    upToDate=true;
    us.innerHTML='<b style="color:#5ed17a;">✓ Sistema aggiornato</b> — versione '+j.installed;
    $('pkgWrap').open=false;
  }
}

// ---- Download (SSE) ----
let lastFile=null;
let dlEs=null;
function download(index,filename){
  show('dlCard',true); show('installBtn',false); show('installCard',false); show('dlStop',true); show('dlDelete',false);
  $('dlName').textContent=filename;
  $('bar').style.width='0%'; $('dlInfo').textContent='Avvio…'; $('dlInfo').className='muted';
  const es=new EventSource('api/download?index='+index); dlEs=es;
  es.onmessage=(e)=>{
    const d=JSON.parse(e.data);
    if(d.error){ $('dlInfo').textContent='Errore: '+d.error; $('dlInfo').className='err'; show('dlStop',false); es.close(); return; }
    if(d.finished){ $('bar').style.width='100%';
      $('dlInfo').innerHTML='✓ Completato ('+fmt(d.size)+')<br><span class="muted">'+d.path+'</span>';
      $('dlInfo').className='ok'; lastFile=filename; show('dlStop',false); show('dlDelete',true);
      show('installBtn', !!(pkgs[index] && pkgs[index].installable));
      es.close(); return; }
    $('bar').style.width=(d.pct*100).toFixed(0)+'%';
    const eta=fmtEta(d.eta);
    $('dlInfo').textContent=fmt(d.done)+' / '+(d.total>0?fmt(d.total):'?')+'   ('+fmt(d.speed)+'/s)'+(eta?'   ETA '+eta:'');
  };
  es.onerror=()=>{ show('dlStop',false); es.close(); };
}
$('dlStop').onclick=()=>{
  if(dlEs){ dlEs.close(); dlEs=null; }
  $('dlInfo').textContent='⏹ Download interrotto (file parziale eliminato).'; $('dlInfo').className='err';
  $('bar').style.width='0%'; show('dlStop',false); show('installBtn',false); show('dlDelete',false);
};
$('dlDelete').onclick=()=>{ if(lastFile) deletePkgFile(lastFile); };

// Mostra un file già presente in ~/Scaricati come pronto all'installazione.
function showReady(name, size, installable){
  show('dlCard',true); show('installCard',false); show('postInstall',false);
  $('dlName').textContent=name;
  $('bar').style.width='100%';
  $('dlInfo').innerHTML='✓ Già scaricato'+(size?' ('+fmt(size)+')':'')+' <span class="muted">in ~/Scaricati</span>';
  $('dlInfo').className='ok';
  lastFile=name;
  show('installBtn', !!installable); show('dlStop',false); show('dlDelete',true);
}
async function loadLocal(){
  try{
    const j=await (await fetch('api/local')).json();
    if(j.files && j.files.length){ const f=j.files[0]; showReady(f.name, f.size, f.installable); }
  }catch(e){}
}

// ---- Installazione (SSE: output shell live) ----
$('installBtn').onclick=async ()=>{
  if(!lastFile) return;
  if(!(await ensureSudo())) return;
  install(lastFile);
};
// Esegue un comando in streaming nella textbox; onDone(ok) a fine.
function streamCmd(url, label, onDone){
  show('installCard',true); show('postInstall',false);
  $('instOut').textContent=''; $('instDone').textContent=''; $('instDone').className='muted';
  $('instCmd').textContent=label;
  const es=new EventSource(url);
  es.onmessage=(e)=>{
    const d=JSON.parse(e.data);
    if(d.error){ $('instDone').textContent='Errore: '+d.error; $('instDone').className='err'; es.close(); if(onDone)onDone(false); return; }
    if(d.finished){
      const okk=d.exit===0;
      $('instDone').textContent = okk ? '✓ Completato (exit 0)' : '✗ Terminato con codice '+d.exit;
      $('instDone').className = okk ? 'ok' : 'err';
      es.close(); if(onDone)onDone(okk); return;
    }
    const pre=$('instOut'); pre.textContent += (d.line||'')+'\n'; pre.scrollTop=pre.scrollHeight;
  };
  es.onerror=()=>es.close();
}
function install(file){
  streamCmd('api/install?file='+encodeURIComponent(file), 'Installazione di '+file+'…',
            okk=>{ if(okk) show('postInstall',true); else sudoSet=false; });
}
// Richiede la password sudo con un popup, solo se non root e non già fornita.
let sudoSet=false;
function ensureSudo(){
  return new Promise(resolve=>{
    if(state.isRoot || sudoSet){ resolve(true); return; }
    const m=$('sudoModal'); $('sudoModalPw').value=''; $('sudoErr').textContent='';
    m.style.display='flex'; setTimeout(()=>$('sudoModalPw').focus(),50);
    const done=(v)=>{ m.style.display='none'; $('sudoOk').onclick=null; $('sudoCancel').onclick=null; resolve(v); };
    $('sudoOk').onclick=async ()=>{
      await fetch('api/sudo',{method:'POST',headers:{'Content-Type':'application/json'},
                  body:JSON.stringify({password:$('sudoModalPw').value})});
      sudoSet=true; done(true);
    };
    $('sudoCancel').onclick=()=>done(false);
    $('sudoModalPw').onkeydown=(e)=>{ if(e.key==='Enter')$('sudoOk').onclick(); if(e.key==='Escape')$('sudoCancel').onclick(); };
  });
}
$('restartBtn').onclick = async () => {
  if(!(await ensureSudo())) return;
  streamCmd('api/restart', 'Riavvio TAK Server…', async okk=>{
    if(!okk){ sudoSet=false; return; }
    await loadInstalled(); if(state.loggedIn) await loadPackages();
    // Se ora il sistema risulta aggiornato, pulisci il pacchetto installato.
    if(upToDate && lastFile){
      const j=await (await fetch('api/delete',{method:'POST',headers:{'Content-Type':'application/json'},
                      body:JSON.stringify({name:lastFile})})).json();
      lastFile=null; show('dlCard',false); show('installCard',false);
      if(state.loggedIn) await loadPackages();
      msg(j.deleted ? 'TAK riavviato, sistema aggiornato e pacchetto rimosso da ~/Scaricati.' : 'TAK riavviato, versione aggiornata.','ok');
    } else {
      msg('TAK Server riavviato, versione riletta.','ok');
    }
  });
};
$('recheckBtn').onclick = async () => {
  await loadInstalled();
  if(state.loggedIn) await loadPackages();
};
$('delPkgBtn').onclick = async () => {
  if(!lastFile) return;
  const j = await (await fetch('api/delete',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({name:lastFile})})).json();
  if(j.ok){
    msg(j.deleted ? 'Pacchetto eliminato.' : 'Pacchetto già assente.','ok');
    show('dlCard',false); show('installCard',false); lastFile=null;
    await loadInstalled(); if(state.loggedIn) await loadPackages();
  } else msg(j.error||'Errore eliminazione','err');
};

// ---- Scansione QR ----
const video=$('video'), canvas=document.createElement('canvas');
const cctx=canvas.getContext('2d',{willReadFrequently:true});
let scanning=false;
const isOtp=s=>s&&(s.indexOf('otpauth-migration://')===0||s.indexOf('otpauth://totp/')===0);
function sstatus(t,c){ $('scanStatus').textContent=t; $('scanStatus').className=c||'muted'; }

async function postSeed(text){
  sstatus('QR letto, verifica…');
  const j=await (await fetch('api/seed',{method:'POST',headers:{'Content-Type':'application/json'},
                  body:JSON.stringify({text})})).json();
  if(j.ok){ stopScan(); show('scanPanel',false); show('manualPanel',false); msg('Seed TOTP configurato ✓','ok'); refresh(); }
  else sstatus('✗ '+(j.error||'QR non valido')+' — riprova','err');
}
function scanCanvas(){
  const w=canvas.width,h=canvas.height; if(!w||!h)return false;
  const img=cctx.getImageData(0,0,w,h);
  const code=jsQR(img.data,w,h,{inversionAttempts:'attemptBoth'});
  if(code&&isOtp(code.data)){ scanning=false; postSeed(code.data); return true; }
  return false;
}
function tick(){
  if(!scanning)return;
  if(video.readyState===video.HAVE_ENOUGH_DATA){
    canvas.width=video.videoWidth; canvas.height=video.videoHeight;
    cctx.drawImage(video,0,0,canvas.width,canvas.height);
    if(scanCanvas())return;
    if($('scanStatus').className==='muted') sstatus('In scansione… inquadra il QR.');
  }
  requestAnimationFrame(tick);
}
function stopScan(){ scanning=false; const s=video.srcObject; if(s)s.getTracks().forEach(t=>t.stop()); video.srcObject=null; }
async function startScan(){
  show('scanPanel',true); show('manualPanel',false);
  try{
    const stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}});
    video.srcObject=stream; await video.play(); scanning=true; requestAnimationFrame(tick);
  }catch(e){ sstatus('Webcam non disponibile. Carica un’immagine del QR o inserisci il seed a mano.','err'); }
}
// ---- Mostra seed + codice corrente ----
let revTimer=null;
async function revealOnce(){
  const j=await (await fetch('api/seed/reveal')).json();
  if(!j.ok){ msg('Nessun seed configurato.','err'); return false; }
  $('revSeed').textContent=j.seed;
  $('revCode').textContent=j.code||'—';
  $('revRem').textContent='(scade tra '+j.remaining+'s)';
  return true;
}
$('revealBtn').onclick=async ()=>{
  const panel=$('revealPanel');
  if(!panel.classList.contains('hidden')){
    panel.classList.add('hidden'); if(revTimer){clearInterval(revTimer); revTimer=null;}
    $('revealBtn').textContent='Mostra seed e codice'; return;
  }
  if(await revealOnce()){
    panel.classList.remove('hidden'); $('revealBtn').textContent='Nascondi seed';
    revTimer=setInterval(revealOnce,1000);
  }
};

$('scanBtn').onclick=startScan;
$('closeScan').onclick=()=>{ stopScan(); show('scanPanel',false); };
$('manualBtn').onclick=()=>{ stopScan(); show('scanPanel',false); show('manualPanel',true); };
$('manualSave').onclick=()=>{
  const v=$('manualSeed').value.trim().replace(/\s+/g,'');
  if(!v){ msg('Inserisci un seed.','err'); return; }
  postSeedManual(v);
};
async function postSeedManual(b32){
  const text='otpauth://totp/tak.gov:account?secret='+b32+'&issuer=TAK';
  const j=await (await fetch('api/seed',{method:'POST',headers:{'Content-Type':'application/json'},
                  body:JSON.stringify({text})})).json();
  if(j.ok){ show('manualPanel',false); msg('Seed TOTP configurato ✓','ok'); refresh(); }
  else msg(j.error||'Seed non valido','err');
}
$('file').onchange=(ev)=>{
  const f=ev.target.files[0]; if(!f)return;
  const img=new Image();
  img.onload=()=>{ canvas.width=img.naturalWidth; canvas.height=img.naturalHeight; cctx.drawImage(img,0,0);
    if(!scanCanvas()) sstatus('Nessun QR valido trovato nell’immagine.','err'); };
  img.src=URL.createObjectURL(f);
};

// ---- Navigazione a schede ----
function showPage(name){
  ['Login','Tak','Atak','Wintak','Takx','Tracker','Maps','TakLogin','Onboard','News'].forEach(n=> $('page'+n).style.display = (n===name?'':'none'));
  document.querySelectorAll('.navbtn').forEach(b=> b.classList.toggle('active', b.dataset.page===name));
  if(name==='Atak')     loadExisting('atak','atak-civ');
  if(name==='Wintak')   loadExisting('wintak','wintak-civ');
  if(name==='Takx')     loadExisting('takx','takx-civ');
  if(name==='Tracker')  loadExisting('tracker','tak-tracker');
  if(name==='Onboard')  loadOnboard();
  if(name==='Maps')     loadMaps();
  if(name==='TakLogin'){ loadTakState(); loadTakGroups(); loadTakUsers(); }
  if(name==='Tak')      loadWhatsNew('tak-server', renderWnTak);
  if(name==='News')     loadNews();
}
document.querySelectorAll('.navbtn[data-page]').forEach(b=> b.onclick=()=>showPage(b.dataset.page));

// ---- Protezione area riservata ----
let protect = { isProtected:false, unlocked:true };
const RESTRICTED_PAGES = ['Login','Tak','TakLogin','News'];   // ATAK/WinTAK/TAKX: vista operatori libera, gestione riservata
// Le azioni riservate (es. eliminazione) sono permesse solo se sbloccato o sito non protetto.
function canModify(){ return !(protect.isProtected && !protect.unlocked); }
async function loadProtect(){
  try { protect = await (await fetch('api/protect/state')).json(); }
  catch(e){ protect = { isProtected:false, unlocked:true }; }
  if(protect.file){ $('protectFileHint').textContent=protect.file; $('protectFilePath').textContent=protect.file; }
  applyProtect();
  renderProtectCard();
}
function applyProtect(){
  const locked = protect.isProtected && !protect.unlocked;
  // tab riservati visibili solo se sbloccato (o sito non protetto)
  document.querySelectorAll('.navbtn[data-page]').forEach(b=>{
    if(RESTRICTED_PAGES.includes(b.dataset.page)) b.style.display = locked ? 'none' : '';
  });
  // pulsante lucchetto
  const lb=$('lockBtn');
  if(!protect.isProtected){ lb.style.display='none'; }
  else { lb.style.display=''; lb.textContent = protect.unlocked ? '🔓 Blocca' : '🔒 Sblocca'; }
  // se la pagina attiva è ora nascosta, vai su una pagina libera
  if(locked){
    const active=document.querySelector('.navbtn[data-page].active');
    if(!active || RESTRICTED_PAGES.includes(active.dataset.page)) showPage('Atak');
  }
  // gestione download visibile solo se sbloccato; viste prodotto ridisegnate (pulsanti 🗑)
  document.querySelectorAll('.adminonly').forEach(el=> el.style.display = locked ? 'none' : '');
  PRODS.forEach(p=>{ if(viewData[p.id]) renderView(p.id); });
  if(mapsData) renderMaps();
  renderAppVer();
  if(wnData['tak-server']) renderWnTak();
}
function renderProtectCard(){
  const p=protect.isProtected;
  $('protectStatus').textContent = p ? 'attiva ✓' : 'non attiva';
  $('protectStatus').className = 'pill ' + (p ? 'ok' : 'err');
  $('protectEnable').textContent = p ? 'Cambia password' : 'Proteggi sito';
  $('protectPwHint').textContent = p ? '(inserisci la nuova per cambiarla)' : '';
  show('protectDisable', p);
}
$('lockBtn').onclick = async ()=>{
  if(protect.unlocked){
    await fetch('api/lock',{method:'POST'});
    await loadProtect(); msg('Sito bloccato.','ok');
  } else { openUnlock(); }
};
function openUnlock(){
  show('unlockMain',true); show('resetMain',false);
  $('unlockErr').textContent=''; $('unlockPw').value='';
  $('resetEmailHint').textContent = protect.hasEmail ? ' e inviato all\'email di recupero' + (protect.email?(' ('+protect.email+')'):'') : '';
  $('unlockModal').style.display='flex'; $('unlockPw').focus();
}
$('unlockCancel').onclick = ()=>{ $('unlockModal').style.display='none'; };
$('unlockOk').onclick = async ()=>{
  const j = await (await fetch('api/unlock',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({password:$('unlockPw').value})})).json();
  if(j.ok){ $('unlockModal').style.display='none'; $('unlockPw').value=''; await loadProtect(); msg('Sito sbloccato.','ok'); }
  else { $('unlockErr').textContent = j.error || 'Password errata.'; }
};
$('unlockPw').addEventListener('keydown',e=>{ if(e.key==='Enter') $('unlockOk').click(); });
$('forgotBtn').onclick = ()=>{ show('unlockMain',false); show('resetMain',true);
  $('resetErr').textContent=''; $('resetReqState').textContent=''; };
$('resetBack').onclick = ()=>{ show('unlockMain',true); show('resetMain',false); };
$('resetReqBtn').onclick = async ()=>{
  $('resetReqState').textContent='Generazione…'; $('resetReqState').className='muted';
  const j = await (await fetch('api/protect/reset/request',{method:'POST'})).json();
  if(!j.ok){ $('resetReqState').textContent=j.error||'Errore'; $('resetReqState').className='err'; return; }
  let t='Codice generato: leggilo sul server (console o file reset-code.txt).';
  if(j.sentTo) t='Codice inviato a '+j.sentTo+' (e disponibile sul server).';
  else if(j.mailErr && protect.hasEmail) t='Codice generato sul server. Email non inviata: '+j.mailErr;
  $('resetReqState').textContent=t; $('resetReqState').className='ok';
};
$('resetOk').onclick = async ()=>{
  const j = await (await fetch('api/protect/reset/confirm',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({code:$('resetCode').value.trim(), newPassword:$('resetNewPw').value})})).json();
  if(j.ok){ $('unlockModal').style.display='none'; $('resetCode').value=''; $('resetNewPw').value='';
            await loadProtect(); msg('Password reimpostata, sito sbloccato.','ok'); }
  else { $('resetErr').textContent = j.error || 'Errore'; }
};
$('protectEnable').onclick = async ()=>{
  const j = await (await fetch('api/protect/enable',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({password:$('protectPw').value, email:$('protectEmail').value.trim()})})).json();
  if(j.ok){ $('protectPw').value=''; await loadProtect(); msg('Protezione attivata.','ok'); }
  else msg(j.error||'Errore','err');
};
$('protectDisable').onclick = async ()=>{
  if(!confirm('Rimuovere la protezione del sito? Tutte le pagine torneranno libere.')) return;
  const j = await (await fetch('api/protect/disable',{method:'POST'})).json();
  if(j.ok){ await loadProtect(); msg('Protezione rimossa.','ok'); }
  else msg(j.error||'Errore','err');
};

// ---- Loadout generico (ATAK-CIV / WinTAK) ----
const loadoutEs={};
function loadoutVersions(pfx, product){
  return async ()=>{
    const box=$(pfx+'Versions'); box.innerHTML='<span class="muted">Ricerca…</span>';
    const j = await (await fetch('api/loadout/versions?product='+product)).json();
    if(j.error){ box.innerHTML='<span class="err">'+j.error+'</span>'; return; }
    if(!j.versions || !j.versions.length){ box.innerHTML='<span class="muted">Nessuna versione trovata.</span>'; return; }
    box.innerHTML='';
    j.versions.forEach(v=>{ const b=document.createElement('button'); b.className='pkg'; b.textContent='⬇ '+v.label+'  (plugin + prodotti)';
      b.onclick=()=>loadoutDownload(pfx, product, v.id, v.label); box.appendChild(b); });
  };
}
function lAppend(pfx,t){ const f=$(pfx+'Files'); const div=document.createElement('div'); div.textContent=t; f.appendChild(div); f.scrollTop=f.scrollHeight; }
function loadoutDownload(pfx, product, id, label){
  show(pfx+'DlCard',true); show(pfx+'Stop',true);
  $(pfx+'Files').innerHTML=''; $(pfx+'Done').textContent=''; $(pfx+'Done').className='muted';
  $(pfx+'Cmd').textContent='Loadout '+label;
  $(pfx+'Phase').textContent='Avvio…'; $(pfx+'Bar').style.width='0%'; $(pfx+'Bar').classList.remove('indet');
  const es=new EventSource('api/loadout/download?product='+product+'&version='+encodeURIComponent(id)); loadoutEs[pfx]=es;
  es.onmessage=(e)=>{
    const d=JSON.parse(e.data);
    if(d.error){ $(pfx+'Done').textContent='Errore: '+d.error; $(pfx+'Done').className='err'; show(pfx+'Stop',false); es.close(); return; }
    if(d.finished){ $(pfx+'Bar').classList.remove('indet'); $(pfx+'Bar').style.width='100%'; show(pfx+'Stop',false);
      $(pfx+'Done').textContent='✓ Completato: '+d.products+' prodotti, '+d.plugins+' plugin estratti.'; $(pfx+'Done').className='ok';
      es.close(); loadExisting(pfx,product); loadProducts(); return; }
    if(d.dl){ const spd=d.speed?'  ·  '+fmt(d.speed)+'/s':''; const eta=fmtEta(d.eta); const e=eta?'  ·  ETA '+eta:'';
      if(d.total>0){ $(pfx+'Bar').classList.remove('indet'); $(pfx+'Bar').style.width=((d.pct||0)*100).toFixed(0)+'%';
        $(pfx+'Phase').textContent='Scaricamento zip… '+((d.pct||0)*100).toFixed(0)+'%  ('+fmt(d.done)+' / ~'+fmt(d.total)+')'+spd+e; }
      else { $(pfx+'Bar').classList.add('indet'); $(pfx+'Phase').textContent='Scaricamento zip… '+fmt(d.done)+spd; }
      return; }
    if(d.ex){ $(pfx+'Bar').classList.remove('indet'); $(pfx+'Phase').textContent='Estrazione '+d.i+'/'+d.n;
      $(pfx+'Bar').style.width=(d.i/d.n*100).toFixed(0)+'%'; lAppend(pfx,'✓ '+d.file+'  ('+fmt(d.size||0)+')'); return; }
    if(d.line){ $(pfx+'Phase').textContent=d.line; lAppend(pfx,d.line); return; }
  };
  es.onerror=()=>{ show(pfx+'Stop',false); es.close(); };
}
function loadoutStop(pfx){
  if(loadoutEs[pfx]){ loadoutEs[pfx].close(); loadoutEs[pfx]=null; }
  $(pfx+'Bar').classList.remove('indet'); $(pfx+'Bar').style.width='0%';
  $(pfx+'Done').textContent='⏹ Download interrotto (file parziale eliminato).'; $(pfx+'Done').className='err';
  show(pfx+'Stop',false);
}
async function loadoutDeleteFile(product, rel){
  if(!confirm('Eliminare '+rel+' ?')) return;
  const j = await (await fetch('api/loadout/delete',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({product, name:rel})})).json();
  if(j.ok){ loadProducts(); if(directCur.takx) takxFiles(directCur.takx); if(directCur.tracker) trackerFiles(directCur.tracker); }
  else msg(j.error||'Errore eliminazione','err');
}
// Riempe un elenco con righe "🗑 nome (dimensione)".
function fileListInto(el, product, items){
  if(!items.length){ el.className='muted'; el.textContent='Nessun file.'; return; }
  el.className='flist'; el.innerHTML='';
  items.forEach(it=>{
    const url='api/loadout/file?product='+encodeURIComponent(product)+'&name='+encodeURIComponent(it.rel);
    const div=document.createElement('div'); div.className='frow';
    const a=document.createElement('a'); a.className='fname'; a.href=url;
    a.setAttribute('download',''); a.title='Scarica '+it.rel;
    let txt=a;
    if(it.icon){   // icona dell'APK (letta dal repository ATAK)
      a.classList.add('withicon');
      const img=document.createElement('img'); img.className='ficon'; img.loading='lazy'; img.alt=''; img.src=it.icon;
      img.onerror=()=>img.remove();
      txt=document.createElement('span'); txt.className='ftxt'; a.append(img, txt);
    }
    txt.appendChild(document.createTextNode(it.label||it.rel));
    if(it.sub){ const sp=document.createElement('span'); sp.className='fsub'; sp.textContent=it.sub; txt.appendChild(sp); }
    const sz=document.createElement('span'); sz.className='sz'; sz.textContent=fmt(it.size);
    const dlb=document.createElement('button'); dlb.className='iconbtn dl'; dlb.textContent='⬇'; dlb.title='Scarica';
    dlb.onclick=()=>{ const x=document.createElement('a'); x.href=url; x.download=''; document.body.appendChild(x); x.click(); x.remove(); };
    div.appendChild(a); div.appendChild(sz); div.appendChild(dlb);
    if(canModify()){   // eliminazione riservata: 🗑 solo se sbloccato o sito non protetto
      const del=document.createElement('button'); del.className='iconbtn'; del.textContent='🗑'; del.title='Elimina '+it.rel;
      del.onclick=()=>loadoutDeleteFile(product, it.rel);
      div.appendChild(del);
    }
    el.appendChild(div);
  });
}
async function loadExisting(pfx, product){
  try{ viewData[product] = await (await fetch('api/loadout/list?product='+product)).json(); }
  catch(e){ viewData[product] = viewData[product] || {}; }
  renderView(product);
}
$('atakLoad').onclick   = loadoutVersions('atak','atak-civ');
$('wintakLoad').onclick = loadoutVersions('wintak','wintak-civ');
$('atakStop').onclick   = ()=>loadoutStop('atak');
$('wintakStop').onclick = ()=>loadoutStop('wintak');

// ---- Prodotti a download diretto (TAKX-CIV, TAK Tracker): file per versione, niente loadout ----
// Una gestione per prodotto: pfx = prefisso degli id HTML (takx/tracker), product = id del prodotto.
const directCur={}, directEs={};
function directAdmin(pfx, product){
  const q='product='+encodeURIComponent(product);
  async function versions(){
    const box=$(pfx+'Versions'); box.innerHTML='<span class="muted">Ricerca…</span>'; $(pfx+'Assets').innerHTML='';
    let j; try{ j = await (await fetch('api/takx/versions?'+q)).json(); }catch(e){ j={error:'richiesta non riuscita'}; }
    if(j.error){ box.innerHTML=''; const e=document.createElement('span'); e.className='err'; e.textContent=j.error; box.appendChild(e); return; }
    if(!j.versions || !j.versions.length){ box.innerHTML='<span class="muted">Nessuna versione trovata.</span>'; return; }
    box.innerHTML='';
    const sel=document.createElement('select');
    sel.style.cssText='width:100%; max-width:340px; background:#0f1419; color:#e6e6e6; border:1px solid #2a3441; border-radius:8px; padding:.4rem;';
    j.versions.forEach(v=>{ const o=document.createElement('option'); o.value=v.id; o.textContent=v.label; sel.appendChild(o); });
    if(directCur[pfx] && j.versions.some(v=>v.id===directCur[pfx])) sel.value=directCur[pfx];
    sel.onchange=()=>files(sel.value);
    box.appendChild(sel);
    files(sel.value);
  }
  async function files(ver){
    directCur[pfx]=ver;
    const box=$(pfx+'Assets'); box.innerHTML='<span class="muted">Lettura file della versione…</span>';
    let j; try{ j = await (await fetch('api/takx/files?'+q+'&version='+encodeURIComponent(ver))).json(); }catch(e){ j={error:'richiesta non riuscita'}; }
    if(directCur[pfx]!==ver) return;   // nel frattempo è stata scelta un'altra versione
    if(j.error){ box.innerHTML=''; const e=document.createElement('span'); e.className='err'; e.textContent=j.error; box.appendChild(e); return; }
    if(!j.files || !j.files.length){ box.innerHTML='<span class="muted">Nessun file per questa versione.</span>'; return; }
    box.innerHTML='';
    j.files.forEach(f=>{
      const mine = f.host && f.kind==='installer';
      const b=document.createElement('button'); b.className='pkg'+(mine?' rec':'')+(f.downloaded?' dl':'');
      b.title=f.sha256 ? 'SHA256: '+f.sha256 : 'Nessun SHA256 pubblicato';
      const tag=document.createElement('span'); tag.className='tag'+(f.downloaded?' dl':'');
      tag.textContent = f.downloaded ? '✓ scaricato ('+fmt(f.localSize)+')' : (mine ? 'questo sistema' : '');
      b.appendChild(tag);
      b.appendChild(document.createTextNode('⬇ '+(f.platform?f.platform+' — ':'')+f.name+(f.size?'  ('+f.size+')':'')));
      b.onclick=()=>{ if(f.downloaded && !confirm(f.name+' è già presente. Scaricarlo di nuovo?')) return; download(ver, f.name); };
      box.appendChild(b);
    });
  }
  function download(ver, name){
    if(directEs[pfx]){ directEs[pfx].close(); directEs[pfx]=null; }
    show(pfx+'DlCard',true); show(pfx+'Stop',true);
    $(pfx+'Files').innerHTML=''; $(pfx+'Done').textContent=''; $(pfx+'Done').className='muted';
    $(pfx+'Cmd').textContent=name;
    $(pfx+'Phase').textContent='Avvio…'; $(pfx+'Bar').style.width='0%'; $(pfx+'Bar').classList.remove('indet');
    const es=new EventSource('api/takx/download?'+q+'&version='+encodeURIComponent(ver)+'&file='+encodeURIComponent(name)); directEs[pfx]=es;
    es.onmessage=(e)=>{
      const d=JSON.parse(e.data);
      if(d.error){ $(pfx+'Done').textContent='Errore: '+d.error; $(pfx+'Done').className='err'; show(pfx+'Stop',false); es.close(); directEs[pfx]=null; return; }
      if(d.finished){ $(pfx+'Bar').classList.remove('indet'); $(pfx+'Bar').style.width='100%'; show(pfx+'Stop',false);
        $(pfx+'Done').textContent='✓ Completato: '+d.path+' ('+fmt(d.size)+')'+(d.verified?' — SHA256 verificato':''); $(pfx+'Done').className='ok';
        es.close(); directEs[pfx]=null; loadExisting(pfx, product); loadProducts(); files(ver); return; }
      if(d.dl){ const spd=d.speed?'  ·  '+fmt(d.speed)+'/s':''; const eta=fmtEta(d.eta); const t=eta?'  ·  ETA '+eta:'';
        if(d.total>0){ $(pfx+'Bar').classList.remove('indet'); $(pfx+'Bar').style.width=((d.pct||0)*100).toFixed(0)+'%';
          $(pfx+'Phase').textContent='Scaricamento… '+((d.pct||0)*100).toFixed(0)+'%  ('+fmt(d.done)+' / '+fmt(d.total)+')'+spd+t; }
        else { $(pfx+'Bar').classList.add('indet'); $(pfx+'Phase').textContent='Scaricamento… '+fmt(d.done)+spd; }
        return; }
      if(d.line){ $(pfx+'Phase').textContent=d.line; lAppend(pfx,d.line); return; }
    };
    es.onerror=()=>{ show(pfx+'Stop',false); es.close(); directEs[pfx]=null; };
  }
  $(pfx+'Load').onclick = versions;
  $(pfx+'Stop').onclick = ()=>{ if(directEs[pfx]){ directEs[pfx].close(); directEs[pfx]=null; } loadoutStop(pfx); };
  return {versions, files};
}
const takxAdm=directAdmin('takx','takx-civ'), trackerAdm=directAdmin('tracker','tak-tracker');
const takxVersions=takxAdm.versions, takxFiles=takxAdm.files, trackerVersions=trackerAdm.versions, trackerFiles=trackerAdm.files;

// ---- Novità delle versioni («New in X.Y.Z» da tak.gov), salvate sul server ----
const wnData={}, wnLoading={};
function loadWhatsNew(product, after){
  if(wnLoading[product]) return; wnLoading[product]=1;
  fetch('api/whatsnew?product='+encodeURIComponent(product)).then(r=>r.json())
    .then(j=>{ wnData[product]=j.entries||[]; }).catch(()=>{ wnData[product]=[]; })
    .finally(()=>{ wnLoading[product]=0; if(after) after(); });
}
// Riquadro richiudibile con le note di una voce salvata.
function wnDetails(e, open, prefix){
  const d=document.createElement('details'); d.className='wnbox'; if(open) d.open=true;
  const su=document.createElement('summary'); su.textContent=(prefix||'📰 ')+e.title+(e.title.includes(e.version)?'':' ('+e.version+')');
  const b=document.createElement('div'); b.className='mdbody'; b.innerHTML=e.html;   // HTML già ripulito dal server
  const f=document.createElement('div'); f.className='muted'; f.style.fontSize='.75rem';
  f.textContent='Da tak.gov ('+e.id+'), salvato il '+new Date(e.fetched).toLocaleDateString();
  b.appendChild(f); d.append(su, b); return d;
}
// Pulsante (riservato) che salva le novità di tutte le versioni di un prodotto.
function wnSyncButton(product, onDone){
  const w=document.createElement('span');
  const b=document.createElement('button'); b.className='secondary'; b.textContent='📰 Salva le novità di tutte le versioni (tak.gov)';
  const st=document.createElement('span'); st.className='muted'; st.style.cssText='font-size:.82rem; margin-left:.4rem;';
  b.onclick=async ()=>{
    b.disabled=true; st.className='muted'; st.textContent='Lettura delle pagine di tutte le versioni su tak.gov…';
    let j; try{ j=await (await fetch('api/whatsnew/sync?product='+encodeURIComponent(product),{method:'POST'})).json(); }
    catch(e){ j={ok:false,error:'richiesta non riuscita'}; }
    b.disabled=false;
    st.className=j.ok?'ok':'err'; st.textContent=j.ok ? '✓ '+j.message : 'Errore: '+(j.error||'non riuscito');
    loadWhatsNew(product, onDone);
  };
  w.append(b, st); return w;
}
// Scheda TAK Server: tutte le versioni salvate (la più recente aperta).
function renderWnTak(){
  const box=$('wnTak'); if(!box) return;
  box.innerHTML=''; box.className='';
  const list=wnData['tak-server']||[];
  if(!list.length){ const n=document.createElement('div'); n.className='muted'; n.style.fontSize='.88rem';
    n.textContent='Nessuna novità salvata.'+(canModify()?' Premi il pulsante per scaricarle da tak.gov.':''); box.appendChild(n); }
  list.forEach((e,i)=>box.appendChild(wnDetails(e, i===0)));
  if(canModify()){ const a=document.createElement('div'); a.style.marginTop='.5rem'; a.appendChild(wnSyncButton('tak-server', renderWnTak)); box.appendChild(a); }
}

// ---- Pagina «Novità» (riservata) ----
const NEWS_PROMPT_DEFAULT='Sono l\'amministratore di un TAK Server e dei dispositivi della mia squadra di softair (ATAK su Android, '
  +'WinTAK e TAKX su PC, TAK Tracker). Qui sotto trovi le note di rilascio ufficiali di tak.gov per tutti i prodotti e tutte le versioni, '
  +'con le versioni che usiamo ora. Dimmi in italiano cosa c\'è di interessante o utile per noi, cosa conviene aggiornare e in che ordine, '
  +'e se ci sono cambiamenti che richiedono attenzione (aggiornamenti del database, compatibilità tra versioni di server e client, '
  +'funzioni rimosse).';
async function loadNews(){
  const pr=$('newsPrompt'); if(!pr.value) pr.value=localStorage.getItem('newsPrompt')||NEWS_PROMPT_DEFAULT;
  $('newsText').value='Caricamento…';
  let j; try{ j=await (await fetch('api/whatsnew/all')).json(); }catch(e){ j={error:'richiesta non riuscita'}; }
  if(j.error){ $('newsText').value='Errore: '+j.error; return; }
  $('newsText').value=j.text||'';
  const st=$('newsStatus');
  st.textContent=j.lastAuto ? 'Ultimo aggiornamento automatico: '+new Date(j.lastAuto).toLocaleString()+(j.autoMessages&&j.autoMessages.length?' — '+j.autoMessages.join(' · '):'')
                            : 'Aggiornamento automatico: un minuto dopo l\'avvio dell\'app, poi ogni 12 ore.';
  const box=$('newsProducts'); box.innerHTML='';
  (j.products||[]).forEach(p=>{
    const c=document.createElement('div'); c.className='card';
    const h=document.createElement('h2'); h.textContent=p.label+(p.entries.length?' ('+p.entries.length+' versioni)':''); c.appendChild(h);
    if(!p.entries.length){ const n=document.createElement('div'); n.className='muted'; n.textContent='Nessuna novità pubblicata su tak.gov.'; c.appendChild(n); }
    p.entries.forEach((e,i)=>c.appendChild(wnDetails(e, i===0)));
    box.appendChild(c);
  });
}
async function newsCopy(t){
  const st=$('newsCopySt');
  try{ await navigator.clipboard.writeText(t); }
  catch(e){ const ta=document.createElement('textarea'); ta.value=t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  st.className='ok'; st.textContent='✓ Copiato ('+t.length.toLocaleString()+' caratteri): incollalo nello strumento di IA.';
}
$('newsPrompt').oninput=()=>localStorage.setItem('newsPrompt',$('newsPrompt').value);
$('newsCopy').onclick=()=>newsCopy($('newsPrompt').value.trim()+'\n\n---\n\n'+$('newsText').value);
$('newsCopyNotes').onclick=()=>newsCopy($('newsText').value);
$('newsSync').onclick=async ()=>{
  const b=$('newsSync'), st=$('newsSyncSt'); b.disabled=true; st.className='muted'; st.textContent='Lettura di tutte le versioni su tak.gov (può richiedere un minuto)…';
  let j; try{ j=await (await fetch('api/whatsnew/sync-all',{method:'POST'})).json(); }catch(e){ j={ok:false}; }
  b.disabled=false; st.className=j.ok?'ok':'err'; st.textContent=j.ok?'✓ Aggiornate':'Aggiornamento non riuscito';
  Object.keys(wnData).forEach(k=>delete wnData[k]);
  loadNews();
};

// ---- Schede prodotto (ATAK + WinTAK + TAKX) ----
// ---- Schede ATAK-CIV / WinTAK / TAKX: vista operatori (+ gestione se sbloccato) ----
const PRODS=[ {id:'atak-civ', pfx:'atak', label:'ATAK-CIV'},
              {id:'wintak-civ', pfx:'wintak', label:'WinTAK-CIV'},
              {id:'takx-civ', pfx:'takx', label:'TAKX-CIV'},
              {id:'tak-tracker', pfx:'tracker', label:'TAK Tracker'} ];
const viewData={}, viewSel={}, viewFilter={};
async function loadProducts(){ await Promise.all(PRODS.map(p=>loadExisting(p.pfx, p.id))); }
function cmpVer(a,b){ const x=a.split('.').map(Number), y=b.split('.').map(Number);
  for(let i=0;i<3;i++){ if(x[i]!==y[i]) return x[i]-y[i]; } return 0; }
function prodItems(id){
  const d=viewData[id]||{};
  const m=(arr,sub,kind)=>(arr||[]).map(x=>({rel:sub+'/'+x.name, name:x.name, size:x.size, version:x.version||null, kind}));
  return [].concat(m(d.products,'Products','prod'), m(d.plugins,'Plugins','plug'), m(d.sdk,'SDK','sdk'));
}
function prodVersions(id){ return [...new Set(prodItems(id).filter(i=>i.version).map(i=>i.version))].sort(cmpVer).reverse(); }
// Nome leggibile: "ATAK-Plugin-adsb-direct-7.1-bb38a426-5.8.0-civ-release.apk" -> "adsb-direct 7.1"
function prettyFile(it){
  const base=it.name.split('/').pop(), dir=it.name.includes('/') ? it.name.slice(0,it.name.lastIndexOf('/'))+'/' : '';
  let m;
  if(it.kind==='prod'){
    if((m=base.match(/^ATAK-(\d[\d.]*)-[0-9a-f]+-civ(\w*)-release\.apk$/i))) return {t:'ATAK-CIV '+m[1]+(m[2]?' · '+m[2]:''), s:base};
    if((m=base.match(/^WinTAK-(\d[\d.]*)-civ-.*\.(exe|msi)$/i))) return {t:'WinTAK-CIV '+m[1]+(m[2].toLowerCase()==='msi'?' · pacchetto MSI':' · installer EXE'), s:base};
    if(/^takx-windows/i.test(base)) return {t:'TAKX per Windows', s:base};
    if(/^takx-(unix|linux)/i.test(base)) return {t:'TAKX per Linux', s:base};
    if((m=base.match(/^TakTracker-(\d[\d.]*)-.*\.apk$/i))) return {t:'TAK Tracker '+m[1]+' · Android', s:base};
    return {t:base, s:dir};
  }
  if((m=base.match(/^ATAK-Plugin-(.+?)-(\d[\w.]*?)-[0-9a-f]{6,}-\d+\.\d+\.\d+-civ/i))) return {t:m[1]+'  '+m[2], s:dir+base};
  if((m=base.match(/^(.+?)-v?(\d+(?:\.\d+)+)[-_.]/))) return {t:m[1]+'  '+m[2], s:dir+base};
  return {t:base, s:dir};
}
function viewList(id, arr, big){
  const icons=repoIcons[id+'|'+(viewSel[id]||'')]||{};
  const items=arr.map(i=>{ const p=prettyFile(i); return {rel:i.rel, label:p.t, sub:p.s, size:i.size, icon:icons[i.name.split('/').pop()]}; })
                 .sort((a,b)=>a.label.localeCompare(b.label,undefined,{sensitivity:'base'}));
  const el=document.createElement('div'); fileListInto(el, id, items); if(big) el.classList.add('big'); return el;
}
// Icone degli APK di ATAK: nome file -> icona, dal repository (Update Server) della versione.
const repoIcons={}, repoIconsLoading={};
function loadRepoIcons(id, ver){
  const k=id+'|'+ver; if(repoIcons[k] || repoIconsLoading[k]) return; repoIconsLoading[k]=1;
  fetch('api/atakrepo?version='+encodeURIComponent(ver)).then(r=>r.json()).then(j=>{
    const m={}; (j.items||[]).forEach(i=>{ m[i.file]='api/atakrepo/icon?version='+encodeURIComponent(j.version)+'&pkg='+encodeURIComponent(i.package); });
    repoIcons[k]=m; renderView(id);
  }).catch(()=>{ repoIcons[k]={}; });
}
function renderView(id){
  const p=PRODS.find(x=>x.id===id), box=$(p.pfx+'View'); if(!box) return;
  const all=prodItems(id), vers=prodVersions(id), latest=vers[0];
  if(!viewSel[id] || !vers.includes(viewSel[id])) viewSel[id]=latest;
  const sel=viewSel[id];
  if(id==='atak-civ' && sel) loadRepoIcons(id, sel);
  if(!wnData[id]) loadWhatsNew(id, ()=>renderView(id));
  box.innerHTML=''; box.className='';
  const head=document.createElement('div'); head.className='vhead';
  const h=document.createElement('h2'); h.textContent=p.label; head.appendChild(h);
  if(vers.length>1){
    const s=document.createElement('select');
    vers.forEach(v=>{ const o=document.createElement('option'); o.value=v; o.textContent='Versione '+v+(v===latest?' (più recente)':''); s.appendChild(o); });
    s.value=sel; s.onchange=()=>{ viewSel[id]=s.value; renderView(id); }; head.appendChild(s);
  }
  if(sel){ const b=document.createElement('span'); b.className='vbadge'+(sel===latest?'':' old');
    b.textContent = sel===latest ? (vers.length>1 ? 'più recente' : 'versione '+sel) : 'versione non aggiornata'; head.appendChild(b); }
  box.appendChild(head);
  const note=(t,c)=>{ const d=document.createElement('div'); d.className=c||'muted'; d.style.fontSize='.88rem'; d.textContent=t; box.appendChild(d); };
  if(!all.length){
    note('Nessun file disponibile al momento.'+(canModify()?' Scaricali da tak.gov con la «Gestione download» qui sotto, oppure caricali qui.':''));
    if(id==='atak-civ' && canModify()) box.appendChild(iconsetSection());   // iconset: per ora solo da sbloccato
    if(canModify()) box.appendChild(uploadPanel(id, sel||''));
    return;
  }
  const items=all.filter(i=>i.version===sel), others=all.filter(i=>!i.version);
  const prods=items.filter(i=>i.kind==='prod'), plugs=items.filter(i=>i.kind==='plug'), sdk=items.filter(i=>i.kind==='sdk');
  if(sel){
    if(sel!==latest) note('⚠ Questa non è la versione più recente (ultima: '+latest+').','err');
    if(plugs.length && prods.length+plugs.length>1){   // zip solo se ci sono plugin (TAKX: un installer per piattaforma)
      const tot=prods.concat(plugs).reduce((s,i)=>s+i.size,0);
      const a=document.createElement('a'); a.className='bigdl'; a.setAttribute('download','');
      a.href='api/loadout/zip?product='+encodeURIComponent(id)+'&version='+encodeURIComponent(sel);
      a.textContent='⬇ Scarica tutto'+(plugs.length?' — prodotto + '+plugs.length+' plugin':'');
      const sm=document.createElement('small'); sm.textContent='un unico file .zip · '+fmt(tot); a.appendChild(sm);
      box.appendChild(a);
    }
    const sec=(title, arr, big)=>{ if(!arr.length) return null;
      const hh=document.createElement('h3'); hh.className='prodhdr'; hh.textContent=title+(arr.length>1?' ('+arr.length+')':''); box.appendChild(hh);
      const l=viewList(id, arr, big); box.appendChild(l); return l; };
    sec(id==='takx-civ' ? 'Installer' : id==='tak-tracker' ? 'App' : (prods.length>1 ? 'Prodotti' : 'Prodotto'), prods, true);
    const wn=(wnData[id]||[]).find(e=>e.version===sel);
    if(wn) box.appendChild(wnDetails(wn, false, '📰 Novità: '));
    if(plugs.length){
      const hh=document.createElement('h3'); hh.className='prodhdr'; hh.textContent='Plugin ('+plugs.length+')'; box.appendChild(hh);
      let listEl=null;
      const draw=()=>{ const f=(viewFilter[id]||'').trim().toLowerCase();
        const arr=f ? plugs.filter(i=>(prettyFile(i).t+' '+i.name).toLowerCase().includes(f)) : plugs;
        const nl=arr.length ? viewList(id, arr, false) : Object.assign(document.createElement('div'),{className:'muted',textContent:'Nessun plugin corrisponde alla ricerca.'});
        if(listEl) listEl.replaceWith(nl); else box.appendChild(nl); listEl=nl; };
      if(plugs.length>8){ const inp=document.createElement('input'); inp.type='text'; inp.className='vsearch'; inp.placeholder='🔎 Cerca plugin…';
        inp.value=viewFilter[id]||''; inp.oninput=()=>{ viewFilter[id]=inp.value; draw(); }; box.appendChild(inp); }
      draw();
    }
    if(sdk.length){ const d=document.createElement('details'); d.className='more';
      const su=document.createElement('summary'); su.textContent=(id==='tak-tracker'?'Documentazione e risorse':'Risorse per sviluppatori')+' ('+sdk.length+')'; d.appendChild(su);
      d.appendChild(viewList(id, sdk, false)); box.appendChild(d); }
  }
  if(others.length){ const d=document.createElement('details'); d.className='more';
    const su=document.createElement('summary'); su.textContent='Altri plugin, senza versione indicata ('+others.length+')'; d.appendChild(su);
    d.appendChild(viewList(id, others, false)); box.appendChild(d); }
  if(id==='atak-civ' && canModify()) box.appendChild(iconsetSection());   // iconset: per ora solo da sbloccato
  // Update Server per ATAK: solo nella gestione (per gli operatori basta il pacchetto di onboarding)
  if(id==='atak-civ' && sel && canModify()) renderRepoBox(box, sel);
  if(canModify()){
    const wa=document.createElement('div'); wa.className='vadmin';
    const others=(wnData[id]||[]).filter(e=>e.version!==sel);
    if(others.length){ const d=document.createElement('details'); d.className='more';
      const su=document.createElement('summary'); su.textContent='📰 Novità delle altre versioni ('+others.length+')'; d.appendChild(su);
      others.forEach(e=>d.appendChild(wnDetails(e, false))); wa.appendChild(d); }
    wa.appendChild(wnSyncButton(id, ()=>renderView(id))); box.appendChild(wa);
  }
  if(canModify() && sel){
    const ad=document.createElement('div'); ad.className='vadmin';
    const b1=document.createElement('button'); b1.className='stop'; b1.textContent='🗑 Elimina la versione '+sel;
    b1.title='Elimina tutti i file (prodotti e plugin) della versione '+sel; b1.onclick=()=>deleteVersion(id, sel, false); ad.appendChild(b1);
    if(vers.length>1){ const b2=document.createElement('button'); b2.className='stop'; b2.textContent='🧹 Tieni solo la '+latest+' (elimina le vecchie)';
      b2.onclick=()=>deleteVersion(id, null, true); ad.appendChild(b2); }
    box.appendChild(ad);
  }
  if(canModify()) box.appendChild(uploadPanel(id, sel||''));
}

// ---- Caricamento di nuovi pacchetti (riservato) ----
// Il pannello è creato una volta per prodotto e riagganciato a ogni ridisegno della vista:
// un caricamento in corso non perde avanzamento ed esito.
const uploadPanels={};
function uploadPanel(id, sel){
  let w=uploadPanels[id];
  if(w){ const v=w.querySelector('.upver'); if(!v.dataset.dirty && document.activeElement!==v) v.value=sel; return w; }
  w=document.createElement('details'); w.className='more upbox';
  w.innerHTML='<summary>⬆ Carica nuovi pacchetti (plugin o prodotto)</summary>'
    +'<div class="uprow">'
    +'<select class="upkind"><option value="plug">Plugin</option><option value="prod">Prodotto (app / installer)</option></select>'
    +'<input class="upver" type="text" placeholder="versione X.Y.Z" title="Versione del prodotto a cui associare i file">'
    +'<input class="upfile" type="file" multiple>'
    +'<button class="upgo">⬆ Carica</button></div>'
    +'<div class="muted" style="font-size:.8rem; margin-top:.35rem;">I file vanno in <code>Plugins/&lt;versione&gt;/</code> (o <code>Products/&lt;versione&gt;/</code>) '
    +'e compaiono nell\'elenco di quella versione, nello zip «Scarica tutto» e, per gli APK di ATAK, nell\'Update Server. '
    +'Per i plugin di ATAK, a versione vuota si usa quella richiesta dal plugin. Nessun limite di dimensione.</div>'
    +'<div class="uplog"></div>';
  const v=w.querySelector('.upver'); v.value=sel; v.oninput=()=>{ v.dataset.dirty='1'; };
  const go=w.querySelector('.upgo'), inp=w.querySelector('.upfile'), log=w.querySelector('.uplog');
  go.onclick=async ()=>{
    const files=[...inp.files]; if(!files.length){ alert('Scegli prima uno o più file.'); return; }
    const ver=v.value.trim();
    if(ver && !/^\d+\.\d+\.\d+$/.test(ver)){ alert('Versione non valida: usa X.Y.Z (es. 5.8.0) oppure lasciala vuota.'); return; }
    go.disabled=true; log.innerHTML='';
    let ok=0;
    for(const f of files){
      const line=document.createElement('div'); line.className='muted'; line.textContent='⏳ '+f.name; log.appendChild(line);
      if(await uploadOne(id, f, w.querySelector('.upkind').value, ver, line, false)) ok++;
    }
    go.disabled=false; inp.value='';
    const p=PRODS.find(x=>x.id===id); if(ok && p) await loadExisting(p.pfx, id);
  };
  uploadPanels[id]=w; return w;
}
function uploadOne(id, f, kind, ver, line, overwrite){
  return new Promise(res=>{
    const q='api/loadout/upload?product='+encodeURIComponent(id)+'&kind='+kind+'&version='+encodeURIComponent(ver)
           +'&name='+encodeURIComponent(f.name)+(overwrite?'&overwrite=1':'');
    const x=new XMLHttpRequest(); x.open('POST', q); x.setRequestHeader('Content-Type','application/octet-stream');
    x.upload.onprogress=e=>{ if(e.lengthComputable) line.textContent='⏳ '+f.name+' — '+Math.round(100*e.loaded/e.total)+'% di '+fmt(e.total); };
    x.onload=async ()=>{
      let j; try{ j=JSON.parse(x.responseText); }catch(e){ j={ok:false, error:'HTTP '+x.status}; }
      if(x.status===409 && j.exists && !overwrite){
        if(confirm(j.error+'\nVuoi sostituirlo?')) return res(await uploadOne(id, f, kind, ver, line, true));
        line.className='muted'; line.textContent='— '+f.name+': saltato (esiste già)'; return res(false);
      }
      if(j.ok){ line.className=j.warn?'err':'ok';
        line.textContent='✓ '+f.name+' → '+j.path+(j.info?' · '+j.info:'')+(j.warn?' — '+j.warn:''); }
      else { line.className='err'; line.textContent='✗ '+f.name+': '+(j.error||('HTTP '+x.status)); }
      res(!!j.ok);
    };
    x.onerror=()=>{ line.className='err'; line.textContent='✗ '+f.name+': connessione interrotta'; res(false); };
    x.send(f);
  });
}

// ---- Iconset Softair (scheda ATAK) ----
let iconsetData=null, iconsetEl=null;
function iconsetSection(){
  if(iconsetEl){ iconsetEl.querySelector('.icadmin').classList.toggle('hidden', !canModify()); return iconsetEl; }
  const sec=document.createElement('div'); sec.className='iconsetbox';
  sec.innerHTML='<h3 class="prodhdr">🎯 Iconset Softair</h3>'
    +'<div class="muted" style="font-size:.85rem;">Icone per obiettivi, navigazione e logistica. '
    +'<b>Colore = da fare</b>, <b>grigio con ✓ = fatto</b>: nei dettagli del marker tocca l\'icona e scegli la versione «fatto». '
    +'Arriva in automatico collegandosi al TAK Server; in alternativa scaricalo e aprilo con ATAK (Importa → file). '
    +'Serve a tutti: chi non ha l\'iconset vede i marker condivisi con un\'icona generica.</div>'
    +'<div class="icgrid">Caricamento…</div>'
    +'<a class="bigdl" href="api/iconset/zip" download>⬇ Scarica l\'iconset per ATAK<small>zip · WinTAK, iTAK e TAKX lo importano allo stesso modo</small></a>'
    +'<div class="vadmin icadmin"><button class="secondary icprof">📡 Aggiorna il profilo iconset sul TAK Server</button>'
    +'<span class="muted icst" style="font-size:.82rem;"></span></div>';
  sec.querySelector('.icadmin').classList.toggle('hidden', !canModify());
  sec.querySelector('.icprof').onclick=async ()=>{
    if(!confirm('Pubblicare l\'iconset nel profilo «TAK Updater - Iconset Softair» del TAK Server?\nVerrà inviato a ogni dispositivo che si collega.')) return;
    const st=sec.querySelector('.icst'); st.className='muted icst'; st.textContent='Aggiornamento del profilo sul TAK Server…';
    let j; try{ j=await (await fetch('api/tak/iconset-profile',{method:'POST'})).json(); }catch(e){ j={ok:false,error:'richiesta non riuscita'}; }
    st.className=(j.ok?'ok':'err')+' icst'; st.textContent=j.ok ? '✓ '+j.message : 'Errore: '+(j.error||'aggiornamento non riuscito');
  };
  const grid=sec.querySelector('.icgrid'), small=sec.querySelector('a.bigdl small');
  const fill=()=>{
    if(!iconsetData || iconsetData.error){ grid.className='muted'; grid.textContent=(iconsetData&&iconsetData.error)||'Iconset non disponibile.'; return; }
    grid.innerHTML='';
    iconsetData.icons.forEach(i=>{
      const c=document.createElement('div'); c.className='icell';
      const img=document.createElement('img'); img.loading='lazy'; img.alt=''; img.src='api/iconset/png?f='+encodeURIComponent(i.file);
      const t=document.createElement('span'); t.textContent=i.label;
      const g=document.createElement('small'); g.textContent=i.group; t.appendChild(g);
      c.append(img, t); grid.appendChild(c);
    });
    small.textContent=iconsetData.icons.length+' icone · '+fmt(iconsetData.size)+' · WinTAK, iTAK e TAKX lo importano allo stesso modo';
  };
  fetch('api/iconset').then(r=>r.json()).then(j=>{ iconsetData=j; fill(); }).catch(()=>{ iconsetData=null; fill(); });
  iconsetEl=sec; return sec;
}

// ---- Indirizzi assoluti (per ATAK e per i link tak://) ----
const APPBASE = location.origin + '/takupdater/';
const takImport = url => 'tak://com.atakmap.app/import?url=' + encodeURIComponent(url);
function copyText(t, btn){
  const done=()=>{ if(btn){ const o=btn.textContent; btn.textContent='✓ Copiato'; setTimeout(()=>btn.textContent=o,1500); } };
  if(navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(done, ()=>prompt('Copia:', t));
  else prompt('Copia:', t);
}
function certHelp(){
  const d=document.createElement('div'); d.className='muted'; d.style.fontSize='.8rem'; d.style.marginTop='.5rem';
  d.innerHTML='Certificato del server (da installare una volta): '
    +'<a href="api/ca-truststore.p12" download>truststore per ATAK (.p12, password <code>atakatak</code>)</a> · '
    +'<a href="api/ca.crt" download>certificato per telefono/PC (.crt)</a>';
  return d;
}

// ---- ATAK: repository plugin (Update Server) ----
async function renderRepoBox(box, sel){
  const det=document.createElement('details'); det.className='repobox';
  const su=document.createElement('summary'); su.textContent='📲 Installa e aggiorna i plugin direttamente da ATAK'; det.appendChild(su);
  const rb=document.createElement('div'); rb.className='rb'; det.appendChild(rb);
  box.appendChild(det);
  const url=APPBASE+'atak/'+sel;
  const cfgRel='api/atakrepo/config.zip?version='+encodeURIComponent(sel);
  const cfgTak=takImport(APPBASE+cfgRel);
  rb.innerHTML='<div>ATAK può leggere questo server come <b>Update Server</b>: vede i plugin della versione '
    +escHtml(sel)+', li installa e segnala gli aggiornamenti.</div>'
    +'<h3 class="prodhdr">⚙️ Configurazione automatica (consigliata)</h3>'
    +'<div>Un file che, aperto con ATAK, <b>attiva l\'Update Server, imposta l\'indirizzo e importa il certificato</b> in un colpo solo.</div>'
    +'<div class="muted" style="font-size:.84rem; margin-top:.3rem;">✅ Il <b>pacchetto di collegamento al TAK Server</b> della scheda <b>ATAK Onboarding</b> la include già: '
    +'chi fa l\'onboarding non deve fare altro. Questo file serve per i dispositivi già collegati.</div>'
    +'<a class="bigdl cfgdl" download>⬇ Scarica la configurazione per ATAK<small>data package .zip · da aprire con ATAK (Importa → file)</small></a>'
    +'<div class="qrwrap"><img alt="QR"><div class="muted" style="font-size:.84rem; max-width:420px;">'
    +'Dal telefono: <a class="cfgtak">tocca qui per importarla in ATAK</a>.<br>Da PC: inquadra il QR con il telefono.<br>'
    +'Se l\'import diretto non parte, scarica il file e aprilo con ATAK.</div></div>'
    +'<div class="vadmin adminpub hidden"><button class="secondary pubcfg">📤 Pubblica la configurazione sul TAK Server</button>'
    +'<span class="muted pubst" style="font-size:.82rem;"></span></div>'
    +'<details class="more"><summary>Configurazione manuale</summary>'
    +'<div class="urlrow"><code></code><button class="secondary">Copia</button></div>'
    +'<ol>'
    +'<li>Scarica sul telefono il <a href="api/ca-truststore.p12" download>certificato del server per ATAK</a> (.p12).</li>'
    +'<li>In ATAK apri le <b>Impostazioni</b> e cerca <b>«Update Server»</b> (sezione gestione app/plugin).</li>'
    +'<li>In <b>«Update Server CA»</b> seleziona il file scaricato; password <code>atakatak</code>.</li>'
    +'<li>Attiva l\'Update Server e inserisci l\'indirizzo qui sopra.</li>'
    +'</ol></details>'
    +'<div class="muted" style="font-size:.82rem; margin-top:.5rem;">Poi, dal gestore dei plugin di ATAK, aggiorna l\'elenco: compaiono i plugin del server, pronti da installare.</div>'
    +'<div class="muted" id="repoSum" style="font-size:.82rem; margin-top:.5rem;">Lettura del repository…</div>';
  rb.querySelector('a.cfgdl').href=cfgRel;
  rb.querySelector('a.cfgtak').href=cfgTak;
  rb.querySelector('.qrwrap img').src='api/qr?text='+encodeURIComponent(cfgTak);
  rb.querySelector('.urlrow code').textContent=url;
  rb.querySelector('.urlrow button').onclick=(e)=>copyText(url, e.target);
  if(canModify()) rb.querySelector('.adminpub').classList.remove('hidden');
  rb.querySelector('.pubcfg').onclick=()=>publishToTak({what:'config', version:sel}, rb.querySelector('.pubst'));
  det.ontoggle=async ()=>{
    if(!det.open || det.dataset.loaded) return; det.dataset.loaded='1';
    const sum=rb.querySelector('#repoSum');
    let j; try{ j=await (await fetch('api/atakrepo?version='+encodeURIComponent(sel))).json(); }catch(e){ sum.textContent='Repository non disponibile.'; return; }
    if(j.error || !j.version){ sum.textContent=j.error||'Nessun APK per questa versione.'; return; }
    const pl=j.items.filter(i=>i.type==='plugin').length, ap=j.items.length-pl;
    sum.innerHTML=''; const h=document.createElement('div');
    h.textContent='ATAK vedrà '+pl+' plugin e '+ap+' app'+(j.unreadable>0?' ('+j.unreadable+' APK non leggibili, esclusi)':'')+':';
    sum.appendChild(h);
    const list=document.createElement('div'); list.style.maxHeight='260px'; list.style.overflow='auto'; list.style.marginTop='.3rem';
    j.items.forEach(i=>{
      const r=document.createElement('div'); r.className='ritem';
      const img=document.createElement('img'); img.loading='lazy'; img.src='api/atakrepo/icon?version='+encodeURIComponent(j.version)+'&pkg='+encodeURIComponent(i.package);
      const l=document.createElement('span'); l.className='rl'; l.textContent=i.label+'  '+i.versionName; l.title=i.package+' · '+i.file;
      const t=document.createElement('span'); t.className='rt'; t.textContent=i.type==='plugin'?'plugin':'app';
      r.append(img,l,t); list.appendChild(r);
    });
    sum.appendChild(list);
  };
}

async function publishToTak(body, stateEl){
  if(!confirm('Pubblicare il data package sul TAK Server?\nGli utenti del server lo troveranno tra i data package in ATAK.')) return;
  stateEl.textContent='Pubblicazione sul TAK Server…'; stateEl.className='muted pubst';
  let j; try{ j=await (await fetch('api/tak/publish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json(); }
  catch(e){ j={ok:false,error:'richiesta non riuscita'}; }
  stateEl.textContent = j.ok ? '✓ '+j.message : 'Errore: '+(j.error||'pubblicazione non riuscita');
  stateEl.className = (j.ok?'ok':'err')+' pubst';
}

// ---- Mappe (ATAK-Maps) ----
let mapsData=null, mapsFilter='';
async function loadMaps(){
  try{ mapsData=await (await fetch('api/maps')).json(); }catch(e){ mapsData={maps:[]}; }
  renderMaps();
}
function renderMaps(){
  const box=$('mapsView'); if(!box || !mapsData) return;
  box.innerHTML=''; box.className='';
  const head=document.createElement('div'); head.className='vhead';
  const h=document.createElement('h2'); h.textContent='Mappe per ATAK'; head.appendChild(h);
  if(mapsData.version){ const b=document.createElement('span'); b.className='vbadge'; b.textContent=mapsData.version; head.appendChild(b); }
  box.appendChild(head);
  const maps=mapsData.maps||[];
  const sel=$('mapsDefault');
  if(sel){ sel.innerHTML=''; maps.filter(m=>!m.overlay).forEach(m=>{ const o=document.createElement('option'); o.value=m.name; o.textContent=m.name; sel.appendChild(o); });
    if(mapsData.defaultMap) sel.value=mapsData.defaultMap; }
  if(!maps.length){
    const d=document.createElement('div'); d.className='muted'; d.style.fontSize='.88rem';
    d.textContent='Nessuna mappa disponibile.'+(canModify()?' Usa «Aggiorna dall\'ultima release» qui sotto.':'');
    box.appendChild(d); return;
  }
  const packUrl=APPBASE+'maps/pack.zip', link=takImport(packUrl);
  const a=document.createElement('a'); a.className='bigdl'; a.href=link;
  a.textContent='📲 Aggiungi tutte le mappe ad ATAK';
  const sm=document.createElement('small'); sm.textContent=maps.length+' mappe · tocca dal telefono con ATAK installato'; a.appendChild(sm);
  box.appendChild(a);
  const qr=document.createElement('div'); qr.className='qrwrap';
  qr.innerHTML='<img alt="QR">'+'<div class="muted" style="font-size:.84rem; max-width:420px;">Da PC: inquadra il QR con il telefono per importare in ATAK tutte le mappe.<br>'
    +'In alternativa <a download>scarica il pacchetto (.zip)</a> e aprilo con ATAK (Importa → file).</div>';
  qr.querySelector('img').src='api/qr?text='+encodeURIComponent(link);
  qr.querySelector('a').href='maps/pack.zip';
  box.appendChild(qr);
  const inp=document.createElement('input'); inp.type='text'; inp.className='vsearch'; inp.placeholder='🔎 Cerca mappa…'; inp.value=mapsFilter;
  box.appendChild(inp);
  const listWrap=document.createElement('div'); box.appendChild(listWrap);
  const draw=()=>{
    const f=mapsFilter.trim().toLowerCase();
    const arr=f ? maps.filter(m=>(m.name+' '+m.group+' '+m.rel).toLowerCase().includes(f)) : maps;
    listWrap.innerHTML='';
    const groups=[['Mappe base', arr.filter(m=>!m.overlay)], ['Overlay (da usare sopra una mappa base)', arr.filter(m=>m.overlay)]];
    groups.forEach(([title, items])=>{
      if(!items.length) return;
      const hh=document.createElement('h3'); hh.className='prodhdr'; hh.textContent=title+' ('+items.length+')'; listWrap.appendChild(hh);
      const l=document.createElement('div'); l.className='flist';
      items.forEach(m=>{
        const src=APPBASE+'maps/src/'+m.rel.split('/').map(encodeURIComponent).join('/');
        const row=document.createElement('div'); row.className='frow';
        const n=document.createElement('a'); n.className='fname'; n.href=takImport(src); n.textContent='📲 '+m.name; n.title='Aggiungi ad ATAK';
        if(m.needsKey){ const k=document.createElement('span'); k.className='tagkey'; k.textContent='serve chiave API'; n.appendChild(k); }
        if(m.name===mapsData.defaultMap){ const k=document.createElement('span'); k.className='tagkey'; k.style.background='#13251a'; k.style.color='#5ed17a'; k.textContent='★ predefinita'; n.appendChild(k); }
        const sub=document.createElement('span'); sub.className='fsub'; sub.textContent=m.group+' · '+m.rel.split('/').pop(); n.appendChild(sub);
        const g=document.createElement('span'); g.className='sz'; g.textContent=m.overlay?'overlay':'';
        const x=document.createElement('a'); x.className='iconbtn dl'; x.textContent='⬇'; x.title='Scarica XML'; x.href='maps/src/'+m.rel; x.setAttribute('download','');
        x.style.textDecoration='none';
        row.append(n,g,x); l.appendChild(row);
      });
      listWrap.appendChild(l);
    });
    if(!listWrap.children.length) listWrap.innerHTML='<div class="muted">Nessuna mappa corrisponde alla ricerca.</div>';
  };
  inp.oninput=()=>{ mapsFilter=inp.value; draw(); };
  draw();
  const note=document.createElement('div'); note.className='muted'; note.style.fontSize='.8rem'; note.style.marginTop='.7rem';
  note.textContent='Se ATAK non riesce a scaricare una mappa, installa sul telefono il certificato del server oppure usa il pacchetto .zip.';
  box.appendChild(note); box.appendChild(certHelp());
  const src=document.createElement('div'); src.className='muted'; src.style.fontSize='.75rem'; src.style.marginTop='.4rem';
  src.innerHTML='Fonte: <a href="https://github.com/joshuafuller/ATAK-Maps" target="_blank" rel="noopener">ATAK-Maps</a> (MIT)'
    +(mapsData.updated?' · aggiornate il '+new Date(mapsData.updated).toLocaleDateString():'');
  box.appendChild(src);
}
$('mapsPublish').onclick=()=>publishToTak({what:'maps'}, $('mapsPubState'));
$('mapsProfile').onclick=async ()=>{
  if(!confirm('Aggiornare sul TAK Server il profilo «TAK Updater - Mappe»?\nMappe e mappa predefinita verranno inviate a ogni dispositivo che si collega.')) return;
  const st=$('mapsProfState'); st.textContent='Aggiornamento del profilo sul TAK Server…'; st.className='muted';
  let j; try{ j=await (await fetch('api/tak/maps-profile',{method:'POST'})).json(); }catch(e){ j={ok:false,error:'richiesta non riuscita'}; }
  st.textContent = j.ok ? '✓ '+j.message : 'Errore: '+(j.error||'aggiornamento non riuscito')+(j.message?' — '+j.message:'');
  st.className = j.ok ? 'ok' : 'err';
};
$('mapsDefault').onchange=async ()=>{
  const name=$('mapsDefault').value, st=$('mapsDefState');
  const j=await (await fetch('api/maps/default',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:name})})).json();
  st.textContent = j.ok ? '✓ salvata (riaggiorna il profilo per inviarla ai dispositivi)' : 'Errore: '+(j.error||'');
  st.className = j.ok ? 'ok' : 'err';
  if(j.ok && mapsData){ mapsData.defaultMap=name; renderMaps(); }
};
$('mapsSync').onclick=async ()=>{
  $('mapsSyncState').textContent='Scaricamento da GitHub…'; $('mapsSyncState').className='muted';
  const j=await (await fetch('api/maps/sync',{method:'POST'})).json();
  if(j.ok){ $('mapsSyncState').textContent='✓ '+j.count+' mappe, release '+j.version+'.'; $('mapsSyncState').className='ok'; loadMaps(); }
  else { $('mapsSyncState').textContent='Errore: '+(j.error||'aggiornamento non riuscito'); $('mapsSyncState').className='err'; }
};

async function deleteVersion(product, version, keepLatest){
  const p=PRODS.find(x=>x.id===product), vers=prodVersions(product), latest=vers[0];
  const doomed=prodItems(product).filter(i=> i.version && (keepLatest ? i.version!==latest : i.version===version));
  if(!doomed.length) return;
  const size=doomed.reduce((s,i)=>s+i.size,0);
  const q = keepLatest
    ? 'Eliminare tutte le versioni di '+p.label+' tranne la '+latest+'?\n('+vers.filter(v=>v!==latest).join(', ')+')'
    : 'Eliminare la versione '+version+' di '+p.label+'?';
  if(!confirm(q+'\n\n'+doomed.length+' file, '+fmt(size)+' (prodotti e plugin compresi).\nI file vengono cancellati definitivamente.')) return;
  const body = keepLatest ? {product, keepLatest:true} : {product, version};
  const j = await (await fetch('api/loadout/delete-version',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:JSON.stringify(body)})).json();
  if(j.ok) msg('Eliminati '+j.deleted+' file ('+fmt(j.bytes||0)+') di '+p.label+' '+(j.versions||[]).join(', ')+'.','ok');
  else msg(j.error||'Errore durante l\'eliminazione','err');
  await loadExisting(p.pfx, product);
}
loadProducts();

// ---- ATAK Onboarding (sezioni lette dalle sottocartelle) ----
function escHtml(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function mdInline(s){
  return s
    .replace(/`([^`]+)`/g,(m,c)=>'<code>'+c+'</code>')
    .replace(/!\[([^\]]*)\]\(([^)]+)\)/g,'<img alt="$1" src="$2" style="max-width:100%;border-radius:8px;">')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g,'<a href="$2" target="_blank" rel="noopener">$1</a>')
    .replace(/\*\*([^*]+)\*\*/g,'<b>$1</b>')
    .replace(/\*([^*]+)\*/g,'<i>$1</i>')
    .replace(/__([^_]+)__/g,'<b>$1</b>');
}
// Mini renderer Markdown → HTML (titoli, liste, hr, paragrafi, grassetto/corsivo, link, immagini).
function mdToHtml(src){
  const lines = escHtml(src).replace(/\r\n/g,'\n').split('\n');
  let html='', inList=false, listTag='';
  const closeList=()=>{ if(inList){ html+='</'+listTag+'>'; inList=false; } };
  for(const raw of lines){
    const line=raw.replace(/\s+$/,''); let m;
    if(/^\s*$/.test(line)){ closeList(); continue; }
    if(m=line.match(/^(#{1,6})\s+(.*)$/)){ closeList(); const n=m[1].length; html+='<h'+n+'>'+mdInline(m[2])+'</h'+n+'>'; continue; }
    if(/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)){ closeList(); html+='<hr>'; continue; }
    if(m=line.match(/^\s*[-*]\s+(.*)$/)){ if(!inList||listTag!=='ul'){ closeList(); inList=true; listTag='ul'; html+='<ul>'; } html+='<li>'+mdInline(m[1])+'</li>'; continue; }
    if(m=line.match(/^\s*\d+\.\s+(.*)$/)){ if(!inList||listTag!=='ol'){ closeList(); inList=true; listTag='ol'; html+='<ol>'; } html+='<li>'+mdInline(m[1])+'</li>'; continue; }
    closeList(); html+='<p>'+mdInline(line)+'</p>';
  }
  closeList();
  return html;
}
async function loadOnboard(){
  const box=$('onboardSections'); box.innerHTML='<div class="muted">Lettura cartelle…</div>';
  let j;
  try { j = await (await fetch('api/onboard/sections')).json(); }
  catch(e){ show('onbIntro',false); box.innerHTML='<div class="err">Errore: '+e+'</div>'; return; }
  $('onbBasePath').textContent = j.base || '—';
  if(j.error){ show('onbIntro',false); box.innerHTML='<div class="err">'+j.error+'</div>'; return; }
  const secs=j.sections||[];
  if(!secs.length){
    show('onbIntro',true);   // struttura attesa non trovata → mostra le istruzioni
    box.innerHTML='';
    return;
  }
  show('onbIntro',false);    // struttura trovata → niente intestazione/descrizione/Aggiorna
  box.innerHTML='';
  // Barra di sotto-tab (una per sezione) + area contenuto della sezione attiva.
  const bar=document.createElement('div'); bar.className='subnav';
  const content=document.createElement('div');
  box.appendChild(bar); box.appendChild(content);

  function renderSection(s){
    content.innerHTML='';
    const card=document.createElement('div'); card.className='card';
    if(s.md){ const md=document.createElement('div'); md.className='mdbody'; md.innerHTML=mdToHtml(s.md); card.appendChild(md); }
    if(s.files && s.files.length){
      const fl=document.createElement('div'); fl.className='flist'; fl.style.marginTop='.6rem';
      s.files.forEach(f=>{
        const url='api/onboard/file?section='+encodeURIComponent(s.name)+'&name='+encodeURIComponent(f.name);
        const row=document.createElement('div'); row.className='frow';
        const a=document.createElement('a'); a.className='fname'; a.textContent=f.name; a.href=url; a.setAttribute('download',''); a.title='Scarica '+f.name;
        const sz=document.createElement('span'); sz.className='sz'; sz.textContent=fmt(f.size);
        const dlb=document.createElement('button'); dlb.className='iconbtn dl'; dlb.textContent='⬇'; dlb.title='Scarica';
        dlb.onclick=()=>{ const x=document.createElement('a'); x.href=url; x.download=''; document.body.appendChild(x); x.click(); x.remove(); };
        row.appendChild(a); row.appendChild(sz); row.appendChild(dlb);
        fl.appendChild(row);
      });
      card.appendChild(fl);
    } else {
      const e=document.createElement('div'); e.className='muted'; e.style.marginTop='.5rem'; e.textContent='Nessun file da scaricare in questa cartella.';
      card.appendChild(e);
    }
    content.appendChild(card);
  }

  secs.forEach((s,i)=>{
    const b=document.createElement('button'); b.className='navbtn'+(i===0?' active':''); b.textContent=s.name;
    b.onclick=()=>{ bar.querySelectorAll('.navbtn').forEach(x=>x.classList.remove('active')); b.classList.add('active'); renderSection(s); };
    bar.appendChild(b);
  });
  renderSection(secs[0]);
}
$('onbRefresh').onclick = loadOnboard;

// ---- Login TAK (gestione utenti TAK Server via API admin) ----
async function loadTakState(){
  let j; try{ j = await (await fetch('api/tak/state')).json(); }catch(e){ return; }
  $('takUrl').value  = j.url || '';
  $('takUser').value = j.user || '';
  $('takPassHint').textContent = j.configured ? '(salvata — lascia vuoto per mantenerla)' : '';
  $('takCfgStatus').textContent = j.configured ? 'configurata ✓' : 'da configurare';
  $('takCfgStatus').className = 'pill ' + (j.configured ? 'ok' : 'err');
}
$('takSaveCfg').onclick = async ()=>{
  const j = await (await fetch('api/tak/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({url:$('takUrl').value.trim(), user:$('takUser').value.trim(), pass:$('takPass').value})})).json();
  if(j.ok){ $('takPass').value=''; msg('Configurazione TAK salvata.','ok'); loadTakState(); }
  else msg(j.error||'Errore','err');
};
$('takVerify').onclick = async ()=>{
  $('takVerState').textContent='Verifica…'; $('takVerState').className='muted';
  const j = await (await fetch('api/tak/version')).json();
  if(j.ok){ $('takVerState').textContent='✓ Connesso — '+j.version; $('takVerState').className='ok'; }
  else { $('takVerState').textContent='✗ '+(j.error||'Errore')+(j.body?(' — '+j.body):''); $('takVerState').className='err'; $('takVerState').style.whiteSpace='pre-wrap'; }
};
async function loadTakGroups(){
  const sel=$('newGroups'); if(!sel) return;
  let j; try{ j = await (await fetch('api/tak/groups')).json(); }catch(e){ j={groups:['__ANON__']}; }
  sel.innerHTML='';
  (j.groups||['__ANON__']).forEach(g=>{ const o=document.createElement('option'); o.value=g; o.textContent=g;
    if(g==='__ANON__') o.selected=true; sel.appendChild(o); });
}
async function loadTakUsers(){
  const box=$('takUsers'); box.className='muted'; box.textContent='Caricamento…';
  let j; try{ j = await (await fetch('api/tak/users')).json(); }catch(e){ box.className='err'; box.textContent='Errore di rete.'; return; }
  if(!j.ok){ box.className='err'; box.textContent=(j.error||'Errore')+(j.body?(' — '+j.body):''); return; }
  if(!j.users || !j.users.length){ box.className='muted'; box.textContent='Nessun login trovato.'; return; }
  box.className='flist'; box.innerHTML='';
  j.users.forEach(u=>{
    const row=document.createElement('div'); row.className='frow';
    const n=document.createElement('span'); n.className='fname'; n.textContent=u; n.title=u;
    const rb=document.createElement('button'); rb.className='iconbtn dl'; rb.textContent='🔑'; rb.title='Reset password';
    rb.onclick=()=>resetTakPw(u);
    const db=document.createElement('button'); db.className='iconbtn'; db.textContent='🗑'; db.title='Elimina login';
    db.onclick=()=>delTakUser(u);
    const sp=document.createElement('span'); sp.className='sz';
    row.appendChild(n); row.appendChild(sp); row.appendChild(rb); row.appendChild(db);
    box.appendChild(row);
  });
}
$('takUsersRefresh').onclick = loadTakUsers;
$('autoPw').onchange = ()=> show('manualPwWrap', !$('autoPw').checked);
$('genPw').onclick = ()=>{ $('newPw').value = genClientPw(); };
function genClientPw(){
  const lo='abcdefghijkmnpqrstuvwxyz', up='ABCDEFGHJKLMNPQRSTUVWXYZ', di='23456789', sp='-_!@#$%^&*()+=';
  const all=lo+up+di+sp; const pick=s=>s[Math.floor(Math.random()*s.length)];
  let a=[pick(lo),pick(up),pick(di),pick(sp)];
  while(a.length<18) a.push(pick(all));
  for(let i=a.length-1;i>0;i--){ const j=Math.floor(Math.random()*(i+1)); [a[i],a[j]]=[a[j],a[i]]; }
  return a.join('');
}
function showTakCreds(title, user, pass){
  const el=$('takActionResult');
  el.className='card'; el.style.borderColor='#1f6feb';
  el.innerHTML='<div style="margin-bottom:.4rem;"><b style="color:#7ee787;">✓ '+title+'</b></div>';
  const mk=(label,val)=>{
    const d=document.createElement('div'); d.style.margin='.25rem 0';
    const s=document.createElement('span'); s.className='muted'; s.textContent=label+': ';
    const c=document.createElement('code'); c.textContent=val; c.style.fontSize='.95rem'; c.style.userSelect='all';
    const b=document.createElement('button'); b.className='iconbtn dl'; b.textContent='📋'; b.title='Copia';
    b.onclick=()=>{ navigator.clipboard.writeText(val).then(()=>msg('Copiato negli appunti.','ok')); };
    d.appendChild(s); d.appendChild(c); d.appendChild(document.createTextNode(' ')); d.appendChild(b); return d;
  };
  el.appendChild(mk('Utente', user));
  el.appendChild(mk('Password', pass));
  const note=document.createElement('div'); note.className='muted'; note.style.fontSize='.78rem'; note.style.marginTop='.3rem';
  note.textContent='Annota o copia ora la password: non sarà più recuperabile.';
  el.appendChild(note);
}
$('createUser').onclick = async ()=>{
  const username=$('newUser').value.trim();
  if(!username){ msg('Username obbligatorio.','err'); return; }
  const groups=[...$('newGroups').selectedOptions].map(o=>o.value);
  const auto=$('autoPw').checked;
  const body={ username, groups, password: auto ? '' : $('newPw').value };
  const j = await (await fetch('api/tak/user',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  if(j.ok){ showTakCreds('Login creato', j.username, j.password); $('newUser').value=''; $('newPw').value=''; loadTakUsers(); }
  else msg(j.error||'Errore creazione','err');
};
async function resetTakPw(u){
  if(!confirm('Reset password per «'+u+'»?\nVerrà generata una nuova password conforme.')) return;
  const j = await (await fetch('api/tak/password',{method:'PUT',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:u, password:''})})).json();
  if(j.ok) showTakCreds('Password reimpostata per '+j.username, j.username, j.password);
  else msg(j.error||'Errore reset','err');
}
async function delTakUser(u){
  if(!confirm('Eliminare il login «'+u+'» ?')) return;
  const j = await (await fetch('api/tak/delete',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({name:u})})).json();
  if(j.ok){ msg('Login eliminato.','ok'); loadTakUsers(); }
  else msg(j.error||'Errore eliminazione','err');
}

// ---- Aggiornamento app (GitHub) ----
let updInfo=null, updEs=null;
function updLog(t){ const f=$('updLog'); const d=document.createElement('div'); d.textContent=t; f.appendChild(d); f.scrollTop=f.scrollHeight; }
async function checkUpdate(force){
  if(force){ $('updState').textContent='Controllo su GitHub…'; $('updState').className='muted'; }
  let j;
  try{ j=await (await fetch('api/update/check'+(force?'?force=true':''))).json(); }
  catch(e){ $('updState').textContent='Controllo non riuscito.'; $('updState').className='err'; return; }
  updInfo=j;
  $('updCurrent').textContent=j.current; $('updCurrent').title=j.build||'';
  $('updMode').textContent=j.mode||'—';
  $('updRepo').textContent='github.com/'+j.repo; $('updRepo').href=j.url||('https://github.com/'+j.repo);
  renderAppVer();
  show('updNotes',false); show('updInstall',false);
  if(j.error){ $('updPill').textContent='?'; $('updState').textContent=j.error; $('updState').className='err'; return; }
  if(j.available){
    $('updPill').textContent='⬆ '+j.latest;
    $('updState').innerHTML='<b style="color:#e3a008;">Disponibile la versione '+escHtml(j.latest)+'</b>'
      +(j.canInstall?'':'<br><span class="muted">'+escHtml(j.reason||'')+'</span>');
    if(j.notes){ $('updNotes').textContent=j.notes; show('updNotes',true); }
    show('updInstall', j.canInstall && !j.running);
    if(j.running) $('updState').innerHTML+='<br><span class="muted">Aggiornamento in corso…</span>';
  } else {
    $('updPill').textContent='aggiornata ✓';
    $('updState').textContent='✓ App aggiornata (ultima versione pubblicata: '+j.latest+').'; $('updState').className='ok';
  }
}
// Versione nell'intestazione: avviso e link all'aggiornamento solo per chi può gestire l'app;
// da bloccato è solo il numero di versione (l'aggiornamento sta nella scheda riservata Accesso).
function renderAppVer(){
  const av=$('appVer'), j=updInfo, admin=canModify();
  if(!j){ return; }
  const upd=admin && !!j.available && !j.error;
  av.textContent='v'+j.current+(upd?' · ⬆ '+j.latest+' disponibile':'');
  av.classList.toggle('upd', upd);
  av.classList.toggle('nolink', !admin);
  av.title=admin?'Aggiornamento app':'';
}
function waitRestart(ver){
  const t0=Date.now();
  const tick=async ()=>{
    try{
      const j=await (await fetch('api/version',{cache:'no-store'})).json();
      if(j.version===ver){ $('updPhase').textContent='✓ Versione '+ver+' attiva. Ricarico la pagina…'; setTimeout(()=>location.reload(),1200); return; }
    }catch(e){ /* servizio in riavvio */ }
    if(Date.now()-t0>240000){
      $('updPhase').textContent='La nuova versione non risponde ancora: ricarica la pagina tra poco. Se non fosse partita, l\'app ripristina da sola la versione precedente.';
      $('updPhase').className='err'; show('updInstall',true); return;
    }
    setTimeout(tick,3000);
  };
  setTimeout(tick,4000);
}
$('updCheck').onclick=()=>checkUpdate(true);
$('diagRefresh').onclick=async ()=>{
  const el=$('diagLog'); el.textContent='Lettura…';
  try{ const j=await (await fetch('api/diag/downloads')).json();
    el.textContent = j.error ? j.error : ((j.lines||[]).join('\n') || 'Nessun evento registrato dall\'ultimo avvio.'); }
  catch(e){ el.textContent='Lettura non riuscita.'; }
};
$('appVer').onclick=(e)=>{ e.preventDefault(); if(!canModify()) return; showPage('Login'); $('updCard').scrollIntoView({behavior:'smooth'}); };
$('updInstall').onclick=async ()=>{
  if(!updInfo || !updInfo.available) return;
  if(!confirm('Scaricare e installare la versione '+updInfo.latest+'?\nL\'app verrà compilata e riavviata (circa 1-2 minuti).')) return;
  show('updInstall',false); show('updLogWrap',true); $('updLog').innerHTML='';
  $('updPhase').className='muted'; $('updPhase').textContent='Avvio…';
  if(updEs){ updEs.close(); }
  const es=new EventSource('api/update/install'); updEs=es; let finished=false;
  es.onmessage=(e)=>{
    const d=JSON.parse(e.data);
    if(d.error){ $('updPhase').textContent='Errore: '+d.error; $('updPhase').className='err'; es.close(); updEs=null;
      show('updInstall',true); return; }
    if(d.finished){ finished=true; es.close(); updEs=null; updInfo.log=d.log;
      if(d.restarting){ $('updPhase').textContent='Installazione avviata: riavvio dell\'app in corso…'; waitRestart(d.version); }
      else { $('updPhase').textContent='✓ Versione '+d.version+' installata. Riavvia l\'app per usarla.'; $('updPhase').className='ok'; }
      return; }
    if(d.dl){ $('updPhase').textContent='Scarico sorgenti… '+fmt(d.done)+(d.total>0?' / '+fmt(d.total):''); return; }
    if(d.line){ if(d.phase==='build') $('updPhase').textContent='Compilazione…'; if(d.phase==='apply') $('updPhase').textContent='Installazione…';
      updLog(d.line); return; }
  };
  es.onerror=()=>{ es.close(); updEs=null;
    if(!finished){ $('updPhase').textContent='Connessione interrotta durante l\'aggiornamento.'; $('updPhase').className='err'; show('updInstall',true); } };
};

refresh();
checkUpdate(false);
loadLocal();   // all'avvio: se c'è già un .deb in ~/Scaricati, mostralo pronto all'installazione
</script>
</body>
</html>
""";
}


// =============================================================================
//  TIPI
// =============================================================================
record Package(string Filename, string Url);
record EncryptedConfig(string Username, string Password, string? TotpSeed,
                       string? VersionFile = null, string? VersionManual = null,
                       string? AccessPasswordHash = null, string? DlDir = null,
                       string? OnboardDir = null,
                       string? TakApiUrl = null, string? TakAdminUser = null, string? TakAdminPass = null);
record OtpEntry(string Secret, string Name, string Issuer);
record CredsDto(string? Username, string? Password);
record TextDto(string? Text);
record OtpDto(string? Code);
record InstalledDto(string? Version, string? Path);
record AuthDto(string? Password);
record NameDto(string? Name);
record LoadoutDelDto(string? Product, string? Name);
record LoadoutVerDelDto(string? Product, string? Version, bool? KeepLatest);
record TakConfigDto(string? Url, string? User, string? Pass);
record TakUserDto(string? Username, string? Password, string[]? Groups);
record ProtectDto(string? Password, string? Email);
record ResetDto(string? Code, string? NewPassword);
record Protection(string Salt, string Hash, int Iter, string? Email,
                  string? ResetSalt, string? ResetHash, long ResetExpiresUnix);
