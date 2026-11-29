// =============================================================================
//  Certs — CA privata e persistente del TAK Updater.
//
//  Prima il certificato HTTPS era autofirmato e rigenerato a ogni avvio: nessun
//  client poteva fidarsene in modo stabile. Ora c'è una CA ("TAK Updater CA",
//  ~/.takupdater/ca.pfx, valida 15 anni) che firma a ogni avvio il certificato
//  del server (con gli IP attuali). Basta far fidare i client della CA una volta:
//    • ATAK: App Mgmt → «Update Server CA» → truststore .p12 (password atakatak)
//    • Android/PC: installazione del certificato .crt
// =============================================================================
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

static partial class Engine
{
    public const string TruststorePassword = "atakatak";
    static string CaPath => Path.Combine(Path.GetDirectoryName(ConfigPath)!, "ca.pfx");
    static X509Certificate2? _ca;

    static X509Certificate2 LoadOrCreateCa()
    {
        if (_ca is not null) return _ca;
        if (File.Exists(CaPath))
        {
            try
            {
                var c = new X509Certificate2(File.ReadAllBytes(CaPath), (string?)null, X509KeyStorageFlags.Exportable);
                if (c.HasPrivateKey && c.NotAfter > DateTime.Now.AddDays(30)) return _ca = c;
            }
            catch { }
        }
        using var rsa = RSA.Create(3072);
        var req = new CertificateRequest("CN=TAK Updater CA, O=TAK Updater", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var ca = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(15));
        var pfx = ca.Export(X509ContentType.Pfx);
        File.WriteAllBytes(CaPath, pfx);
        if (!OperatingSystem.IsWindows())
            try { File.SetUnixFileMode(CaPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
        Console.WriteLine($"[✓] Creata la CA del TAK Updater: {CaPath}");
        return _ca = new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.Exportable);
    }

    // Certificato del server firmato dalla CA (SAN: localhost, nome macchina, IP locali).
    static X509Certificate2 BuildServerCert()
    {
        var ca = LoadOrCreateCa();
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=takupdater", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        try { san.AddDnsName(Environment.MachineName); } catch { }
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        foreach (var ip in LocalIPv4()) san.AddIpAddress(ip);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));

        var notAfter = DateTimeOffset.UtcNow.AddDays(825);   // limite accettato dai browser
        if (notAfter > ca.NotAfter) notAfter = ca.NotAfter.AddDays(-1);
        var serial = RandomNumberGenerator.GetBytes(16); serial[0] &= 0x7f;
        using var leaf = req.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), notAfter, serial);
        using var withKey = leaf.CopyWithPrivateKey(rsa);
        // Export/reimport in PFX: serve a Kestrel per usare la chiave privata.
        return new X509Certificate2(withKey.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
    }

    // ── Download pubblici della CA ──────────────────────────────────────────────
    public static IResult CaCertPem() =>
        DownloadBytes(System.Text.Encoding.ASCII.GetBytes(LoadOrCreateCa().ExportCertificatePem() + "\n"),
                      "application/x-x509-ca-cert", "TAK-Updater-CA.crt");

    public static IResult CaTruststore()
    {
        // generato una volta: l'export PKCS12 usa sale casuale, una ripresa deve avere gli stessi byte
        var data = Generated("truststore", () =>
            new X509Certificate2Collection(new X509Certificate2(LoadOrCreateCa().RawData))
                .Export(X509ContentType.Pkcs12, TruststorePassword)!);
        return DownloadBytes(data, "application/x-pkcs12", "TAK-Updater-truststore.p12");
    }
}
