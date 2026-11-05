using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// The ceremony outcome: the public certificate plus one encrypted backup per
/// custodian, in custodian order (index 0 is custodian 1).
/// </summary>
public sealed record RootCaResult(
    string CertificatePem,
    IReadOnlyList<string> EncryptedKeyBackups,
    string ThumbprintSha256,
    DateTimeOffset NotBeforeUtc,
    DateTimeOffset NotAfterUtc);

public static class CeremonyOperations
{
    // Named here rather than inline so the ceremony record reports exactly
    // what the code used: changing a parameter changes the record with it.
    internal const string RootKeyCurveName = "nistP384";
    internal const string RootSignatureAlgorithmName = "ECDSA-SHA384";
    internal const string BackupCipherName = "AES-256-CBC";
    internal const string BackupKdfName = "PBKDF2-HMAC-SHA384";
    internal const int BackupKdfIterations = 600_000;

    /// <summary>Default and minimum number of custody copies (spec P13).</summary>
    public const int DefaultCustodians = 2;

    public const int MinimumCustodians = 2;

    /// <summary>
    /// OFFLINE root CA generation (spec section 10.1, runbook 01): EC P-384,
    /// ECDSA-SHA384 self-signed, CA:true, keyCertSign|cRLSign. Produces two
    /// passphrase-encrypted PKCS#8 backups (AES-256-CBC, PBKDF2/SHA-384,
    /// 600k iterations), one per custodian, and verifies both decrypt and
    /// match the certificate before returning.
    /// </summary>
    public static RootCaResult CreateRootCa(
        string subjectName,
        int validityYears,
        IReadOnlyList<string> custodianPassphrases,
        DateTimeOffset nowUtc)
    {
        // Two is the default and the floor: a single copy is the single point
        // of failure the whole scheme exists to remove. More copies survive
        // more loss, at the cost of one more person who can act alone (P13).
        if (custodianPassphrases.Count < MinimumCustodians)
        {
            throw new ArgumentException(
                $"A ceremony needs at least {MinimumCustodians} custodians; {custodianPassphrases.Count} given.",
                nameof(custodianPassphrases));
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(
            new X500DistinguishedName(subjectName), key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var notBefore = nowUtc.AddMinutes(-5);
        var notAfter = nowUtc.AddYears(validityYears);
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);

        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA384, BackupKdfIterations);
        var backups = new List<string>(custodianPassphrases.Count);
        foreach (var passphrase in custodianPassphrases)
        {
            var backup = key.ExportEncryptedPkcs8PrivateKeyPem(passphrase, pbe);

            // Verify each backup decrypts and carries the certificate's key
            // before anyone leaves the ceremony (runbook 01, automated).
            VerifyBackup(backup, passphrase, certificate);
            backups.Add(backup);
        }

        return new RootCaResult(
            certificate.ExportCertificatePem(),
            backups,
            Convert.ToHexString(SHA256.HashData(certificate.RawData)),
            notBefore,
            notAfter);
    }

    /// <summary>
    /// Annual custodian drill (runbook 01): proves a custodian's medium and
    /// passphrase still open the backup and that it matches the root
    /// certificate. Returns the certificate thumbprint for the record sheet.
    /// Never writes or returns key material.
    /// </summary>
    public static string VerifyRootBackup(
        string encryptedKeyPem,
        ReadOnlySpan<char> passphrase,
        string rootCertificatePem)
    {
        using var certificate = X509Certificate2.CreateFromPem(rootCertificatePem);
        VerifyBackup(encryptedKeyPem, passphrase, certificate);
        return Convert.ToHexString(SHA256.HashData(certificate.RawData));
    }

    private static void VerifyBackup(string encryptedKeyPem, ReadOnlySpan<char> passphrase, X509Certificate2 certificate)
    {
        using var restored = ECDsa.Create();
        restored.ImportFromEncryptedPem(encryptedKeyPem, passphrase);
        using var certificateKey = certificate.GetECDsaPublicKey()!;
        if (!restored.ExportSubjectPublicKeyInfo().AsSpan()
                .SequenceEqual(certificateKey.ExportSubjectPublicKeyInfo()))
        {
            throw new CryptographicException("Backup verification failed: restored key does not match the certificate.");
        }
    }

    /// <summary>
    /// Re-encrypts a surviving custodian backup under a new passphrase, so a
    /// custody path lost to a dead medium, a forgotten passphrase or a
    /// departed custodian can be rebuilt (runbook 01). After any recovery the
    /// scheme is down to a single path, one failure from total loss.
    ///
    /// The key is decrypted and re-encrypted in memory only: it is never
    /// written anywhere in the clear, which is the difference between this and
    /// doing it by hand with two OpenSSL commands and a temporary file.
    /// </summary>
    /// <param name="certificatePemToVerify">
    /// When given, the backup must be the key of this certificate. Guards
    /// against rebuilding a path around the wrong file.
    /// </param>
    public static string RewrapBackup(
        string encryptedKeyPem,
        ReadOnlySpan<char> currentPassphrase,
        ReadOnlySpan<char> newPassphrase,
        string? certificatePemToVerify = null)
    {
        using var key = ECDsa.Create();
        key.ImportFromEncryptedPem(encryptedKeyPem, currentPassphrase);

        if (certificatePemToVerify is not null)
        {
            using var certificate = X509Certificate2.CreateFromPem(certificatePemToVerify);
            using var certificateKey = certificate.GetECDsaPublicKey()
                ?? throw new InvalidOperationException("The certificate does not carry an EC public key.");
            if (!certificateKey.ExportSubjectPublicKeyInfo().AsSpan()
                    .SequenceEqual(key.ExportSubjectPublicKeyInfo()))
            {
                throw new InvalidOperationException(
                    "This backup does not match the certificate provided: it holds a different key.");
            }
        }

        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA384, BackupKdfIterations);
        var rewrapped = key.ExportEncryptedPkcs8PrivateKeyPem(newPassphrase, pbe);

        // Same guarantee the ceremony gives: the new backup is verified to
        // decrypt and to carry the same key before it is handed back.
        using var check = ECDsa.Create();
        check.ImportFromEncryptedPem(rewrapped, newPassphrase);
        if (!check.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
        {
            throw new CryptographicException("Rewrap verification failed: the new backup does not hold the original key.");
        }

        return rewrapped;
    }

    /// <summary>Builds the intermediate CSR over an externally-held key via a signature generator (the ISigner seam, spec section 10.2).</summary>
    public static string BuildIntermediateCsr(PublicKey publicKey, X509SignatureGenerator generator, string subjectName)
    {
        var request = new CertificateRequest(
            new X500DistinguishedName(subjectName),
            publicKey,
            HashAlgorithmName.SHA256);
        var der = request.CreateSigningRequest(generator);
        return new string(PemEncoding.Write("CERTIFICATE REQUEST", der));
    }

    /// <summary>
    /// OFFLINE: signs the intermediate CSR with the root key
    /// (spec section 10.2): ~5y validity, CA:true pathlen:0.
    /// </summary>
    public static string SignIntermediate(
        string csrPem,
        string rootCertificatePem,
        string encryptedRootKeyPem,
        ReadOnlySpan<char> passphrase,
        int validityYears,
        DateTimeOffset nowUtc)
    {
        using var rootKey = ECDsa.Create();
        rootKey.ImportFromEncryptedPem(encryptedRootKeyPem, passphrase);
        using var rootCertificate = X509Certificate2.CreateFromPem(rootCertificatePem);

        using var rootPublicKey = rootCertificate.GetECDsaPublicKey()
            ?? throw new InvalidOperationException("Root certificate does not carry an EC public key.");
        if (!rootPublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(
                rootKey.ExportSubjectPublicKeyInfo()))
        {
            throw new InvalidOperationException("The provided key does not match the root certificate.");
        }

        var csrDer = DecodeCsrPem(csrPem);
        var loaded = CertificateRequest.LoadSigningRequest(
            csrDer, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);

        var request = new CertificateRequest(loaded.SubjectName, loaded.PublicKey, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(loaded.PublicKey, false));
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCertificate, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        var serial = NewSerial();
        using var certificate = request.Create(
            rootCertificate.SubjectName,
            X509SignatureGenerator.CreateForECDsa(rootKey),
            nowUtc.AddMinutes(-5),
            nowUtc.AddYears(validityYears),
            serial);

        return certificate.ExportCertificatePem();
    }

    /// <summary>
    /// Station mTLS service-access credential (spec sections 7.1, 10.4):
    /// self-signed clientAuth certificate whose SHA-256 thumbprint goes into
    /// the instance's client allowlist. Deliberately NOT issued from the
    /// device intermediate.
    /// </summary>
    public static (string CertificatePem, string PrivateKeyPem, byte[] Pfx, string ThumbprintSha256) CreateStationCredential(
        string subjectName,
        int validityDays,
        ReadOnlySpan<char> pfxPassphrase,
        DateTimeOffset nowUtc)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            new X500DistinguishedName(subjectName), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.2")], critical: false)); // clientAuth

        using var certificate = request.CreateSelfSigned(nowUtc.AddMinutes(-5), nowUtc.AddDays(validityDays));

        var thumbprint = Convert.ToHexString(SHA256.HashData(certificate.RawData));
        var pfx = certificate.Export(X509ContentType.Pfx, new string(pfxPassphrase));
        return (certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem(), pfx, thumbprint);
    }

    private static byte[] DecodeCsrPem(string csrPem)
    {
        var fields = PemEncoding.Find(csrPem);
        var label = csrPem[fields.Label];
        if (label != "CERTIFICATE REQUEST" && label != "NEW CERTIFICATE REQUEST")
        {
            throw new InvalidOperationException($"Expected a CERTIFICATE REQUEST PEM, found '{label}'.");
        }

        return Convert.FromBase64String(csrPem[fields.Base64Data].ToString());
    }

    private static byte[] NewSerial()
    {
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        serial[0] |= 0x01;
        return serial;
    }
}
