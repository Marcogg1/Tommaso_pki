using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

public class CeremonyOperationsTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 1, 12, 0, 0, TimeSpan.Zero);

    private static (string CertPem, string EncryptedKeyPem) CreateOfflineRoot(string passphrase)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Offline Root CA,O=Test,C=IT"), rootKey, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var cert = request.CreateSelfSigned(Now.AddMinutes(-5), Now.AddYears(20));

        var encryptedKey = rootKey.ExportEncryptedPkcs8PrivateKeyPem(
            passphrase,
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA384, 1000));
        return (cert.ExportCertificatePem(), encryptedKey);
    }

    private static string CreateIntermediateCsr(out ECDsa key)
    {
        key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Issuing CA,O=Test,C=IT"), key, HashAlgorithmName.SHA256);
        return CeremonyOperations.BuildIntermediateCsr(
            request.PublicKey, X509SignatureGenerator.CreateForECDsa(key), "CN=Test Issuing CA,O=Test,C=IT");
    }

    [Fact]
    public void Offline_intermediate_signing_produces_a_valid_ca_certificate()
    {
        var (rootPem, rootKeyPem) = CreateOfflineRoot("correct horse battery staple");
        var csrPem = CreateIntermediateCsr(out var intermediateKey);
        using var _ = intermediateKey;

        var intermediatePem = CeremonyOperations.SignIntermediate(
            csrPem, rootPem, rootKeyPem, "correct horse battery staple", validityYears: 5, Now);

        using var intermediate = X509Certificate2.CreateFromPem(intermediatePem);
        using var root = X509Certificate2.CreateFromPem(rootPem);

        var basicConstraints = intermediate.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(basicConstraints.CertificateAuthority);
        Assert.True(basicConstraints.HasPathLengthConstraint);
        Assert.Equal(0, basicConstraints.PathLengthConstraint);
        Assert.True(basicConstraints.Critical);

        var keyUsage = intermediate.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));

        Assert.Equal(Now.AddMinutes(-5).UtcDateTime, intermediate.NotBefore.ToUniversalTime());
        Assert.Equal(Now.AddYears(5).UtcDateTime, intermediate.NotAfter.ToUniversalTime());
        Assert.Equal(root.SubjectName.Name, intermediate.IssuerName.Name);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        // An intermediate with KeyCertSign usage validates as an end entity of the root here.
        Assert.True(chain.Build(intermediate), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }

    [Fact]
    public void Wrong_passphrase_is_rejected()
    {
        var (rootPem, rootKeyPem) = CreateOfflineRoot("correct horse battery staple");
        var csrPem = CreateIntermediateCsr(out var key);
        using var _ = key;

        Assert.ThrowsAny<CryptographicException>(() =>
            CeremonyOperations.SignIntermediate(csrPem, rootPem, rootKeyPem, "wrong", 5, Now));
    }

    [Fact]
    public void Mismatched_root_key_and_certificate_are_rejected()
    {
        var (rootPem, _) = CreateOfflineRoot("pass-one-1234567");
        var (_, otherKeyPem) = CreateOfflineRoot("pass-two-1234567");
        var csrPem = CreateIntermediateCsr(out var key);
        using var _ = key;

        var ex = Assert.Throws<InvalidOperationException>(() =>
            CeremonyOperations.SignIntermediate(csrPem, rootPem, otherKeyPem, "pass-two-1234567", 5, Now));
        Assert.Contains("does not match", ex.Message);
    }

    [Fact]
    public void New_root_produces_valid_p384_ca_with_verified_custodian_backups()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Test Root CA,O=Test,C=IT", 20, ["custodian-one-passphrase!", "custodian-two-passphrase!"], Now);

        using var cert = X509Certificate2.CreateFromPem(result.CertificatePem);
        Assert.Equal(cert.SubjectName.Name, cert.IssuerName.Name); // self-signed
        Assert.Equal("1.2.840.10045.4.3.3", cert.SignatureAlgorithm.Value); // ECDSA-SHA384
        var basicConstraints = cert.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(basicConstraints.CertificateAuthority);
        Assert.True(basicConstraints.Critical);
        var keyUsage = cert.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));
        Assert.Equal(Now.AddYears(20).UtcDateTime, cert.NotAfter.ToUniversalTime());

        using var certKey = cert.GetECDsaPublicKey()!;
        Assert.Equal(384, certKey.KeySize);

        // Each custodian backup decrypts with its own passphrase and matches the certificate key.
        foreach (var (backup, passphrase) in new[]
                 {
                     (result.EncryptedKeyBackups[0], "custodian-one-passphrase!"),
                     (result.EncryptedKeyBackups[1], "custodian-two-passphrase!"),
                 })
        {
            using var restored = ECDsa.Create();
            restored.ImportFromEncryptedPem(backup, passphrase);
            Assert.Equal(certKey.ExportSubjectPublicKeyInfo(), restored.ExportSubjectPublicKeyInfo());
        }

        // Cross-passphrase must fail.
        using var wrong = ECDsa.Create();
        Assert.ThrowsAny<CryptographicException>(() =>
            wrong.ImportFromEncryptedPem(result.EncryptedKeyBackups[0], "custodian-two-passphrase!"));

        Assert.Equal(Convert.ToHexString(SHA256.HashData(cert.RawData)), result.ThumbprintSha256);
    }

    [Fact]
    public void New_root_output_signs_an_intermediate_end_to_end()
    {
        // The full offline path: new-root output feeds sign-intermediate.
        var root = CeremonyOperations.CreateRootCa("CN=E2E Root CA,O=Test,C=IT", 20, ["passphrase-for-custodian-1", "passphrase-for-custodian-2"], Now);
        var csrPem = CreateIntermediateCsr(out var key);
        using var _ = key;

        var intermediatePem = CeremonyOperations.SignIntermediate(
            csrPem, root.CertificatePem, root.EncryptedKeyBackups[1], "passphrase-for-custodian-2", 5, Now);

        using var intermediate = X509Certificate2.CreateFromPem(intermediatePem);
        using var rootCert = X509Certificate2.CreateFromPem(root.CertificatePem);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(rootCert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        Assert.True(chain.Build(intermediate), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }

    [Fact]
    public void Station_credential_is_self_signed_client_auth_with_stable_thumbprint()
    {
        var (certPem, keyPem, pfx, thumbprint) =
            CeremonyOperations.CreateStationCredential("CN=station-contractor-01", 730, "pfx-pass", Now);

        using var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        Assert.Equal(cert.SubjectName.Name, cert.IssuerName.Name); // self-signed (service-access credential, spec §7.1)
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        Assert.Contains("1.3.6.1.5.5.7.3.2", eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Select(o => o.Value));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(cert.RawData)), thumbprint);
        Assert.NotEmpty(pfx);

        using var fromPfx = X509CertificateLoader.LoadPkcs12(pfx, "pfx-pass");
        Assert.Equal(thumbprint, Convert.ToHexString(SHA256.HashData(fromPfx.RawData)));
    }
}
