using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Issuance;

public class CertificateIssuerTests : IDisposable
{
    private static readonly ProfileDefinition Profile = new()
    {
        KeyType = "EC-P256",
        ValidityDays = 365,
        Eku = ["clientAuth"],
        CnPattern = "^[a-z0-9-]{1,64}$",
        SubjectAttributesAllowed = ["O", "C", "serialNumber"],
    };

    private readonly EphemeralSigner _signer = EphemeralSigner.CreateTestChain();

    public void Dispose() => _signer.Dispose();

    private IssuedCertificateData IssueFor(string csrPem, DateTimeOffset? now = null)
    {
        var intake = CsrIntakeValidator.Validate(csrPem, Profile);
        Assert.True(intake.IsValid, intake.Violation?.Detail);
        return CertificateIssuer.Issue(intake.Csr!, Profile, _signer, now ?? DateTimeOffset.UtcNow);
    }

    [Fact]
    public void Issued_certificate_chains_to_the_test_root()
    {
        var issued = IssueFor(TestCsr.EcP256Pem("CN=device-0001"));

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_signer.RootCertificate);
        chain.ChainPolicy.ExtraStore.Add(_signer.IssuerCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

        var valid = chain.Build(issued.Certificate);

        Assert.True(valid, string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
        Assert.Equal(3, chain.ChainElements.Count);
    }

    [Fact]
    public void Issued_certificate_has_imposed_extensions_only()
    {
        var issued = IssueFor(TestCsr.WithRequestedExtensionsPem("CN=device-0002"));
        var cert = issued.Certificate;

        var basicConstraints = cert.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.False(basicConstraints.CertificateAuthority); // CSR asked CA:true — ignored
        Assert.True(basicConstraints.Critical);

        var keyUsage = cert.Extensions.OfType<X509KeyUsageExtension>().Single();
        Assert.Equal(X509KeyUsageFlags.DigitalSignature, keyUsage.KeyUsages);
        Assert.True(keyUsage.Critical);

        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        var ekuOids = eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToList();
        Assert.Equal(["1.3.6.1.5.5.7.3.2"], ekuOids); // clientAuth only — CSR's serverAuth ignored

        Assert.Single(cert.Extensions.OfType<X509SubjectKeyIdentifierExtension>());
        Assert.Single(cert.Extensions.OfType<X509AuthorityKeyIdentifierExtension>());
    }

    [Fact]
    public void Aki_links_to_issuer_ski()
    {
        var issued = IssueFor(TestCsr.EcP256Pem("CN=device-0003"));

        var aki = issued.Certificate.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().Single();
        var issuerSki = _signer.IssuerCertificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single();

        Assert.Equal(issuerSki.SubjectKeyIdentifier, Convert.ToHexString(aki.KeyIdentifier!.Value.Span));
    }

    [Fact]
    public void Subject_is_cn_plus_retained_attributes_only()
    {
        var pem = TestCsr.SubjectWithAttributes("device-0004",
            [("2.5.4.10", "Acme"), ("2.5.4.11", "DroppedUnit")]);
        var issued = IssueFor(pem);

        var subject = issued.Certificate.SubjectName.Decode(X500DistinguishedNameFlags.UseNewLines);
        Assert.Contains("CN=device-0004", subject);
        Assert.Contains("O=Acme", subject);
        Assert.DoesNotContain("OU=", subject);
    }

    [Fact]
    public void Validity_window_is_clock_skew_tolerant()
    {
        var now = new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero);
        var issued = IssueFor(TestCsr.EcP256Pem("CN=device-0005"), now);

        Assert.Equal(now.AddMinutes(-5).UtcDateTime, issued.Certificate.NotBefore.ToUniversalTime());
        Assert.Equal(now.AddDays(365).UtcDateTime, issued.Certificate.NotAfter.ToUniversalTime());
    }

    [Fact]
    public void Signature_algorithm_is_ecdsa_sha256()
    {
        var issued = IssueFor(TestCsr.EcP256Pem("CN=device-0006"));

        Assert.Equal("1.2.840.10045.4.3.2", issued.Certificate.SignatureAlgorithm.Value);
    }

    [Fact]
    public void Serials_are_16_bytes_positive_and_unique()
    {
        var serials = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            var issued = IssueFor(TestCsr.EcP256Pem($"CN=device-serial-{i}"));

            Assert.Equal(32, issued.SerialNumberHex.Length); // 16 octets
            var first = Convert.FromHexString(issued.SerialNumberHex)[0];
            Assert.True((first & 0x80) == 0, "serial must be a positive INTEGER");
            Assert.True(serials.Add(issued.SerialNumberHex), "serial collision");
        }
    }

    [Fact]
    public void Fingerprint_matches_sha256_of_der()
    {
        var issued = IssueFor(TestCsr.EcP256Pem("CN=device-0007"));

        var expected = Convert.ToHexString(SHA256.HashData(issued.Certificate.RawData));
        Assert.Equal(expected, issued.FingerprintSha256);
    }

    [Fact]
    public void Certificate_public_key_matches_csr_key()
    {
        var (pem, key) = TestCsr.EcP256("CN=device-0008");
        using var _ = key;
        var issued = IssueFor(pem);

        using var certKey = issued.Certificate.GetECDsaPublicKey()!;
        Assert.Equal(
            key.ExportSubjectPublicKeyInfo(),
            certKey.ExportSubjectPublicKeyInfo());
    }
}
