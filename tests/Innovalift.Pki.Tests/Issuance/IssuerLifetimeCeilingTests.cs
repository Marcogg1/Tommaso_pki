using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Tests.TestHelpers;
using Microsoft.Extensions.Logging;

namespace Innovalift.Pki.Tests.Issuance;

/// <summary>
/// A leaf must never outlive the CA that signed it. DPS rebuilds and validates
/// the whole chain at every (re)provisioning, so a leaf still inside its own
/// window but past the intermediate's notAfter is dead in the field while
/// looking perfectly valid at issuance time. The intermediate is the ceiling.
/// </summary>
public class IssuerLifetimeCeilingTests
{
    private static readonly ProfileDefinition FiveYearProfile = new()
    {
        KeyType = "EC-P256",
        ValidityDays = 1825,
        Eku = ["clientAuth"],
    };

    private static IssuedCertificateData Issue(
        ISigner signer, ProfileDefinition profile, DateTimeOffset now, ILogger? logger = null)
    {
        var intake = CsrIntakeValidator.Validate(TestCsr.EcP256Pem("CN=device-ceiling"), profile);
        Assert.True(intake.IsValid, intake.Violation?.Detail);
        return CertificateIssuer.Issue(intake.Csr!, profile, signer, now, logger);
    }

    [Fact]
    public void Leaf_is_clamped_to_one_day_before_the_issuing_ca_expires()
    {
        // Intermediate outlived by the profile: 30 days of issuer against 1825
        // days of requested validity.
        using var signer = EphemeralSigner.CreateTestChain(intermediateLifetime: TimeSpan.FromDays(30));
        var now = DateTimeOffset.UtcNow;

        var issued = Issue(signer, FiveYearProfile, now);

        var issuerNotAfter = signer.IssuerCertificate.NotAfter.ToUniversalTime();
        var leafNotAfter = issued.Certificate.NotAfter.ToUniversalTime();

        Assert.True(leafNotAfter < issuerNotAfter, "leaf must not outlive its issuer");
        Assert.Equal(issuerNotAfter.AddDays(-1), leafNotAfter, TimeSpan.FromSeconds(1));
        Assert.True(leafNotAfter < now.AddDays(FiveYearProfile.ValidityDays).UtcDateTime);
    }

    [Fact]
    public void A_clamped_leaf_still_chains_to_the_root()
    {
        using var signer = EphemeralSigner.CreateTestChain(intermediateLifetime: TimeSpan.FromDays(30));

        var issued = Issue(signer, FiveYearProfile, DateTimeOffset.UtcNow);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(signer.RootCertificate);
        chain.ChainPolicy.ExtraStore.Add(signer.IssuerCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

        Assert.True(
            chain.Build(issued.Certificate),
            string.Join("; ", chain.ChainStatus.Select(status => status.StatusInformation)));
    }

    [Fact]
    public void The_clamp_is_recorded_at_information_level()
    {
        using var signer = EphemeralSigner.CreateTestChain(intermediateLifetime: TimeSpan.FromDays(30));
        var logger = new CapturingLogger();

        Issue(signer, FiveYearProfile, DateTimeOffset.UtcNow, logger);

        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains("clamped", entry.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("device-ceiling", entry.Message);
    }

    [Fact]
    public void A_profile_inside_the_issuer_lifetime_is_left_alone_and_logs_nothing()
    {
        // Default ephemeral intermediate lives five years; ask for one.
        using var signer = EphemeralSigner.CreateTestChain();
        var profile = FiveYearProfile with { ValidityDays = 365 };
        var now = new DateTimeOffset(2026, 9, 8, 12, 0, 0, TimeSpan.Zero);
        var logger = new CapturingLogger();

        var issued = Issue(signer, profile, now, logger);

        Assert.Equal(now.AddDays(365).UtcDateTime, issued.Certificate.NotAfter.ToUniversalTime());
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public void An_issuing_ca_at_the_end_of_its_life_fails_loudly_instead_of_issuing()
    {
        // Less than the one-day margin left: no usable certificate exists, and
        // returning one anyway would hand the line a certificate that no
        // consumer accepts, with nothing pointing at why.
        using var signer = EphemeralSigner.CreateTestChain(intermediateLifetime: TimeSpan.FromHours(6));

        var exception = Assert.Throws<InvalidOperationException>(
            () => Issue(signer, FiveYearProfile, DateTimeOffset.UtcNow));

        Assert.Contains("Ephemeral Test Issuing CA", exception.Message);
        Assert.Contains("runbook 02", exception.Message);
    }
}
