using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Ledger;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Persistence;

/// <summary>
/// When the database rejects an insert, the service re-reads to find out who
/// won the race. Under load the read by CN can run before the winning row is
/// visible and the read by key fingerprint after it - and the outcome must not
/// depend on which read got there first. This reproduces that state directly
/// rather than waiting for a machine busy enough to produce it.
/// </summary>
public class LedgerRaceClassificationTests : IDisposable
{
    private readonly EphemeralSigner _signer = EphemeralSigner.CreateTestChain();

    public void Dispose() => _signer.Dispose();

    private static readonly PkiOptions Options = PkiConfigurationLoader.Normalize(new PkiOptions
    {
        Profiles = new Dictionary<string, ProfileDefinition>(StringComparer.Ordinal)
        {
            ["device-cloud-identity"] = new() { ValidityDays = 365 },
        },
        Clients =
        [
            new ClientDefinition
            {
                Name = "backend-workload",
                Auth = new ClientAuthDefinition { Type = "entra", AppId = "app-1" },
                Profiles = ["device-cloud-identity"],
                DailyQuota = 1000,
            },
        ],
    });

    /// <summary>
    /// A ledger that has already been won: the insert is rejected, the lookup
    /// by CN has not caught up yet, and the lookup by key fingerprint has.
    /// </summary>
    private sealed class RaceLostLedger(IssuedCertificateRecord winner) : IIssuanceLedger
    {
        public Task<IssuedCertificateRecord?> FindLiveByCnAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
            => Task.FromResult<IssuedCertificateRecord?>(null);

        public Task<IssuedCertificateRecord?> FindLiveByKeyFingerprintAsync(string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
            => Task.FromResult<IssuedCertificateRecord?>(
                publicKeyFingerprint == winner.PublicKeyFingerprint ? winner : null);

        public Task ExpireStaleAsync(string profile, string cn, string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task InsertAsync(IssuedCertificateRecord record, CancellationToken ct = default)
            => throw new LedgerUniquenessException("live uniqueness index rejected the row");

        public Task<IssuedCertificateRecord?> GetBySerialAsync(string serialNumber, CancellationToken ct = default)
            => Task.FromResult<IssuedCertificateRecord?>(null);

        public Task<IReadOnlyList<IssuedCertificateRecord>> QueryAsync(CertificateQuery query, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<IssuedCertificateRecord>>([]);

        public Task<IssuedCertificateRecord?> RevokeAsync(RevocationRequest request, CancellationToken ct = default)
            => Task.FromResult<IssuedCertificateRecord?>(null);

        public Task<int> CountIssuedTodayAsync(string clientName, DateOnly utcDay, CancellationToken ct = default)
            => Task.FromResult(0);
    }

    private sealed class NoAuthorizations : IAuthorizationStore
    {
        public Task<AuthorizationEntry?> FindValidEntryAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
            => Task.FromResult<AuthorizationEntry?>(null);

        public Task MarkConsumedAsync(long id, string serialNumber, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuthorizationEntry>> GetByProfileAsync(string profile, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuthorizationEntry>>([]);

        public Task ReplaceAsync(string profile, IReadOnlyList<AuthorizationEntry> entries, CancellationToken ct = default)
            => Task.CompletedTask;
    }

    private sealed class NullAudit : IAuditLog
    {
        public Task WriteAsync(AuditEvent auditEvent, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuditEvent>> QueryAsync(DateTimeOffset? from, DateTimeOffset? to, string? action, int skip, int take, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditEvent>>([]);
    }

    private async Task<SignOutcome> SignLosingTheRaceAsync(string csrPem, IssuedCertificateRecord winner)
    {
        var service = new IssuanceService(
            Options, _signer, new RaceLostLedger(winner), new NoAuthorizations(), new NullAudit(), TimeProvider.System);
        var caller = new CallerContext("backend-workload", "app-1", Options.Clients[0]);
        return await service.SignAsync(new SignRequestModel("device-cloud-identity", csrPem, null), caller);
    }

    /// <summary>The key fingerprint the service will compute for this CSR.</summary>
    private static string FingerprintOf(string csrPem)
        => CsrIntakeValidator.Validate(csrPem, Options.Profiles["device-cloud-identity"]).Csr!.PublicKeyFingerprintSha256;

    private static IssuedCertificateRecord Winner(string cn, string keyFingerprint, string profile = "device-cloud-identity")
        => new()
        {
            Profile = profile,
            Cn = cn,
            SerialNumber = "00AA",
            FingerprintSha256 = "FF",
            PublicKeyFingerprint = keyFingerprint,
            Subject = $"CN={cn}",
            NotBeforeUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
            NotAfterUtc = DateTimeOffset.UtcNow.AddYears(1),
            Status = CertificateStatus.Issued,
            IssuedAtUtc = DateTimeOffset.UtcNow,
            ClientName = "backend-workload",
            CallerIdentity = "app-1",
            CertificatePem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
            ChainPem = "",
        };

    [Fact]
    public async Task Losing_the_race_to_an_identical_request_is_an_idempotent_hit()
    {
        // The retry case P9 exists for: same CN, same key. Answering 409
        // key_already_bound here tells the caller their key belongs to another
        // CN while naming that same CN, and stops a production line for what
        // is a successful, already-issued certificate.
        var (pem, key) = TestCsr.EcP256("CN=race-classify");
        using var _ = key;
        var fingerprint = FingerprintOf(pem);

        var outcome = await SignLosingTheRaceAsync(pem, Winner("race-classify", fingerprint));

        var hit = Assert.IsType<SignOutcome.IdempotentHit>(outcome);
        Assert.Equal("race-classify", hit.Record.Cn);
    }

    [Fact]
    public async Task Losing_the_race_to_a_different_cn_on_the_same_key_is_still_a_conflict()
    {
        // The genuine key_already_bound case must keep working: one key may
        // back at most one live certificate (spec section 6.3).
        var (pem, key) = TestCsr.EcP256("CN=race-mine");
        using var _ = key;
        var fingerprint = FingerprintOf(pem);

        var outcome = await SignLosingTheRaceAsync(pem, Winner("someone-else", fingerprint));

        var bound = Assert.IsType<SignOutcome.KeyAlreadyBound>(outcome);
        Assert.Equal("race-mine", bound.Cn);
        Assert.Equal("someone-else", bound.ExistingCn);
    }

    [Fact]
    public async Task Losing_the_race_to_the_same_cn_in_another_profile_is_still_a_conflict()
    {
        // Same CN but a different profile is a different certificate, so the
        // key really is bound elsewhere.
        var (pem, key) = TestCsr.EcP256("CN=race-profile");
        using var _ = key;
        var fingerprint = FingerprintOf(pem);

        var outcome = await SignLosingTheRaceAsync(pem, Winner("race-profile", fingerprint, profile: "another-profile"));

        Assert.IsType<SignOutcome.KeyAlreadyBound>(outcome);
    }
}
