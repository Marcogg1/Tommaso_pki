using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Ledger;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Issuance;

public sealed class TestTimeProvider : TimeProvider
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 9, 1, 10, 0, 0, TimeSpan.Zero);
    public override DateTimeOffset GetUtcNow() => UtcNow;
}

public class IssuanceServiceTests : IDisposable
{
    private readonly EphemeralSigner _signer = EphemeralSigner.CreateTestChain();
    private readonly InMemoryLedger _ledger = new();
    private readonly InMemoryAuthorizationStore _authStore = new();
    private readonly InMemoryAuditLog _audit = new();
    private readonly TestTimeProvider _time = new();
    private readonly PkiOptions _options;
    private readonly IssuanceService _service;
    private readonly CallerContext _backend;
    private readonly CallerContext _station;

    public IssuanceServiceTests()
    {
        _options = PkiConfigurationLoader.Normalize(new PkiOptions
        {
            Profiles = new Dictionary<string, ProfileDefinition>(StringComparer.Ordinal)
            {
                ["device-cloud-identity"] = new() { ValidityDays = 365 },
                ["container-identity"] = new()
                {
                    ValidityDays = 365,
                    SubjectAttributesAllowed = ["O", "C", "serialNumber"],
                    PreAuthorization = PreAuthorizationMode.Allowlist,
                },
            },
            Clients =
            [
                new ClientDefinition
                {
                    Name = "backend-workload",
                    Auth = new ClientAuthDefinition { Type = "entra", AppId = "app-1", Role = "pki.sign" },
                    Profiles = ["device-cloud-identity", "container-identity"],
                    RateLimitPerMinute = 30,
                    DailyQuota = 3,
                },
                new ClientDefinition
                {
                    Name = "station-01",
                    Auth = new ClientAuthDefinition { Type = "mtls", Thumbprint = "AA" },
                    Profiles = ["container-identity"],
                    DailyQuota = 100,
                },
            ],
        });

        _service = new IssuanceService(_options, _signer, _ledger, _authStore, _audit, _time);
        _backend = new CallerContext("backend-workload", "app-1", _options.Clients[0]);
        _station = new CallerContext("station-01", "AA", _options.Clients[1]);
    }

    public void Dispose() => _signer.Dispose();

    private Task<SignOutcome> SignAsync(string csr, string profile = "device-cloud-identity", CallerContext? caller = null)
        => _service.SignAsync(new SignRequestModel(profile, csr, null), caller ?? _backend);

    private void Authorize(string cn, DateTimeOffset? validUntil = null)
        => _authStore.Seed(new AuthorizationEntry
        {
            Profile = "container-identity",
            Cn = cn,
            ValidUntilUtc = validUntil ?? _time.UtcNow.AddDays(30),
            CreatedBy = "admin",
            CreatedAtUtc = _time.UtcNow,
        });

    [Fact]
    public async Task Fresh_cn_is_issued()
    {
        var outcome = await SignAsync(TestCsr.EcP256Pem("CN=device-0001"));

        var issued = Assert.IsType<SignOutcome.Issued>(outcome);
        Assert.Equal("device-0001", issued.Record.Cn);
        Assert.Contains("BEGIN CERTIFICATE", issued.Record.CertificatePem);
        // Chain is leaf + intermediate (spec §3).
        Assert.Equal(2, issued.Record.ChainPem.Split("-----BEGIN CERTIFICATE-----").Length - 1);
        Assert.Contains(_audit.Events, e => e.Action == AuditAction.Sign && e.Cn == "device-0001");
    }

    [Fact]
    public async Task Same_cn_same_key_is_idempotent_hit()
    {
        var (pem, key) = TestCsr.EcP256("CN=device-0002");
        using var _ = key;
        var first = await SignAsync(pem);
        var second = await SignAsync(pem);

        var issued = Assert.IsType<SignOutcome.Issued>(first);
        var hit = Assert.IsType<SignOutcome.IdempotentHit>(second);
        Assert.Equal(issued.Record.SerialNumber, hit.Record.SerialNumber);
        Assert.Equal(issued.Record.CertificatePem, hit.Record.CertificatePem);
        Assert.Contains(_audit.Events, e => e.Action == AuditAction.SignIdempotentHit);
        Assert.Single(_ledger.Rows);
    }

    [Fact]
    public async Task Same_cn_different_key_is_conflict()
    {
        await SignAsync(TestCsr.EcP256Pem("CN=device-0003"));
        var outcome = await SignAsync(TestCsr.EcP256Pem("CN=device-0003"));

        Assert.IsType<SignOutcome.CnKeyMismatch>(outcome);
        Assert.Contains(_audit.Events, e => e.Outcome == "cn_key_mismatch");
    }

    [Fact]
    public async Task Same_key_different_cn_is_conflict()
    {
        var (pem1, key) = TestCsr.EcP256("CN=device-0004");
        using var _ = key;
        await SignAsync(pem1);

        var request2 = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=device-0005"), key,
            System.Security.Cryptography.HashAlgorithmName.SHA256);
        var outcome = await SignAsync(request2.CreateSigningRequestPem());

        var bound = Assert.IsType<SignOutcome.KeyAlreadyBound>(outcome);
        Assert.Equal("device-0004", bound.ExistingCn);
    }

    [Fact]
    public async Task Revoked_cn_can_be_reissued()
    {
        var first = Assert.IsType<SignOutcome.Issued>(await SignAsync(TestCsr.EcP256Pem("CN=device-0006")));
        await _ledger.RevokeAsync(new RevocationRequest(first.Record.SerialNumber, "superseded", null, "admin", _time.UtcNow));

        var second = await SignAsync(TestCsr.EcP256Pem("CN=device-0006"));

        Assert.IsType<SignOutcome.Issued>(second);
        Assert.Equal(2, _ledger.Rows.Count); // tombstone kept (P10)
    }

    [Fact]
    public async Task Expired_live_row_is_tombstoned_and_reissue_succeeds()
    {
        Assert.IsType<SignOutcome.Issued>(await SignAsync(TestCsr.EcP256Pem("CN=device-0007")));

        _time.UtcNow = _time.UtcNow.AddDays(400); // past expiry
        var second = await SignAsync(TestCsr.EcP256Pem("CN=device-0007"));

        Assert.IsType<SignOutcome.Issued>(second);
        Assert.Equal(2, _ledger.Rows.Count);
        Assert.Contains(_ledger.Rows, r => r.Status == CertificateStatus.Expired);
    }

    [Fact]
    public async Task Unknown_or_unassigned_profile_is_denied()
    {
        var unknown = await SignAsync(TestCsr.EcP256Pem(), profile: "nope");
        var unassigned = await SignAsync(TestCsr.EcP256Pem(), profile: "device-cloud-identity", caller: _station);

        Assert.IsType<SignOutcome.ProfileDenied>(unknown);
        Assert.IsType<SignOutcome.ProfileDenied>(unassigned);
    }

    [Fact]
    public async Task Allowlist_profile_requires_valid_entry()
    {
        var noEntry = await SignAsync(TestCsr.EcP256Pem("CN=ct-0001"), "container-identity", _station);
        Assert.IsType<SignOutcome.CnNotAuthorized>(noEntry);

        Authorize("ct-0002", validUntil: _time.UtcNow.AddDays(-1)); // expired entry
        var expired = await SignAsync(TestCsr.EcP256Pem("CN=ct-0002"), "container-identity", _station);
        Assert.IsType<SignOutcome.CnNotAuthorized>(expired);

        Authorize("ct-0003");
        var ok = await SignAsync(TestCsr.EcP256Pem("CN=ct-0003"), "container-identity", _station);
        var issued = Assert.IsType<SignOutcome.Issued>(ok);

        // Entry consumed by the issued serial (spec §9 consumedBySerialNumber).
        Assert.Contains(_authStore.Entries, e => e.Cn == "ct-0003" && e.ConsumedBySerialNumber == issued.Record.SerialNumber);
    }

    [Fact]
    public async Task Allowlist_pattern_entry_is_reusable_and_not_consumed()
    {
        _authStore.Seed(new AuthorizationEntry
        {
            Profile = "container-identity",
            Cn = "ct-lot7-*",
            ValidUntilUtc = _time.UtcNow.AddDays(30),
            CreatedBy = "admin",
            CreatedAtUtc = _time.UtcNow,
        });

        var first = await SignAsync(TestCsr.EcP256Pem("CN=ct-lot7-0001"), "container-identity", _station);
        var second = await SignAsync(TestCsr.EcP256Pem("CN=ct-lot7-0002"), "container-identity", _station);
        var outside = await SignAsync(TestCsr.EcP256Pem("CN=ct-lot8-0001"), "container-identity", _station);

        Assert.IsType<SignOutcome.Issued>(first);
        Assert.IsType<SignOutcome.Issued>(second); // pattern not consumed by the first issuance
        Assert.IsType<SignOutcome.CnNotAuthorized>(outside);
        Assert.All(_authStore.Entries, e => Assert.Null(e.ConsumedBySerialNumber));
    }

    [Fact]
    public async Task Daily_quota_blocks_new_issuance_but_not_idempotent_retry()
    {
        var (retryPem, key) = TestCsr.EcP256("CN=quota-0");
        using var _ = key;
        Assert.IsType<SignOutcome.Issued>(await SignAsync(retryPem));
        Assert.IsType<SignOutcome.Issued>(await SignAsync(TestCsr.EcP256Pem("CN=quota-1")));
        Assert.IsType<SignOutcome.Issued>(await SignAsync(TestCsr.EcP256Pem("CN=quota-2")));

        // Quota (3) reached: new CN rejected…
        Assert.IsType<SignOutcome.QuotaExceeded>(await SignAsync(TestCsr.EcP256Pem("CN=quota-3")));
        // …but the idempotent retry still succeeds (P9 retry semantics).
        Assert.IsType<SignOutcome.IdempotentHit>(await SignAsync(retryPem));

        // Next UTC day: quota resets.
        _time.UtcNow = _time.UtcNow.AddDays(1);
        Assert.IsType<SignOutcome.Issued>(await SignAsync(TestCsr.EcP256Pem("CN=quota-4")));
    }

    [Fact]
    public async Task Intake_violation_is_surfaced_and_audited()
    {
        var outcome = await SignAsync(TestCsr.RsaPem("CN=device-0008"));

        var rejected = Assert.IsType<SignOutcome.IntakeRejected>(outcome);
        Assert.Equal(IntakeViolationCodes.KeyTypeRejected, rejected.Violation.Code);
        Assert.Contains(_audit.Events, e => e.Action == AuditAction.SignRejected && e.Outcome == IntakeViolationCodes.KeyTypeRejected);
    }

    [Fact]
    public async Task Oversized_metadata_is_rejected()
    {
        var metadata = "{\"note\":\"" + new string('x', 1100) + "\"}";
        var outcome = await _service.SignAsync(
            new SignRequestModel("device-cloud-identity", TestCsr.EcP256Pem("CN=device-0009"), metadata), _backend);

        var rejected = Assert.IsType<SignOutcome.IntakeRejected>(outcome);
        Assert.Equal("metadata_too_large", rejected.Violation.Code);
    }

    [Fact]
    public async Task Insert_race_same_key_resolves_to_idempotent_hit()
    {
        // Simulate: our insert loses to a concurrent identical request.
        var (pem, key) = TestCsr.EcP256("CN=race-0001");
        using var _ = key;
        var intake = CsrIntakeValidator.Validate(pem, _options.Profiles["device-cloud-identity"]);

        _ledger.InsertInterceptor = record =>
        {
            // Winner's row appears before our insert is retried.
            _ledger.InsertInterceptor = null;
            _ledger.InsertAsync(record with { SerialNumber = "AA11", FingerprintSha256 = "BB22" }).GetAwaiter().GetResult();
            return new LedgerUniquenessException("UX_IssuedCertificates_Live_Profile_Cn");
        };

        var outcome = await SignAsync(pem);

        var hit = Assert.IsType<SignOutcome.IdempotentHit>(outcome);
        Assert.Equal("AA11", hit.Record.SerialNumber);
        Assert.Single(_ledger.Rows);
    }
}
