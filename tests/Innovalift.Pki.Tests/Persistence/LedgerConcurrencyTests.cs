using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Infrastructure.Persistence;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Persistence;

/// <summary>
/// Spec §12 P9 concurrency test: two simultaneous sign requests for the same
/// CN — exactly one 201; the DB constraint is the arbiter.
/// </summary>
public class LedgerConcurrencyTests : IDisposable
{
    private readonly SqliteDb _db = new();
    private readonly EphemeralSigner _signer = EphemeralSigner.CreateTestChain();

    public void Dispose()
    {
        _signer.Dispose();
        _db.Dispose();
    }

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

    private Task<SignOutcome> SignOnFreshScopeAsync(string csrPem)
    {
        // Each request gets its own DbContext, mirroring per-request DI scopes.
        return Task.Run(async () =>
        {
            await using var ctx = _db.CreateContext();
            var service = new IssuanceService(
                Options,
                _signer,
                new EfIssuanceLedger(ctx),
                new EfAuthorizationStore(ctx),
                new EfAuditLog(ctx),
                TimeProvider.System);
            var caller = new CallerContext("backend-workload", "app-1", Options.Clients[0]);
            return await service.SignAsync(new SignRequestModel("device-cloud-identity", csrPem, null), caller);
        });
    }

    [Fact]
    public async Task Concurrent_same_cn_different_keys_yield_exactly_one_issuance()
    {
        var csr1 = TestCsr.EcP256Pem("CN=race-device");
        var csr2 = TestCsr.EcP256Pem("CN=race-device");

        var outcomes = await Task.WhenAll(SignOnFreshScopeAsync(csr1), SignOnFreshScopeAsync(csr2));

        var issuedCount = outcomes.Count(o => o is SignOutcome.Issued);
        var conflictCount = outcomes.Count(o => o is SignOutcome.CnKeyMismatch);
        Assert.Equal(1, issuedCount);
        Assert.Equal(1, conflictCount);

        await using var ctx = _db.CreateContext();
        var live = ctx.IssuedCertificates.Where(e => e.Cn == "race-device" && e.Status == "Issued").ToList();
        Assert.Single(live);
    }

    [Fact]
    public async Task Concurrent_identical_requests_yield_one_issuance_one_idempotent_hit()
    {
        var (pem, key) = TestCsr.EcP256("CN=race-idempotent");
        using var _ = key;

        var outcomes = await Task.WhenAll(SignOnFreshScopeAsync(pem), SignOnFreshScopeAsync(pem));

        Assert.Equal(1, outcomes.Count(o => o is SignOutcome.Issued));
        Assert.Equal(1, outcomes.Count(o => o is SignOutcome.IdempotentHit));

        var serials = outcomes.Select(o => o switch
        {
            SignOutcome.Issued i => i.Record.SerialNumber,
            SignOutcome.IdempotentHit h => h.Record.SerialNumber,
            _ => throw new InvalidOperationException(),
        }).Distinct().ToList();
        Assert.Single(serials); // both callers hold the same certificate
    }
}
