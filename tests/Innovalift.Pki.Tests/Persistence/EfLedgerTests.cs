using Innovalift.Pki.Core.Ledger;
using Innovalift.Pki.Infrastructure.Persistence;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Persistence;

public class EfLedgerTests : IDisposable
{
    private readonly SqliteDb _db = new();
    private static readonly DateTimeOffset Now = new(2026, 9, 1, 10, 0, 0, TimeSpan.Zero);

    public void Dispose() => _db.Dispose();

    private static IssuedCertificateRecord NewRecord(
        string cn, string serial, string keyFp, string profile = "device-cloud-identity",
        CertificateStatus status = CertificateStatus.Issued, DateTimeOffset? notAfter = null) => new()
    {
        Profile = profile,
        Cn = cn,
        SerialNumber = serial,
        FingerprintSha256 = "CF-" + serial,
        PublicKeyFingerprint = keyFp,
        Subject = $"CN={cn}",
        NotBeforeUtc = Now.AddMinutes(-5),
        NotAfterUtc = notAfter ?? Now.AddDays(365),
        Status = status,
        IssuedAtUtc = Now,
        ClientName = "backend-workload",
        CallerIdentity = "app-1",
        CertificatePem = "PEM",
        ChainPem = "PEM\nPEM",
    };

    [Fact]
    public async Task Two_live_rows_same_profile_cn_violate_uniqueness()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0001", "S1", "K1"));
        var ex = await Assert.ThrowsAsync<LedgerUniquenessException>(
            () => ledger.InsertAsync(NewRecord("device-0001", "S2", "K2")));

        Assert.Equal(PkiDbContext.LiveCnIndexName, ex.Constraint);
    }

    [Fact]
    public async Task Two_live_rows_same_key_fingerprint_violate_uniqueness()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0002", "S3", "K3"));
        var ex = await Assert.ThrowsAsync<LedgerUniquenessException>(
            () => ledger.InsertAsync(NewRecord("device-0003", "S4", "K3")));

        Assert.Equal(PkiDbContext.LiveKeyIndexName, ex.Constraint);
    }

    [Fact]
    public async Task Revoked_row_does_not_block_new_live_row()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0004", "S5", "K5"));
        await ledger.RevokeAsync(new RevocationRequest("S5", "superseded", "unit scrapped", "admin", Now));
        await ledger.InsertAsync(NewRecord("device-0004", "S6", "K6"));

        var all = await ledger.QueryAsync(new CertificateQuery(Cn: "device-0004"));
        Assert.Equal(2, all.Count); // tombstone kept (P10)
    }

    [Fact]
    public async Task Expire_stale_unblocks_reissue()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0005", "S7", "K7", notAfter: Now.AddDays(-1)));
        Assert.Null(await ledger.FindLiveByCnAsync("device-cloud-identity", "device-0005", Now));

        await ledger.ExpireStaleAsync("device-cloud-identity", "device-0005", "K7", Now);
        await ledger.InsertAsync(NewRecord("device-0005", "S8", "K8"));

        var stale = await ledger.GetBySerialAsync("S7");
        Assert.Equal(CertificateStatus.Expired, stale!.Status);
    }

    [Fact]
    public async Task Revoke_is_idempotent_and_returns_null_for_unknown_serial()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0006", "S9", "K9"));
        var first = await ledger.RevokeAsync(new RevocationRequest("S9", "keyCompromise", null, "admin", Now));
        var second = await ledger.RevokeAsync(new RevocationRequest("S9", "other", null, "admin", Now.AddHours(1)));

        Assert.Equal(CertificateStatus.Revoked, first!.Status);
        Assert.Equal("keyCompromise", second!.RevocationReason); // first revocation wins
        Assert.Null(await ledger.RevokeAsync(new RevocationRequest("NOPE", "other", null, "admin", Now)));
    }

    [Fact]
    public async Task Count_issued_today_filters_by_client_and_utc_day()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("device-0007", "SA", "KA"));
        await ledger.InsertAsync(NewRecord("device-0008", "SB", "KB"));

        var today = DateOnly.FromDateTime(Now.UtcDateTime);
        Assert.Equal(2, await ledger.CountIssuedTodayAsync("backend-workload", today));
        Assert.Equal(0, await ledger.CountIssuedTodayAsync("station-01", today));
        Assert.Equal(0, await ledger.CountIssuedTodayAsync("backend-workload", today.AddDays(1)));
    }

    [Fact]
    public async Task Query_filters_and_pages()
    {
        await using var ctx = _db.CreateContext();
        var ledger = new EfIssuanceLedger(ctx);

        await ledger.InsertAsync(NewRecord("q-1", "SC", "KC"));
        await ledger.InsertAsync(NewRecord("q-2", "SD", "KD", profile: "container-identity"));

        Assert.Single(await ledger.QueryAsync(new CertificateQuery(Profile: "container-identity")));
        Assert.Single(await ledger.QueryAsync(new CertificateQuery(Fingerprint: "CF-SC")));
        Assert.Equal(2, (await ledger.QueryAsync(new CertificateQuery(Status: CertificateStatus.Issued))).Count);
        Assert.Single(await ledger.QueryAsync(new CertificateQuery(PageSize: 1)));
    }

    [Fact]
    public async Task Authorization_store_roundtrip_and_consumption()
    {
        await using var ctx = _db.CreateContext();
        var store = new EfAuthorizationStore(ctx);

        await store.ReplaceAsync("container-identity",
        [
            new AuthorizationEntry { Profile = "container-identity", Cn = "ct-1", ValidUntilUtc = Now.AddDays(7), CreatedBy = "admin", CreatedAtUtc = Now },
            new AuthorizationEntry { Profile = "container-identity", Cn = "ct-2", ValidUntilUtc = Now.AddDays(-1), CreatedBy = "admin", CreatedAtUtc = Now },
        ]);

        var valid = await store.FindValidEntryAsync("container-identity", "ct-1", Now);
        Assert.NotNull(valid);
        Assert.Null(await store.FindValidEntryAsync("container-identity", "ct-2", Now)); // expired

        await store.MarkConsumedAsync(valid!.Id, "SERIAL-1");
        Assert.Null(await store.FindValidEntryAsync("container-identity", "ct-1", Now)); // consumed

        var entries = await store.GetByProfileAsync("container-identity");
        Assert.Equal(2, entries.Count);
        Assert.Equal("SERIAL-1", entries.Single(e => e.Cn == "ct-1").ConsumedBySerialNumber);
    }

    [Fact]
    public async Task Audit_log_appends_and_queries()
    {
        await using var ctx = _db.CreateContext();
        var log = new EfAuditLog(ctx);

        await log.WriteAsync(new AuditEvent
        {
            TimestampUtc = Now,
            Action = AuditAction.Sign,
            Outcome = "issued",
            ClientName = "backend-workload",
            CallerIdentity = "app-1",
            Profile = "device-cloud-identity",
            Cn = "device-0001",
            SerialNumber = "S1",
        });

        var events = await log.QueryAsync(null, null, "backend-workload", 1, 50);
        Assert.Single(events);
        Assert.Equal(AuditAction.Sign, events[0].Action);
    }
}
