using Innovalift.Pki.Core.Ledger;

namespace Innovalift.Pki.Tests.TestHelpers;

/// <summary>
/// In-memory <see cref="IIssuanceLedger"/> mirroring the DB-level uniqueness
/// rules (one live row per (profile, cn) and per key fingerprint).
/// </summary>
public sealed class InMemoryLedger : IIssuanceLedger
{
    private readonly Lock _lock = new();
    private readonly List<IssuedCertificateRecord> _rows = [];
    private long _nextId = 1;

    /// <summary>When set, the next InsertAsync throws to simulate losing a concurrent race.</summary>
    public Func<IssuedCertificateRecord, Exception?>? InsertInterceptor { get; set; }

    public IReadOnlyList<IssuedCertificateRecord> Rows
    {
        get { lock (_lock) return _rows.ToList(); }
    }

    private static bool IsLive(IssuedCertificateRecord r, DateTimeOffset now)
        => r.Status == CertificateStatus.Issued && r.NotAfterUtc > now;

    public Task<IssuedCertificateRecord?> FindLiveByCnAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        lock (_lock)
            return Task.FromResult(_rows.FirstOrDefault(r => r.Profile == profile && r.Cn == cn && IsLive(r, nowUtc)));
    }

    public Task<IssuedCertificateRecord?> FindLiveByKeyFingerprintAsync(string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        lock (_lock)
            return Task.FromResult(_rows.FirstOrDefault(r => r.PublicKeyFingerprint == publicKeyFingerprint && IsLive(r, nowUtc)));
    }

    public Task ExpireStaleAsync(string profile, string cn, string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        lock (_lock)
        {
            for (var i = 0; i < _rows.Count; i++)
            {
                var r = _rows[i];
                var matches = (r.Profile == profile && r.Cn == cn) || r.PublicKeyFingerprint == publicKeyFingerprint;
                if (matches && r.Status == CertificateStatus.Issued && r.NotAfterUtc <= nowUtc)
                {
                    _rows[i] = r with { Status = CertificateStatus.Expired };
                }
            }
        }

        return Task.CompletedTask;
    }

    public Task InsertAsync(IssuedCertificateRecord record, CancellationToken ct = default)
    {
        if (InsertInterceptor?.Invoke(record) is { } exception)
        {
            InsertInterceptor = null;
            throw exception;
        }

        lock (_lock)
        {
            if (_rows.Any(r => r.Profile == record.Profile && r.Cn == record.Cn && r.Status == CertificateStatus.Issued))
                throw new LedgerUniquenessException("UX_IssuedCertificates_Live_Profile_Cn");
            if (_rows.Any(r => r.PublicKeyFingerprint == record.PublicKeyFingerprint && r.Status == CertificateStatus.Issued))
                throw new LedgerUniquenessException("UX_IssuedCertificates_Live_KeyFingerprint");
            if (_rows.Any(r => r.SerialNumber == record.SerialNumber))
                throw new LedgerUniquenessException("UX_IssuedCertificates_SerialNumber");

            _rows.Add(record with { Id = _nextId++ });
        }

        return Task.CompletedTask;
    }

    public Task<IssuedCertificateRecord?> GetBySerialAsync(string serialNumber, CancellationToken ct = default)
    {
        lock (_lock)
            return Task.FromResult(_rows.FirstOrDefault(r => r.SerialNumber == serialNumber));
    }

    public Task<IReadOnlyList<IssuedCertificateRecord>> QueryAsync(CertificateQuery query, CancellationToken ct = default)
    {
        lock (_lock)
        {
            var results = _rows
                .Where(r => query.Cn is null || r.Cn == query.Cn)
                .Where(r => query.Fingerprint is null || r.FingerprintSha256 == query.Fingerprint)
                .Where(r => query.Profile is null || r.Profile == query.Profile)
                .Where(r => query.Status is null || r.Status == query.Status)
                .OrderByDescending(r => r.IssuedAtUtc)
                .Skip((query.Page - 1) * query.PageSize)
                .Take(query.PageSize)
                .ToList();
            return Task.FromResult<IReadOnlyList<IssuedCertificateRecord>>(results);
        }
    }

    public Task<IssuedCertificateRecord?> RevokeAsync(RevocationRequest request, CancellationToken ct = default)
    {
        lock (_lock)
        {
            var index = _rows.FindIndex(r => r.SerialNumber == request.SerialNumber);
            if (index < 0)
                return Task.FromResult<IssuedCertificateRecord?>(null);

            if (_rows[index].Status != CertificateStatus.Revoked)
            {
                _rows[index] = _rows[index] with
                {
                    Status = CertificateStatus.Revoked,
                    RevokedAtUtc = request.RevokedAtUtc,
                    RevocationReason = request.Reason,
                    RevocationNote = request.Note,
                };
            }

            return Task.FromResult<IssuedCertificateRecord?>(_rows[index]);
        }
    }

    public Task<int> CountIssuedTodayAsync(string clientName, DateOnly utcDay, CancellationToken ct = default)
    {
        lock (_lock)
            return Task.FromResult(_rows.Count(r =>
                r.ClientName == clientName && DateOnly.FromDateTime(r.IssuedAtUtc.UtcDateTime) == utcDay));
    }
}

public sealed class InMemoryAuthorizationStore : IAuthorizationStore
{
    private readonly List<AuthorizationEntry> _entries = [];
    private long _nextId = 1;

    public IReadOnlyList<AuthorizationEntry> Entries => _entries.ToList();

    public void Seed(AuthorizationEntry entry) => _entries.Add(entry with { Id = _nextId++ });

    public Task<AuthorizationEntry?> FindValidEntryAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        var valid = _entries.Where(e =>
            e.Profile == profile && e.ValidUntilUtc > nowUtc && e.ConsumedBySerialNumber is null).ToList();
        return Task.FromResult(
            valid.FirstOrDefault(e => !e.IsPattern && e.Matches(cn))
            ?? valid.FirstOrDefault(e => e.IsPattern && e.Matches(cn)));
    }

    public Task MarkConsumedAsync(long entryId, string serialNumber, CancellationToken ct = default)
    {
        var index = _entries.FindIndex(e => e.Id == entryId);
        if (index >= 0)
            _entries[index] = _entries[index] with { ConsumedBySerialNumber = serialNumber };
        return Task.CompletedTask;
    }

    public Task ReplaceAsync(string profile, IReadOnlyList<AuthorizationEntry> entries, CancellationToken ct = default)
    {
        _entries.RemoveAll(e => e.Profile == profile);
        foreach (var entry in entries)
            Seed(entry);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AuthorizationEntry>> GetByProfileAsync(string profile, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<AuthorizationEntry>>(_entries.Where(e => e.Profile == profile).ToList());
}

public sealed class InMemoryAuditLog : IAuditLog
{
    private readonly List<AuditEvent> _events = [];

    public IReadOnlyList<AuditEvent> Events => _events.ToList();

    public Task WriteAsync(AuditEvent auditEvent, CancellationToken ct = default)
    {
        lock (_events)
            _events.Add(auditEvent);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AuditEvent>> QueryAsync(DateTimeOffset? fromUtc, DateTimeOffset? toUtc, string? clientName, int page, int pageSize, CancellationToken ct = default)
    {
        lock (_events)
        {
            var results = _events
                .Where(e => fromUtc is null || e.TimestampUtc >= fromUtc)
                .Where(e => toUtc is null || e.TimestampUtc <= toUtc)
                .Where(e => clientName is null || e.ClientName == clientName)
                .OrderByDescending(e => e.TimestampUtc)
                .Skip((page - 1) * pageSize)
                .Take(pageSize)
                .ToList();
            return Task.FromResult<IReadOnlyList<AuditEvent>>(results);
        }
    }
}
