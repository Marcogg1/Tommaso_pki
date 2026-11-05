namespace Innovalift.Pki.Core.Ledger;

/// <summary>
/// Thrown by <see cref="IIssuanceLedger.InsertAsync"/> when a database
/// uniqueness constraint rejects the row — the DB is the final arbiter of
/// P9 under concurrency (spec §9).
/// </summary>
public sealed class LedgerUniquenessException(string constraint, Exception? inner = null)
    : Exception($"Ledger uniqueness constraint violated: {constraint}", inner)
{
    public string Constraint { get; } = constraint;
}

public sealed record CertificateQuery(
    string? Cn = null,
    string? Fingerprint = null,
    string? Profile = null,
    CertificateStatus? Status = null,
    int Page = 1,
    int PageSize = 50);

public sealed record RevocationRequest(
    string SerialNumber,
    string Reason,
    string? Note,
    string RevokedBy,
    DateTimeOffset RevokedAtUtc);

/// <summary>Issuance ledger port (spec §9). "Live" means Status == Issued and NotAfter &gt; now.</summary>
public interface IIssuanceLedger
{
    Task<IssuedCertificateRecord?> FindLiveByCnAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default);

    Task<IssuedCertificateRecord?> FindLiveByKeyFingerprintAsync(string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default);

    /// <summary>Marks stale (expired but still Issued) rows for this CN / key fingerprint as Expired. Tombstone update, never a delete (P10).</summary>
    Task ExpireStaleAsync(string profile, string cn, string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default);

    /// <summary>Inserts a new row. Throws <see cref="LedgerUniquenessException"/> when a live-uniqueness index rejects it.</summary>
    Task InsertAsync(IssuedCertificateRecord record, CancellationToken ct = default);

    Task<IssuedCertificateRecord?> GetBySerialAsync(string serialNumber, CancellationToken ct = default);

    Task<IReadOnlyList<IssuedCertificateRecord>> QueryAsync(CertificateQuery query, CancellationToken ct = default);

    /// <summary>Tombstones a certificate (P10). Idempotent: revoking a revoked certificate is a no-op returning the record.</summary>
    Task<IssuedCertificateRecord?> RevokeAsync(RevocationRequest request, CancellationToken ct = default);

    /// <summary>Number of certificates issued by this client in the given UTC day (daily quota, spec §7.3).</summary>
    Task<int> CountIssuedTodayAsync(string clientName, DateOnly utcDay, CancellationToken ct = default);
}
