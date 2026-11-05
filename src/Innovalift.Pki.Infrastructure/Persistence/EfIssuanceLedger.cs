using Innovalift.Pki.Core.Ledger;
using Microsoft.EntityFrameworkCore;

namespace Innovalift.Pki.Infrastructure.Persistence;

public sealed class EfIssuanceLedger(PkiDbContext db) : IIssuanceLedger
{
    public async Task<IssuedCertificateRecord?> FindLiveByCnAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        var entity = await db.IssuedCertificates.AsNoTracking()
            .Where(e => e.Profile == profile && e.Cn == cn && e.Status == "Issued" && e.NotAfterUtc > nowUtc)
            .FirstOrDefaultAsync(ct);
        return entity is null ? null : ToRecord(entity);
    }

    public async Task<IssuedCertificateRecord?> FindLiveByKeyFingerprintAsync(string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        var entity = await db.IssuedCertificates.AsNoTracking()
            .Where(e => e.PublicKeyFingerprint == publicKeyFingerprint && e.Status == "Issued" && e.NotAfterUtc > nowUtc)
            .FirstOrDefaultAsync(ct);
        return entity is null ? null : ToRecord(entity);
    }

    public async Task ExpireStaleAsync(string profile, string cn, string publicKeyFingerprint, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        // Tombstone update (P10): stale Issued rows become Expired so the
        // live-uniqueness indexes accept the replacement row.
        await db.IssuedCertificates
            .Where(e => e.Status == "Issued" && e.NotAfterUtc <= nowUtc
                && ((e.Profile == profile && e.Cn == cn) || e.PublicKeyFingerprint == publicKeyFingerprint))
            .ExecuteUpdateAsync(setters => setters.SetProperty(e => e.Status, "Expired"), ct);
    }

    public async Task InsertAsync(IssuedCertificateRecord record, CancellationToken ct = default)
    {
        db.IssuedCertificates.Add(ToEntity(record));
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (IsUniqueViolation(ex))
        {
            db.ChangeTracker.Clear();
            throw new LedgerUniquenessException(ExtractConstraint(ex), ex);
        }
    }

    public async Task<IssuedCertificateRecord?> GetBySerialAsync(string serialNumber, CancellationToken ct = default)
    {
        var entity = await db.IssuedCertificates.AsNoTracking()
            .FirstOrDefaultAsync(e => e.SerialNumber == serialNumber, ct);
        return entity is null ? null : ToRecord(entity);
    }

    public async Task<IReadOnlyList<IssuedCertificateRecord>> QueryAsync(CertificateQuery query, CancellationToken ct = default)
    {
        var q = db.IssuedCertificates.AsNoTracking().AsQueryable();
        if (query.Cn is not null) q = q.Where(e => e.Cn == query.Cn);
        if (query.Fingerprint is not null) q = q.Where(e => e.FingerprintSha256 == query.Fingerprint);
        if (query.Profile is not null) q = q.Where(e => e.Profile == query.Profile);
        if (query.Status is not null) q = q.Where(e => e.Status == query.Status.ToString());

        var page = Math.Max(1, query.Page);
        var pageSize = Math.Clamp(query.PageSize, 1, 200);
        var entities = await q.OrderByDescending(e => e.IssuedAtUtc).ThenByDescending(e => e.Id)
            .Skip((page - 1) * pageSize).Take(pageSize)
            .ToListAsync(ct);
        return entities.Select(ToRecord).ToList();
    }

    public async Task<IssuedCertificateRecord?> RevokeAsync(RevocationRequest request, CancellationToken ct = default)
    {
        var entity = await db.IssuedCertificates
            .FirstOrDefaultAsync(e => e.SerialNumber == request.SerialNumber, ct);
        if (entity is null)
        {
            return null;
        }

        // Idempotent (spec §8): revoking a revoked certificate is a no-op.
        if (entity.Status != "Revoked")
        {
            entity.Status = "Revoked";
            entity.RevokedAtUtc = request.RevokedAtUtc;
            entity.RevocationReason = request.Reason;
            entity.RevocationNote = request.Note;
            await db.SaveChangesAsync(ct);
        }

        return ToRecord(entity);
    }

    public Task<int> CountIssuedTodayAsync(string clientName, DateOnly utcDay, CancellationToken ct = default)
    {
        var dayStart = new DateTimeOffset(utcDay.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var dayEnd = dayStart.AddDays(1);
        return db.IssuedCertificates
            .CountAsync(e => e.ClientName == clientName && e.IssuedAtUtc >= dayStart && e.IssuedAtUtc < dayEnd, ct);
    }

    private static bool IsUniqueViolation(DbUpdateException ex)
    {
        var message = ex.InnerException?.Message ?? ex.Message;
        // SQL Server: error 2601/2627 ("Cannot insert duplicate key row … 'UX_…'").
        // SQLite: SQLITE_CONSTRAINT (19), message "UNIQUE constraint failed".
        return message.Contains("duplicate", StringComparison.OrdinalIgnoreCase)
            || message.Contains("UNIQUE constraint", StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractConstraint(DbUpdateException ex)
    {
        var message = ex.InnerException?.Message ?? ex.Message;
        foreach (var name in new[]
                 {
                     PkiDbContext.LiveCnIndexName,
                     PkiDbContext.LiveKeyIndexName,
                     "UX_IssuedCertificates_SerialNumber",
                     "UX_IssuedCertificates_FingerprintSha256",
                 })
        {
            if (message.Contains(name, StringComparison.OrdinalIgnoreCase))
            {
                return name;
            }
        }

        // SQLite reports "UNIQUE constraint failed: Table.Column" instead of the index name.
        if (message.Contains("IssuedCertificates.Profile", StringComparison.OrdinalIgnoreCase)
            || message.Contains("IssuedCertificates.Cn", StringComparison.OrdinalIgnoreCase))
        {
            return PkiDbContext.LiveCnIndexName;
        }

        if (message.Contains("IssuedCertificates.PublicKeyFingerprint", StringComparison.OrdinalIgnoreCase))
        {
            return PkiDbContext.LiveKeyIndexName;
        }

        return "unknown";
    }

    private static IssuedCertificateRecord ToRecord(IssuedCertificateEntity e) => new()
    {
        Id = e.Id,
        Profile = e.Profile,
        Cn = e.Cn,
        SerialNumber = e.SerialNumber,
        FingerprintSha256 = e.FingerprintSha256,
        PublicKeyFingerprint = e.PublicKeyFingerprint,
        Subject = e.Subject,
        NotBeforeUtc = e.NotBeforeUtc,
        NotAfterUtc = e.NotAfterUtc,
        Status = Enum.Parse<CertificateStatus>(e.Status),
        RevokedAtUtc = e.RevokedAtUtc,
        RevocationReason = e.RevocationReason,
        RevocationNote = e.RevocationNote,
        IssuedAtUtc = e.IssuedAtUtc,
        ClientName = e.ClientName,
        CallerIdentity = e.CallerIdentity,
        MetadataJson = e.MetadataJson,
        CertificatePem = e.CertificatePem,
        ChainPem = e.ChainPem,
    };

    private static IssuedCertificateEntity ToEntity(IssuedCertificateRecord r) => new()
    {
        Profile = r.Profile,
        Cn = r.Cn,
        SerialNumber = r.SerialNumber,
        FingerprintSha256 = r.FingerprintSha256,
        PublicKeyFingerprint = r.PublicKeyFingerprint,
        Subject = r.Subject,
        NotBeforeUtc = r.NotBeforeUtc,
        NotAfterUtc = r.NotAfterUtc,
        Status = r.Status.ToString(),
        RevokedAtUtc = r.RevokedAtUtc,
        RevocationReason = r.RevocationReason,
        RevocationNote = r.RevocationNote,
        IssuedAtUtc = r.IssuedAtUtc,
        ClientName = r.ClientName,
        CallerIdentity = r.CallerIdentity,
        MetadataJson = r.MetadataJson,
        CertificatePem = r.CertificatePem,
        ChainPem = r.ChainPem,
    };
}
