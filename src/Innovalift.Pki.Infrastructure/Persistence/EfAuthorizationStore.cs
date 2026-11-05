using Innovalift.Pki.Core.Ledger;
using Microsoft.EntityFrameworkCore;

namespace Innovalift.Pki.Infrastructure.Persistence;

public sealed class EfAuthorizationStore(PkiDbContext db) : IAuthorizationStore
{
    public async Task<AuthorizationEntry?> FindValidEntryAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        // Exact-match fast path, then bounded patterns (spec §7.4) evaluated
        // in memory — allowlists are small by nature.
        var candidates = await db.AuthorizationEntries.AsNoTracking()
            .Where(e => e.Profile == profile && e.ValidUntilUtc > nowUtc && e.ConsumedBySerialNumber == null)
            .ToListAsync(ct);
        var match = candidates.Select(ToRecord).FirstOrDefault(e => !e.IsPattern && e.Matches(cn))
            ?? candidates.Select(ToRecord).FirstOrDefault(e => e.IsPattern && e.Matches(cn));
        return match;
    }

    public async Task MarkConsumedAsync(long entryId, string serialNumber, CancellationToken ct = default)
    {
        await db.AuthorizationEntries
            .Where(e => e.Id == entryId)
            .ExecuteUpdateAsync(s => s.SetProperty(e => e.ConsumedBySerialNumber, serialNumber), ct);
    }

    public async Task ReplaceAsync(string profile, IReadOnlyList<AuthorizationEntry> entries, CancellationToken ct = default)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.AuthorizationEntries.Where(e => e.Profile == profile).ExecuteDeleteAsync(ct);
        db.AuthorizationEntries.AddRange(entries.Select(e => new AuthorizationEntryEntity
        {
            Profile = e.Profile,
            Cn = e.Cn,
            ValidUntilUtc = e.ValidUntilUtc,
            CreatedBy = e.CreatedBy,
            CreatedAtUtc = e.CreatedAtUtc,
            ConsumedBySerialNumber = e.ConsumedBySerialNumber,
        }));
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    public async Task<IReadOnlyList<AuthorizationEntry>> GetByProfileAsync(string profile, CancellationToken ct = default)
    {
        var entities = await db.AuthorizationEntries.AsNoTracking()
            .Where(e => e.Profile == profile)
            .OrderBy(e => e.Cn)
            .ToListAsync(ct);
        return entities.Select(ToRecord).ToList();
    }

    private static AuthorizationEntry ToRecord(AuthorizationEntryEntity e) => new()
    {
        Id = e.Id,
        Profile = e.Profile,
        Cn = e.Cn,
        ValidUntilUtc = e.ValidUntilUtc,
        CreatedBy = e.CreatedBy,
        CreatedAtUtc = e.CreatedAtUtc,
        ConsumedBySerialNumber = e.ConsumedBySerialNumber,
    };
}
