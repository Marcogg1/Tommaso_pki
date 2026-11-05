using Innovalift.Pki.Core.Ledger;
using Microsoft.EntityFrameworkCore;

namespace Innovalift.Pki.Infrastructure.Persistence;

/// <summary>Append-only audit log (spec §9): rows are inserted, never updated or deleted.</summary>
public sealed class EfAuditLog(PkiDbContext db) : IAuditLog
{
    public async Task WriteAsync(AuditEvent auditEvent, CancellationToken ct = default)
    {
        db.AuditEvents.Add(new AuditEventEntity
        {
            TimestampUtc = auditEvent.TimestampUtc,
            Action = auditEvent.Action.ToString(),
            Outcome = auditEvent.Outcome,
            ClientName = auditEvent.ClientName,
            CallerIdentity = auditEvent.CallerIdentity,
            Profile = auditEvent.Profile,
            Cn = auditEvent.Cn,
            SerialNumber = auditEvent.SerialNumber,
            DetailJson = auditEvent.DetailJson,
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<AuditEvent>> QueryAsync(DateTimeOffset? fromUtc, DateTimeOffset? toUtc, string? clientName, int page, int pageSize, CancellationToken ct = default)
    {
        var q = db.AuditEvents.AsNoTracking().AsQueryable();
        if (fromUtc is not null) q = q.Where(e => e.TimestampUtc >= fromUtc);
        if (toUtc is not null) q = q.Where(e => e.TimestampUtc <= toUtc);
        if (clientName is not null) q = q.Where(e => e.ClientName == clientName);

        var entities = await q.OrderByDescending(e => e.TimestampUtc).ThenByDescending(e => e.Id)
            .Skip((Math.Max(1, page) - 1) * Math.Clamp(pageSize, 1, 200))
            .Take(Math.Clamp(pageSize, 1, 200))
            .ToListAsync(ct);

        return entities.Select(e => new AuditEvent
        {
            Id = e.Id,
            TimestampUtc = e.TimestampUtc,
            Action = Enum.Parse<AuditAction>(e.Action),
            Outcome = e.Outcome,
            ClientName = e.ClientName,
            CallerIdentity = e.CallerIdentity,
            Profile = e.Profile,
            Cn = e.Cn,
            SerialNumber = e.SerialNumber,
            DetailJson = e.DetailJson,
        }).ToList();
    }
}
