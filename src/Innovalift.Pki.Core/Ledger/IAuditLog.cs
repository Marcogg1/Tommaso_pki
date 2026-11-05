namespace Innovalift.Pki.Core.Ledger;

/// <summary>Audit actions (spec §9).</summary>
public enum AuditAction
{
    Sign,
    SignIdempotentHit,
    SignRejected,
    Revoke,
    AuthorizationChange,
}

/// <summary>Append-only audit event (spec §9).</summary>
public sealed record AuditEvent
{
    public long Id { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required AuditAction Action { get; init; }
    public required string Outcome { get; init; }
    public required string ClientName { get; init; }
    public required string CallerIdentity { get; init; }
    public string? Profile { get; init; }
    public string? Cn { get; init; }
    public string? SerialNumber { get; init; }
    public string? DetailJson { get; init; }
}

/// <summary>Append-only audit log port (spec §9). Never updated, never deleted.</summary>
public interface IAuditLog
{
    Task WriteAsync(AuditEvent auditEvent, CancellationToken ct = default);

    Task<IReadOnlyList<AuditEvent>> QueryAsync(DateTimeOffset? fromUtc, DateTimeOffset? toUtc, string? clientName, int page, int pageSize, CancellationToken ct = default);
}
