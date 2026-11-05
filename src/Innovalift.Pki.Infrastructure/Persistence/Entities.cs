namespace Innovalift.Pki.Infrastructure.Persistence;

/// <summary>EF entity for the issuance ledger (spec §9). Mapped to/from the Core record.</summary>
public class IssuedCertificateEntity
{
    public long Id { get; set; }
    public string Profile { get; set; } = "";
    public string Cn { get; set; } = "";
    public string SerialNumber { get; set; } = "";
    public string FingerprintSha256 { get; set; } = "";
    public string PublicKeyFingerprint { get; set; } = "";
    public string Subject { get; set; } = "";
    public DateTimeOffset NotBeforeUtc { get; set; }
    public DateTimeOffset NotAfterUtc { get; set; }

    /// <summary>Stored as string ("Issued" | "Revoked" | "Expired") so the filtered unique indexes read naturally.</summary>
    public string Status { get; set; } = "Issued";

    public DateTimeOffset? RevokedAtUtc { get; set; }
    public string? RevocationReason { get; set; }
    public string? RevocationNote { get; set; }
    public DateTimeOffset IssuedAtUtc { get; set; }
    public string ClientName { get; set; } = "";
    public string CallerIdentity { get; set; } = "";
    public string? MetadataJson { get; set; }
    public string CertificatePem { get; set; } = "";
    public string ChainPem { get; set; } = "";
}

public class AuthorizationEntryEntity
{
    public long Id { get; set; }
    public string Profile { get; set; } = "";
    public string Cn { get; set; } = "";
    public DateTimeOffset ValidUntilUtc { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public string? ConsumedBySerialNumber { get; set; }
}

public class AuditEventEntity
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; }
    public string Action { get; set; } = "";
    public string Outcome { get; set; } = "";
    public string ClientName { get; set; } = "";
    public string CallerIdentity { get; set; } = "";
    public string? Profile { get; set; }
    public string? Cn { get; set; }
    public string? SerialNumber { get; set; }
    public string? DetailJson { get; set; }
}
