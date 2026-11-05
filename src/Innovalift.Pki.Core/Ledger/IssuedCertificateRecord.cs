namespace Innovalift.Pki.Core.Ledger;

/// <summary>
/// Certificate lifecycle status (spec §9, P10). Rows are tombstones: status
/// changes, rows are never deleted. <see cref="Expired"/> is a repository
/// refinement of the spec's Issued|Revoked pair: stale Issued rows are marked
/// Expired inside the issuance transaction so the database-level "one live
/// certificate" filtered unique indexes can key on Status alone.
/// </summary>
public enum CertificateStatus
{
    Issued,
    Revoked,
    Expired,
}

/// <summary>Ledger row for one issued certificate (spec §9).</summary>
public sealed record IssuedCertificateRecord
{
    public long Id { get; init; }
    public required string Profile { get; init; }
    public required string Cn { get; init; }

    /// <summary>Uppercase hex, no separators. Unique across the ledger.</summary>
    public required string SerialNumber { get; init; }

    /// <summary>SHA-256 of the certificate DER, uppercase hex. Unique.</summary>
    public required string FingerprintSha256 { get; init; }

    /// <summary>SHA-256 of the SubjectPublicKeyInfo DER, uppercase hex. At most one live row per value (spec §6.3).</summary>
    public required string PublicKeyFingerprint { get; init; }

    public required string Subject { get; init; }
    public required DateTimeOffset NotBeforeUtc { get; init; }
    public required DateTimeOffset NotAfterUtc { get; init; }
    public CertificateStatus Status { get; init; } = CertificateStatus.Issued;
    public DateTimeOffset? RevokedAtUtc { get; init; }
    public string? RevocationReason { get; init; }
    public string? RevocationNote { get; init; }
    public required DateTimeOffset IssuedAtUtc { get; init; }
    public required string ClientName { get; init; }

    /// <summary>Entra oid/appId, OIDC sub, or mTLS thumbprint (spec §9).</summary>
    public required string CallerIdentity { get; init; }

    public string? MetadataJson { get; init; }
    public required string CertificatePem { get; init; }

    /// <summary>leaf + intermediate (spec §3 chain distribution).</summary>
    public required string ChainPem { get; init; }
}
