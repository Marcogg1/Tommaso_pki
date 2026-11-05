namespace Innovalift.Pki.RevokeTool;

/// <summary>One row of the instance's ledger, as the tool needs it.</summary>
public sealed record LedgerRecord(
    string SerialNumber,
    string Profile,
    string Cn,
    string Status,
    DateTimeOffset? IssuedAt,
    DateTimeOffset? NotAfter);

public enum Disposition
{
    /// <summary>Live and issued before the cutoff: the tool revokes it.</summary>
    Revoke,

    /// <summary>Live, but issued at or after the cutoff: possibly the certificate the board holds now.</summary>
    KeptIssuedAfterCutoff,

    /// <summary>Live, under a profile the run was told to leave alone.</summary>
    KeptOtherProfile,

    /// <summary>Live, but its issue time cannot be read: never revoked blind.</summary>
    KeptUndecidable,

    /// <summary>Revoked or expired: history.</summary>
    NotLive,
}

public static class RevokeClassifier
{
    public static Disposition Classify(LedgerRecord record, DateTimeOffset cutoff, DateTimeOffset serverNow, string? profile)
    {
        var live = string.Equals(record.Status, "Issued", StringComparison.OrdinalIgnoreCase)
            && record.NotAfter is { } notAfter && notAfter > serverNow;
        if (!live)
        {
            return Disposition.NotLive;
        }

        if (profile is not null && !string.Equals(record.Profile, profile, StringComparison.Ordinal))
        {
            return Disposition.KeptOtherProfile;
        }

        if (record.IssuedAt is not { } issuedAt)
        {
            return Disposition.KeptUndecidable;
        }

        return issuedAt < cutoff ? Disposition.Revoke : Disposition.KeptIssuedAfterCutoff;
    }

    public static string Label(Disposition disposition) => disposition switch
    {
        Disposition.Revoke => "REVOKE",
        Disposition.KeptIssuedAfterCutoff => "KEPT (issued after the cutoff)",
        Disposition.KeptOtherProfile => "KEPT (another profile)",
        Disposition.KeptUndecidable => "KEPT (issue time unreadable)",
        _ => "history",
    };
}
