namespace Innovalift.Pki.Core.Ledger;

/// <summary>
/// Pre-authorization allowlist entry (spec §7.4): an exact CN, or a bounded
/// pattern where '*' matches any run of CN-safe characters
/// (e.g. "device-00*"). Pattern entries are reusable until they expire;
/// exact entries are consumed by the first issuance.
/// </summary>
public sealed record AuthorizationEntry
{
    public long Id { get; init; }
    public required string Profile { get; init; }
    public required string Cn { get; init; }
    public required DateTimeOffset ValidUntilUtc { get; init; }
    public required string CreatedBy { get; init; }
    public required DateTimeOffset CreatedAtUtc { get; init; }
    public string? ConsumedBySerialNumber { get; init; }

    public bool IsPattern => Cn.Contains('*');

    public bool Matches(string cn)
    {
        if (!IsPattern)
        {
            return string.Equals(Cn, cn, StringComparison.Ordinal);
        }

        var regex = "^" + string.Join("[a-z0-9-]*",
            Cn.Split('*').Select(System.Text.RegularExpressions.Regex.Escape)) + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(
            cn, regex, System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1));
    }
}

/// <summary>Allowlist port (spec §7.4). Only consulted for profiles with PreAuthorization == Allowlist.</summary>
public interface IAuthorizationStore
{
    /// <summary>An unconsumed, unexpired entry authorizing this CN, or null.</summary>
    Task<AuthorizationEntry?> FindValidEntryAsync(string profile, string cn, DateTimeOffset nowUtc, CancellationToken ct = default);

    /// <summary>Marks the entry as consumed by an issued certificate.</summary>
    Task MarkConsumedAsync(long entryId, string serialNumber, CancellationToken ct = default);

    /// <summary>Replaces the allowlist for a profile (admin PUT, spec §8).</summary>
    Task ReplaceAsync(string profile, IReadOnlyList<AuthorizationEntry> entries, CancellationToken ct = default);

    Task<IReadOnlyList<AuthorizationEntry>> GetByProfileAsync(string profile, CancellationToken ct = default);
}
