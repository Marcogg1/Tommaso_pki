namespace Innovalift.Pki.Core.Configuration;

/// <summary>
/// Well-known caller scopes. Scopes gate endpoint groups; profile access is
/// gated separately by <see cref="ClientDefinition.Profiles"/> (spec §7.3).
/// </summary>
public static class ClientScopes
{
    public const string Sign = "sign";
    public const string Read = "read";
    public const string Admin = "admin";
}

/// <summary>
/// How a configured client authenticates (spec §7.1). Exactly one mechanism
/// per client entry; the same workload may appear as multiple entries.
/// </summary>
public sealed record ClientAuthDefinition
{
    /// <summary>"entra" | "oidc" | "mtls".</summary>
    public string Type { get; init; } = "";

    /// <summary>Entra: application (client) id of the caller.</summary>
    public string? AppId { get; init; }

    /// <summary>Entra/OIDC: role claim value the token must carry (e.g. "pki.sign").</summary>
    public string? Role { get; init; }

    /// <summary>OIDC: subject (sub) claim of the named operator, optional narrowing.</summary>
    public string? Subject { get; init; }

    /// <summary>mTLS: SHA-256 thumbprint (hex, no separators) of the station client certificate.</summary>
    public string? Thumbprint { get; init; }
}

/// <summary>
/// A configured caller identity mapped to profiles and limits (spec §7.3).
/// </summary>
public sealed record ClientDefinition
{
    public string Name { get; init; } = "";

    public ClientAuthDefinition Auth { get; init; } = new();

    /// <summary>Profiles this client may sign against.</summary>
    public string[] Profiles { get; init; } = [];

    /// <summary>Fixed-window per-minute rate limit (spec §7.5: quota is the real bound on compromise).</summary>
    public int RateLimitPerMinute { get; init; } = 6;

    /// <summary>Max issuances per UTC day.</summary>
    public int DailyQuota { get; init; } = 100;

    /// <summary>
    /// Endpoint scopes: "sign", "read", "admin". Empty means "use the
    /// default" (sign-only), applied by <see cref="PkiConfigurationLoader"/>
    /// because the ConfigurationBinder appends to pre-populated arrays.
    /// </summary>
    public string[] Scopes { get; init; } = [];
}
