namespace Innovalift.Pki.Core.Configuration;

/// <summary>
/// Pre-authorization mode for a profile (spec §6.1, §7.4).
/// </summary>
public enum PreAuthorizationMode
{
    None,
    Allowlist,
}

/// <summary>
/// A named issuance policy (spec §6). Every sign request names exactly one
/// profile; the profile dictates key type, validity, EKU, CN policy and
/// which CSR subject attributes survive intake.
/// </summary>
public sealed record ProfileDefinition
{
    /// <summary>Required CSR key type. v1 supports only "EC-P256" (spec §6.2 rule 3).</summary>
    public string KeyType { get; init; } = "EC-P256";

    /// <summary>Signature algorithm for issued certificates. v1 supports only "ES256".</summary>
    public string SignatureAlgorithm { get; init; } = "ES256";

    /// <summary>Leaf validity in days (spec §3: default ~1 year, no public-web ceiling).</summary>
    public int ValidityDays { get; init; } = 365;

    /// <summary>
    /// Extended key usages imposed by the CA (spec §6.2 rule 5).
    /// Empty means "use the default" (clientAuth) — the ConfigurationBinder
    /// appends to pre-populated arrays, so defaults are applied by
    /// <see cref="PkiConfigurationLoader"/>, not here.
    /// </summary>
    public string[] Eku { get; init; } = [];

    /// <summary>Regex the CN must match (spec §6.2 rule 4).</summary>
    public string CnPattern { get; init; } = "^[a-z0-9-]{1,64}$";

    /// <summary>CSR subject attributes besides CN that survive intake (spec §6.2 rule 6).</summary>
    public string[] SubjectAttributesAllowed { get; init; } = [];

    /// <summary>Whether signing requires a pre-authorization allowlist entry (spec §7.4).</summary>
    public PreAuthorizationMode PreAuthorization { get; init; } = PreAuthorizationMode.None;
}
