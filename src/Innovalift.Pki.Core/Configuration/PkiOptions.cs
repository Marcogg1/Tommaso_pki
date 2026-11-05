namespace Innovalift.Pki.Core.Configuration;

/// <summary>
/// CA material references for the instance (spec §3, §7.2). Only public
/// certificates ever appear here; the intermediate private key lives in
/// Azure Key Vault and is referenced by key id.
/// </summary>
public sealed record CaOptions
{
    /// <summary>PEM of the company root CA certificate (public).</summary>
    public string RootPem { get; init; } = "";

    /// <summary>PEM of the issuing intermediate CA certificate (public).</summary>
    public string IntermediatePem { get; init; } = "";

    /// <summary>Key Vault key identifier of the intermediate signing key (e.g. https://vault.vault.azure.net/keys/name/version).</summary>
    public string? KeyVaultKeyId { get; init; }
}

/// <summary>
/// Root configuration for a PKI service instance (spec §6.1, §7.3, §11).
/// Bound from the "Pki" configuration section.
/// </summary>
public sealed record PkiOptions
{
    public const string SectionName = "Pki";

    public Dictionary<string, ProfileDefinition> Profiles { get; init; } = new(StringComparer.Ordinal);

    public List<ClientDefinition> Clients { get; init; } = [];

    public CaOptions Ca { get; init; } = new();
}
