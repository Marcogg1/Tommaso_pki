using Microsoft.Extensions.Configuration;

namespace Innovalift.Pki.Core.Configuration;

/// <summary>
/// Binds and normalizes <see cref="PkiOptions"/> from configuration.
/// Applies array defaults (the ConfigurationBinder appends to pre-populated
/// arrays instead of replacing them) and validates cross-references.
/// </summary>
public static class PkiConfigurationLoader
{
    public static PkiOptions Load(IConfiguration configuration)
    {
        var options = new PkiOptions();
        configuration.GetSection(PkiOptions.SectionName).Bind(options);
        return Normalize(options);
    }

    public static PkiOptions Normalize(PkiOptions options)
    {
        var profiles = options.Profiles.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value.Eku.Length == 0 ? kvp.Value with { Eku = ["clientAuth"] } : kvp.Value,
            StringComparer.Ordinal);

        var clients = options.Clients
            .Select(c => c with
            {
                Scopes = c.Scopes.Length == 0 ? [ClientScopes.Sign] : c.Scopes,
                Auth = c.Auth.Thumbprint is { } tp
                    ? c.Auth with { Thumbprint = tp.Replace(":", "").ToUpperInvariant() }
                    : c.Auth,
            })
            .ToList();

        var normalized = options with { Profiles = profiles, Clients = clients };
        Validate(normalized);
        return normalized;
    }

    private static void Validate(PkiOptions options)
    {
        foreach (var client in options.Clients)
        {
            if (string.IsNullOrWhiteSpace(client.Name))
                throw new InvalidOperationException("PKI configuration: every client must have a name.");

            foreach (var profile in client.Profiles)
            {
                if (!options.Profiles.ContainsKey(profile))
                    throw new InvalidOperationException(
                        $"PKI configuration: client '{client.Name}' references unknown profile '{profile}'.");
            }

            var validAuth = client.Auth.Type is "entra" or "oidc" or "mtls";
            if (!validAuth)
                throw new InvalidOperationException(
                    $"PKI configuration: client '{client.Name}' has unsupported auth type '{client.Auth.Type}'.");
        }

        var duplicateNames = options.Clients.GroupBy(c => c.Name).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (duplicateNames.Count > 0)
            throw new InvalidOperationException(
                $"PKI configuration: duplicate client names: {string.Join(", ", duplicateNames)}.");
    }
}
