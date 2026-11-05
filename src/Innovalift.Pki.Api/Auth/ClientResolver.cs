using System.Security.Claims;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;

namespace Innovalift.Pki.Api.Auth;

/// <summary>Custom claim types issued by the mTLS certificate validation events.</summary>
public static class PkiClaimTypes
{
    public const string CertificateThumbprintSha256 = "pki:cert-sha256";
}

/// <summary>
/// Maps an authenticated principal to its configured client entry
/// (spec §7.3). Authentication proves who the caller is; this resolver
/// decides what the caller is allowed to do.
/// </summary>
public sealed class ClientResolver(PkiOptions options)
{
    public CallerContext? Resolve(ClaimsPrincipal principal)
    {
        if (principal.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        // mTLS station: the certificate validation event stamped the thumbprint claim.
        var thumbprint = principal.FindFirstValue(PkiClaimTypes.CertificateThumbprintSha256);
        if (thumbprint is not null)
        {
            var client = options.Clients.FirstOrDefault(c =>
                c.Auth.Type == "mtls"
                && string.Equals(c.Auth.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase));
            return client is null ? null : new CallerContext(client.Name, thumbprint, client);
        }

        // Entra workload: application id claim (v2 "azp", v1 "appid").
        var appId = principal.FindFirstValue("azp") ?? principal.FindFirstValue("appid");
        if (appId is not null)
        {
            var client = options.Clients.FirstOrDefault(c =>
                c.Auth.Type == "entra"
                && string.Equals(c.Auth.AppId, appId, StringComparison.OrdinalIgnoreCase)
                && HasRequiredRole(principal, c.Auth.Role));
            if (client is not null)
            {
                var identity = principal.FindFirstValue("oid") ?? appId;
                return new CallerContext(client.Name, identity, client);
            }
        }

        // OIDC operator: subject match (if configured) plus role claim.
        var subject = principal.FindFirstValue("sub")
            ?? principal.FindFirstValue(ClaimTypes.NameIdentifier);
        var oidcClient = options.Clients.FirstOrDefault(c =>
            c.Auth.Type == "oidc"
            && (c.Auth.Subject is null || string.Equals(c.Auth.Subject, subject, StringComparison.Ordinal))
            && HasRequiredRole(principal, c.Auth.Role));
        if (oidcClient is not null && subject is not null)
        {
            return new CallerContext(oidcClient.Name, subject, oidcClient);
        }

        return null;
    }

    private static bool HasRequiredRole(ClaimsPrincipal principal, string? role)
    {
        if (role is null)
        {
            return true;
        }

        return principal.Claims.Any(c =>
            (c.Type is "roles" or "role" or ClaimTypes.Role) && c.Value == role);
    }
}
