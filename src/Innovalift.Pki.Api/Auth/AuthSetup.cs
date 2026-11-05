using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Innovalift.Pki.Core.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace Innovalift.Pki.Api.Auth;

/// <summary>Authentication configuration (spec §7.1): "Authentication" section of appsettings.</summary>
public sealed record AuthenticationOptions
{
    public EntraOptions? Entra { get; init; }
    public OidcOptions? Oidc { get; init; }
    public MtlsOptions? Mtls { get; init; }

    public sealed record EntraOptions
    {
        public string TenantId { get; init; } = "";
        public string Audience { get; init; } = "";
    }

    public sealed record OidcOptions
    {
        public string Authority { get; init; } = "";
        public string Audience { get; init; } = "";
    }

    public sealed record MtlsOptions
    {
        public bool Enabled { get; init; }
    }
}

/// <summary>Always-anonymous handler: used when no auth mechanism is enabled in configuration.</summary>
public sealed class DeniedAuthenticationHandler(
    Microsoft.Extensions.Options.IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    System.Text.Encodings.Web.UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        => Task.FromResult(AuthenticateResult.NoResult());
}

public static class AuthSetup
{
    public const string EntraScheme = "Entra";
    public const string OidcScheme = "Oidc";
    public const string MtlsScheme = "Mtls";
    public const string MultiScheme = "Multi";
    public const string DeniedScheme = "Denied";
    public const string ApiCallerPolicy = "ApiCaller";

    /// <summary>
    /// Registers the mechanisms enabled in configuration behind a selector
    /// scheme: client certificate → Mtls; bearer token → Entra or Oidc by
    /// issuer. All mechanisms can coexist on one instance (spec §7.1).
    /// </summary>
    public static IServiceCollection AddPkiAuthentication(this IServiceCollection services, AuthenticationOptions authOptions)
    {
        var authBuilder = services.AddAuthentication(MultiScheme);

        authBuilder.AddPolicyScheme(MultiScheme, MultiScheme, options =>
        {
            options.ForwardDefaultSelector = context =>
            {
                if (authOptions.Mtls?.Enabled == true
                    && context.Connection.ClientCertificate is not null)
                {
                    return MtlsScheme;
                }

                var bearer = context.Request.Headers.Authorization.ToString();
                if (bearer.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    return SelectBearerScheme(bearer["Bearer ".Length..], authOptions);
                }

                // No credentials: any enabled scheme produces the 401 challenge.
                return authOptions.Entra is not null ? EntraScheme
                    : authOptions.Oidc is not null ? OidcScheme
                    : authOptions.Mtls?.Enabled == true ? MtlsScheme
                    : DeniedScheme;
            };
        });

        if (authOptions.Entra is { } entra)
        {
            authBuilder.AddJwtBearer(EntraScheme, options => ApplyEntraOptions(options, entra));
        }

        if (authOptions.Oidc is { } oidc)
        {
            authBuilder.AddJwtBearer(OidcScheme, options =>
            {
                options.Authority = oidc.Authority;
                options.Audience = oidc.Audience;

                // ClientResolver reads the token's own claim names (see ApplyEntraOptions).
                options.MapInboundClaims = false;
            });
        }

        if (authOptions.Mtls?.Enabled == true)
        {
            authBuilder.AddCertificate(MtlsScheme, options =>
            {
                // Station credentials come from an operational mini-CA or a
                // thumbprint allowlist (spec §7.1) — chain building is not the
                // gate, the configured thumbprint match is.
                options.AllowedCertificateTypes = CertificateTypes.All;
                options.RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck;
                options.Events = new CertificateAuthenticationEvents
                {
                    OnCertificateValidated = context =>
                    {
                        var thumbprint = Convert.ToHexString(
                            SHA256.HashData(context.ClientCertificate.RawData));
                        var pkiOptions = context.HttpContext.RequestServices.GetRequiredService<PkiOptions>();
                        var known = pkiOptions.Clients.Any(c =>
                            c.Auth.Type == "mtls"
                            && string.Equals(c.Auth.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase));
                        if (!known)
                        {
                            context.Fail("Client certificate is not a configured station credential.");
                            return Task.CompletedTask;
                        }

                        var identity = new ClaimsIdentity(context.Principal!.Identity);
                        identity.AddClaim(new Claim(PkiClaimTypes.CertificateThumbprintSha256, thumbprint));
                        context.Principal = new ClaimsPrincipal(identity);
                        context.Success();
                        return Task.CompletedTask;
                    },
                };
            });
        }

        // Registered unconditionally: the selector falls back to it when no
        // mechanism is enabled, so every request gets a clean 401 instead of
        // a missing-scheme exception.
        authBuilder.AddScheme<AuthenticationSchemeOptions, DeniedAuthenticationHandler>(DeniedScheme, _ => { });

        services.AddAuthorization(options =>
        {
            options.AddPolicy(ApiCallerPolicy, policy => policy.RequireAuthenticatedUser());
        });

        return services;
    }

    /// <summary>
    /// Configures the Entra bearer handler. Extracted so the token validation
    /// rules can be asserted directly in tests, without a live authority.
    /// </summary>
    public static void ApplyEntraOptions(JwtBearerOptions options, AuthenticationOptions.EntraOptions entra)
    {
        options.Authority = $"https://login.microsoftonline.com/{entra.TenantId}/v2.0";
        options.Audience = entra.Audience;
        options.TokenValidationParameters.ValidIssuers =
        [
            $"https://login.microsoftonline.com/{entra.TenantId}/v2.0",
            $"https://sts.windows.net/{entra.TenantId}/",
        ];
        options.TokenValidationParameters.ValidAudiences = AudienceForms(entra.Audience);

        // Keep the token's own claim names. By default the handler renames
        // inbound claims ("oid" becomes a schema URI), and ClientResolver,
        // which reads "oid", then attributes every delegated issuance to the
        // calling application instead of the signed-in operator.
        options.MapInboundClaims = false;
    }

    /// <summary>
    /// The audience as configured plus its twin spelling: an Entra application
    /// ID URI appears in the `aud` claim either as `api://&lt;app id&gt;` or as the
    /// bare application id, depending on the registration and on how the caller
    /// asked for the token. A gateway in front of the service may accept both,
    /// so accepting only the configured spelling rejects tokens that are
    /// legitimately addressed to this API. Both forms name the same
    /// application: this widens the spelling, not the set of accepted callers.
    /// </summary>
    public static string[] AudienceForms(string audience)
    {
        const string prefix = "api://";

        if (string.IsNullOrWhiteSpace(audience))
        {
            return [];
        }

        var twin = audience.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? audience[prefix.Length..]
            : prefix + audience;

        // "api://" on its own has no twin worth adding.
        return string.IsNullOrWhiteSpace(twin) || string.Equals(twin, audience, StringComparison.Ordinal)
            ? [audience]
            : [audience, twin];
    }

    private static string SelectBearerScheme(string token, AuthenticationOptions authOptions)
    {
        if (authOptions.Entra is null)
        {
            return OidcScheme;
        }

        if (authOptions.Oidc is null)
        {
            return EntraScheme;
        }

        // Both bearer mechanisms enabled: peek at the issuer (unvalidated —
        // real validation happens in the selected handler).
        try
        {
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);
            if (jwt.Issuer.StartsWith(authOptions.Oidc.Authority, StringComparison.OrdinalIgnoreCase))
            {
                return OidcScheme;
            }

            if (jwt.Issuer.Contains(authOptions.Entra.TenantId, StringComparison.OrdinalIgnoreCase))
            {
                return EntraScheme;
            }
        }
        catch (ArgumentException)
        {
            // Malformed token — let the default handler reject it.
        }

        return EntraScheme;
    }
}
