using System.Net;
using System.Text.Json;

namespace Innovalift.Pki.RevokeTool;

/// <summary>Process exit codes, stable for scripts that wrap the tool.</summary>
public static class ExitCodes
{
    /// <summary>Revoked and verified, or nothing to revoke.</summary>
    public const int Done = 0;

    /// <summary>A refusal by the service, a failed verification, a network or sign-in failure.</summary>
    public const int Failed = 1;

    /// <summary>A usage or configuration error, a refused cutoff, or input that is not a console.</summary>
    public const int Usage = 2;

    /// <summary>Report only: there is at least one certificate the tool would revoke.</summary>
    public const int ReportFound = 3;

    /// <summary>Declined at a confirmation: nothing was changed.</summary>
    public const int Cancelled = 4;
}

public sealed class UsageException(string message) : Exception(message);

/// <summary>How the tool obtains its token.</summary>
public enum AuthMode
{
    /// <summary>MSAL device code: a code to enter at a Microsoft page, from any browser. The default.</summary>
    DeviceCode,

    /// <summary>MSAL with this PC's browser, for tenants that block the device code flow.</summary>
    InteractiveBrowser,

    /// <summary>The account already signed in with <c>az login</c>.</summary>
    AzCli,
}

/// <summary>
/// Who the tool signs in as. <see cref="ClientId"/> and <see cref="Tenant"/>
/// are required for the MSAL modes and have no default; the Azure CLI mode
/// uses <see cref="Tenant"/> only, when given.
/// </summary>
public sealed record SignInOptions(AuthMode Mode, string? ClientId, string? Tenant);

/// <summary>
/// What one run acts on. The instance (base URL and API application id) and
/// the sign-in (public client id and tenant) come from the command line or
/// from a small configuration file; there is no default for any of them.
/// </summary>
public sealed record RevokeOptions(
    Uri BaseUrl,
    string Audience,
    string Cn,
    string? Profile,
    DateTimeOffset? IssuedBefore,
    string Reason,
    bool ReportOnly,
    bool ShowHelp,
    SignInOptions? SignIn = null,
    bool Logout = false)
{
    public static readonly IReadOnlyList<string> Reasons = ["keyCompromise", "cessationOfOperation", "superseded", "other"];

    private static readonly RevokeOptions Help = new(new Uri("https://localhost"), "", "", null, null, "superseded", false, true);

    private static readonly RevokeOptions LogoutOnly = new(new Uri("https://localhost"), "", "", null, null, "superseded", false, false, Logout: true);

    /// <param name="args">The command line.</param>
    /// <param name="configJson">
    /// The content of the configuration file, if any:
    /// <c>{ "baseUrl": "...", "pkiAppId": "...", "tenantId": "...", "clientId": "..." }</c>.
    /// The command line wins.
    /// </param>
    public static RevokeOptions Parse(IReadOnlyList<string> args, string? configJson)
    {
        string? baseUrl = null, appId = null, cn = null, profile = null, issuedBefore = null, clientId = null, tenant = null;
        var reason = "superseded";
        var auth = AuthMode.DeviceCode;
        var reportOnly = false;

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--help" or "-h" or "-?":
                    return Help;
                case "--logout":
                    return LogoutOnly;
                case "--report-only":
                    reportOnly = true;
                    break;
                case "--auth":
                    auth = ParseAuth(Value(args, ref i));
                    break;
                case "--client-id":
                    clientId = Value(args, ref i);
                    break;
                case "--tenant":
                    tenant = Value(args, ref i);
                    break;
                case "--base-url":
                    baseUrl = Value(args, ref i);
                    break;
                case "--pki-app-id":
                    appId = Value(args, ref i);
                    break;
                case "--cn":
                    if (cn is not null)
                    {
                        throw new UsageException("Give exactly one --cn: the tool revokes for one Cloud ID per run.");
                    }

                    cn = Value(args, ref i);
                    break;
                case "--profile":
                    profile = Value(args, ref i);
                    break;
                case "--issued-before":
                    issuedBefore = Value(args, ref i);
                    break;
                case "--reason":
                    reason = Value(args, ref i);
                    break;
                case "--config":
                    _ = Value(args, ref i); // read by Program before parsing
                    break;
                default:
                    throw new UsageException($"Unknown argument '{arg}'. Run with --help.");
            }
        }

        if (configJson is not null)
        {
            ReadConfig(configJson, ref baseUrl, ref appId, ref tenant, ref clientId);
        }

        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            throw new UsageException("Give --base-url, the instance's https address, or put baseUrl in the configuration file.");
        }

        if (string.IsNullOrWhiteSpace(appId))
        {
            throw new UsageException("Give --pki-app-id, the application id of the instance's PKI API, or put pkiAppId in the configuration file.");
        }

        if (string.IsNullOrWhiteSpace(cn))
        {
            throw new UsageException("Give --cn, the Cloud ID whose certificates are to be revoked.");
        }

        if (cn.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is ',' or ';' or '/' or '?' or '&' or '#') || cn.Length > 256)
        {
            throw new UsageException($"'{cn}' is not a single Cloud ID.");
        }

        if (!Reasons.Contains(reason, StringComparer.Ordinal))
        {
            throw new UsageException($"--reason must be one of {string.Join(", ", Reasons)}.");
        }

        var signIn = ParseSignIn(auth, clientId, tenant);

        return new RevokeOptions(
            ParseBaseUrl(baseUrl),
            ParseAudience(appId),
            cn,
            string.IsNullOrWhiteSpace(profile) ? null : profile,
            issuedBefore is null ? null : ParseCutoff(issuedBefore),
            reason,
            reportOnly,
            ShowHelp: false,
            signIn);
    }

    private static string Value(IReadOnlyList<string> args, ref int i)
    {
        if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            throw new UsageException($"{args[i]} needs a value.");
        }

        return args[++i];
    }

    private static void ReadConfig(string json, ref string? baseUrl, ref string? appId, ref string? tenant, ref string? clientId)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (baseUrl is null && root.TryGetProperty("baseUrl", out var b))
            {
                baseUrl = b.GetString();
            }

            if (appId is null && root.TryGetProperty("pkiAppId", out var a))
            {
                appId = a.GetString();
            }

            if (tenant is null && root.TryGetProperty("tenantId", out var t))
            {
                tenant = t.GetString();
            }

            if (clientId is null && root.TryGetProperty("clientId", out var c))
            {
                clientId = c.GetString();
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new UsageException($"The configuration file is not valid JSON: {ex.Message}");
        }
    }

    private static AuthMode ParseAuth(string value) => value switch
    {
        "device-code" => AuthMode.DeviceCode,
        "interactive-browser" => AuthMode.InteractiveBrowser,
        "az-cli" => AuthMode.AzCli,
        _ => throw new UsageException("--auth must be device-code (the default), interactive-browser or az-cli."),
    };

    private static SignInOptions ParseSignIn(AuthMode auth, string? clientId, string? tenant)
    {
        if (!string.IsNullOrWhiteSpace(tenant))
        {
            tenant = tenant.Trim();

            // A multi-tenant alias such as "organizations" would let Entra
            // issue the token from the account's home tenant, which the
            // instance does not trust.
            var domain = System.Text.RegularExpressions.Regex.IsMatch(tenant, @"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$");
            if (!Guid.TryParse(tenant, out _) && !domain)
            {
                throw new UsageException(
                    $"--tenant '{tenant}' is not a tenant id or domain. Give the instance's own tenant, for example its id or "
                    + "contoso.onmicrosoft.com: the token must be issued by that tenant.");
            }
        }
        else
        {
            tenant = null;
        }

        if (auth == AuthMode.AzCli)
        {
            return new SignInOptions(auth, ClientId: null, tenant);
        }

        if (tenant is null)
        {
            throw new UsageException("Give --tenant, the instance's Entra tenant id or domain, or put tenantId in the configuration file.");
        }

        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new UsageException(
                "Give --client-id, the public client application the tool signs in as, or put clientId in the configuration file. "
                + "docs/operators/revoke-tool.md says which one to use.");
        }

        if (!Guid.TryParse(clientId.Trim(), out var client))
        {
            throw new UsageException($"--client-id '{clientId}' is not an application id.");
        }

        return new SignInOptions(auth, client.ToString(), tenant);
    }

    private static Uri ParseBaseUrl(string value)
    {
        if (!Uri.TryCreate(value.Trim().TrimEnd('/'), UriKind.Absolute, out var uri))
        {
            throw new UsageException($"--base-url '{value}' is not an absolute address.");
        }

        var loopback = uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var ip) && IPAddress.IsLoopback(ip));
        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && loopback))
        {
            throw new UsageException("--base-url must be https: the sign-in token travels on it. Plain http is accepted for this machine only.");
        }

        if (uri.AbsolutePath != "/" || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new UsageException("--base-url is the instance's origin only, without a path: the tool adds /api/v1/... itself.");
        }

        return new Uri(uri.GetLeftPart(UriPartial.Authority));
    }

    private static string ParseAudience(string value)
    {
        var trimmed = value.Trim();
        return trimmed.Contains("://", StringComparison.Ordinal) ? trimmed.TrimEnd('/') : $"api://{trimmed}";
    }

    private static DateTimeOffset ParseCutoff(string value)
    {
        // An offset is required: a bare local time would be read in this PC's
        // time zone and compared with the service's UTC timestamps.
        var hasOffset = value.EndsWith('Z') || value.EndsWith('z')
            || System.Text.RegularExpressions.Regex.IsMatch(value, @"[+-]\d{2}:\d{2}$");
        if (!hasOffset || !DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var cutoff))
        {
            throw new UsageException($"--issued-before '{value}' needs a date, a time and an offset, for example 2026-10-26T08:00:00+01:00.");
        }

        return cutoff.ToUniversalTime();
    }
}
