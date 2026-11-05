using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Innovalift.Pki.Tests.Api;

/// <summary>
/// Test authentication: builds a principal from X-Test-* request headers so
/// the auth matrix (spec §12) can exercise ClientResolver and scopes without
/// real IdPs. No headers → unauthenticated.
/// </summary>
public sealed class TestAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "Test";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var claims = new List<Claim>();
        if (Request.Headers.TryGetValue("X-Test-AppId", out var appId))
        {
            claims.Add(new Claim("azp", appId.ToString()));
        }

        if (Request.Headers.TryGetValue("X-Test-Sub", out var sub))
        {
            claims.Add(new Claim("sub", sub.ToString()));
        }

        if (Request.Headers.TryGetValue("X-Test-Thumbprint", out var thumbprint))
        {
            claims.Add(new Claim("pki:cert-sha256", thumbprint.ToString()));
        }

        if (Request.Headers.TryGetValue("X-Test-Roles", out var roles))
        {
            claims.AddRange(roles.ToString().Split(',').Select(r => new Claim("roles", r.Trim())));
        }

        if (claims.Count == 0)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var identity = new ClaimsIdentity(claims, SchemeName);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}

public class PkiApiFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"innovalift-pki-api-{Guid.NewGuid():N}.db");

    /// <summary>
    /// The backend entry's per-minute limit. A test class whose tests make
    /// many calls each raises it, so that the limit it is not testing does
    /// not decide its results.
    /// </summary>
    protected virtual int BackendRateLimitPerMinute => 100;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        // UseSetting feeds the host configuration, which minimal hosting merges
        // into builder.Configuration BEFORE Program's top-level reads —
        // ConfigureAppConfiguration would arrive too late for those.
        var settings = new Dictionary<string, string?>
        {
                ["Pki:UseEphemeralSigner"] = "true",
                ["Pki:Database:Provider"] = "Sqlite",
                ["ConnectionStrings:PkiDatabase"] = $"Data Source={_dbPath}",

                ["Pki:Profiles:device-cloud-identity:ValidityDays"] = "365",
                ["Pki:Profiles:container-identity:ValidityDays"] = "365",
                ["Pki:Profiles:container-identity:PreAuthorization"] = "Allowlist",
                ["Pki:Profiles:container-identity:SubjectAttributesAllowed:0"] = "O",
                ["Pki:Profiles:container-identity:SubjectAttributesAllowed:1"] = "C",

                // Backend workload: full scopes, generous limits.
                ["Pki:Clients:0:Name"] = "backend-workload",
                ["Pki:Clients:0:Auth:Type"] = "entra",
                ["Pki:Clients:0:Auth:AppId"] = "app-backend",
                ["Pki:Clients:0:Auth:Role"] = "pki.sign",
                ["Pki:Clients:0:Profiles:0"] = "device-cloud-identity",
                ["Pki:Clients:0:Profiles:1"] = "container-identity",
                ["Pki:Clients:0:RateLimitPerMinute"] = BackendRateLimitPerMinute.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["Pki:Clients:0:DailyQuota"] = "500",
                ["Pki:Clients:0:Scopes:0"] = "sign",
                ["Pki:Clients:0:Scopes:1"] = "read",
                ["Pki:Clients:0:Scopes:2"] = "admin",

                // Station: sign-only, tiny daily quota (quota test).
                ["Pki:Clients:1:Name"] = "station-01",
                ["Pki:Clients:1:Auth:Type"] = "mtls",
                ["Pki:Clients:1:Auth:Thumbprint"] = "STATIONTHUMB01",
                ["Pki:Clients:1:Profiles:0"] = "container-identity",
                ["Pki:Clients:1:RateLimitPerMinute"] = "100",
                ["Pki:Clients:1:DailyQuota"] = "2",
                ["Pki:Clients:1:Scopes:0"] = "sign",

                // Operator: tight rate limit (rate-limit test).
                ["Pki:Clients:2:Name"] = "operator-ann",
                ["Pki:Clients:2:Auth:Type"] = "oidc",
                ["Pki:Clients:2:Auth:Role"] = "pki.sign",
                ["Pki:Clients:2:Profiles:0"] = "container-identity",
                ["Pki:Clients:2:RateLimitPerMinute"] = "2",
                ["Pki:Clients:2:DailyQuota"] = "100",
                ["Pki:Clients:2:Scopes:0"] = "sign",
        };

        foreach (var (key, value) in settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureTestServices(services =>
        {
            services.AddAuthentication(TestAuthHandler.SchemeName)
                .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(TestAuthHandler.SchemeName, _ => { });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            File.Delete(_dbPath);
        }
        catch (IOException)
        {
            // Best-effort temp cleanup.
        }
    }
}

public static class TestClients
{
    public static HttpClient Backend(this PkiApiFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-AppId", "app-backend");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "pki.sign");
        return client;
    }

    public static HttpClient Station(this PkiApiFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Thumbprint", "STATIONTHUMB01");
        return client;
    }

    public static HttpClient Operator(this PkiApiFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Sub", "ann@example.test");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "pki.sign");
        return client;
    }

    public static HttpClient Anonymous(this PkiApiFactory factory) => factory.CreateClient();

    public static HttpClient Unrecognized(this PkiApiFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-AppId", "app-unknown");
        return client;
    }
}
