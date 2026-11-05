using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Core.Ledger;
using Innovalift.Pki.Tests.TestHelpers;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Innovalift.Pki.Tests.Api;

/// <summary>
/// Hosts the service with its real bearer handlers (Entra and OIDC) instead of
/// the header-driven <see cref="TestAuthHandler"/>. Only the identity
/// provider's metadata is replaced: a static OpenID configuration carrying a
/// local signing key, so no request leaves the process.
/// </summary>
public sealed class BearerPkiApiFactory : WebApplicationFactory<Program>
{
    public const string TenantId = "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f9";
    public const string Audience = "api://5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
    public const string StationAppId = "c0ffee00-1234-4abc-8def-0123456789ab";
    public const string OidcAuthority = "https://idp.example.test";
    public const string OidcAudience = "innovalift-pki";

    public static readonly string EntraV2Issuer = $"https://login.microsoftonline.com/{TenantId}/v2.0";
    public static readonly string EntraV1Issuer = $"https://sts.windows.net/{TenantId}/";

    // 256 bits, the minimum for HMAC-SHA256. What is under test is the claim
    // handling after validation, not the identity provider's key material.
    public static readonly SymmetricSecurityKey SigningKey =
        new(SHA256.HashData(Encoding.UTF8.GetBytes("innovalift-pki-bearer-caller-identity-tests")));

    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"innovalift-pki-bearer-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Pki:UseEphemeralSigner"] = "true",
            ["Pki:Database:Provider"] = "Sqlite",
            ["ConnectionStrings:PkiDatabase"] = $"Data Source={_dbPath}",

            ["Authentication:Entra:TenantId"] = TenantId,
            ["Authentication:Entra:Audience"] = Audience,
            ["Authentication:Oidc:Authority"] = OidcAuthority,
            ["Authentication:Oidc:Audience"] = OidcAudience,

            ["Pki:Profiles:container-identity:ValidityDays"] = "365",

            // The provisioning station: delegated Entra tokens on behalf of operators.
            ["Pki:Clients:0:Name"] = "provisioning-station",
            ["Pki:Clients:0:Auth:Type"] = "entra",
            ["Pki:Clients:0:Auth:AppId"] = StationAppId,
            ["Pki:Clients:0:Auth:Role"] = "pki.sign",
            ["Pki:Clients:0:Profiles:0"] = "container-identity",
            ["Pki:Clients:0:Scopes:0"] = "sign",
            ["Pki:Clients:0:RateLimitPerMinute"] = "100",
            ["Pki:Clients:0:DailyQuota"] = "100",

            // A named operator authenticated by a non-Entra identity provider.
            ["Pki:Clients:1:Name"] = "oidc-operators",
            ["Pki:Clients:1:Auth:Type"] = "oidc",
            ["Pki:Clients:1:Auth:Role"] = "pki.sign",
            ["Pki:Clients:1:Profiles:0"] = "container-identity",
            ["Pki:Clients:1:Scopes:0"] = "sign",
            ["Pki:Clients:1:RateLimitPerMinute"] = "100",
            ["Pki:Clients:1:DailyQuota"] = "100",
        };

        foreach (var (key, value) in settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureTestServices(services =>
        {
            // Registered after AddJwtBearer's own post-configuration, so this
            // replaces the metadata retrieval it set up from the authority.
            UseStaticMetadata(services, AuthSetup.EntraScheme, EntraV2Issuer);
            UseStaticMetadata(services, AuthSetup.OidcScheme, OidcAuthority);
        });
    }

    private static void UseStaticMetadata(IServiceCollection services, string scheme, string issuer)
    {
        services.PostConfigure<JwtBearerOptions>(scheme, options =>
        {
            var configuration = new OpenIdConnectConfiguration { Issuer = issuer };
            configuration.SigningKeys.Add(SigningKey);
            options.Configuration = configuration;
            options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
        });
    }

    public static string CreateToken(string issuer, string audience, IDictionary<string, object> claims)
        => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = claims,
            SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256),
        });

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

/// <summary>
/// The ledger and the audit trail must attribute every issuance to the person
/// behind a delegated token: the operator's object id (`oid`), as the sign API
/// contract (section 3.1) promises. These tests push real JWTs through the
/// real bearer handlers, because the handlers rename inbound claims unless
/// told not to, and a test principal built by hand would hide that.
/// </summary>
public class BearerCallerIdentityTests : IClassFixture<BearerPkiApiFactory>
{
    private const string OperatorObjectId = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";

    private readonly BearerPkiApiFactory _factory;

    public BearerCallerIdentityTests(BearerPkiApiFactory factory) => _factory = factory;

    private async Task<HttpResponseMessage> SignAsync(string token, string cn)
    {
        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.PostAsJsonAsync(
            "/api/v1/certificates/sign",
            new { profile = "container-identity", csr = TestCsr.EcP256Pem($"CN={cn}") });
    }

    private async Task<IssuedCertificateRecord> LedgerRowAsync(HttpResponseMessage response)
    {
        var body = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        var serialNumber = body.GetProperty("serialNumber").GetString()!;

        using var scope = _factory.Services.CreateScope();
        var ledger = scope.ServiceProvider.GetRequiredService<IIssuanceLedger>();
        var record = await ledger.GetBySerialAsync(serialNumber);
        Assert.NotNull(record);
        return record;
    }

    private async Task<AuditEvent> SignAuditEventAsync(string clientName, string cn)
    {
        using var scope = _factory.Services.CreateScope();
        var auditLog = scope.ServiceProvider.GetRequiredService<IAuditLog>();
        var events = await auditLog.QueryAsync(null, null, clientName, 1, 500);
        return Assert.Single(events, e => e.Action == AuditAction.Sign && e.Cn == cn);
    }

    [Fact]
    public async Task A_v2_delegated_entra_token_is_attributed_to_the_operator_object_id()
    {
        var token = BearerPkiApiFactory.CreateToken(BearerPkiApiFactory.EntraV2Issuer, BearerPkiApiFactory.Audience,
            new Dictionary<string, object>
            {
                ["azp"] = BearerPkiApiFactory.StationAppId,
                ["oid"] = OperatorObjectId,
                ["tid"] = BearerPkiApiFactory.TenantId,
                ["roles"] = new[] { "pki.sign" },
                ["ver"] = "2.0",
            });

        var response = await SignAsync(token, "bearer-v2-operator");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(OperatorObjectId, (await LedgerRowAsync(response)).CallerIdentity);
        Assert.Equal(OperatorObjectId, (await SignAuditEventAsync("provisioning-station", "bearer-v2-operator")).CallerIdentity);
    }

    [Fact]
    public async Task A_v1_delegated_entra_token_is_attributed_to_the_operator_object_id()
    {
        var token = BearerPkiApiFactory.CreateToken(BearerPkiApiFactory.EntraV1Issuer, BearerPkiApiFactory.Audience,
            new Dictionary<string, object>
            {
                ["appid"] = BearerPkiApiFactory.StationAppId,
                ["oid"] = OperatorObjectId,
                ["tid"] = BearerPkiApiFactory.TenantId,
                ["roles"] = new[] { "pki.sign" },
                ["ver"] = "1.0",
            });

        var response = await SignAsync(token, "bearer-v1-operator");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(OperatorObjectId, (await LedgerRowAsync(response)).CallerIdentity);
    }

    [Fact]
    public async Task An_entra_token_without_an_object_id_is_attributed_to_the_calling_application()
    {
        var token = BearerPkiApiFactory.CreateToken(BearerPkiApiFactory.EntraV2Issuer, BearerPkiApiFactory.Audience,
            new Dictionary<string, object>
            {
                ["azp"] = BearerPkiApiFactory.StationAppId,
                ["tid"] = BearerPkiApiFactory.TenantId,
                ["roles"] = new[] { "pki.sign" },
                ["ver"] = "2.0",
            });

        var response = await SignAsync(token, "bearer-app-only");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(BearerPkiApiFactory.StationAppId, (await LedgerRowAsync(response)).CallerIdentity);
    }

    [Fact]
    public async Task An_entra_token_without_the_configured_role_is_not_recognized()
    {
        var token = BearerPkiApiFactory.CreateToken(BearerPkiApiFactory.EntraV2Issuer, BearerPkiApiFactory.Audience,
            new Dictionary<string, object>
            {
                ["azp"] = BearerPkiApiFactory.StationAppId,
                ["oid"] = OperatorObjectId,
                ["tid"] = BearerPkiApiFactory.TenantId,
                ["roles"] = new[] { "provisioning_operator" },
                ["ver"] = "2.0",
            });

        var response = await SignAsync(token, "bearer-wrong-role");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var body = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        Assert.Equal("client_not_recognized", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task An_oidc_token_is_attributed_to_its_subject()
    {
        var token = BearerPkiApiFactory.CreateToken(BearerPkiApiFactory.OidcAuthority, BearerPkiApiFactory.OidcAudience,
            new Dictionary<string, object>
            {
                ["sub"] = "operator-ann",
                ["roles"] = new[] { "pki.sign" },
            });

        var response = await SignAsync(token, "bearer-oidc-operator");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("operator-ann", (await LedgerRowAsync(response)).CallerIdentity);
    }
}
