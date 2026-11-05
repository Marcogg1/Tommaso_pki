using System.Security.Cryptography;
using System.Text;
using Innovalift.Pki.Api.Auth;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Innovalift.Pki.Tests.Api;

/// <summary>
/// Entra audience acceptance (spec section 7.1). An application ID URI reaches
/// the `aud` claim in one of two spellings — the full `api://&lt;app id&gt;` URI or
/// the bare application id — depending on the registration and on how the
/// caller asked for the token. Accepting only the configured spelling rejects
/// tokens that are legitimately addressed to this API.
/// </summary>
public class EntraAudienceTests
{
    private const string TenantId = "00000000-0000-0000-0000-00000000a002";
    private const string BareAudience = "00000000-0000-0000-0000-00000000a003";
    private const string UriAudience = "api://" + BareAudience;

    // 256 bits, the minimum for HMAC-SHA256. The real handler verifies against
    // the tenant's published keys; the signature is not what is under test here.
    private static readonly SymmetricSecurityKey SigningKey =
        new(SHA256.HashData(Encoding.UTF8.GetBytes("innovalift-pki-entra-audience-tests")));

    private static string TokenWithAudience(string audience)
        => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = $"https://login.microsoftonline.com/{TenantId}/v2.0",
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256),
        });

    private static async Task<bool> IsAcceptedAsync(string configuredAudience, string tokenAudience)
    {
        var options = new JwtBearerOptions();
        AuthSetup.ApplyEntraOptions(options, new AuthenticationOptions.EntraOptions
        {
            TenantId = TenantId,
            Audience = configuredAudience,
        });

        var parameters = options.TokenValidationParameters.Clone();
        parameters.IssuerSigningKey = SigningKey;

        var result = await new JsonWebTokenHandler()
            .ValidateTokenAsync(TokenWithAudience(tokenAudience), parameters);

        return result.IsValid;
    }

    [Theory]
    [InlineData(UriAudience, BareAudience)]
    [InlineData(BareAudience, UriAudience)]
    [InlineData(UriAudience, UriAudience)]
    [InlineData(BareAudience, BareAudience)]
    public async Task Both_spellings_of_the_configured_audience_are_accepted(
        string configuredAudience, string tokenAudience)
    {
        Assert.True(await IsAcceptedAsync(configuredAudience, tokenAudience));
    }

    [Theory]
    [InlineData("api://11111111-2222-3333-4444-555555555555")]
    [InlineData("11111111-2222-3333-4444-555555555555")]
    [InlineData("https://graph.microsoft.com")]
    public async Task A_token_for_another_api_is_still_rejected(string tokenAudience)
    {
        // Widening the spelling must not widen the set of accepted callers.
        Assert.False(await IsAcceptedAsync(UriAudience, tokenAudience));
    }

    [Fact]
    public async Task A_token_from_another_tenant_is_rejected()
    {
        var options = new JwtBearerOptions();
        AuthSetup.ApplyEntraOptions(options, new AuthenticationOptions.EntraOptions
        {
            TenantId = TenantId,
            Audience = UriAudience,
        });

        var parameters = options.TokenValidationParameters.Clone();
        parameters.IssuerSigningKey = SigningKey;

        var foreignToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://login.microsoftonline.com/99999999-9999-9999-9999-999999999999/v2.0",
            Audience = UriAudience,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256),
        });

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(foreignToken, parameters);

        Assert.False(result.IsValid);
    }

    [Fact]
    public void The_registered_entra_scheme_carries_both_audiences_after_the_options_pipeline()
    {
        // AudienceForms alone proves nothing about the running service: what
        // matters is the JwtBearerOptions the handler actually resolves for the
        // Entra scheme, post-configuration included.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPkiAuthentication(new AuthenticationOptions
        {
            Entra = new AuthenticationOptions.EntraOptions { TenantId = TenantId, Audience = UriAudience },
        });

        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(AuthSetup.EntraScheme);

        var validAudiences = options.TokenValidationParameters.ValidAudiences;
        Assert.NotNull(validAudiences);
        Assert.Equal([UriAudience, BareAudience], validAudiences.ToArray());
        Assert.Equal($"https://login.microsoftonline.com/{TenantId}/v2.0", options.Authority);
    }

    [Fact]
    public void Configured_audience_and_its_twin_are_both_offered_to_the_validator()
    {
        Assert.Equal([UriAudience, BareAudience], AuthSetup.AudienceForms(UriAudience));
        Assert.Equal([BareAudience, UriAudience], AuthSetup.AudienceForms(BareAudience));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void An_unset_audience_produces_no_valid_audiences(string audience)
    {
        // Leaving ValidAudiences empty keeps the handler's own "no audience
        // configured" failure path; it must never become "any audience".
        Assert.Empty(AuthSetup.AudienceForms(audience));
    }

    [Fact]
    public void A_bare_prefix_has_no_twin_worth_adding()
    {
        Assert.Equal(["api://"], AuthSetup.AudienceForms("api://"));
    }
}
