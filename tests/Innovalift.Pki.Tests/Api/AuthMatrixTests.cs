using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Innovalift.Pki.Api.RateLimiting;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Api;

/// <summary>Auth matrix tests (spec §12): mechanism × profile mapping × quota/rate behavior.</summary>
public class AuthMatrixTests : IClassFixture<PkiApiFactory>
{
    private readonly PkiApiFactory _factory;

    public AuthMatrixTests(PkiApiFactory factory) => _factory = factory;

    private static object SignBody(string csrPem, string profile) => new { profile, csr = csrPem };

    private static async Task<string?> Code(HttpResponseMessage response)
        => JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync())
            .GetProperty("code").GetString();

    [Fact]
    public async Task Anonymous_caller_gets_401_on_protected_endpoints()
    {
        using var client = _factory.Anonymous();

        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem(), "device-cloud-identity"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/certificates?cn=x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync("/api/v1/certificates/X/revoke", new { reason = "other" })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PutAsJsonAsync("/api/v1/authorizations", new { profile = "p", entries = Array.Empty<object>() })).StatusCode);
    }

    [Fact]
    public async Task Authenticated_but_unconfigured_identity_gets_403_client_not_recognized()
    {
        using var client = _factory.Unrecognized();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem(), "device-cloud-identity"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("client_not_recognized", await Code(response));
    }

    [Fact]
    public async Task Client_cannot_sign_with_profile_not_assigned_to_it()
    {
        using var station = _factory.Station();
        var response = await station.PostAsJsonAsync("/api/v1/certificates/sign",
            SignBody(TestCsr.EcP256Pem(), "device-cloud-identity")); // slot-0 profile, not assigned (spec §5.3 level 2)

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("profile_denied", await Code(response));
    }

    [Fact]
    public async Task Sign_only_client_cannot_read_or_administer()
    {
        using var station = _factory.Station();

        var read = await station.GetAsync("/api/v1/certificates?cn=x");
        Assert.Equal(HttpStatusCode.Forbidden, read.StatusCode);
        Assert.Equal("scope_denied", await Code(read));

        var revoke = await station.PostAsJsonAsync("/api/v1/certificates/X/revoke", new { reason = "other" });
        Assert.Equal(HttpStatusCode.Forbidden, revoke.StatusCode);
        Assert.Equal("scope_denied", await Code(revoke));

        var putAllowlist = await station.PutAsJsonAsync("/api/v1/authorizations",
            new { profile = "container-identity", entries = Array.Empty<object>() });
        Assert.Equal(HttpStatusCode.Forbidden, putAllowlist.StatusCode);
        Assert.Equal("scope_denied", await Code(putAllowlist));
    }

    [Fact]
    public async Task Entra_client_requires_the_configured_role()
    {
        using var noRole = _factory.CreateClient();
        noRole.DefaultRequestHeaders.Add("X-Test-AppId", "app-backend"); // right app, no pki.sign role

        var response = await noRole.PostAsJsonAsync("/api/v1/certificates/sign",
            SignBody(TestCsr.EcP256Pem(), "device-cloud-identity"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("client_not_recognized", await Code(response));
    }

    [Fact]
    public async Task Per_client_rate_limit_returns_429_rate_limited_with_retry_after()
    {
        using var operatorClient = _factory.Operator(); // RateLimitPerMinute = 2

        var r1 = await operatorClient.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=rl-1"), "container-identity"));
        var r2 = await operatorClient.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=rl-2"), "container-identity"));
        var r3 = await operatorClient.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=rl-3"), "container-identity"));

        // First two pass the limiter (outcomes here are 403 cn_not_authorized — allowlist), third is throttled.
        Assert.NotEqual(HttpStatusCode.TooManyRequests, r1.StatusCode);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, r2.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, r3.StatusCode);
        Assert.Equal("rate_limited", await Code(r3));
        Assert.Equal("application/problem+json", r3.Content.Headers.ContentType?.MediaType);

        // The window is one minute: the client is told when it reopens.
        var retryAfter = r3.Headers.RetryAfter?.Delta;
        Assert.NotNull(retryAfter);
        Assert.InRange(retryAfter.Value.TotalSeconds, 1, 60);
    }

    [Fact]
    public async Task Daily_quota_returns_429_quota_exceeded_with_retry_after_to_utc_midnight()
    {
        using var backend = _factory.Backend();
        using var station = _factory.Station(); // DailyQuota = 2

        await backend.PutAsJsonAsync("/api/v1/authorizations", new
        {
            profile = "container-identity",
            entries = new[]
            {
                new { cn = "q-ct-1", validUntil = DateTimeOffset.UtcNow.AddDays(7) },
                new { cn = "q-ct-2", validUntil = DateTimeOffset.UtcNow.AddDays(7) },
                new { cn = "q-ct-3", validUntil = DateTimeOffset.UtcNow.AddDays(7) },
            },
        });

        Assert.Equal(HttpStatusCode.Created,
            (await station.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=q-ct-1"), "container-identity"))).StatusCode);
        Assert.Equal(HttpStatusCode.Created,
            (await station.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=q-ct-2"), "container-identity"))).StatusCode);

        var third = await station.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=q-ct-3"), "container-identity"));
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal("quota_exceeded", await Code(third));

        // The quota is per UTC day: the client is told when the next day starts.
        var retryAfter = third.Headers.RetryAfter?.Delta;
        Assert.NotNull(retryAfter);
        var expected = RetryAfter.SecondsUntilNextUtcDay(DateTimeOffset.UtcNow);
        Assert.InRange(retryAfter.Value.TotalSeconds, Math.Max(1, expected - 10), expected + 10);
    }
}
