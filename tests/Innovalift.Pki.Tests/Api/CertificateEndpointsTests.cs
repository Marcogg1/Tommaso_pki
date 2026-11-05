using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Api;

public class CertificateEndpointsTests : IClassFixture<PkiApiFactory>
{
    private readonly PkiApiFactory _factory;

    public CertificateEndpointsTests(PkiApiFactory factory) => _factory = factory;

    private static object SignBody(string csrPem, string profile = "device-cloud-identity", object? metadata = null)
        => new { profile, csr = csrPem, metadata };

    private static async Task<JsonElement> ReadJson(HttpResponseMessage response)
        => JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());

    [Fact]
    public async Task Sign_issues_201_with_full_body_and_idempotent_retry_returns_200()
    {
        using var client = _factory.Backend();
        var (pem, key) = TestCsr.EcP256("CN=api-device-0001");
        using var _ = key;

        var first = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(pem));
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        var body = await ReadJson(first);
        Assert.Equal("api-device-0001", body.GetProperty("cn").GetString());
        Assert.Equal("device-cloud-identity", body.GetProperty("profile").GetString());
        Assert.Contains("BEGIN CERTIFICATE", body.GetProperty("certificatePem").GetString());
        Assert.Contains("BEGIN CERTIFICATE", body.GetProperty("chainPem").GetString());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("serialNumber").GetString()));
        Assert.False(string.IsNullOrEmpty(body.GetProperty("fingerprintSha256").GetString()));

        var retry = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(pem));
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        var retryBody = await ReadJson(retry);
        Assert.Equal(body.GetProperty("serialNumber").GetString(), retryBody.GetProperty("serialNumber").GetString());
    }

    [Fact]
    public async Task Sign_conflict_maps_to_409_cn_key_mismatch()
    {
        using var client = _factory.Backend();
        await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=api-device-0002")));
        var conflict = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=api-device-0002")));

        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        var problem = await ReadJson(conflict);
        Assert.Equal("cn_key_mismatch", problem.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Sign_intake_violation_maps_to_422()
    {
        using var client = _factory.Backend();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.RsaPem("CN=api-device-0003")));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var problem = await ReadJson(response);
        Assert.Equal("intake_violation", problem.GetProperty("code").GetString());
        Assert.Contains("key_type_rejected", problem.GetProperty("detail").GetString());
        Assert.Equal("key_type_rejected", problem.GetProperty("violation").GetString());
    }

    [Fact]
    public async Task Sign_without_profile_or_csr_maps_to_422_without_a_violation()
    {
        using var client = _factory.Backend();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign", new { });

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var problem = await ReadJson(response);
        Assert.Equal("intake_violation", problem.GetProperty("code").GetString());
        Assert.False(problem.TryGetProperty("violation", out _));
    }

    [Fact]
    public async Task Sign_oversized_metadata_maps_to_422()
    {
        using var client = _factory.Backend();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign",
            SignBody(TestCsr.EcP256Pem("CN=api-device-0004"), metadata: new { note = new string('x', 1100) }));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var problem = await ReadJson(response);
        Assert.Contains("metadata_too_large", problem.GetProperty("detail").GetString());
        Assert.Equal("metadata_too_large", problem.GetProperty("violation").GetString());
    }

    [Fact]
    public async Task Get_by_serial_and_query_return_ledger_records()
    {
        using var client = _factory.Backend();
        var created = await client.PostAsJsonAsync("/api/v1/certificates/sign",
            SignBody(TestCsr.EcP256Pem("CN=api-device-0005"), metadata: new { stationId = "st-9" }));
        var serial = (await ReadJson(created)).GetProperty("serialNumber").GetString();

        var bySerial = await client.GetAsync($"/api/v1/certificates/{serial}");
        Assert.Equal(HttpStatusCode.OK, bySerial.StatusCode);
        var record = await ReadJson(bySerial);
        Assert.Equal("api-device-0005", record.GetProperty("cn").GetString());
        Assert.Equal("Issued", record.GetProperty("status").GetString());
        Assert.Equal("st-9", record.GetProperty("metadata").GetProperty("stationId").GetString());

        var query = await client.GetAsync("/api/v1/certificates?cn=api-device-0005");
        var list = await ReadJson(query);
        Assert.Equal(1, list.GetArrayLength());

        var missing = await client.GetAsync("/api/v1/certificates/DOESNOTEXIST");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task Revoke_tombstones_idempotently_and_unblocks_reissue()
    {
        using var client = _factory.Backend();
        var created = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=api-device-0006")));
        var serial = (await ReadJson(created)).GetProperty("serialNumber").GetString();

        var revoke = await client.PostAsJsonAsync($"/api/v1/certificates/{serial}/revoke",
            new { reason = "keyCompromise", note = "unit stolen" });
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        var body = await ReadJson(revoke);
        Assert.Equal("Revoked", body.GetProperty("status").GetString());

        // Idempotent second revoke.
        var again = await client.PostAsJsonAsync($"/api/v1/certificates/{serial}/revoke", new { reason = "other" });
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);

        // Re-issue after revocation (the human-decision path of P9).
        var reissue = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=api-device-0006")));
        Assert.Equal(HttpStatusCode.Created, reissue.StatusCode);

        var invalidReason = await client.PostAsJsonAsync($"/api/v1/certificates/{serial}/revoke", new { reason = "boredom" });
        Assert.Equal(HttpStatusCode.BadRequest, invalidReason.StatusCode);

        var unknown = await client.PostAsJsonAsync("/api/v1/certificates/NOPE/revoke", new { reason = "other" });
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
    }

    [Fact]
    public async Task Allowlist_flow_gates_then_permits_station_issuance()
    {
        using var backend = _factory.Backend();
        using var station = _factory.Station();
        var csr = TestCsr.EcP256Pem("CN=allow-ct-1");

        // No entry → 403 cn_not_authorized.
        var denied = await station.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(csr, "container-identity"));
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Equal("cn_not_authorized", (await ReadJson(denied)).GetProperty("code").GetString());

        // Admin uploads the allowlist (spec §7.4).
        var put = await backend.PutAsJsonAsync("/api/v1/authorizations", new
        {
            profile = "container-identity",
            entries = new[] { new { cn = "allow-ct-1", validUntil = DateTimeOffset.UtcNow.AddDays(7) } },
        });
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);

        var issued = await station.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(csr, "container-identity"));
        Assert.Equal(HttpStatusCode.Created, issued.StatusCode);

        // Entry now consumed.
        var list = await backend.GetAsync("/api/v1/authorizations?profile=container-identity");
        var entries = await ReadJson(list);
        Assert.False(string.IsNullOrEmpty(entries[0].GetProperty("consumedBySerialNumber").GetString()));

        // PUT for a profile without allowlist → 400.
        var wrongProfile = await backend.PutAsJsonAsync("/api/v1/authorizations", new
        {
            profile = "device-cloud-identity",
            entries = Array.Empty<object>(),
        });
        Assert.Equal(HttpStatusCode.BadRequest, wrongProfile.StatusCode);
    }

    [Fact]
    public async Task Ca_and_health_are_anonymous()
    {
        using var client = _factory.Anonymous();

        var ca = await client.GetAsync("/api/v1/ca");
        Assert.Equal(HttpStatusCode.OK, ca.StatusCode);
        var body = await ReadJson(ca);
        Assert.Contains("BEGIN CERTIFICATE", body.GetProperty("rootPem").GetString());
        Assert.Contains("BEGIN CERTIFICATE", body.GetProperty("intermediatePem").GetString());
        Assert.Contains("BEGIN CERTIFICATE", body.GetProperty("chainPem").GetString());

        var health = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
    }

    [Fact]
    public async Task Issued_certificate_chains_to_the_instance_ca()
    {
        using var client = _factory.Backend();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign", SignBody(TestCsr.EcP256Pem("CN=api-chain-check")));
        var body = await ReadJson(response);
        var ca = await ReadJson(await client.GetAsync("/api/v1/ca"));

        using var leaf = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(
            body.GetProperty("certificatePem").GetString());
        using var intermediate = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(
            ca.GetProperty("intermediatePem").GetString());
        using var root = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(
            ca.GetProperty("rootPem").GetString());

        using var chain = new System.Security.Cryptography.X509Certificates.X509Chain();
        chain.ChainPolicy.TrustMode = System.Security.Cryptography.X509Certificates.X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.ExtraStore.Add(intermediate);
        chain.ChainPolicy.RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck;

        Assert.True(chain.Build(leaf), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }
}
