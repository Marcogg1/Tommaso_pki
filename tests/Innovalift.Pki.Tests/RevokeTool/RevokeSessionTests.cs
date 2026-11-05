using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Innovalift.Pki.RevokeTool;
using Innovalift.Pki.Tests.Api;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.RevokeTool;

/// <summary>
/// The revoke tool end to end, against the real service in the test host:
/// real endpoints, real ledger, the test authentication handler standing in
/// for Entra. The token source is a fake: the tool only decodes the token to
/// print who it acts as.
/// </summary>
public class RevokeSessionTests : IClassFixture<RevokeSessionTests.RevokeApiFactory>
{
    /// <summary>Every test here issues, reads and revokes: well past the default limit within one minute.</summary>
    public sealed class RevokeApiFactory : PkiApiFactory
    {
        protected override int BackendRateLimitPerMinute => 10_000;
    }

    private static readonly Uri BaseUrl = new("http://localhost");
    private readonly PkiApiFactory _factory;

    public RevokeSessionTests(RevokeApiFactory factory) => _factory = factory;

    private static RevokeOptions Options(string cn, string? profile = null, DateTimeOffset? issuedBefore = null, bool reportOnly = false)
        => new(BaseUrl, "api://00000000-0000-0000-0000-00000000a003", cn, profile, issuedBefore, "superseded", reportOnly, ShowHelp: false);

    private sealed class FakeTokens : ITokenSource
    {
        public Task<string> GetTokenAsync(string audience, CancellationToken ct)
        {
            static string Part(object value) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return Task.FromResult($"{Part(new { alg = "none" })}.{Part(new { preferred_username = "developer@contoso.test", roles = new[] { "pki.admin" }, aud = audience })}.sig");
        }
    }

    /// <summary>The test host has no Kestrel, so it sends no Date header: this adds one, optionally skewed.</summary>
    private sealed class TestCallerHandler(Action<HttpRequestMessage> authenticate, TimeSpan? dateSkew) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            authenticate(request);
            var response = await base.SendAsync(request, ct);
            if (dateSkew is { } skew)
            {
                response.Headers.Date = DateTimeOffset.UtcNow + skew;
            }

            return response;
        }
    }

    private sealed class ScriptedConsole(string input, bool interactive = true) : IConsoleIo
    {
        public TextReader In { get; } = new StringReader(input);
        public StringWriter OutWriter { get; } = new();
        public StringWriter ErrorWriter { get; } = new();
        public TextWriter Out => OutWriter;
        public TextWriter Error => ErrorWriter;
        public bool IsInteractive { get; } = interactive;
        public string All => OutWriter + ErrorWriter.ToString();
    }

    private static void AsBackend(HttpRequestMessage request)
    {
        // The fixture's backend entry holds sign, read and admin.
        request.Headers.Add("X-Test-AppId", "app-backend");
        request.Headers.Add("X-Test-Roles", "pki.sign");
    }

    private static void AsStation(HttpRequestMessage request)
        => request.Headers.Add("X-Test-Thumbprint", "STATIONTHUMB01"); // sign only

    private async Task<(int Exit, ScriptedConsole Console)> Run(
        RevokeOptions options, string input, bool interactive = true,
        Action<HttpRequestMessage>? caller = null, TimeSpan? dateSkew = default)
    {
        var console = new ScriptedConsole(input, interactive);
        var handler = new TestCallerHandler(caller ?? AsBackend, dateSkew ?? TimeSpan.Zero);
        var session = new RevokeSession(
            options,
            new FakeTokens(),
            token => new PkiLedgerClient(_factory.CreateDefaultClient(BaseUrl, handler), BaseUrl, token),
            console,
            TimeProvider.System);
        return (await session.RunAsync(CancellationToken.None), console);
    }

    private async Task<string> Issue(string cn, string profile = "device-cloud-identity")
    {
        using var client = _factory.Backend();
        var response = await client.PostAsJsonAsync("/api/v1/certificates/sign", new { profile, csr = TestCsr.EcP256Pem($"CN={cn}") });
        response.EnsureSuccessStatusCode();
        return JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync()).GetProperty("serialNumber").GetString()!;
    }

    private async Task<string> Status(string serial)
    {
        using var client = _factory.Backend();
        var record = JsonSerializer.Deserialize<JsonElement>(await client.GetStringAsync($"/api/v1/certificates/{serial}"));
        return record.GetProperty("status").GetString()!;
    }

    [Fact]
    public async Task Report_only_lists_what_would_be_revoked_and_changes_nothing()
    {
        var serial = await Issue("rt-report-1");

        var (exit, console) = await Run(Options("rt-report-1", reportOnly: true), input: "");

        Assert.Equal(ExitCodes.ReportFound, exit);
        Assert.Contains(serial, console.All);
        Assert.Contains("REVOKE", console.All);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task A_cloud_id_without_live_certificates_is_nothing_to_do()
    {
        var (exit, console) = await Run(Options("rt-nothing-1"), input: "");

        Assert.Equal(ExitCodes.Done, exit);
        Assert.Contains("Nothing to revoke", console.All);
    }

    [Fact]
    public async Task Two_confirmations_revoke_verify_and_a_rerun_finds_nothing()
    {
        var serial = await Issue("rt-revoke-1");

        var (exit, console) = await Run(Options("rt-revoke-1"), input: "y\nrt-revoke-1\n");

        Assert.Equal(ExitCodes.Done, exit);
        Assert.Equal("Revoked", await Status(serial));

        // The explanation names the instance and the account before asking.
        var text = console.All;
        Assert.Contains("http://localhost", text);
        Assert.Contains("developer@contoso.test", text);
        Assert.True(text.IndexOf("developer@contoso.test", StringComparison.Ordinal) < text.IndexOf("Type the Cloud ID", StringComparison.Ordinal));
        Assert.Contains("cannot be undone", text);
        Assert.Contains("Verified", text);

        var (again, _) = await Run(Options("rt-revoke-1"), input: "");
        Assert.Equal(ExitCodes.Done, again);
    }

    [Fact]
    public async Task Declining_the_first_confirmation_changes_nothing()
    {
        var serial = await Issue("rt-decline-1");

        var (exit, _) = await Run(Options("rt-decline-1"), input: "n\n");

        Assert.Equal(ExitCodes.Cancelled, exit);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task A_mistyped_cloud_id_at_the_second_confirmation_changes_nothing()
    {
        var serial = await Issue("rt-mistype-1");

        var (exit, _) = await Run(Options("rt-mistype-1"), input: "y\nrt-mistype-2\n");

        Assert.Equal(ExitCodes.Cancelled, exit);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task Input_that_is_not_a_console_is_refused_before_anything_is_revoked()
    {
        var serial = await Issue("rt-piped-1");

        var (exit, _) = await Run(Options("rt-piped-1"), input: "y\nrt-piped-1\n", interactive: false);

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task A_certificate_issued_after_the_cutoff_is_kept()
    {
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-1);
        var serial = await Issue("rt-cutoff-1");

        var (exit, console) = await Run(Options("rt-cutoff-1", issuedBefore: cutoff), input: "");

        Assert.Equal(ExitCodes.Done, exit);
        Assert.Contains("KEPT", console.All);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task By_default_a_certificate_issued_after_the_tool_started_is_never_revoked()
    {
        using (var backend = _factory.Backend())
        {
            await backend.PutAsJsonAsync("/api/v1/authorizations", new
            {
                profile = "container-identity",
                entries = new[] { new { cn = "rt-concurrent-1", validUntil = DateTimeOffset.UtcNow.AddDays(1) } },
            });
        }

        var before = await Issue("rt-concurrent-1");

        // While the tool waits for its confirmations, the line provisions the
        // board again, under another profile: a certificate that did not exist
        // when the tool read the ledger.
        string? during = null;
        var issuedDuring = false;
        var console = new ScriptedConsole("y\nrt-concurrent-1\n");
        var handler = new TestCallerHandler(request =>
        {
            AsBackend(request);
            if (!issuedDuring && request.Method == HttpMethod.Post)
            {
                issuedDuring = true;
                during = Issue("rt-concurrent-1", "container-identity").GetAwaiter().GetResult();
            }
        }, TimeSpan.Zero);
        var session = new RevokeSession(
            Options("rt-concurrent-1"), new FakeTokens(),
            token => new PkiLedgerClient(_factory.CreateDefaultClient(BaseUrl, handler), BaseUrl, token),
            console, TimeProvider.System);

        Assert.Equal(ExitCodes.Done, await session.RunAsync(CancellationToken.None));
        Assert.Equal("Revoked", await Status(before));
        Assert.NotNull(during);
        Assert.Equal("Issued", await Status(during!));
    }

    [Fact]
    public async Task A_cutoff_in_the_future_is_refused()
    {
        var (exit, _) = await Run(Options("rt-future-1", issuedBefore: DateTimeOffset.UtcNow.AddMinutes(10)), input: "");

        Assert.Equal(ExitCodes.Usage, exit);
    }

    [Fact]
    public async Task An_explicit_cutoff_is_refused_when_the_clocks_disagree()
    {
        var serial = await Issue("rt-skew-1");

        var (exit, console) = await Run(
            Options("rt-skew-1", issuedBefore: DateTimeOffset.UtcNow.AddSeconds(-1)),
            input: "y\nrt-skew-1\n", dateSkew: TimeSpan.FromMinutes(5));

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Contains("clock_skew", console.All);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task Without_the_service_clock_nothing_is_revoked()
    {
        var serial = await Issue("rt-noclock-1");

        var console = new ScriptedConsole("y\nrt-noclock-1\n");
        var handler = new TestCallerHandler(AsBackend, dateSkew: null);
        var session = new RevokeSession(
            Options("rt-noclock-1"), new FakeTokens(),
            token => new PkiLedgerClient(_factory.CreateDefaultClient(BaseUrl, handler), BaseUrl, token),
            console, TimeProvider.System);

        Assert.Equal(ExitCodes.Failed, await session.RunAsync(CancellationToken.None));
        Assert.Contains("no_server_clock", console.All);
        Assert.Equal("Issued", await Status(serial));
    }

    [Fact]
    public async Task A_caller_without_the_read_and_admin_scopes_is_told_why()
    {
        await Issue("rt-scope-1");

        var (exit, console) = await Run(Options("rt-scope-1"), input: "y\nrt-scope-1\n", caller: AsStation);

        Assert.Equal(ExitCodes.Failed, exit);
        Assert.Contains("scope_denied", console.All);
    }

    [Fact]
    public async Task Every_live_profile_of_the_cloud_id_is_revoked_together_unless_one_is_named()
    {
        using (var backend = _factory.Backend())
        {
            await backend.PutAsJsonAsync("/api/v1/authorizations", new
            {
                profile = "container-identity",
                entries = new[] { new { cn = "rt-profiles-1", validUntil = DateTimeOffset.UtcNow.AddDays(1) }, new { cn = "rt-profiles-2", validUntil = DateTimeOffset.UtcNow.AddDays(1) } },
            });
        }

        var cloud = await Issue("rt-profiles-1");
        var container = await Issue("rt-profiles-1", "container-identity");

        var (exit, _) = await Run(Options("rt-profiles-1"), input: "y\nrt-profiles-1\n");
        Assert.Equal(ExitCodes.Done, exit);
        Assert.Equal("Revoked", await Status(cloud));
        Assert.Equal("Revoked", await Status(container));

        var keptCloud = await Issue("rt-profiles-2");
        var revokedContainer = await Issue("rt-profiles-2", "container-identity");

        var (narrowed, _) = await Run(Options("rt-profiles-2", profile: "container-identity"), input: "y\nrt-profiles-2\n");
        Assert.Equal(ExitCodes.Done, narrowed);
        Assert.Equal("Issued", await Status(keptCloud));
        Assert.Equal("Revoked", await Status(revokedContainer));
    }

    [Fact]
    public async Task The_token_is_never_printed()
    {
        await Issue("rt-token-1");
        var token = await new FakeTokens().GetTokenAsync("api://00000000-0000-0000-0000-00000000a003", CancellationToken.None);

        var (_, console) = await Run(Options("rt-token-1", reportOnly: true), input: "");

        Assert.DoesNotContain(token, console.All);
        Assert.DoesNotContain(token.Split('.')[1], console.All);
    }
}
