using Innovalift.Pki.RevokeTool;

namespace Innovalift.Pki.Tests.RevokeTool;

public class RevokeOptionsTests
{
    private const string AppId = "00000000-0000-0000-0000-00000000a003";
    private const string AzureCliClientId = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
    private const string Tenant = "contoso.onmicrosoft.com";

    private static RevokeOptions Parse(string? config = null, params string[] args)
        => RevokeOptions.Parse(args, config);

    private static string Usage(string? config = null, params string[] args)
        => Assert.Throws<UsageException>(() => Parse(config, args)).Message;

    /// <summary>A complete command line for one instance, plus the arguments under test.</summary>
    private static string[] Full(params string[] more)
        => ["--base-url", "https://pki.example.test", "--pki-app-id", AppId, "--tenant", Tenant, "--client-id", AzureCliClientId, .. more];

    [Fact]
    public void A_complete_command_line_parses_with_defaults()
    {
        var options = Parse(null, "--base-url", "https://pki.example.test/", "--pki-app-id", AppId,
            "--tenant", Tenant, "--client-id", AzureCliClientId, "--cn", "12345-00000001");

        Assert.Equal(new Uri("https://pki.example.test"), options.BaseUrl);
        Assert.Equal($"api://{AppId}", options.Audience);
        Assert.Equal("12345-00000001", options.Cn);
        Assert.Null(options.Profile);
        Assert.Null(options.IssuedBefore);
        Assert.Equal("superseded", options.Reason);
        Assert.False(options.ReportOnly);
        Assert.Equal(new SignInOptions(AuthMode.DeviceCode, AzureCliClientId, Tenant), options.SignIn);
    }

    [Fact]
    public void An_application_id_uri_is_kept_as_the_audience()
        => Assert.Equal("api://custom-pki", Parse(null, Full("--pki-app-id", "api://custom-pki", "--cn", "a")).Audience);

    [Fact]
    public void The_configuration_file_supplies_the_instance_and_the_command_line_wins()
    {
        const string config = """
            { "baseUrl": "https://from-file.example.test", "pkiAppId": "00000000-0000-0000-0000-00000000a003",
              "tenantId": "contoso.onmicrosoft.com", "clientId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46" }
            """;

        var fromFile = Parse(config, "--cn", "a");
        Assert.Equal(new Uri("https://from-file.example.test"), fromFile.BaseUrl);
        Assert.Equal($"api://{AppId}", fromFile.Audience);
        Assert.Equal(new SignInOptions(AuthMode.DeviceCode, AzureCliClientId, Tenant), fromFile.SignIn);

        var overridden = Parse(config, "--cn", "a", "--base-url", "https://from-cli.example.test", "--tenant", "fabrikam.onmicrosoft.com");
        Assert.Equal(new Uri("https://from-cli.example.test"), overridden.BaseUrl);
        Assert.Equal("fabrikam.onmicrosoft.com", overridden.SignIn!.Tenant);
    }

    [Fact]
    public void The_instance_and_the_cloud_id_are_required()
    {
        Assert.Contains("--base-url", Usage(null, "--pki-app-id", AppId, "--tenant", Tenant, "--client-id", AzureCliClientId, "--cn", "a"));
        Assert.Contains("--pki-app-id", Usage(null, "--base-url", "https://pki.example.test", "--tenant", Tenant, "--client-id", AzureCliClientId, "--cn", "a"));
        Assert.Contains("--cn", Usage(null, Full()));
    }

    [Theory]
    [InlineData("device-code")]
    [InlineData("interactive-browser")]
    public void Signing_in_with_msal_needs_the_tenant_and_the_client_id_and_has_no_default_for_either(string auth)
    {
        string[] instance = ["--base-url", "https://pki.example.test", "--pki-app-id", AppId, "--cn", "a", "--auth", auth];

        Assert.Contains("--tenant", Usage(null, [.. instance, "--client-id", AzureCliClientId]));
        Assert.Contains("--client-id", Usage(null, [.. instance, "--tenant", Tenant]));
        Assert.Equal(auth == "device-code" ? AuthMode.DeviceCode : AuthMode.InteractiveBrowser,
            Parse(null, [.. instance, "--tenant", Tenant, "--client-id", AzureCliClientId]).SignIn!.Mode);
    }

    [Fact]
    public void The_azure_cli_mode_needs_no_client_id_and_takes_the_tenant_when_given()
    {
        string[] instance = ["--base-url", "https://pki.example.test", "--pki-app-id", AppId, "--cn", "a", "--auth", "az-cli"];

        Assert.Equal(new SignInOptions(AuthMode.AzCli, null, null), Parse(null, instance).SignIn);
        Assert.Equal(new SignInOptions(AuthMode.AzCli, null, Tenant), Parse(null, [.. instance, "--tenant", Tenant]).SignIn);
    }

    [Theory]
    [InlineData("organizations")]
    [InlineData("common")]
    [InlineData("https://login.microsoftonline.com/contoso.onmicrosoft.com")]
    public void The_tenant_is_the_instances_own_never_a_multi_tenant_alias(string tenant)
        => Assert.Contains("--tenant", Usage(null, Full("--cn", "a", "--tenant", tenant)));

    [Fact]
    public void The_tenant_may_be_given_by_id()
        => Assert.Equal(AppId, Parse(null, Full("--cn", "a", "--tenant", AppId)).SignIn!.Tenant);

    [Fact]
    public void The_client_id_is_an_application_id()
        => Assert.Contains("--client-id", Usage(null, Full("--cn", "a", "--client-id", "azure-cli")));

    [Fact]
    public void An_unknown_sign_in_mode_is_refused()
        => Assert.Contains("--auth", Usage(null, Full("--cn", "a", "--auth", "password")));

    [Theory]
    [InlineData("http://pki.example.test")]
    [InlineData("ftp://pki.example.test")]
    [InlineData("https://pki.example.test/api/v1")]
    [InlineData("not a url")]
    public void The_base_url_must_be_an_https_origin(string baseUrl)
        => Usage(null, Full("--base-url", baseUrl, "--cn", "a"));

    [Theory]
    [InlineData("http://localhost:5037")]
    [InlineData("http://127.0.0.1:5037")]
    public void Plain_http_is_accepted_on_this_machine_only(string baseUrl)
        => Assert.Equal("http", Parse(null, Full("--base-url", baseUrl, "--cn", "a")).BaseUrl.Scheme);

    [Fact]
    public void Exactly_one_cloud_id_is_accepted()
    {
        Usage(null, Full("--cn", "a", "--cn", "b"));
        Usage(null, Full("--cn", "a b"));
        Usage(null, Full("--cn", "a,b"));
    }

    [Fact]
    public void The_reason_is_one_the_service_knows()
    {
        Assert.Equal("keyCompromise", Parse(null, Full("--cn", "a", "--reason", "keyCompromise")).Reason);
        Usage(null, Full("--cn", "a", "--reason", "boredom"));
    }

    [Fact]
    public void A_cutoff_needs_an_explicit_offset()
    {
        var options = Parse(null, Full("--cn", "a", "--issued-before", "2026-10-26T08:00:00+01:00"));
        Assert.Equal(new DateTimeOffset(2026, 10, 26, 7, 0, 0, TimeSpan.Zero), options.IssuedBefore);

        Usage(null, Full("--cn", "a", "--issued-before", "2026-10-26T08:00:00"));
    }

    [Fact]
    public void Unknown_arguments_are_refused()
        => Usage(null, Full("--cn", "a", "--yes"));

    [Fact]
    public void Help_is_a_request_not_an_error()
        => Assert.True(Parse(null, "--help").ShowHelp);

    [Fact]
    public void Logout_needs_no_instance()
        => Assert.True(Parse(null, "--logout").Logout);
}
