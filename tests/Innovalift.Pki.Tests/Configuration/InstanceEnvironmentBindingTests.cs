using System.Text.Json;
using System.Text.RegularExpressions;
using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Tests.TestHelpers;
using Microsoft.Extensions.Configuration;

namespace Innovalift.Pki.Tests.Configuration;

/// <summary>
/// Guards the instance configuration that iac/main.bicep hands to the container
/// app as environment variables (deployment guide section 7).
///
/// The repository holds no instance's configuration: each instance keeps its
/// parameters file in its own Azure DevOps project (a secure file the pipeline
/// downloads). What the repository does hold is the example every company
/// starts from, and these tests keep that example, and a filled-in fixture
/// shaped exactly like it, able to configure a working instance. A typo in a
/// key name fails silently in production: the binder simply produces no
/// profile and no client, and the service answers every caller with 403
/// client_not_recognized.
///
/// Most assertions bind through an in-memory collection, applying the
/// environment-variable provider's one key transform (a double underscore
/// becomes the configuration path delimiter) by hand, because it is cheap and
/// order-independent. One test hands the same names to the real provider under
/// a unique prefix, so the transform is proven rather than assumed.
///
/// The prefix is what makes that safe here: WebApplication.CreateBuilder reads
/// *unprefixed* environment variables after the host settings PkiApiFactory
/// injects with UseSetting, so unprefixed names would let this test bind over a
/// concurrently running API test's fixture. Prefixed, the same provider sees
/// only inert PKI_INSTANCE_TEST_-rooted keys.
/// </summary>
public class InstanceEnvironmentBindingTests
{
    private const string FixtureParametersFile = "tests/Innovalift.Pki.Tests/Configuration/Fixtures/instance.parameters.json";
    private const string ExampleParametersFile = "iac/main.parameters.example.json";

    /// <summary>
    /// Container Apps environment variable names: letters, digits, dash, dot
    /// and underscore, not starting with a digit.
    /// </summary>
    private static readonly Regex EnvironmentVariableName = new(@"^[-._a-zA-Z][-._a-zA-Z0-9]*$");

    private static List<KeyValuePair<string, string?>> InstanceEnv(string file = FixtureParametersFile)
    {
        using var document = JsonDocument.Parse(RepoFiles.ReadAllText(file));

        return document.RootElement
            .GetProperty("parameters")
            .GetProperty("instanceEnv")
            .GetProperty("value")
            .EnumerateArray()
            .Select(entry => new KeyValuePair<string, string?>(
                entry.GetProperty("name").GetString()!,
                entry.GetProperty("value").GetString()))
            .ToList();
    }

    private static IConfigurationRoot BoundConfiguration()
    {
        var settings = InstanceEnv()
            .Select(entry => new KeyValuePair<string, string?>(
                entry.Key.Replace("__", ConfigurationPath.KeyDelimiter, StringComparison.Ordinal),
                entry.Value))
            .ToList();

        return new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
    }

    [Theory]
    [InlineData(FixtureParametersFile)]
    [InlineData(ExampleParametersFile)]
    public void Every_instance_env_name_is_a_legal_container_apps_variable_name(string file)
    {
        // The example file matters most: it is what every company copies, and a
        // placeholder written into a variable *name* rather than a value
        // produces a deployment error, not a prompt to fill it in.
        // Placeholders belong on the right-hand side only.
        var entries = InstanceEnv(file);

        Assert.NotEmpty(entries);
        foreach (var (name, _) in entries)
        {
            Assert.Matches(EnvironmentVariableName, name);
        }
    }

    [Fact]
    public void The_example_parameters_file_shows_a_profile_a_client_and_the_auth_mechanism()
    {
        // Deployment guide 7.1 tells every company that all three travel
        // through instanceEnv; the file they copy has to show all three.
        var names = InstanceEnv(ExampleParametersFile).Select(entry => entry.Key).ToList();

        Assert.Contains(names, name => name.StartsWith("Authentication__", StringComparison.Ordinal));
        Assert.Contains(names, name => name.StartsWith("Pki__Profiles__", StringComparison.Ordinal));
        Assert.Contains(names, name => name.StartsWith("Pki__Clients__", StringComparison.Ordinal));
    }

    [Fact]
    public void The_fixture_is_the_example_filled_in()
    {
        // The binding tests below run on the fixture, because the example's
        // values are placeholders. They prove something about the example only
        // if both carry the same names, and the same template parameters.
        Assert.Equal(
            InstanceEnv(ExampleParametersFile).Select(entry => entry.Key),
            InstanceEnv(FixtureParametersFile).Select(entry => entry.Key));

        Assert.Equal(ParameterNames(ExampleParametersFile), ParameterNames(FixtureParametersFile));
    }

    [Fact]
    public void Instance_env_binds_the_station_profile()
    {
        // Load() also validates cross-references, so reaching the assertions at
        // all proves the client's profile name resolves to a defined profile.
        var options = PkiConfigurationLoader.Load(BoundConfiguration());

        // The dash inside the profile name has to survive the whole path:
        // environment variable name, configuration key, dictionary key.
        Assert.True(
            options.Profiles.TryGetValue("container-identity-slot1", out var profile),
            $"expected a 'container-identity-slot1' profile, found: {string.Join(", ", options.Profiles.Keys)}");

        Assert.Equal("EC-P256", profile!.KeyType);
        Assert.Equal("ES256", profile.SignatureAlgorithm);
        Assert.Equal(365, profile.ValidityDays);
        Assert.Equal(["clientAuth"], profile.Eku);
        Assert.Equal(PreAuthorizationMode.None, profile.PreAuthorization);

        // Not configured, so they keep their defaults: a station's CSR is
        // refused with 422 cn_pattern_mismatch if its CN does not match the
        // pattern, and the issued leaf carries the CN only.
        Assert.Equal("^[a-z0-9-]{1,64}$", profile.CnPattern);
        Assert.Empty(profile.SubjectAttributesAllowed);
    }

    [Fact]
    public void Instance_env_binds_the_station_client()
    {
        var options = PkiConfigurationLoader.Load(BoundConfiguration());

        var client = Assert.Single(options.Clients);
        Assert.Equal("provisioning-station", client.Name);
        Assert.Equal("entra", client.Auth.Type);
        Assert.Equal("908e4a4a-6f38-4d90-bc60-2304e5b9dd4d", client.Auth.AppId);
        Assert.Equal("pki.sign", client.Auth.Role);
        Assert.Equal(["container-identity-slot1"], client.Profiles);
        Assert.Equal(["sign"], client.Scopes);
        Assert.Equal(20, client.RateLimitPerMinute);
        Assert.Equal(720, client.DailyQuota);
    }

    [Fact]
    public void Instance_env_binds_the_entra_authentication_mechanism()
    {
        // The same two lines Program.cs uses to build its AuthenticationOptions.
        var authOptions = new AuthenticationOptions();
        BoundConfiguration().GetSection("Authentication").Bind(authOptions);

        Assert.NotNull(authOptions.Entra);
        Assert.Equal("00000000-0000-0000-0000-00000000a002", authOptions.Entra!.TenantId);
        Assert.Equal("api://00000000-0000-0000-0000-00000000a003", authOptions.Entra.Audience);

        // Only the bearer mechanism is configured: with no mTLS section the
        // selector never routes to the certificate scheme.
        Assert.Null(authOptions.Oidc);
        Assert.Null(authOptions.Mtls);
    }

    [Fact]
    public void Instance_env_binds_through_the_real_environment_variable_provider()
    {
        // Everything else here applies the __ to : transform by hand. This test
        // hands the fixture's names to the provider that does it in production,
        // so the dash in the profile name and the double underscores are proven
        // against the framework rather than against our own replacement.
        const string prefix = "PKI_INSTANCE_TEST_";
        var entries = InstanceEnv();

        try
        {
            foreach (var (name, value) in entries)
            {
                Environment.SetEnvironmentVariable(prefix + name, value);
            }

            var configuration = new ConfigurationBuilder().AddEnvironmentVariables(prefix).Build();
            var options = PkiConfigurationLoader.Load(configuration);

            Assert.True(
                options.Profiles.TryGetValue("container-identity-slot1", out var profile),
                $"expected a 'container-identity-slot1' profile, found: {string.Join(", ", options.Profiles.Keys)}");
            Assert.Equal(365, profile!.ValidityDays);
            Assert.Equal(PreAuthorizationMode.None, profile.PreAuthorization);

            var client = Assert.Single(options.Clients);
            Assert.Equal("provisioning-station", client.Name);
            Assert.Equal(["sign"], client.Scopes);

            var authOptions = new AuthenticationOptions();
            configuration.GetSection("Authentication").Bind(authOptions);
            Assert.Equal("api://00000000-0000-0000-0000-00000000a003", authOptions.Entra?.Audience);
        }
        finally
        {
            foreach (var (name, _) in entries)
            {
                Environment.SetEnvironmentVariable(prefix + name, null);
            }
        }
    }

    [Fact]
    public void Bicep_appends_instance_env_to_the_container_environment()
    {
        // The parameters are inert unless the template actually concatenates
        // them into the container's env.
        var bicep = RepoFiles.ReadAllText("iac/main.bicep");

        Assert.Contains("param instanceEnv array", bicep);
        Assert.Contains("env: concat(baseEnv, signerEnv, caEnv, instanceEnv)", bicep);
    }

    [Fact]
    public void The_pipeline_takes_the_instance_parameters_from_its_project_not_from_the_repository()
    {
        // An instance's parameters must never have to be committed: a company
        // that had to commit its own would have to fork the repository. The
        // pipeline downloads them from the project's secure files instead, and
        // every deployment and what-if reads that download.
        var pipeline = RepoFiles.ReadAllText("azure-pipelines.yml");

        Assert.Contains("- group: pki-instance", pipeline);
        Assert.Contains("value: pki-instance.parameters.json", pipeline);
        Assert.Contains("task: DownloadSecureFile@1", pipeline);
        Assert.DoesNotContain("@iac/main.parameters.json", pipeline);
        Assert.Equal(2, Regex.Matches(pipeline, Regex.Escape("--parameters \"@$(instanceParameters.secureFilePath)\"")).Count);
    }

    private static List<string> ParameterNames(string file)
    {
        using var document = JsonDocument.Parse(RepoFiles.ReadAllText(file));
        return document.RootElement.GetProperty("parameters").EnumerateObject().Select(p => p.Name).ToList();
    }
}
