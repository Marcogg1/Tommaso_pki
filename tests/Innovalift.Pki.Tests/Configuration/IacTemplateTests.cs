using System.Text.Json;
using System.Text.RegularExpressions;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Configuration;

/// <summary>
/// Guards the template parameters a company sets in its own parameters file, so
/// that an instance never needs a change to iac/main.bicep of its own.
///
/// These tests read the template as text: they need no Bicep compiler. The
/// pipeline's Validate stage compiles the template and shows the result in its
/// what-if.
/// </summary>
public class IacTemplateTests
{
    private const string Template = "iac/main.bicep";
    private const string ExampleParametersFile = "iac/main.parameters.example.json";

    [Fact]
    public void The_ledger_tier_defaults_to_basic_and_allows_only_basic_and_s0()
    {
        // The default keeps a parameters file without this entry on the tier
        // every existing instance already runs on.
        var bicep = RepoFiles.ReadAllText(Template);

        Assert.Contains("param sqlSkuName string = 'Basic'", bicep);

        var allowed = Regex.Match(bicep, @"@allowed\(\[(?<values>[^\]]*)\]\)\s*param sqlSkuName ");
        Assert.True(allowed.Success, "expected an @allowed list directly above param sqlSkuName");
        Assert.Equal(
            ["'Basic'", "'S0'"],
            allowed.Groups["values"].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

    [Theory]
    [InlineData("Basic", "Basic", 2)]
    [InlineData("S0", "Standard", 250)]
    public void Each_allowed_ledger_sku_maps_to_its_tier_and_data_cap(string sku, string tier, long capInGigabytes)
    {
        // Azure takes the SKU name and the tier as a pair, and refuses a cap the
        // SKU does not offer, so a wrong entry here fails the deployment.
        var bicep = RepoFiles.ReadAllText(Template);
        var capInBytes = capInGigabytes * 1024 * 1024 * 1024;

        Assert.Matches($@"\b{sku}:\s*\{{\s*tier: '{tier}'\s*maxSizeBytes: {capInBytes}\b", bicep);
    }

    [Fact]
    public void The_ledger_database_takes_its_sku_and_size_from_the_parameter()
    {
        // A hard-coded value here would make the parameter inert: the move to S0
        // would deploy, change nothing, and leave the ledger to fill up.
        var database = Resource(RepoFiles.ReadAllText(Template), "sqlDatabase");

        Assert.Contains("name: sqlSkuName", database);
        Assert.Contains("tier: sqlSkus[sqlSkuName].tier", database);
        Assert.Contains("maxSizeBytes: sqlSkus[sqlSkuName].maxSizeBytes", database);
    }

    [Fact]
    public void The_example_parameters_file_keeps_the_ledger_on_basic()
    {
        using var document = JsonDocument.Parse(RepoFiles.ReadAllText(ExampleParametersFile));

        var value = document.RootElement
            .GetProperty("parameters")
            .GetProperty("sqlSkuName")
            .GetProperty("value")
            .GetString();

        Assert.Equal("Basic", value);
    }

    [Fact]
    public void The_alert_receivers_default_to_an_empty_list()
    {
        // The default keeps a parameters file without this entry notifying
        // nobody, as every existing instance does, with no new resource.
        var bicep = RepoFiles.ReadAllText(Template);

        Assert.Contains("param alertEmailReceivers array = []", bicep);
        Assert.Contains("var notifyAlert = !empty(alertEmailReceivers)", bicep);
    }

    [Fact]
    public void The_action_group_exists_only_when_the_list_is_not_empty()
    {
        var bicep = RepoFiles.ReadAllText(Template);

        Assert.Matches(@"resource alertActionGroup 'Microsoft\.Insights/actionGroups@[^']+' = if \(notifyAlert\) \{", bicep);
    }

    [Fact]
    public void The_action_group_mails_every_address_with_the_common_alert_schema()
    {
        var group = Resource(RepoFiles.ReadAllText(Template), "alertActionGroup");

        Assert.Contains("name: '${namePrefix}-alerts'", group);
        Assert.Contains("location: 'global'", group);
        Assert.Contains("[for (address, i) in alertEmailReceivers:", group);
        Assert.Contains("name: 'email-${i}'", group);
        Assert.Contains("emailAddress: address", group);
        Assert.Contains("useCommonAlertSchema: true", group);
    }

    [Fact]
    public void The_action_group_short_name_fits_the_azure_limit()
    {
        // Azure refuses a short name over 12 characters, and only when a
        // deployment first creates the group, which a default run never does.
        var group = Resource(RepoFiles.ReadAllText(Template), "alertActionGroup");

        var shortName = Regex.Match(group, @"groupShortName: '(?<name>[^']*)'");
        Assert.True(shortName.Success, "expected a literal groupShortName on the action group");
        Assert.InRange(shortName.Groups["name"].Value.Length, 1, 12);
    }

    [Fact]
    public void The_alert_rule_carries_actions_only_when_the_list_is_not_empty()
    {
        // With an empty list the rule's payload must carry no actions property
        // at all, so that a deployment shows no change on it.
        var rule = Resource(RepoFiles.ReadAllText(Template), "issuanceRateAlert");

        Assert.Contains("properties: union(", rule);
        Assert.Matches(@"notifyAlert \? \{\s*actions: \{\s*actionGroups: \[alertActionGroup!?\.id\]\s*\}\s*\} : \{\}", rule);
        Assert.Single(Regex.Matches(rule, @"\bactions:"));
    }

    [Fact]
    public void The_example_parameters_file_notifies_nobody()
    {
        // A copied example must not mail an address nobody chose, and each
        // address needs someone to confirm it when the group is created.
        using var document = JsonDocument.Parse(RepoFiles.ReadAllText(ExampleParametersFile));

        var value = document.RootElement
            .GetProperty("parameters")
            .GetProperty("alertEmailReceivers")
            .GetProperty("value");

        Assert.Equal(JsonValueKind.Array, value.ValueKind);
        Assert.Equal(0, value.GetArrayLength());
    }

    private static string Resource(string bicep, string symbolicName)
    {
        var declaration = $"resource {symbolicName} ";

        var start = bicep.IndexOf(declaration, StringComparison.Ordinal);
        Assert.True(start >= 0, $"expected the {symbolicName} resource in the template");

        var end = bicep.IndexOf("\nresource ", start + declaration.Length, StringComparison.Ordinal);
        Assert.True(end >= 0, $"expected a resource after {symbolicName} in the template");

        return bicep[start..end];
    }
}
