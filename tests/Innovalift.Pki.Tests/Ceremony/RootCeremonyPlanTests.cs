using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// Resolves the parameters of a root ceremony from the command line and, when
/// replaying an earlier ceremony, from its record. Whatever stays unresolved
/// is what the interactive wizard has to ask for.
/// </summary>
public class RootCeremonyPlanTests
{
    private static Dictionary<string, string> Options(params string[] args)
        => CommandLine.Options(["new-root", .. args]);

    [Fact]
    public void Command_line_options_are_taken_as_given()
    {
        var plan = RootCeremonyPlan.Resolve(
            Options("--subject", "CN=Acme Root CA,O=Acme,C=IT", "--out-dir", "D:\\ceremony", "--validity-years", "15"),
            record: null);

        Assert.Equal("CN=Acme Root CA,O=Acme,C=IT", plan.Subject);
        Assert.Equal("D:\\ceremony", plan.OutDir);
        Assert.Equal(15, plan.ValidityYears);
        Assert.Empty(plan.Missing);
    }

    [Fact]
    public void Validity_defaults_to_the_documented_root_lifetime()
    {
        var plan = RootCeremonyPlan.Resolve(
            Options("--subject", "CN=Acme Root CA", "--out-dir", "."), record: null);

        // 25 years, matching spec section 3. The default is what an unattended or
        // hurried ceremony gets, so it has to be the value the documents state.
        Assert.Equal(25, plan.ValidityYears);
        Assert.Equal(RootCeremonyPlan.DefaultValidityYears, plan.ValidityYears);
    }

    [Fact]
    public void Unresolved_parameters_are_reported_for_the_wizard_to_ask()
    {
        var plan = RootCeremonyPlan.Resolve(Options(), record: null);

        Assert.Null(plan.Subject);
        Assert.Null(plan.OutDir);
        Assert.Contains("subject", plan.Missing);
        Assert.Contains("out-dir", plan.Missing);
    }

    [Fact]
    public void A_record_supplies_the_subject_and_validity_of_the_ceremony_being_replayed()
    {
        // Rotating a root 20 years on: the parameters come back from the record,
        // so nothing has to be remembered or retyped.
        var record = new CeremonyRecord(
            Ceremony: "root",
            ToolVersion: "0.1.0",
            ToolSha256: null,
            CreatedUtc: new DateTimeOffset(2026, 9, 3, 0, 0, 0, TimeSpan.Zero),
            Subject: "CN=Acme Root CA,O=Acme,C=IT",
            ValidityYears: 15,
            ThumbprintSha256: "AA",
            NotBeforeUtc: new DateTimeOffset(2026, 9, 3, 0, 0, 0, TimeSpan.Zero),
            NotAfterUtc: new DateTimeOffset(2041, 9, 3, 0, 0, 0, TimeSpan.Zero),
            Algorithms: CeremonyAlgorithms.Root,
            Artifacts: [],
            Participants: null);

        var plan = RootCeremonyPlan.Resolve(Options("--out-dir", "D:\\ceremony"), record);

        Assert.Equal("CN=Acme Root CA,O=Acme,C=IT", plan.Subject);
        Assert.Equal(15, plan.ValidityYears);
        Assert.Empty(plan.Missing);
    }

    [Fact]
    public void An_explicit_option_overrides_the_record()
    {
        var record = new CeremonyRecord(
            "root", "0.1.0", null, DateTimeOffset.UnixEpoch,
            "CN=Old Root CA,O=Acme,C=IT", 15, "AA",
            DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            CeremonyAlgorithms.Root, [], null);

        var plan = RootCeremonyPlan.Resolve(
            Options("--subject", "CN=New Root CA,O=Acme,C=IT", "--validity-years", "25", "--out-dir", "."),
            record);

        Assert.Equal("CN=New Root CA,O=Acme,C=IT", plan.Subject);
        Assert.Equal(25, plan.ValidityYears);
    }

    [Fact]
    public void A_malformed_subject_is_rejected_before_the_ceremony_starts()
    {
        // Catching this at parse time avoids discovering it after the custodians
        // have already entered their passphrases.
        Assert.False(RootCeremonyPlan.IsValidSubject("not a distinguished name"));
        Assert.True(RootCeremonyPlan.IsValidSubject("CN=Acme Root CA,O=Acme,C=IT"));
    }
}
