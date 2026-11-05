using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The wizard asks for the parts of the subject separately rather than for a
/// distinguished name, and offers the previous ceremony's values as defaults.
/// </summary>
public class SubjectCompositionTests
{
    [Fact]
    public void Subject_is_composed_from_the_three_parts_the_spec_uses()
    {
        var subject = RootCeremonyPlan.BuildSubject("Acme Lifts Root CA", "Acme Lifts", "IT");

        var parsed = new X500DistinguishedName(subject);
        Assert.Contains("CN=Acme Lifts Root CA", parsed.Name, StringComparison.Ordinal);
        Assert.Contains("O=Acme Lifts", parsed.Name, StringComparison.Ordinal);
        Assert.Contains("C=IT", parsed.Name, StringComparison.Ordinal);
    }

    [Fact]
    public void A_comma_in_the_organisation_name_does_not_break_the_subject()
    {
        // "Acme Lifts, Inc." typed into a DN by hand would silently split into
        // two attributes; composing it escapes the comma instead.
        var subject = RootCeremonyPlan.BuildSubject("Acme Root CA", "Acme Lifts, Inc.", "IT");

        var (cn, o, c) = RootCeremonyPlan.SplitSubject(subject);
        Assert.Equal("Acme Root CA", cn);
        Assert.Equal("Acme Lifts, Inc.", o);
        Assert.Equal("IT", c);
    }

    [Fact]
    public void Composed_subjects_round_trip_through_split()
    {
        var subject = RootCeremonyPlan.BuildSubject("Drill Root CA", "Drill", "IT");

        var (cn, o, c) = RootCeremonyPlan.SplitSubject(subject);

        Assert.Equal("Drill Root CA", cn);
        Assert.Equal("Drill", o);
        Assert.Equal("IT", c);
    }

    [Fact]
    public void Splitting_an_earlier_subject_supplies_the_wizard_defaults()
    {
        // Replaying a ceremony: the record holds a full DN, the wizard needs the parts.
        var (cn, o, c) = RootCeremonyPlan.SplitSubject("CN=Old Root CA, O=Acme Lifts, C=IT");

        Assert.Equal("Old Root CA", cn);
        Assert.Equal("Acme Lifts", o);
        Assert.Equal("IT", c);
    }

    [Fact]
    public void Missing_parts_come_back_as_null_rather_than_empty_strings()
    {
        var (cn, o, c) = RootCeremonyPlan.SplitSubject("CN=Bare Root CA");

        Assert.Equal("Bare Root CA", cn);
        Assert.Null(o);
        Assert.Null(c);
    }

    [Fact]
    public void The_common_name_is_suggested_from_the_organisation()
    {
        Assert.Equal("Acme Lifts Root CA", RootCeremonyPlan.SuggestCommonName("Acme Lifts"));
        Assert.Null(RootCeremonyPlan.SuggestCommonName(""));
    }

    [Fact]
    public void A_country_code_must_be_two_letters()
    {
        Assert.True(RootCeremonyPlan.IsValidCountryCode("IT"));
        Assert.True(RootCeremonyPlan.IsValidCountryCode("de"));
        Assert.False(RootCeremonyPlan.IsValidCountryCode("ITA"));
        Assert.False(RootCeremonyPlan.IsValidCountryCode("1T"));
        Assert.False(RootCeremonyPlan.IsValidCountryCode(""));
    }
}
