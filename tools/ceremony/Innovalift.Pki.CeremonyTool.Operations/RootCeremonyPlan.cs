using System.Security.Cryptography.X509Certificates;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// Parameters of a root ceremony, resolved from the command line and - when
/// replaying an earlier ceremony with --from-record - from its record.
/// Anything left unresolved is what the interactive wizard asks for.
/// </summary>
public sealed record RootCeremonyPlan(string? Subject, int ValidityYears, string? OutDir)
{
    public const int DefaultValidityYears = 25;

    /// <summary>Names of the required parameters still missing, in the order the wizard should ask for them.</summary>
    public IReadOnlyList<string> Missing
    {
        get
        {
            var missing = new List<string>();
            if (string.IsNullOrWhiteSpace(Subject))
            {
                missing.Add("subject");
            }

            if (string.IsNullOrWhiteSpace(OutDir))
            {
                missing.Add("out-dir");
            }

            return missing;
        }
    }

    public static RootCeremonyPlan Resolve(Dictionary<string, string> options, CeremonyRecord? record)
    {
        var subject = options.TryGetValue("subject", out var s) && !string.IsNullOrWhiteSpace(s)
            ? s
            : record?.Subject;

        var validityYears = options.TryGetValue("validity-years", out var v) && int.TryParse(v, out var parsed)
            ? parsed
            : record?.ValidityYears ?? DefaultValidityYears;

        var outDir = options.TryGetValue("out-dir", out var o) && !string.IsNullOrWhiteSpace(o) ? o : null;

        return new RootCeremonyPlan(subject, validityYears, outDir);
    }

    private const string CommonNameOid = "2.5.4.3";
    private const string OrganizationOid = "2.5.4.10";
    private const string CountryOid = "2.5.4.6";

    /// <summary>
    /// Composes the subject from its parts. Building it rather than having the
    /// operator type a DN escapes the separators for them: an organisation
    /// like "Acme Lifts, Inc." typed into a DN by hand would silently split
    /// into two attributes.
    /// </summary>
    public static string BuildSubject(string commonName, string? organization, string? country)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(commonName);
        if (!string.IsNullOrWhiteSpace(organization))
        {
            builder.AddOrganizationName(organization);
        }

        if (!string.IsNullOrWhiteSpace(country))
        {
            builder.AddCountryOrRegion(country.ToUpperInvariant());
        }

        return builder.Build().Name;
    }

    /// <summary>
    /// Takes a subject apart again, so replaying an earlier ceremony can offer
    /// its values as the defaults the operator just presses Enter through.
    /// </summary>
    public static (string? CommonName, string? Organization, string? Country) SplitSubject(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return (null, null, null);
        }

        string? commonName = null, organization = null, country = null;
        foreach (var rdn in new X500DistinguishedName(subject).EnumerateRelativeDistinguishedNames())
        {
            var value = rdn.GetSingleElementValue();
            switch (rdn.GetSingleElementType().Value)
            {
                case CommonNameOid: commonName ??= value; break;
                case OrganizationOid: organization ??= value; break;
                case CountryOid: country ??= value; break;
            }
        }

        return (commonName, organization, country);
    }

    /// <summary>The conventional root CA name for an organisation (spec section 3), offered as a default.</summary>
    public static string? SuggestCommonName(string? organization)
        => string.IsNullOrWhiteSpace(organization) ? null : $"{organization.Trim()} Root CA";

    /// <summary>ISO 3166-1 alpha-2, the only form a C attribute accepts.</summary>
    public static bool IsValidCountryCode(string? country)
        => country is { Length: 2 } && country.All(char.IsAsciiLetter);

    /// <summary>
    /// Checks a subject parses as a distinguished name. Called before the
    /// custodians are asked for anything, so a typo costs a retype rather than
    /// a restarted ceremony.
    /// </summary>
    public static bool IsValidSubject(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return false;
        }

        try
        {
            return new X500DistinguishedName(subject).Name.Length > 0;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return false;
        }
    }
}
