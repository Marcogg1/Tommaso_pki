using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// "Custodian 1" is a position, not a person. With several custodians in the
/// room the index is exactly what gets confused - the wrong person typing a
/// passphrase, or a medium handed to the wrong hands - so everything the
/// operator and the custodians see is named after the person instead.
/// </summary>
public class CustodianIdentityTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 4, 14, 0, 0, TimeSpan.Zero);

    [Fact]
    public void A_custodian_must_have_a_name()
    {
        Assert.Throws<ArgumentException>(() => new CeremonyCustodian("", "PKI-ROOT-1"));
        Assert.Throws<ArgumentException>(() => new CeremonyCustodian("   ", "PKI-ROOT-1"));
    }

    [Fact]
    public void The_owner_file_carries_the_name_in_its_file_name()
    {
        // Five media plugged in at once: the owner must be readable from the
        // directory listing, without opening anything.
        Assert.Equal("OWNER-Mario-Rossi.txt", CustodyMedia.OwnerFileNameFor(new CeremonyCustodian("Mario Rossi", "PKI-ROOT-1")));
    }

    [Theory]
    [InlineData("Anna Bianchi", "OWNER-Anna-Bianchi.txt")]
    [InlineData("Jean-Luc Picard", "OWNER-Jean-Luc-Picard.txt")]
    [InlineData("D'Angelo, Luca", "OWNER-DAngelo-Luca.txt")]
    [InlineData("Zoë Müller", "OWNER-Zoe-Muller.txt")]
    public void Names_become_safe_file_names(string name, string expected)
    {
        Assert.Equal(expected, CustodyMedia.OwnerFileNameFor(new CeremonyCustodian(name, "PKI-ROOT-1")));
    }

    [Fact]
    public void A_name_with_nothing_usable_still_produces_a_file_name()
    {
        // Never leave a medium unlabelled because a name did not survive sanitising.
        Assert.Equal("OWNER.txt", CustodyMedia.OwnerFileNameFor(new CeremonyCustodian("***", "PKI-ROOT-1")));
    }

    [Fact]
    public void The_owner_file_says_whose_medium_it_is_and_which_key()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Owner Test Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        var participants = new CeremonyParticipants(
            "Ada",
            [new CeremonyCustodian("Mario Rossi", "PKI-ROOT-1"), new CeremonyCustodian("Anna Bianchi", "PKI-ROOT-2")],
            null, null);
        var record = CeremonyRecord.ForRoot(result, "CN=Owner Test Root CA,O=Test,C=IT", 20, "0.1.0", null, [], participants);

        var text = CustodyMedia.OwnerFileContent(record, custodian: 1);

        Assert.Contains("Mario Rossi", text, StringComparison.Ordinal);
        Assert.Contains("PKI-ROOT-1", text, StringComparison.Ordinal);
        Assert.Contains("Owner Test Root CA", text, StringComparison.Ordinal);
        // The passphrase is the one thing that must never be near the medium.
        Assert.Contains("passphrase", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("passphrase-one-1234", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_custody_document_is_headed_by_the_person_not_the_index()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Owner Test Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        var participants = new CeremonyParticipants(
            "Ada",
            [new CeremonyCustodian("Mario Rossi", "PKI-ROOT-1"), new CeremonyCustodian("Anna Bianchi", "PKI-ROOT-2")],
            null, null);
        var record = CeremonyRecord.ForRoot(result, "CN=Owner Test Root CA,O=Test,C=IT", 20, "0.1.0", null, [], participants);

        var pdf = System.Text.Encoding.ASCII.GetString(
            CustodyDocument.Render(result.EncryptedKeyBackups[0], 1, record));

        Assert.Contains("Mario Rossi", pdf, StringComparison.Ordinal);
        // The index stays as a technical cross-reference to the file names.
        Assert.Contains("custodian 1 of 2", pdf, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_accented_name_is_printed_correctly_not_mangled()
    {
        // A custody document that misspells the custodian's name fails at its
        // one job: saying whose this is. Accented names are the rule here, not
        // the exception - Niccolo, Gioffre, Muller.
        var result = CeremonyOperations.CreateRootCa(
            "CN=Accent Test,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        var participants = new CeremonyParticipants(
            "Ada",
            [new CeremonyCustodian("Niccolò Gioffrè", "PKI-ROOT-1"), new CeremonyCustodian("Zoë Müller", "PKI-ROOT-2")],
            null, null);
        var record = CeremonyRecord.ForRoot(result, "CN=Accent Test,O=Test,C=IT", 20, "0.1.0", null, [], participants);

        var pdf = CustodyDocument.Render(result.EncryptedKeyBackups[0], 1, record);
        var text = System.Text.Encoding.Latin1.GetString(pdf);

        Assert.Contains("Niccolò Gioffrè", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Niccol? Gioffr?", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_document_of_one_custodian_is_headed_by_that_custodian()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Owner Test Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        var participants = new CeremonyParticipants(
            "Ada",
            [new CeremonyCustodian("Mario Rossi", "PKI-ROOT-1"), new CeremonyCustodian("Anna Bianchi", "PKI-ROOT-2")],
            null, null);
        var record = CeremonyRecord.ForRoot(result, "CN=Owner Test Root CA,O=Test,C=IT", 20, "0.1.0", null, [], participants);

        var second = System.Text.Encoding.ASCII.GetString(
            CustodyDocument.Render(result.EncryptedKeyBackups[1], 2, record));

        Assert.Contains("custodian 2 of 2", second, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Anna Bianchi", second, StringComparison.Ordinal);
    }
}
