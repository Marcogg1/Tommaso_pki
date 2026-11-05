using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The paper copy fails in ways the medium does not - a smudge, a fold, a QR
/// that no longer scans - so the annual drill has to check it as its own
/// artefact. The document prints the backup as numbered lines with per-line
/// check codes, which makes it readable back and comparable byte for byte.
/// </summary>
public class PaperCopyVerificationTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 4, 16, 0, 0, TimeSpan.Zero);

    private static (string Pem, CeremonyRecord Record) Ceremony()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Paper Drill Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        var record = CeremonyRecord.ForRoot(
            result, "CN=Paper Drill Root CA,O=Test,C=IT", 20, "0.1.0", null, [],
            new CeremonyParticipants("Ada",
                [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2")],
                null, null));
        return (result.EncryptedKeyBackups[0], record);
    }

    [Fact]
    public void The_printed_document_reads_back_into_the_exact_backup()
    {
        // The property the drill rests on: what was printed still reconstructs
        // what is on the medium, years later.
        var (pem, record) = Ceremony();
        var pdf = CustodyDocument.Render(pem, 1, record);

        var recovered = CustodyDocument.ExtractPaperBackup(pdf);

        Assert.Equal(pem.ReplaceLineEndings("\n").Trim(), recovered.ReplaceLineEndings("\n").Trim());
    }

    [Fact]
    public void Each_custodian_document_reads_back_into_that_custodians_backup()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Paper Drill Root CA,O=Test,C=IT", 20, ["p-one-1234567890", "p-two-1234567890", "p-three-123456"], Now);
        var record = CeremonyRecord.ForRoot(
            result, "CN=Paper Drill Root CA,O=Test,C=IT", 20, "0.1.0", null, [],
            new CeremonyParticipants("Ada",
                [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2"), new CeremonyCustodian("Hedy", "PKI-ROOT-3")],
                null, null));

        for (var custodian = 1; custodian <= 3; custodian++)
        {
            var pdf = CustodyDocument.Render(result.EncryptedKeyBackups[custodian - 1], custodian, record);
            var recovered = CustodyDocument.ExtractPaperBackup(pdf);

            Assert.Equal(
                result.EncryptedKeyBackups[custodian - 1].ReplaceLineEndings("\n").Trim(),
                recovered.ReplaceLineEndings("\n").Trim());
        }
    }

    [Fact]
    public void A_document_whose_printed_lines_were_altered_is_rejected()
    {
        // Stands in for a mis-scanned or tampered sheet: the per-line check
        // codes must catch it rather than returning a subtly wrong key.
        var (pem, record) = Ceremony();
        var pdf = CustodyDocument.Render(pem, 1, record);

        // Corrupt one payload character inside a printed data line.
        var text = System.Text.Encoding.Latin1.GetString(pdf);
        var marker = System.Text.RegularExpressions.Regex.Match(text, @"\(\s*\d+ \| ([A-Za-z0-9+/=]{20})");
        Assert.True(marker.Success, "expected numbered data lines in the document");
        var corrupted = text.Remove(marker.Groups[1].Index, 1).Insert(marker.Groups[1].Index, "X");

        var ex = Assert.Throws<InvalidOperationException>(
            () => CustodyDocument.ExtractPaperBackup(System.Text.Encoding.Latin1.GetBytes(corrupted)));
        Assert.Contains("check code", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_file_that_is_not_a_custody_document_is_rejected_clearly()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => CustodyDocument.ExtractPaperBackup("not a pdf at all"u8.ToArray()));
        Assert.Contains("no printed backup", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
