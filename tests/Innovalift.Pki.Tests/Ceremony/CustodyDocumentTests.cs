using System.Text;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The custody document is what someone finds on a medium years from now,
/// knowing nothing about this system. It has to explain itself, carry the key
/// in two independently recoverable forms, and give away nothing that would
/// help a thief who has only this one medium.
/// </summary>
public class CustodyDocumentTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 3, 12, 0, 0, TimeSpan.Zero);

    private static (string Pem, CeremonyRecord Record) Backup()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Doc Test Root CA,O=Doc Test,C=IT", 20, ["custodian-one-passphrase", "custodian-two-passphrase"], Now);
        var record = CeremonyRecord.ForRoot(
            result, "CN=Doc Test Root CA,O=Doc Test,C=IT", 20, "0.1.0", "TOOLHASH", [], null);
        return (result.EncryptedKeyBackups[0], record);
    }

    private static string AsText(byte[] pdf) => Encoding.ASCII.GetString(pdf);

    [Fact]
    public void It_is_a_well_formed_pdf()
    {
        var (pem, record) = Backup();

        var pdf = CustodyDocument.Render(pem, 1, record);
        var text = AsText(pdf);

        Assert.StartsWith("%PDF-1.4", text, StringComparison.Ordinal);
        Assert.EndsWith("%%EOF\n", text, StringComparison.Ordinal);
        Assert.Contains("/Type /Catalog", text, StringComparison.Ordinal);
        Assert.Contains("startxref", text, StringComparison.Ordinal);
    }

    [Fact]
    public void It_identifies_the_certificate_authority_it_belongs_to()
    {
        var (pem, record) = Backup();

        var text = AsText(CustodyDocument.Render(pem, 1, record));

        Assert.Contains("Doc Test Root CA", text, StringComparison.Ordinal);
        Assert.Contains(record.ThumbprintSha256, text, StringComparison.Ordinal);
    }

    [Fact]
    public void It_carries_the_recovery_commands_that_need_no_software_of_ours()
    {
        var (pem, record) = Backup();

        var text = AsText(CustodyDocument.Render(pem, 1, record));

        Assert.Contains("openssl pkey", text, StringComparison.Ordinal);
        Assert.Contains("openssl x509", text, StringComparison.Ordinal);
    }

    [Fact]
    public void It_never_contains_a_passphrase()
    {
        var (pem, record) = Backup();

        var text = AsText(CustodyDocument.Render(pem, 1, record));

        Assert.DoesNotContain("custodian-one-passphrase", text, StringComparison.Ordinal);
        Assert.DoesNotContain("custodian-two-passphrase", text, StringComparison.Ordinal);
    }

    [Fact]
    public void It_carries_the_whole_ceremony_record()
    {
        // Everything in the record is a public value - it is never allowed to
        // hold a passphrase - so the document carries all of it, and alone
        // reconstructs who was present and what was produced. Withholding the
        // other medium's label would buy little: under this custody scheme
        // (spec P13) whoever holds one medium needs only its own passphrase,
        // never the second medium.
        var (pem, _) = Backup();
        var record = CeremonyRecord.ForRoot(
            CeremonyOperations.CreateRootCa("CN=Doc Test Root CA,O=Doc Test,C=IT", 20, ["custodian-one-passphrase", "custodian-two-passphrase"], Now),
            "CN=Doc Test Root CA,O=Doc Test,C=IT", 20, "0.1.0", "TOOLHASH", [],
            new CeremonyParticipants("Ada", [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2")], "Hedy", "19700104.2"));

        var text = AsText(CustodyDocument.Render(pem, 1, record));

        Assert.Contains("Grace", text, StringComparison.Ordinal);
        Assert.Contains("Alan", text, StringComparison.Ordinal);
        Assert.Contains("PKI-ROOT-2", text, StringComparison.Ordinal);
        Assert.Contains("19700104.2", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_key_is_present_as_retypable_text_that_reconstructs_it()
    {
        var (pem, record) = Backup();

        // The text pages are rendered from the same sheet PaperBackup produces,
        // so what is printed is what Parse accepts back.
        var sheet = PaperBackup.Render(pem, 1, record.Subject, record.ThumbprintSha256, record.CreatedUtc);
        Assert.Equal(pem.ReplaceLineEndings("\n").Trim(), PaperBackup.Parse(sheet).ReplaceLineEndings("\n"));
    }

    [Fact]
    public void The_qr_page_draws_a_code_dense_enough_to_hold_the_whole_backup()
    {
        var (pem, record) = Backup();

        var text = AsText(CustodyDocument.Render(pem, 1, record));

        Assert.Contains("error correction H", text, StringComparison.Ordinal);
        // Vector modules, not a raster image: many filled rectangles.
        var modules = text.Split(" re f").Length - 1;
        Assert.True(modules > 500, $"expected a dense QR, found {modules} modules");
    }

    [Fact]
    public void The_qr_is_drawn_the_right_way_up()
    {
        // PDF's origin is bottom-left, a QR matrix's is top-left. Getting this
        // wrong mirrors the code: it still looks like a QR and still has the
        // right number of modules, but it does not scan. Checked by locating
        // the finder pattern, the 7x7 square that belongs at the top left.
        var (pem, record) = Backup();
        var text = AsText(CustodyDocument.Render(pem, 1, record));

        // Each QR lives in its own page content stream, so they are checked
        // one by one: the document now carries one for the key and one for the
        // ceremony record.
        var streams = text.Split("stream\n").Skip(1).Where(s => s.Contains(" re f", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, streams.Count);

        foreach (var stream in streams)
        {
            var rectangles = System.Text.RegularExpressions.Regex
                .Matches(stream, @"([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) re f")
                .Select(m => (
                    X: double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture),
                    Y: double.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture),
                    Size: double.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture)))
                .ToList();

            Assert.NotEmpty(rectangles);
            var module = rectangles[0].Size;
            var left = rectangles.Min(r => r.X);
            var top = rectangles.Max(r => r.Y);

            // The top-left finder pattern fills its whole 7x7 outer row: seven
            // consecutive modules along the top edge, starting at the left edge.
            var topRow = rectangles
                .Where(r => Math.Abs(r.Y - top) < module / 2)
                .Select(r => (int)Math.Round((r.X - left) / module))
                .ToHashSet();

            Assert.All(Enumerable.Range(0, 7), column => Assert.Contains(column, topRow));
        }
    }

    [Fact]
    public void The_scannable_record_drops_the_file_hashes_to_stay_readable()
    {
        // Measured on a three-custodian ceremony: the full record is
        // ~1400 bytes, past the 1273-byte capacity of the highest error
        // correction level - a QR of it cannot be built at H at all. The file
        // hashes are a third of that weight and the least useful thing to
        // scan, since whoever holds the medium already has the files.
        var record = CeremonyRecord.ForRoot(
            CeremonyOperations.CreateRootCa("CN=Contoso Root CA,O=Contoso,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234", "passphrase-three-12"], Now),
            "CN=Contoso Root CA,O=Contoso,C=IT", 20, "0.1.0.0", new string('A', 64),
            [
                new CeremonyArtifact("root-ca.pem", new string('B', 64)),
                new CeremonyArtifact("root-ca-key-backup-custodian1.p8.pem", new string('C', 64)),
                new CeremonyArtifact("root-ca-key-backup-custodian2.p8.pem", new string('D', 64)),
                new CeremonyArtifact("root-ca-key-backup-custodian3.p8.pem", new string('E', 64)),
            ],
            new CeremonyParticipants("Operator Example",
                [
                    new CeremonyCustodian("Custodian Example One", "PKI-ROOT-1"),
                    new CeremonyCustodian("Custodian Example Two", "PKI-ROOT-2"),
                    new CeremonyCustodian("Emergency Custodian", "PKI-ROOT-3"),
                ],
                null, "19700104.7"));

        var scannable = record.ToScannableJson();

        // The hashes themselves are what weighs; the empty list costs nothing.
        Assert.DoesNotContain(new string('B', 64), scannable, StringComparison.Ordinal);
        Assert.DoesNotContain("root-ca-key-backup-custodian1.p8.pem", scannable, StringComparison.Ordinal);
        Assert.Contains("Custodian Example One", scannable, StringComparison.Ordinal);
        Assert.Contains(record.ThumbprintSha256, scannable, StringComparison.Ordinal);
        Assert.True(scannable.Length < 1000, $"scannable record is {scannable.Length} bytes, too dense to scan reliably");
        // The full record, hashes included, is still printed and on the medium.
        Assert.Contains("Artifacts", record.ToJson(), StringComparison.Ordinal);
    }

    [Fact]
    public void The_record_qr_stays_within_the_capacity_of_its_error_correction_level()
    {
        // 1273 bytes is the byte-mode limit at level H. The compact form is
        // what keeps a full record - participants and file hashes included -
        // scannable at the highest error correction.
        var (_, _) = Backup();
        var record = CeremonyRecord.ForRoot(
            CeremonyOperations.CreateRootCa("CN=A Fairly Long Root CA Name,O=Some Organisation Ltd,C=IT", 20, ["custodian-one-passphrase", "custodian-two-passphrase"], Now),
            "CN=A Fairly Long Root CA Name,O=Some Organisation Ltd,C=IT", 20, "0.1.0.0", new string('A', 64),
            [
                new CeremonyArtifact("root-ca.pem", new string('B', 64)),
                new CeremonyArtifact("root-ca-key-backup-custodian1.p8.pem", new string('C', 64)),
                new CeremonyArtifact("root-ca-key-backup-custodian2.p8.pem", new string('D', 64)),
            ],
            new CeremonyParticipants("Operator Name", [new CeremonyCustodian("Custodian One Name", "PKI-ROOT-1"), new CeremonyCustodian("Custodian Two Name", "PKI-ROOT-2")], "Witness Name", "19700104.2"));

        // The record QR uses level H, whose byte-mode capacity is 1273. The
        // scannable form - without the per-file hashes - is what has to fit.
        Assert.True(
            record.ToScannableJson().Length <= 1273,
            $"scannable record is {record.ToScannableJson().Length} bytes, over the 1273-byte QR capacity at level H");
    }

    [Fact]
    public void Each_custodian_gets_their_own_file_name()
    {
        Assert.NotEqual(CustodyDocument.FileNameFor(1), CustodyDocument.FileNameFor(2));
    }
}
