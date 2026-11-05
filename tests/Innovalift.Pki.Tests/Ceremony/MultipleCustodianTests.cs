using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The scheme is N complete copies, one per custodian, two by default
/// (spec P13). More custodians survive more loss; each one is also another
/// person who can use the root alone, so N is a risk decision the company
/// makes - and every document has to state the N actually in use, or it
/// misleads whoever reads it years later.
/// </summary>
public class MultipleCustodianTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 4, 11, 0, 0, TimeSpan.Zero);

    private static readonly string[] ThreePassphrases =
    [
        "custodian-one-passphrase", "custodian-two-passphrase", "custodian-three-passphrase",
    ];

    [Fact]
    public void A_ceremony_produces_one_backup_per_custodian()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Three,O=Test,C=IT", 20, ThreePassphrases, Now);

        Assert.Equal(3, result.EncryptedKeyBackups.Count);
    }

    [Fact]
    public void Each_backup_opens_only_with_its_own_custodian_passphrase()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Three,O=Test,C=IT", 20, ThreePassphrases, Now);

        using var certificate = X509Certificate2.CreateFromPem(result.CertificatePem);
        using var certificateKey = certificate.GetECDsaPublicKey()!;

        for (var i = 0; i < ThreePassphrases.Length; i++)
        {
            using var mine = ECDsa.Create();
            mine.ImportFromEncryptedPem(result.EncryptedKeyBackups[i], ThreePassphrases[i]);
            Assert.Equal(certificateKey.ExportSubjectPublicKeyInfo(), mine.ExportSubjectPublicKeyInfo());

            foreach (var other in ThreePassphrases.Where((_, j) => j != i))
            {
                using var wrong = ECDsa.Create();
                Assert.ThrowsAny<CryptographicException>(
                    () => wrong.ImportFromEncryptedPem(result.EncryptedKeyBackups[i], other));
            }
        }
    }

    [Fact]
    public void Fewer_than_two_custodians_is_refused()
    {
        // One copy is a single point of failure, which is the thing the scheme exists to avoid.
        Assert.Throws<ArgumentException>(
            () => CeremonyOperations.CreateRootCa("CN=One,O=Test,C=IT", 20, ["only-one-passphrase-x"], Now));
    }

    [Fact]
    public void Two_custodians_remain_the_default_shape()
    {
        var result = CeremonyOperations.CreateRootCa(
            "CN=Two,O=Test,C=IT", 20, ["custodian-one-passphrase", "custodian-two-passphrase"], Now);

        Assert.Equal(2, result.EncryptedKeyBackups.Count);
        Assert.Equal("root-ca-key-backup-custodian1.p8.pem", CustodyMedia.BackupFileNameFor(1));
    }

    [Fact]
    public void A_medium_holding_any_other_custodian_backup_is_refused()
    {
        // The defect this whole change came from: with only two custodians the
        // check could look at "the other one"; with three it has to look at
        // every other one, or a contaminated medium passes silently.
        var directory = Directory.CreateTempSubdirectory("multi-custodian-test");
        try
        {
            var source = Path.Combine(directory.FullName, "out");
            Directory.CreateDirectory(source);
            for (var custodian = 1; custodian <= 3; custodian++)
            {
                File.WriteAllText(Path.Combine(source, CustodyMedia.BackupFileNameFor(custodian)), $"backup {custodian}");
                File.WriteAllBytes(Path.Combine(source, CustodyDocument.FileNameFor(custodian)), "pdf"u8.ToArray());
            }

            File.WriteAllText(Path.Combine(source, "root-ca.pem"), "certificate");
            File.WriteAllText(Path.Combine(source, CeremonyRecord.FileNameFor("root")), "{}");
            File.WriteAllText(Path.Combine(source, CeremonyRecord.TextFileNameFor("root")), "record");

            var medium = Path.Combine(directory.FullName, "medium3");
            Directory.CreateDirectory(medium);
            File.WriteAllText(Path.Combine(medium, CustodyMedia.BackupFileNameFor(2)), "custodian 2 backup");

            var ex = Assert.Throws<InvalidOperationException>(
                () => CustodyMedia.Distribute(source, custodian: 3, totalCustodians: 3, medium));
            Assert.Contains("custodian 2", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void Every_medium_must_be_a_distinct_place()
    {
        var directory = Directory.CreateTempSubdirectory("multi-custodian-distinct");
        try
        {
            var a = Directory.CreateDirectory(Path.Combine(directory.FullName, "a")).FullName;
            var b = Directory.CreateDirectory(Path.Combine(directory.FullName, "b")).FullName;

            CustodyMedia.ValidateDistinct([a, b, Path.Combine(directory.FullName, "c")]);
            Assert.Throws<InvalidOperationException>(() => CustodyMedia.ValidateDistinct([a, b, a]));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void The_record_lists_every_custodian_and_their_medium()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Three,O=Test,C=IT", 20, ThreePassphrases, Now);
        var participants = new CeremonyParticipants(
            Operator: "Ada",
            Custodians:
            [
                new CeremonyCustodian("Grace", "PKI-ROOT-1"),
                new CeremonyCustodian("Alan", "PKI-ROOT-2"),
                new CeremonyCustodian("Hedy", "PKI-ROOT-3"),
            ],
            Witness: null,
            ToolBuildId: "19700104.3");

        var record = CeremonyRecord.ForRoot(result, "CN=Three,O=Test,C=IT", 20, "0.1.0", null, [], participants);
        var text = record.ToText();

        Assert.Equal(3, record.Participants!.Custodians.Count);
        Assert.Contains("Hedy", text, StringComparison.Ordinal);
        Assert.Contains("PKI-ROOT-3", text, StringComparison.Ordinal);
        // Stating N is what stops a reader years later from assuming two.
        Assert.Contains("3", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_custody_document_says_how_many_paths_exist()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Three,O=Test,C=IT", 20, ThreePassphrases, Now);
        var participants = new CeremonyParticipants(
            "Ada",
            [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2"), new CeremonyCustodian("Hedy", "PKI-ROOT-3")],
            null,
            null);
        var record = CeremonyRecord.ForRoot(result, "CN=Three,O=Test,C=IT", 20, "0.1.0", null, [], participants);

        var pdf = System.Text.Encoding.ASCII.GetString(
            CustodyDocument.Render(result.EncryptedKeyBackups[0], 1, record));

        Assert.Contains("3 custodians", pdf, StringComparison.OrdinalIgnoreCase);
    }
}
