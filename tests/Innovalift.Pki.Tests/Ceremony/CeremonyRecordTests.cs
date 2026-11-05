using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The ceremony record is what a future operator reads when the people who
/// ran the ceremony are gone (runbook 01). It must capture every parameter
/// needed to repeat the ceremony, and must never capture a passphrase.
/// </summary>
public class CeremonyRecordTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 3, 10, 30, 0, TimeSpan.Zero);

    private const string Passphrase1 = "custodian-one-passphrase!";
    private const string Passphrase2 = "custodian-two-passphrase!";

    private static CeremonyRecord RootRecord(CeremonyParticipants? participants = null)
    {
        var result = CeremonyOperations.CreateRootCa("CN=Record Test Root CA,O=Test,C=IT", 20, [Passphrase1, Passphrase2], Now);

        return CeremonyRecord.ForRoot(
            result,
            subject: "CN=Record Test Root CA,O=Test,C=IT",
            validityYears: 20,
            toolVersion: "0.1.0",
            toolSha256: "ABCD1234",
            artifacts:
            [
                new CeremonyArtifact("root-ca.pem", "1111"),
                new CeremonyArtifact("root-ca-key-backup-custodian1.p8.pem", "2222"),
                new CeremonyArtifact("root-ca-key-backup-custodian2.p8.pem", "3333"),
            ],
            participants: participants);
    }

    [Fact]
    public void Root_record_round_trips_through_json()
    {
        var record = RootRecord();

        var restored = CeremonyRecord.FromJson(record.ToJson());

        Assert.Equal(record.Ceremony, restored.Ceremony);
        Assert.Equal(record.Subject, restored.Subject);
        Assert.Equal(record.ValidityYears, restored.ValidityYears);
        Assert.Equal(record.ThumbprintSha256, restored.ThumbprintSha256);
        Assert.Equal(record.NotBeforeUtc, restored.NotBeforeUtc);
        Assert.Equal(record.NotAfterUtc, restored.NotAfterUtc);
        Assert.Equal(record.ToolVersion, restored.ToolVersion);
        Assert.Equal(record.ToolSha256, restored.ToolSha256);
    }

    [Fact]
    public void Record_never_contains_a_custodian_passphrase()
    {
        var record = RootRecord(new CeremonyParticipants("op", [new CeremonyCustodian("c1", "PKI-ROOT-1"), new CeremonyCustodian("c2", "PKI-ROOT-2")], "w", "19700103.1"));

        var json = record.ToJson();
        var text = record.ToText();

        Assert.DoesNotContain(Passphrase1, json, StringComparison.Ordinal);
        Assert.DoesNotContain(Passphrase2, json, StringComparison.Ordinal);
        Assert.DoesNotContain(Passphrase1, text, StringComparison.Ordinal);
        Assert.DoesNotContain(Passphrase2, text, StringComparison.Ordinal);
    }

    [Fact]
    public void Record_never_contains_private_key_material()
    {
        var record = RootRecord();
        var json = record.ToJson();

        Assert.DoesNotContain("PRIVATE KEY", json, StringComparison.Ordinal);
        Assert.DoesNotContain("ENCRYPTED", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Root_record_captures_the_algorithm_parameters_actually_used()
    {
        // A future operator must be able to tell what was used without reading the source.
        var record = RootRecord();

        Assert.Equal("nistP384", record.Algorithms.KeyCurve);
        Assert.Equal("ECDSA-SHA384", record.Algorithms.SignatureAlgorithm);
        Assert.Equal("AES-256-CBC", record.Algorithms.BackupCipher);
        Assert.Equal("PBKDF2-HMAC-SHA384", record.Algorithms.BackupKdf);
        Assert.Equal(600_000, record.Algorithms.BackupKdfIterations);
    }

    [Fact]
    public void Root_record_thumbprint_matches_the_certificate()
    {
        var result = CeremonyOperations.CreateRootCa("CN=Thumbprint Test,O=Test,C=IT", 20, [Passphrase1, Passphrase2], Now);
        var record = CeremonyRecord.ForRoot(
            result, "CN=Thumbprint Test,O=Test,C=IT", 20, "0.1.0", null, [], null);

        using var cert = X509Certificate2.CreateFromPem(result.CertificatePem);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(cert.RawData)), record.ThumbprintSha256);
    }

    [Fact]
    public void Record_lists_each_output_file_with_its_hash()
    {
        var record = RootRecord();

        Assert.Equal(3, record.Artifacts.Count);
        var backup1 = record.Artifacts.Single(a => a.FileName == "root-ca-key-backup-custodian1.p8.pem");
        Assert.Equal("2222", backup1.Sha256);
    }

    [Fact]
    public void Text_rendering_carries_what_goes_on_the_paper_ceremony_sheet()
    {
        var record = RootRecord(new CeremonyParticipants("Ada", [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2")], null, "19700103.1"));

        var text = record.ToText();

        Assert.Contains(record.ThumbprintSha256, text, StringComparison.Ordinal);
        Assert.Contains("CN=Record Test Root CA", text, StringComparison.Ordinal);
        Assert.Contains("PKI-ROOT-1", text, StringComparison.Ordinal);
        Assert.Contains("Grace", text, StringComparison.Ordinal);
        Assert.Contains("19700103.1", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Participants_are_optional_so_a_record_can_be_written_unattended()
    {
        var record = RootRecord(participants: null);

        var restored = CeremonyRecord.FromJson(record.ToJson());

        Assert.Null(restored.Participants);
    }

    [Fact]
    public void Record_round_trips_through_the_files_written_beside_the_ceremony_output()
    {
        // The replay path years later reads the file the ceremony wrote, so the
        // round trip has to survive the filesystem, not just memory.
        var directory = Directory.CreateTempSubdirectory("ceremony-record-test");
        try
        {
            var record = RootRecord(new CeremonyParticipants("Ada", [new CeremonyCustodian("Grace", "PKI-ROOT-1"), new CeremonyCustodian("Alan", "PKI-ROOT-2")], null, "19700103.1"));

            record.WriteTo(directory.FullName);
            var restored = CeremonyRecord.ReadFrom(Path.Combine(directory.FullName, record.FileName));

            Assert.Equal(record.Subject, restored.Subject);
            Assert.Equal(record.ValidityYears, restored.ValidityYears);
            Assert.Equal(record.ThumbprintSha256, restored.ThumbprintSha256);
            Assert.Equal(record.NotAfterUtc, restored.NotAfterUtc);
            Assert.Equal("Grace", restored.Participants?.Custodians[0].Name);
            Assert.True(File.Exists(Path.Combine(directory.FullName, record.TextFileName)));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void Intermediate_record_captures_the_signing_parameters()
    {
        var root = CeremonyOperations.CreateRootCa("CN=E2E Root,O=Test,C=IT", 20, [Passphrase1, Passphrase2], Now);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csrRequest = new CertificateRequest(
            new X500DistinguishedName("CN=E2E Issuing CA,O=Test,C=IT"), key, HashAlgorithmName.SHA256);
        var csrPem = CeremonyOperations.BuildIntermediateCsr(
            csrRequest.PublicKey, X509SignatureGenerator.CreateForECDsa(key), "CN=E2E Issuing CA,O=Test,C=IT");
        var intermediatePem = CeremonyOperations.SignIntermediate(
            csrPem, root.CertificatePem, root.EncryptedKeyBackups[0], Passphrase1, 5, Now);

        var record = CeremonyRecord.ForIntermediate(
            intermediatePem, root.CertificatePem, validityYears: 5,
            toolVersion: "0.1.0", toolSha256: null, nowUtc: Now,
            artifacts: [new CeremonyArtifact("intermediate-ca.pem", "4444")], participants: null);

        using var intermediate = X509Certificate2.CreateFromPem(intermediatePem);
        Assert.Equal("intermediate", record.Ceremony);
        Assert.Equal(5, record.ValidityYears);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(intermediate.RawData)), record.ThumbprintSha256);
        Assert.Equal(intermediate.SubjectName.Name, record.Subject);
        Assert.DoesNotContain(Passphrase1, record.ToJson(), StringComparison.Ordinal);
    }
}
