using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>Algorithms a ceremony actually used, recorded so a future operator need not read the source.</summary>
public sealed record CeremonyAlgorithms(
    string KeyCurve,
    string SignatureAlgorithm,
    string? BackupCipher,
    string? BackupKdf,
    int BackupKdfIterations)
{
    /// <summary>The root ceremony parameters, kept in step with <see cref="CeremonyOperations.CreateRootCa"/>.</summary>
    public static CeremonyAlgorithms Root { get; } = new(
        KeyCurve: CeremonyOperations.RootKeyCurveName,
        SignatureAlgorithm: CeremonyOperations.RootSignatureAlgorithmName,
        BackupCipher: CeremonyOperations.BackupCipherName,
        BackupKdf: CeremonyOperations.BackupKdfName,
        BackupKdfIterations: CeremonyOperations.BackupKdfIterations);
}

/// <summary>One file produced by a ceremony, with the hash that identifies it on a custody medium.</summary>
public sealed record CeremonyArtifact(string FileName, string Sha256);

/// <summary>
/// Who took part and where the media went. Every field is optional: the tool
/// must still run unattended. Names are personal data - the record travels
/// with the custody media, not in general circulation.
/// </summary>
/// <summary>
/// One custodian and the medium their copy went to. The name is required:
/// "custodian 3" is a position, and with several people in the room the
/// position is exactly what gets confused - the wrong person entering a
/// passphrase, or a medium handed to the wrong hands.
/// </summary>
public sealed record CeremonyCustodian
{
    public CeremonyCustodian(string name, string? mediumLabel)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException(
                "A custodian must be named: an index alone cannot identify who holds a copy of the root key.",
                nameof(name));
        }

        Name = name.Trim();
        MediumLabel = mediumLabel;
    }

    public string Name { get; init; }

    public string? MediumLabel { get; init; }
}

public sealed record CeremonyParticipants(
    string? Operator,
    IReadOnlyList<CeremonyCustodian> Custodians,
    string? Witness,
    string? ToolBuildId);

/// <summary>
/// The machine-readable half of the ceremony sheet (runbook 01). It records
/// everything needed to repeat or audit a ceremony years later, and by
/// construction holds no passphrase and no key material - only public values.
/// </summary>
public sealed record CeremonyRecord(
    string Ceremony,
    string ToolVersion,
    string? ToolSha256,
    DateTimeOffset CreatedUtc,
    string Subject,
    int ValidityYears,
    string ThumbprintSha256,
    DateTimeOffset NotBeforeUtc,
    DateTimeOffset NotAfterUtc,
    CeremonyAlgorithms Algorithms,
    IReadOnlyList<CeremonyArtifact> Artifacts,
    CeremonyParticipants? Participants)
{
    /// <summary>
    /// Named per ceremony type. A single "ceremony-record.json" would mean
    /// that signing an intermediate in the root ceremony's output directory
    /// silently destroys the root record - the one document that has to
    /// outlive everyone present.
    /// </summary>
    public static string FileNameFor(string ceremony) => $"ceremony-record-{ceremony}.json";

    public static string TextFileNameFor(string ceremony) => $"ceremony-record-{ceremony}.txt";

    public string FileName => FileNameFor(Ceremony);

    public string TextFileName => TextFileNameFor(Ceremony);

    public static CeremonyRecord ForRoot(
        RootCaResult result,
        string subject,
        int validityYears,
        string toolVersion,
        string? toolSha256,
        IReadOnlyList<CeremonyArtifact> artifacts,
        CeremonyParticipants? participants)
    {
        using var certificate = X509Certificate2.CreateFromPem(result.CertificatePem);
        return new CeremonyRecord(
            Ceremony: "root",
            ToolVersion: toolVersion,
            ToolSha256: toolSha256,
            CreatedUtc: result.NotBeforeUtc.AddMinutes(5),
            Subject: certificate.SubjectName.Name,
            ValidityYears: validityYears,
            ThumbprintSha256: result.ThumbprintSha256,
            NotBeforeUtc: result.NotBeforeUtc,
            NotAfterUtc: result.NotAfterUtc,
            Algorithms: CeremonyAlgorithms.Root,
            Artifacts: artifacts,
            Participants: participants);
    }

    public static CeremonyRecord ForIntermediate(
        string intermediatePem,
        string rootCertificatePem,
        int validityYears,
        string toolVersion,
        string? toolSha256,
        DateTimeOffset nowUtc,
        IReadOnlyList<CeremonyArtifact> artifacts,
        CeremonyParticipants? participants)
    {
        using var intermediate = X509Certificate2.CreateFromPem(intermediatePem);
        using var root = X509Certificate2.CreateFromPem(rootCertificatePem);
        using var publicKey = intermediate.GetECDsaPublicKey()
            ?? throw new InvalidOperationException("Intermediate certificate does not carry an EC public key.");

        return new CeremonyRecord(
            Ceremony: "intermediate",
            ToolVersion: toolVersion,
            ToolSha256: toolSha256,
            CreatedUtc: nowUtc,
            Subject: intermediate.SubjectName.Name,
            ValidityYears: validityYears,
            ThumbprintSha256: Convert.ToHexString(SHA256.HashData(intermediate.RawData)),
            NotBeforeUtc: intermediate.NotBefore.ToUniversalTime(),
            NotAfterUtc: intermediate.NotAfter.ToUniversalTime(),
            Algorithms: new CeremonyAlgorithms(
                KeyCurve: CurveNameFor(publicKey.KeySize),
                SignatureAlgorithm: SignatureNameFor(intermediate.SignatureAlgorithm.Value),
                BackupCipher: null,
                BackupKdf: null,
                BackupKdfIterations: 0),
            Artifacts: artifacts,
            Participants: participants)
        {
            IssuerSubject = root.SubjectName.Name,
            IssuerThumbprintSha256 = Convert.ToHexString(SHA256.HashData(root.RawData)),
        };
    }

    /// <summary>Root subject and thumbprint, set for an intermediate ceremony so the chain is traceable from the record.</summary>
    public string? IssuerSubject { get; init; }

    public string? IssuerThumbprintSha256 { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, CeremonyRecordJsonContext.Default.CeremonyRecord);

    /// <summary>
    /// The same record without indentation. A typical record is about 1.2 kB
    /// this way and 1.4 kB indented, and the QR capacity at error-correction
    /// level H is 1273 bytes - so the compact form is what makes the record
    /// scannable at the highest error correction.
    /// </summary>
    public string ToCompactJson()
        => JsonSerializer.Serialize(this, CeremonyRecordCompactJsonContext.Default.CeremonyRecord);

    /// <summary>
    /// The record as it goes into the QR: compact, and without the per-file
    /// hashes. Measured on a three-custodian ceremony, those hashes are
    /// about a third of the record and push the code to a density that real
    /// readers fail on - so including them costs the scan entirely. They are
    /// also the least useful part to scan, since whoever holds the medium
    /// already has the files; the full record stays printed on the document
    /// and stored as JSON beside it.
    /// </summary>
    public string ToScannableJson() => (this with { Artifacts = [] }).ToCompactJson();

    public static CeremonyRecord FromJson(string json)
        => JsonSerializer.Deserialize(json, CeremonyRecordJsonContext.Default.CeremonyRecord)
           ?? throw new InvalidOperationException("The ceremony record is empty or not valid JSON.");

    /// <summary>
    /// Writes both renderings beside the ceremony output: the JSON that
    /// --from-record reads back, and the text to print for the paper sheet.
    /// </summary>
    public void WriteTo(string directory)
    {
        Directory.CreateDirectory(directory);
        var jsonPath = Path.Combine(directory, FileName);

        // Never overwrite: a record already here documents a ceremony whose
        // key may still be in custody, and replacing it would leave that key
        // with no provenance at all.
        if (File.Exists(jsonPath))
        {
            throw new InvalidOperationException(
                $"{FileName} already exists in {directory}. A ceremony record is never overwritten - " +
                "move the existing one aside first, and keep it: it documents a key that may still be in use.");
        }

        File.WriteAllText(jsonPath, ToJson() + "\n");
        File.WriteAllText(Path.Combine(directory, TextFileName), ToText());
    }

    /// <summary>
    /// Reads a record, optionally requiring it to describe a given ceremony.
    /// Replaying a root ceremony from an intermediate record would offer the
    /// intermediate's subject as the name of the new root.
    /// </summary>
    public static CeremonyRecord ReadFrom(string path, string? expectedCeremony = null)
    {
        var record = FromJson(File.ReadAllText(path));
        if (expectedCeremony is not null && record.Ceremony != expectedCeremony)
        {
            throw new InvalidOperationException(
                $"{path} is the record of a '{record.Ceremony}' ceremony, not a '{expectedCeremony}' one " +
                $"(its subject is \"{record.Subject}\"). Use the record of a {expectedCeremony} ceremony.");
        }

        return record;
    }

    /// <summary>Human-readable rendering to file with the paper ceremony sheet.</summary>
    public string ToText()
    {
        var text = new StringBuilder();
        text.AppendLine("Innovalift PKI - ceremony record");
        text.AppendLine("================================");
        text.AppendLine();
        text.AppendLine($"Ceremony          : {Ceremony}");
        text.AppendLine($"Date (UTC)        : {CreatedUtc:u}");
        text.AppendLine($"Subject           : {Subject}");
        if (IssuerSubject is not null)
        {
            text.AppendLine($"Issuer            : {IssuerSubject}");
            text.AppendLine($"Issuer thumbprint : {IssuerThumbprintSha256}");
        }

        text.AppendLine($"Validity          : {ValidityYears} years ({NotBeforeUtc:u} to {NotAfterUtc:u})");
        text.AppendLine($"Thumbprint SHA256 : {ThumbprintSha256}");
        text.AppendLine();
        text.AppendLine("Tool");
        text.AppendLine($"  Version         : {ToolVersion}");
        text.AppendLine($"  SHA-256         : {ToolSha256 ?? "(not recorded)"}");
        text.AppendLine($"  Build id        : {Participants?.ToolBuildId ?? "(not recorded)"}");
        text.AppendLine();
        text.AppendLine("Algorithms");
        text.AppendLine($"  Key curve       : {Algorithms.KeyCurve}");
        text.AppendLine($"  Signature       : {Algorithms.SignatureAlgorithm}");
        if (Algorithms.BackupCipher is not null)
        {
            text.AppendLine($"  Backup cipher   : {Algorithms.BackupCipher}");
            text.AppendLine($"  Backup KDF      : {Algorithms.BackupKdf}, {Algorithms.BackupKdfIterations} iterations");
        }

        if (Artifacts.Count > 0)
        {
            text.AppendLine();
            text.AppendLine("Files produced (SHA-256)");
            foreach (var artifact in Artifacts)
            {
                text.AppendLine($"  {artifact.FileName}");
                text.AppendLine($"    {artifact.Sha256}");
            }
        }

        if (Participants is not null)
        {
            text.AppendLine();
            text.AppendLine("Participants and custody");
            text.AppendLine($"  Operator        : {Participants.Operator ?? "-"}");

            // The count is stated, not just implied by the list: a reader years
            // from now must know how many copies of this key exist, and so how
            // many people can use it.
            text.AppendLine($"  Custody copies  : {Participants.Custodians.Count} custodians, each holding a complete backup");
            for (var i = 0; i < Participants.Custodians.Count; i++)
            {
                var custodian = Participants.Custodians[i];
                text.AppendLine($"  Custodian {i + 1,-5} : {custodian.Name ?? "-"}  medium: {custodian.MediumLabel ?? "-"}");
            }

            text.AppendLine($"  Witness         : {Participants.Witness ?? "-"}");
        }

        text.AppendLine();
        text.AppendLine("This record contains public values only. Passphrases are never written here,");
        text.AppendLine("and are never recorded on the paper sheet either.");
        return text.ToString();
    }

    private static string CurveNameFor(int keySize) => keySize switch
    {
        256 => "nistP256",
        384 => "nistP384",
        521 => "nistP521",
        _ => $"EC-{keySize}",
    };

    private static string SignatureNameFor(string? oid) => oid switch
    {
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        _ => oid ?? "unknown",
    };
}

/// <summary>Source-generated serialization: keeps the record trim-safe in the offline binary.</summary>
[JsonSourceGenerationOptions(WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(CeremonyRecord))]
internal sealed partial class CeremonyRecordJsonContext : JsonSerializerContext;

/// <summary>The same contract without indentation, for the QR on the custody document.</summary>
[JsonSourceGenerationOptions(WriteIndented = false, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(CeremonyRecord))]
internal sealed partial class CeremonyRecordCompactJsonContext : JsonSerializerContext;
