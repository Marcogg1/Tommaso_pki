namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// Writes the ceremony output onto the custody media (runbook 01, step 6).
///
/// Doing this in the tool rather than by hand is a safety measure, not a
/// convenience: a mistyped copy that puts both backups on one medium, or a
/// backup on the wrong custodian's medium, silently collapses the two
/// independent recovery paths into one, and nothing afterwards would reveal
/// it. Each copy is also read back off the medium and compared, so a failing
/// or full device is caught while the custodians are still in the room.
/// </summary>
public static class CustodyMedia
{
    public const string CertificateFileName = "root-ca.pem";

    public static string BackupFileNameFor(int custodian) => $"root-ca-key-backup-custodian{custodian}.p8.pem";

    /// <summary>
    /// Names the owner file after the custodian, so that several media plugged
    /// in at once can be told apart from the directory listing alone, without
    /// opening anything.
    /// </summary>
    public static string OwnerFileNameFor(CeremonyCustodian custodian)
    {
        var safe = SanitizeForFileName(custodian.Name);
        return safe.Length == 0 ? "OWNER.txt" : $"OWNER-{safe}.txt";
    }

    /// <summary>What that file says: whose medium this is, and which key it holds.</summary>
    public static string OwnerFileContent(CeremonyRecord record, int custodian)
    {
        var who = record.Participants?.Custodians.ElementAtOrDefault(custodian - 1);
        var total = record.Participants?.Custodians.Count ?? CeremonyOperations.DefaultCustodians;

        return $"""
            INNOVALIFT PKI - ROOT KEY CUSTODY MEDIUM

            Owner            : {who?.Name ?? $"custodian {custodian}"}
            Medium label     : {who?.MediumLabel ?? "-"}
            Position         : custodian {custodian} of {total}

            Root CA          : {record.Subject}
            Thumbprint SHA256: {record.ThumbprintSha256}
            Ceremony date UTC: {record.CreatedUtc:u}

            This medium holds a complete copy of the root private key, encrypted with
            the passphrase of the owner named above. That passphrase is not written
            here, on this medium, or anywhere else: it exists only in that person's
            memory, and without it nothing on this medium can be used.

            Read {CustodyDocument.FileNameFor(custodian)} for what this is and how to recover it.

            """;
    }

    /// <summary>
    /// Reduces a person's name to something every filesystem accepts, keeping
    /// it recognisable: accents folded, separators collapsed to hyphens.
    /// </summary>
    private static string SanitizeForFileName(string name)
    {
        var folded = name.Normalize(System.Text.NormalizationForm.FormD);
        var builder = new System.Text.StringBuilder(folded.Length);
        foreach (var c in folded)
        {
            if (System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c)
                == System.Globalization.UnicodeCategory.NonSpacingMark)
            {
                continue; // drop the accent, keep the letter
            }

            if (char.IsAsciiLetterOrDigit(c))
            {
                builder.Append(c);
            }
            else if (c is ' ' or '-' or '_' or ',' or '.')
            {
                builder.Append('-');
            }
        }

        return string.Join('-', builder.ToString().Split('-', StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>
    /// Files that belong on the medium of the given custodian: their own
    /// backup, the public material, and the custody document that explains the
    /// rest to whoever opens the medium without any of this context.
    /// </summary>
    public static IReadOnlyList<string> FilesForCustodian(int custodian) =>
    [
        BackupFileNameFor(custodian),
        CertificateFileName,
        CeremonyRecord.FileNameFor("root"),
        CeremonyRecord.TextFileNameFor("root"),
        CustodyDocument.FileNameFor(custodian),
    ];

    /// <summary>
    /// Copies the ceremony binary and its hash file onto the medium, so the
    /// medium can be used without hunting for the tool. It is a convenience,
    /// not the recovery path: the custody document describes how to recover
    /// with standard tooling alone, because a win-x64 binary is the part least
    /// likely to still run in twenty years.
    /// </summary>
    public static IReadOnlyList<string> CopyToolTo(string mediumPath, string toolPath)
    {
        var toolDirectory = Path.Combine(mediumPath, "tool");
        Directory.CreateDirectory(toolDirectory);

        var copied = new List<string>();
        foreach (var source in new[] { toolPath, Path.Combine(Path.GetDirectoryName(toolPath) ?? ".", "SHA256SUMS.txt") })
        {
            if (!File.Exists(source))
            {
                continue;
            }

            var name = Path.GetFileName(source);
            File.Copy(source, Path.Combine(toolDirectory, name), overwrite: true);
            copied.Add(Path.Combine("tool", name));
        }

        return copied;
    }

    /// <summary>
    /// Refuses two media that are the same place, or one contained in the
    /// other - both would put the two custodian backups within reach of a
    /// single medium.
    /// </summary>
    public static void ValidateDistinct(IReadOnlyList<string> mediumPaths)
    {
        var normalized = mediumPaths.Select(Normalize).ToList();

        for (var i = 0; i < normalized.Count; i++)
        {
            for (var j = i + 1; j < normalized.Count; j++)
            {
                if (string.Equals(normalized[i], normalized[j], StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"The media for custodians {i + 1} and {j + 1} resolve to the same location. " +
                        "Each backup must go on its own medium.");
                }

                if (Contains(normalized[i], normalized[j]) || Contains(normalized[j], normalized[i]))
                {
                    throw new InvalidOperationException(
                        $"The medium for custodian {j + 1} is inside the one for custodian {i + 1}. " +
                        "Each backup must go on its own medium.");
                }
            }
        }
    }

    /// <summary>
    /// Copies this custodian's files to their medium and verifies each one by
    /// reading it back. Returns the file names written.
    /// </summary>
    /// <param name="verifyRead">
    /// Reads back a file just written, for the caller to override in tests.
    /// Defaults to reading the medium itself.
    /// </param>
    public static IReadOnlyList<string> Distribute(
        string sourceDirectory,
        int custodian,
        int totalCustodians,
        string mediumPath,
        Func<string, byte[]>? verifyRead = null)
    {
        // Every other custodian is checked, not just "the other one": with more
        // than two copies, looking at a single one lets a contaminated medium
        // through in silence.
        for (var other = 1; other <= totalCustodians; other++)
        {
            if (other == custodian)
            {
                continue;
            }

            var otherBackup = BackupFileNameFor(other);
            if (File.Exists(Path.Combine(mediumPath, otherBackup)))
            {
                throw new InvalidOperationException(
                    $"This medium already holds the backup of custodian {other} ({otherBackup}). " +
                    "Each medium must carry exactly one custodian's backup - use a different medium, or clear this one.");
            }
        }

        verifyRead ??= File.ReadAllBytes;
        Directory.CreateDirectory(mediumPath);

        var written = new List<string>();
        foreach (var name in FilesForCustodian(custodian))
        {
            var source = Path.Combine(sourceDirectory, name);
            var destination = Path.Combine(mediumPath, name);
            var expected = File.ReadAllBytes(source);

            File.Copy(source, destination, overwrite: true);

            if (!expected.AsSpan().SequenceEqual(verifyRead(destination)))
            {
                throw new IOException(
                    $"Verification failed: {name} read back from the medium differs from what was written. " +
                    "The medium may be faulty or full - do not put it into custody.");
            }

            written.Add(name);
        }

        return written;
    }

    private static string Normalize(string path)
        => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    private static bool Contains(string outer, string inner)
        => inner.StartsWith(outer + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}
