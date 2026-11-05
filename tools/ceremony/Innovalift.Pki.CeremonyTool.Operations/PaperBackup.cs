using System.Security.Cryptography;
using System.Text;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// Prints an encrypted key backup for paper custody.
///
/// USB flash memory left unpowered does not last a root's lifetime; paper
/// does. The sheet is safe to print because what goes on it is still the
/// encrypted PKCS#8 blob: without that custodian's passphrase it is useless,
/// exactly like the file on the medium.
///
/// Deliberately text and not a QR code. A QR with a crease or a faded corner
/// is unrecoverable, whereas damaged text can be read around and retyped; and
/// text needs no scanner to survive a change of decade. Each line carries a
/// check code so a typing slip is caught at the line that caused it rather
/// than as an incomprehensible failure at the end.
/// </summary>
public static class PaperBackup
{
    private const int LineLength = 64;

    /// <summary>Short fingerprint of the whole backup, for checking a retyped sheet as a whole.</summary>
    public static string Fingerprint(string encryptedKeyPem)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Normalize(encryptedKeyPem))))[..16];

    public static string Render(
        string encryptedKeyPem,
        int custodian,
        string subject,
        string thumbprintSha256,
        DateTimeOffset createdUtc)
    {
        var sheet = new StringBuilder();
        sheet.AppendLine("INNOVALIFT PKI - ROOT KEY PAPER BACKUP");
        sheet.AppendLine("======================================");
        sheet.AppendLine();
        sheet.AppendLine($"Custodian         : {custodian}");
        sheet.AppendLine($"Root CA           : {subject}");
        sheet.AppendLine($"Thumbprint SHA256 : {thumbprintSha256}");
        sheet.AppendLine($"Ceremony date UTC : {createdUtc:u}");
        sheet.AppendLine($"Backup fingerprint: {Fingerprint(encryptedKeyPem)}");
        sheet.AppendLine();
        sheet.AppendLine("WHAT THIS IS");
        sheet.AppendLine("  The private key of the root certificate authority above, encrypted with");
        sheet.AppendLine($"  the passphrase of custodian {custodian}. It is worthless to anyone without that");
        sheet.AppendLine("  passphrase, which is NOT written here and exists only in that custodian's");
        sheet.AppendLine("  memory. Store this sheet as you would the USB medium it duplicates.");
        sheet.AppendLine();
        sheet.AppendLine("HOW TO RESTORE IT");
        sheet.AppendLine("  Retype the lines below into a plain text file, keeping the BEGIN and END");
        sheet.AppendLine("  lines, and dropping the line numbers and the check codes after each '|'.");
        sheet.AppendLine("  Save it as root-ca-key-backup.p8.pem. Then, with OpenSSL:");
        sheet.AppendLine();
        sheet.AppendLine("    openssl pkey -in root-ca-key-backup.p8.pem -pubout");
        sheet.AppendLine();
        sheet.AppendLine("  It will ask for the passphrase and print the public key. Compare it with");
        sheet.AppendLine("  the one in the root certificate to confirm the restore is correct.");
        sheet.AppendLine();
        sheet.AppendLine("  The check code after each line is the first four hex digits of the SHA-256");
        sheet.AppendLine("  of that line's text: it locates a typing error at the line that caused it.");
        sheet.AppendLine();
        sheet.AppendLine("BACKUP DATA");
        sheet.AppendLine();

        var number = 1;
        foreach (var line in Wrap(Normalize(encryptedKeyPem)))
        {
            sheet.AppendLine($"{number,3} | {line} | {CheckCode(line)}");
            number++;
        }

        sheet.AppendLine();
        sheet.AppendLine("END OF BACKUP DATA");
        return sheet.ToString();
    }

    /// <summary>Reconstructs the PEM from a rendered sheet, verifying every line's check code.</summary>
    public static string Parse(string sheet)
    {
        var content = new StringBuilder();
        foreach (var raw in sheet.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var parts = line.Split(" | ");
            if (parts.Length != 3 || !int.TryParse(parts[0].Trim(), out var number))
            {
                continue;
            }

            var text = parts[1];
            var expected = parts[2].Trim();
            if (!string.Equals(CheckCode(text), expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Check code mismatch on line {number}: expected {expected}, computed {CheckCode(text)}. " +
                    "Retype that line - the rest of the sheet is unaffected.");
            }

            content.Append(text).Append('\n');
        }

        if (content.Length == 0)
        {
            throw new InvalidOperationException("No backup data lines found on this sheet.");
        }

        return content.ToString().TrimEnd('\n');
    }

    private static string CheckCode(string line)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(line)))[..4];

    private static string Normalize(string pem) => pem.ReplaceLineEndings("\n").Trim();

    // The PEM body already wraps at 64 columns; header, footer and any longer
    // line are split to the same width so every printed line is uniform.
    private static IEnumerable<string> Wrap(string text)
    {
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.TrimEnd();
            if (trimmed.Length <= LineLength)
            {
                yield return trimmed;
                continue;
            }

            for (var i = 0; i < trimmed.Length; i += LineLength)
            {
                yield return trimmed.Substring(i, Math.Min(LineLength, trimmed.Length - i));
            }
        }
    }
}
