using QRCoder;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// The self-contained custody document placed on each medium and printed for
/// paper custody: what this backup is, how to restore it with nothing but
/// OpenSSL, the encrypted key as scannable QR and as retypable text, and the
/// ceremony's own record.
///
/// It is written for someone who finds the medium years from now knowing
/// nothing about this system, and so carries the complete ceremony record -
/// participants, media labels and file hashes included. Every value in it is
/// public: the record has never been allowed to hold a passphrase, and under
/// this custody scheme (spec P13) whoever holds one medium needs only its own
/// passphrase and has no use for any other - so withholding the other media's
/// labels would hinder legitimate recovery while deterring nobody.
///
/// It is headed by the custodian's name rather than their index, because an
/// index identifies nobody: with several custodians it is exactly the position
/// that gets confused.
/// </summary>
public static class CustodyDocument
{
    public static string FileNameFor(int custodian) => $"CUSTODY-custodian{custodian}.pdf";

    /// <summary>
    /// Reads the printed backup back out of a rendered document, so the annual
    /// drill can check the paper copy as well as the medium (runbook 01).
    ///
    /// Paper fails in its own ways - a fold, a smudge, a photocopy of a
    /// photocopy - and none of them show up when the file on the USB stick
    /// still opens. This pulls the numbered text lines out of the page content
    /// and hands them to <see cref="PaperBackup.Parse"/>, which verifies every
    /// line's check code, so a damaged sheet is reported rather than returning
    /// a subtly wrong key.
    /// </summary>
    public static string ExtractPaperBackup(byte[] pdf)
    {
        // The document is written with uncompressed content streams and Latin-1
        // text, so the printed lines are recoverable without a PDF parser.
        var text = System.Text.Encoding.Latin1.GetString(pdf);
        var lines = new List<string>();
        foreach (System.Text.RegularExpressions.Match match in
                 System.Text.RegularExpressions.Regex.Matches(text, @"\(([^)]*)\) Tj"))
        {
            var line = match.Groups[1].Value.Replace("\\(", "(").Replace("\\)", ")").Replace("\\\\", "\\");
            if (System.Text.RegularExpressions.Regex.IsMatch(line, @"^\s*\d+ \| .+ \| [0-9A-F]{4}\s*$"))
            {
                lines.Add(line);
            }
        }

        if (lines.Count == 0)
        {
            throw new InvalidOperationException(
                "This file contains no printed backup lines - it is not a custody document, or the document is damaged.");
        }

        return PaperBackup.Parse(string.Join('\n', lines));
    }

    /// <summary>The person holding this copy, falling back to the index only if unnamed.</summary>
    private static string OwnerOf(CeremonyRecord record, int custodian)
        => record.Participants?.Custodians.ElementAtOrDefault(custodian - 1)?.Name ?? $"custodian {custodian}";

    /// <summary>
    /// How many complete copies of the key exist. Stated on the document
    /// because a reader who assumes the usual two would either miss a
    /// custodian who can still sign, or give up on a key that is recoverable.
    /// </summary>
    private static string CustodianCount(CeremonyRecord record)
    {
        var count = record.Participants?.Custodians.Count ?? CeremonyOperations.DefaultCustodians;
        return $"{count} custodians";
    }

    public static byte[] Render(
        string encryptedKeyPem,
        int custodian,
        CeremonyRecord record)
    {
        var pdf = new PdfBuilder();
        Cover(pdf, custodian, record);
        QrPage(pdf, encryptedKeyPem, custodian, record);
        RecordPages(pdf, record);
        TextPages(pdf, encryptedKeyPem, custodian, record);
        return pdf.Build();
    }

    /// <summary>
    /// The full ceremony record, printed and as its own QR. Everything in it
    /// is a public value - the record has never been allowed to hold a
    /// passphrase - so putting all of it here costs nothing and means the
    /// document alone reconstructs the complete provenance of the key: who was
    /// present, which media were written, and the hash of every file produced.
    /// </summary>
    private static void RecordPages(PdfBuilder pdf, CeremonyRecord record)
    {
        pdf.NewPage();
        var y = PdfBuilder.PageHeight - 60;
        pdf.Text("CEREMONY RECORD", 50, y, 14);
        y -= 20;
        pdf.Text("The full record of the ceremony that produced this key. Public values only:", 50, y);
        y -= 12;
        pdf.Text("no passphrase is ever written to it. The QR holds all of it except the", 50, y);

        // Level H, the maximum, which the full record cannot reach: at ~1.4 kB
        // it exceeds H's 1273-byte capacity outright. Dropping the per-file
        // hashes brings it to ~950 bytes, where the highest error correction
        // fits - so the reduction buys resilience rather than costing it.
        var compact = record.ToScannableJson();
        y -= 12;
        pdf.Text("per-file hashes, which are printed below and stored in the JSON on the medium.", 50, y);

        var modules = DrawQr(pdf, compact, y - 30, 460, QRCodeGenerator.ECCLevel.H, out var bottom);
        pdf.Text($"{compact.Length} bytes, {modules}x{modules} modules, error correction H", 50, bottom - 20);

        // Printed form, so the record is readable without scanning anything.
        y = bottom - 45;
        foreach (var line in record.ToText().ReplaceLineEndings("\n").Split('\n'))
        {
            if (y < 60)
            {
                pdf.NewPage();
                y = PdfBuilder.PageHeight - 60;
            }

            pdf.Text(line, 50, y, 8.5);
            y -= 10;
        }
    }

    private static void Cover(PdfBuilder pdf, int custodian, CeremonyRecord record)
    {
        var who = record.Participants?.Custodians.ElementAtOrDefault(custodian - 1);
        var total = record.Participants?.Custodians.Count ?? CeremonyOperations.DefaultCustodians;
        var owner = who?.Name ?? $"custodian {custodian}";
        var mediumLabel = who?.MediumLabel ?? $"PKI-ROOT-{custodian}";

        var y = PdfBuilder.PageHeight - 60;

        pdf.Text("INNOVALIFT PKI - ROOT KEY CUSTODY", 50, y, 16);
        y -= 22;

        // Headed by the person, not the position: an index identifies nobody,
        // and with several custodians it is the index that gets confused.
        pdf.Text(owner, 50, y, 14);
        y -= 16;
        pdf.Text($"custodian {custodian} of {total}   Medium {mediumLabel}", 50, y, 11);
        y -= 28;

        foreach (var line in new[]
                 {
                     "WHAT THIS IS",
                     "",
                     "  This document and the medium it is stored on hold the private key of the",
                     "  root certificate authority named below, encrypted with the passphrase of",
                     $"  {owner}.",
                     "",
                     "  The passphrase is NOT written anywhere here, on the medium, or on the",
                     $"  ceremony sheet. It exists only in the memory of {owner}. Without it",
                     "  everything here is unusable - which is what makes it safe to store and to",
                     "  print. With it, the key can be fully reconstructed.",
                     "",
                     "  Treat this document exactly as you would treat the key itself.",
                     "",
                     "THE CERTIFICATE AUTHORITY",
                     "",
                     $"  Subject           : {record.Subject}",
                     $"  Thumbprint SHA256 : {record.ThumbprintSha256}",
                     $"  Created (UTC)     : {record.CreatedUtc:u}",
                     $"  Valid until (UTC) : {record.NotAfterUtc:u}",
                     $"  Key               : {record.Algorithms.KeyCurve}, {record.Algorithms.SignatureAlgorithm}",
                     $"  Backup encryption : {record.Algorithms.BackupCipher}, {record.Algorithms.BackupKdf},",
                     $"                      {record.Algorithms.BackupKdfIterations} iterations",
                     "",
                     "HOW TO RESTORE IT - WITHOUT ANY SOFTWARE FROM US",
                     "",
                     "  The backup is a standard PKCS#8 encrypted private key (RFC 5958), and the",
                     "  certificate is a standard X.509 file (RFC 5280). Any tool that handles",
                     "  those can read them; the commands below use OpenSSL.",
                     "",
                     $"  1. Obtain the file root-ca-key-backup-custodian{custodian}.p8.pem, either from the",
                     "     medium, or by scanning the QR code on page 2, or by retyping the text",
                     "     on the following pages.",
                     "",
                     "  2. Check that it opens and matches the certificate:",
                     "",
                     "       openssl pkey -in root-ca-key-backup.p8.pem -pubout",
                     "       openssl x509 -in root-ca.pem -pubkey -noout",
                     "",
                     "     Enter the passphrase when asked. The two commands must print the same",
                     "     public key. If they do, the key is intact and is the right one.",
                     "",
                     "  3. To sign with it, use the ceremony tool in the tool folder of this",
                     "     medium, or any X.509 tooling of the day.",
                     "",
                     "IF SOMETHING IS WRONG",
                     "",
                     $"  This key was backed up to {CustodianCount(record)} custodians in total, each holding a",
                     "  complete copy under their own passphrase. Any one of them alone is",
                     "  sufficient to recover the key; the ceremony record on the following pages",
                     "  names them. Ask the organisation named in the subject above.",
                     "",
                     "  If this medium is unreadable, use the printed pages. If the print is",
                     "  damaged, each line carries a check code so undamaged lines remain usable.",
                 })
        {
            pdf.Text(line, 50, y);
            y -= 11.5;
        }
    }

    private static void QrPage(PdfBuilder pdf, string encryptedKeyPem, int custodian, CeremonyRecord record)
    {
        pdf.NewPage();
        var y = PdfBuilder.PageHeight - 60;
        pdf.Text($"ROOT KEY BACKUP - {OwnerOf(record, custodian)} - QR", 50, y, 14);
        y -= 20;
        pdf.Text("Scan to recover the encrypted backup file. Still requires the passphrase.", 50, y);
        y -= 12;
        pdf.Text("Error correction level H: readable with up to 30% of the code damaged.", 50, y);

        // The key backup is small enough that level H still yields a code a
        // reader can actually resolve.
        var modules = DrawQr(pdf, encryptedKeyPem, y - 40, 460, QRCodeGenerator.ECCLevel.H, out var bottom);

        pdf.Text($"Backup fingerprint: {PaperBackup.Fingerprint(encryptedKeyPem)}", 50, bottom - 25);
        pdf.Text($"QR: {modules}x{modules} modules, error correction H", 50, bottom - 37);
    }

    /// <summary>
    /// Draws a QR centred on the page, as vector rectangles. Level H is the
    /// highest error correction QR offers, chosen because these sheets have to
    /// survive decades of folding, fading and photocopying.
    /// </summary>
    private static int DrawQr(
        PdfBuilder pdf,
        string payload,
        double top,
        double width,
        QRCodeGenerator.ECCLevel ecc,
        out double bottom)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, ecc);
        var matrix = data.ModuleMatrix;
        var modules = matrix.Count;

        var moduleSize = width / modules;
        var originX = (PdfBuilder.PageWidth - (modules * moduleSize)) / 2;
        bottom = top - (modules * moduleSize);

        for (var row = 0; row < modules; row++)
        {
            for (var column = 0; column < modules; column++)
            {
                if (matrix[row][column])
                {
                    // PDF's origin is bottom-left, the matrix's is top-left.
                    pdf.Rect(
                        originX + (column * moduleSize),
                        bottom + ((modules - 1 - row) * moduleSize),
                        moduleSize,
                        moduleSize);
                }
            }
        }

        return modules;
    }

    private static void TextPages(PdfBuilder pdf, string encryptedKeyPem, int custodian, CeremonyRecord record)
    {
        var sheet = PaperBackup.Render(
            encryptedKeyPem, custodian, record.Subject, record.ThumbprintSha256, record.CreatedUtc);

        var y = 0d;
        var first = true;
        foreach (var line in sheet.ReplaceLineEndings("\n").Split('\n'))
        {
            if (first || y < 60)
            {
                pdf.NewPage();
                y = PdfBuilder.PageHeight - 60;
                first = false;
            }

            pdf.Text(line, 50, y, 8.5);
            y -= 10;
        }
    }
}
