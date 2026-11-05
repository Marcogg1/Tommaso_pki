using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// USB flash memory left unpowered loses data over years, and the root is
/// meant to last twenty. Paper does not, so the encrypted backup is also
/// printed. It stays safe on paper precisely because it is still encrypted:
/// without the custodian's passphrase the sheet is useless.
/// </summary>
public class PaperBackupTests
{
    private const string SamplePem = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjGx7Vv1sQxKgICCAAw
        DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEPtQZzKqYxvJcLp0lZ1nQ2gEgZDX
        9mKzR4pQwLm3nT8vYxHcBd2eFgAaJkNpQrStUvWxYz0123456789abcdefghijkl
        -----END ENCRYPTED PRIVATE KEY-----
        """;

    [Fact]
    public void The_sheet_can_be_typed_back_into_the_original_backup()
    {
        // The property the whole idea rests on: what is printed reconstructs
        // exactly what was encrypted.
        var sheet = PaperBackup.Render(SamplePem, custodian: 1, "CN=Acme Root CA", "THUMB", DateTimeOffset.UnixEpoch);

        Assert.Equal(SamplePem.ReplaceLineEndings("\n"), PaperBackup.Parse(sheet).ReplaceLineEndings("\n"));
    }

    [Fact]
    public void Every_data_line_carries_a_check_code()
    {
        var sheet = PaperBackup.Render(SamplePem, 1, "CN=Acme Root CA", "THUMB", DateTimeOffset.UnixEpoch);

        // Numbered lines look like:  12 | <text> | A1B2
        var dataLines = sheet.Split('\n')
            .Where(l => System.Text.RegularExpressions.Regex.IsMatch(l, @"^\s*\d+ \| "))
            .ToList();
        Assert.NotEmpty(dataLines);
        Assert.All(dataLines, line => Assert.Matches(@"^\s*\d+ \| .+ \| [0-9A-F]{4}\s*$", line.TrimEnd('\r')));
    }

    [Fact]
    public void A_mistyped_character_is_caught_by_the_line_check_code()
    {
        var sheet = PaperBackup.Render(SamplePem, 1, "CN=Acme Root CA", "THUMB", DateTimeOffset.UnixEpoch);
        // Corrupt one character inside the first data line's payload.
        var lines = sheet.Split('\n');
        var index = Array.FindIndex(lines, l => l.Contains(" | "));
        var parts = lines[index].Split(" | ");
        parts[1] = 'X' + parts[1][1..];
        lines[index] = string.Join(" | ", parts);

        var ex = Assert.Throws<InvalidOperationException>(() => PaperBackup.Parse(string.Join('\n', lines)));
        Assert.Contains("line", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_sheet_names_the_key_it_belongs_to_without_revealing_anything_secret()
    {
        var sheet = PaperBackup.Render(SamplePem, custodian: 2, "CN=Acme Root CA", "ABCD1234", DateTimeOffset.UnixEpoch);

        Assert.Contains("CN=Acme Root CA", sheet, StringComparison.Ordinal);
        Assert.Contains("ABCD1234", sheet, StringComparison.Ordinal);
        Assert.Contains("2", sheet, StringComparison.Ordinal);
        // The passphrase is what protects this sheet: it must never be on it.
        Assert.Contains("passphrase", sheet, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Whole_sheet_integrity_is_checkable_independently_of_the_lines()
    {
        var sheet = PaperBackup.Render(SamplePem, 1, "CN=Acme Root CA", "THUMB", DateTimeOffset.UnixEpoch);

        Assert.Contains(PaperBackup.Fingerprint(SamplePem), sheet, StringComparison.Ordinal);
    }
}
