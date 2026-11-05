using System.Globalization;
using System.Text;

namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// A minimal PDF writer: monospaced text and filled rectangles, which is all a
/// custody sheet needs.
///
/// Written by hand rather than with a PDF library on purpose. This assembly is
/// linked into the air-gapped binary, where every dependency is code that
/// nobody will audit and that has to still build in a decade. The output uses
/// only Courier, one of the base-14 fonts every reader has built in, so no
/// font is embedded and nothing can go missing later. The QR code is drawn as
/// vector rectangles, so it stays sharp at any zoom and at any print size.
/// </summary>
internal sealed class PdfBuilder
{
    public const double PageWidth = 595;   // A4 at 72 dpi
    public const double PageHeight = 842;

    private readonly List<string> _pages = [];
    private StringBuilder _current = new();

    public void NewPage()
    {
        if (_current.Length > 0)
        {
            _pages.Add(_current.ToString());
        }

        _current = new StringBuilder();
    }

    /// <summary>Draws one line of Courier text with its baseline at (x, y), measured from the bottom left.</summary>
    public void Text(string text, double x, double y, double size = 9)
    {
        _current.Append("BT /F1 ")
            .Append(Num(size))
            .Append(" Tf ")
            .Append(Num(x)).Append(' ').Append(Num(y))
            .Append(" Td (")
            .Append(Escape(text))
            .Append(") Tj ET\n");
    }

    public void Rect(double x, double y, double width, double height)
    {
        _current.Append(Num(x)).Append(' ').Append(Num(y)).Append(' ')
            .Append(Num(width)).Append(' ').Append(Num(height)).Append(" re f\n");
    }

    public byte[] Build()
    {
        if (_current.Length > 0)
        {
            _pages.Add(_current.ToString());
            _current = new StringBuilder();
        }

        // Object 1 catalog, 2 pages, 3 font, then per page: content, page.
        var objects = new List<string>();
        var pageIds = new List<int>();
        var firstPageObject = 4;
        for (var i = 0; i < _pages.Count; i++)
        {
            pageIds.Add(firstPageObject + (i * 2) + 1);
        }

        objects.Add("<< /Type /Catalog /Pages 2 0 R >>");
        objects.Add($"<< /Type /Pages /Kids [{string.Join(' ', pageIds.Select(id => $"{id} 0 R"))}] /Count {_pages.Count} >>");
        objects.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");

        foreach (var content in _pages)
        {
            var bytes = Encoding.Latin1.GetByteCount(content);
            objects.Add($"<< /Length {bytes} >>\nstream\n{content}endstream");
            objects.Add(
                $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {Num(PageWidth)} {Num(PageHeight)}] " +
                $"/Resources << /Font << /F1 3 0 R >> >> /Contents {objects.Count} 0 R >>");
        }

        var pdf = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        foreach (var (body, index) in objects.Select((b, i) => (b, i + 1)))
        {
            offsets.Add(Encoding.Latin1.GetByteCount(pdf.ToString()));
            pdf.Append(index).Append(" 0 obj\n").Append(body).Append("\nendobj\n");
        }

        var xrefOffset = Encoding.Latin1.GetByteCount(pdf.ToString());
        pdf.Append("xref\n0 ").Append(objects.Count + 1).Append('\n');
        pdf.Append("0000000000 65535 f \n");
        foreach (var offset in offsets)
        {
            pdf.Append(offset.ToString("D10", CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        }

        pdf.Append("trailer\n<< /Size ").Append(objects.Count + 1).Append(" /Root 1 0 R >>\nstartxref\n")
            .Append(xrefOffset).Append("\n%%EOF\n");

        return Encoding.Latin1.GetBytes(pdf.ToString());
    }

    private static string Num(double value) => value.ToString("0.##", CultureInfo.InvariantCulture);

    /// <summary>Printable ASCII plus the Latin-1 supplement, which is what WinAnsiEncoding renders.</summary>
    private static bool IsWinAnsi(char c) => c is >= '\u0020' and <= '\u007e' or >= '\u00a0' and <= '\u00ff';

    /// <summary>
    /// Maps a character onto what WinAnsiEncoding can show: kept as-is when
    /// Latin-1 covers it, otherwise stripped of its diacritic (so a script
    /// this font cannot render still yields readable letters), and replaced
    /// only when nothing sensible remains.
    /// </summary>
    private static char Representable(char c)
    {
        if (IsWinAnsi(c))
        {
            return c;
        }

        var decomposed = c.ToString().Normalize(NormalizationForm.FormD);
        foreach (var part in decomposed)
        {
            if (IsWinAnsi(part))
            {
                return part;
            }
        }

        return '?';
    }

    private static string Escape(string text)
    {
        var escaped = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            if (c is '(' or ')' or '\\')
            {
                escaped.Append('\\');
            }

            // WinAnsiEncoding covers Latin-1, so accented names print as
            // themselves: a custody document that misspells the custodian
            // fails at its one job. Anything outside it is transliterated by
            // dropping diacritics, and only then replaced.
            escaped.Append(Representable(c));
        }

        return escaped.ToString();
    }
}
