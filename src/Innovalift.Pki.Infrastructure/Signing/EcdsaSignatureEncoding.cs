using System.Formats.Asn1;

namespace Innovalift.Pki.Infrastructure.Signing;

/// <summary>
/// Azure Key Vault returns ECDSA signatures as raw IEEE P-1363 r||s; X.509
/// certificates need the RFC 3279 DER SEQUENCE(INTEGER r, INTEGER s)
/// encoding (spec §7.2).
/// </summary>
public static class EcdsaSignatureEncoding
{
    public static byte[] IeeeP1363ToDer(ReadOnlySpan<byte> ieeeSignature)
    {
        if (ieeeSignature.Length == 0 || ieeeSignature.Length % 2 != 0)
        {
            throw new ArgumentException("IEEE P-1363 ECDSA signature must be a non-empty even-length byte string.", nameof(ieeeSignature));
        }

        var half = ieeeSignature.Length / 2;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(TrimLeadingZeros(ieeeSignature[..half]));
            writer.WriteIntegerUnsigned(TrimLeadingZeros(ieeeSignature[half..]));
        }

        return writer.Encode();
    }

    private static ReadOnlySpan<byte> TrimLeadingZeros(ReadOnlySpan<byte> value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
        {
            start++;
        }

        return value[start..];
    }
}
