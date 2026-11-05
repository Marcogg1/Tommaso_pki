using System.Security.Cryptography;
using Innovalift.Pki.Infrastructure.Signing;

namespace Innovalift.Pki.Tests.Signing;

public class EcdsaSignatureEncodingTests
{
    [Fact]
    public void Ieee_p1363_signature_converts_to_verifiable_der()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var data = "the quick brown fox"u8.ToArray();

        // Produce exactly what Key Vault returns: raw r||s.
        var ieee = key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var der = EcdsaSignatureEncoding.IeeeP1363ToDer(ieee);

        Assert.True(key.VerifyData(data, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public void Leading_zero_components_are_encoded_minimally()
    {
        // r with a leading zero byte must not produce a padded INTEGER.
        var r = new byte[32];
        var s = new byte[32];
        r[0] = 0x00; r[31] = 0x05;
        s[0] = 0x81; // high bit set → DER INTEGER needs a 0x00 prefix
        s[31] = 0x07;

        var der = EcdsaSignatureEncoding.IeeeP1363ToDer([.. r, .. s]);

        // SEQUENCE(INTEGER 5, INTEGER 0x0081…07): r collapses to one byte,
        // s keeps 32 bytes plus the sign padding byte.
        Assert.Equal(0x30, der[0]);
        Assert.Equal(0x02, der[2]);       // INTEGER tag for r
        Assert.Equal(0x01, der[3]);       // r length 1
        Assert.Equal(0x05, der[4]);       // r value
        Assert.Equal(0x02, der[5]);       // INTEGER tag for s
        Assert.Equal(0x21, der[6]);       // s length 33 (0x00 prefix + 32)
        Assert.Equal(0x00, der[7]);
        Assert.Equal(0x81, der[8]);
    }

    [Fact]
    public void Invalid_lengths_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => EcdsaSignatureEncoding.IeeeP1363ToDer([]));
        Assert.Throws<ArgumentException>(() => EcdsaSignatureEncoding.IeeeP1363ToDer(new byte[63]));
    }
}
