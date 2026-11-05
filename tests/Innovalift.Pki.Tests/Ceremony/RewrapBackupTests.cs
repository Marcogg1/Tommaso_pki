using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// After a recovery only one custody path is left, which is one failure away
/// from losing the key for good. Rebuilding the second path means re-encrypting
/// the surviving backup under a new custodian's passphrase - without the
/// private key ever being written anywhere in the clear.
/// </summary>
public class RewrapBackupTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 4, 9, 0, 0, TimeSpan.Zero);
    private const string Surviving = "surviving-custodian-pass";
    private const string NewCustodian = "new-custodian-passphrase";

    private static RootCaResult Root() => CeremonyOperations.CreateRootCa("CN=Rewrap Root CA,O=Test,C=IT", 20, [Surviving, "the-other-lost-passphrase"], Now);

    [Fact]
    public void The_rewrapped_backup_holds_the_same_key_under_the_new_passphrase()
    {
        var root = Root();

        var rewrapped = CeremonyOperations.RewrapBackup(
            root.EncryptedKeyBackups[0], Surviving, NewCustodian);

        using var original = ECDsa.Create();
        original.ImportFromEncryptedPem(root.EncryptedKeyBackups[0], Surviving);
        using var restored = ECDsa.Create();
        restored.ImportFromEncryptedPem(rewrapped, NewCustodian);

        Assert.Equal(original.ExportSubjectPublicKeyInfo(), restored.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void The_rewrapped_backup_still_matches_the_root_certificate()
    {
        var root = Root();

        var rewrapped = CeremonyOperations.RewrapBackup(
            root.EncryptedKeyBackups[0], Surviving, NewCustodian);

        using var certificate = X509Certificate2.CreateFromPem(root.CertificatePem);
        using var certificateKey = certificate.GetECDsaPublicKey()!;
        using var restored = ECDsa.Create();
        restored.ImportFromEncryptedPem(rewrapped, NewCustodian);

        Assert.Equal(certificateKey.ExportSubjectPublicKeyInfo(), restored.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void The_old_passphrase_does_not_open_the_rewrapped_backup()
    {
        // The point of rebuilding a path is that the lost custodian's
        // passphrase stops being able to open the new copy.
        var root = Root();

        var rewrapped = CeremonyOperations.RewrapBackup(
            root.EncryptedKeyBackups[0], Surviving, NewCustodian);

        using var key = ECDsa.Create();
        Assert.ThrowsAny<CryptographicException>(() => key.ImportFromEncryptedPem(rewrapped, Surviving));
    }

    [Fact]
    public void A_wrong_current_passphrase_is_rejected()
    {
        var root = Root();

        Assert.ThrowsAny<CryptographicException>(() => CeremonyOperations.RewrapBackup(
            root.EncryptedKeyBackups[0], "not-the-right-passphrase", NewCustodian));
    }

    [Fact]
    public void The_new_backup_is_protected_exactly_as_a_ceremony_backup_is()
    {
        // A rebuilt path must not be weaker than the one it replaces.
        var root = Root();

        var rewrapped = CeremonyOperations.RewrapBackup(
            root.EncryptedKeyBackups[0], Surviving, NewCustodian);

        var der = PemEncoding.Find(rewrapped);
        var bytes = Convert.FromBase64String(rewrapped[der.Base64Data]);
        Assert.Equal("ENCRYPTED PRIVATE KEY", rewrapped[der.Label]);

        using var key = ECDsa.Create();
        key.ImportFromEncryptedPem(rewrapped, NewCustodian);
        Assert.Equal(384, key.KeySize);

        // Read the protection parameters out of the PKCS#8 structure itself.
        // Asserting only that the blob is non-empty would let the KDF be
        // weakened to a thousand iterations without a single test going red -
        // which is exactly what this test is here to prevent.
        var original = root.EncryptedKeyBackups[0];
        Assert.Equal(ProtectionOf(original), ProtectionOf(rewrapped));

        var (cipher, prf, iterations) = ProtectionOf(rewrapped);
        Assert.Equal("2.16.840.1.101.3.4.1.42", cipher);   // AES-256-CBC
        Assert.Equal("1.2.840.113549.2.10", prf);          // HMAC-SHA384
        Assert.Equal(600_000, iterations);
    }

    /// <summary>
    /// Pulls (encryption OID, PRF OID, iteration count) out of an encrypted
    /// PKCS#8 blob by walking its DER, so the test checks the protection that
    /// was actually applied rather than trusting the code that applied it.
    /// </summary>
    private static (string Cipher, string Prf, int Iterations) ProtectionOf(string encryptedPem)
    {
        var der = Convert.FromBase64String(encryptedPem[PemEncoding.Find(encryptedPem).Base64Data]);
        var reader = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER)
            .ReadSequence()      // EncryptedPrivateKeyInfo
            .ReadSequence();     // encryptionAlgorithm (PBES2)
        reader.ReadObjectIdentifier();                     // id-PBES2
        var parameters = reader.ReadSequence();

        var kdf = parameters.ReadSequence();
        kdf.ReadObjectIdentifier();                        // id-PBKDF2
        var kdfParameters = kdf.ReadSequence();
        kdfParameters.ReadOctetString();                   // salt
        var iterations = kdfParameters.ReadInteger();
        var prf = kdfParameters.ReadSequence().ReadObjectIdentifier();

        var cipher = parameters.ReadSequence().ReadObjectIdentifier();
        return (cipher, prf, (int)iterations);
    }

    [Fact]
    public void Rewrapping_can_be_told_which_certificate_the_key_must_belong_to()
    {
        // Guards against re-encrypting the wrong file: a backup that opens but
        // is not this CA's key would silently create a useless custody path.
        var root = Root();
        var unrelated = CeremonyOperations.CreateRootCa("CN=Other,O=Test,C=IT", 20, [Surviving, "x-passphrase-1234"], Now);

        var ex = Assert.Throws<InvalidOperationException>(() => CeremonyOperations.RewrapBackup(
            unrelated.EncryptedKeyBackups[0], Surviving, NewCustodian, root.CertificatePem));

        Assert.Contains("does not match", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
