using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The root ceremony record has to survive for the life of the root - twenty
/// years - and it lives in the same directory an operator later signs an
/// intermediate in. Nothing must be able to overwrite it by accident, and a
/// record of one ceremony must not be usable to drive another.
/// </summary>
public class CeremonyRecordSafetyTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("record-safety-test");
    private static readonly DateTimeOffset Now = new(2026, 9, 3, 12, 0, 0, TimeSpan.Zero);

    public void Dispose() => _dir.Delete(recursive: true);

    private static CeremonyRecord Root() => CeremonyRecord.ForRoot(
        CeremonyOperations.CreateRootCa("CN=Safety Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now),
        "CN=Safety Root CA,O=Test,C=IT", 20, "0.1.0", null, [], null);

    private static CeremonyRecord Intermediate()
    {
        var root = CeremonyOperations.CreateRootCa("CN=Safety Root CA,O=Test,C=IT", 20, ["passphrase-one-1234", "passphrase-two-1234"], Now);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName("CN=Safety Issuing CA,O=Test,C=IT"), key, HashAlgorithmName.SHA256);
        var csr = CeremonyOperations.BuildIntermediateCsr(request.PublicKey, X509SignatureGenerator.CreateForECDsa(key), "CN=Safety Issuing CA,O=Test,C=IT");
        var pem = CeremonyOperations.SignIntermediate(csr, root.CertificatePem, root.EncryptedKeyBackups[0], "passphrase-one-1234", 5, Now);
        return CeremonyRecord.ForIntermediate(pem, root.CertificatePem, 5, "0.1.0", null, Now, [], null);
    }

    [Fact]
    public void A_root_and_an_intermediate_record_never_share_a_file_name()
    {
        // Signing an intermediate in the ceremony output directory must not
        // land on the root record and destroy it.
        Assert.NotEqual(Root().FileName, Intermediate().FileName);
        Assert.NotEqual(Root().TextFileName, Intermediate().TextFileName);
    }

    [Fact]
    public void An_intermediate_record_written_beside_a_root_record_leaves_it_intact()
    {
        var root = Root();
        root.WriteTo(_dir.FullName);
        var rootJsonBefore = File.ReadAllText(Path.Combine(_dir.FullName, root.FileName));

        Intermediate().WriteTo(_dir.FullName);

        Assert.Equal(rootJsonBefore, File.ReadAllText(Path.Combine(_dir.FullName, root.FileName)));
    }

    [Fact]
    public void Overwriting_an_existing_record_is_refused()
    {
        var root = Root();
        root.WriteTo(_dir.FullName);

        var ex = Assert.Throws<InvalidOperationException>(() => Root().WriteTo(_dir.FullName));
        Assert.Contains(root.FileName, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_root_ceremony_cannot_be_replayed_from_an_intermediate_record()
    {
        // Otherwise the intermediate's subject is offered as the name of a new
        // root, producing a root CA that claims to be an issuing CA.
        var intermediate = Intermediate();
        intermediate.WriteTo(_dir.FullName);
        var path = Path.Combine(_dir.FullName, intermediate.FileName);

        var ex = Assert.Throws<InvalidOperationException>(() => CeremonyRecord.ReadFrom(path, expectedCeremony: "root"));
        Assert.Contains("intermediate", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_root_record_replays_a_root_ceremony()
    {
        var root = Root();
        root.WriteTo(_dir.FullName);

        var restored = CeremonyRecord.ReadFrom(Path.Combine(_dir.FullName, root.FileName), expectedCeremony: "root");

        Assert.Equal("CN=Safety Root CA, O=Test, C=IT", restored.Subject);
    }
}
