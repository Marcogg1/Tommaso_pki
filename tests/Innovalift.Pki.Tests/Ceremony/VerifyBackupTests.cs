using System.Security.Cryptography;
using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// The annual drill (runbook 01): prove a custodian's medium and passphrase
/// still open their backup, and that it is still this root's key - while the
/// other copies are all still there to rebuild from. A backup discovered dead
/// during a real recovery is one nobody can replace any more.
/// </summary>
public class VerifyBackupTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 4, 16, 0, 0, TimeSpan.Zero);
    private const string First = "custodian-one-passphrase";
    private const string Second = "custodian-two-passphrase";

    private static RootCaResult Root() =>
        CeremonyOperations.CreateRootCa("CN=Drill Root CA,O=Test,C=IT", 20, [First, Second], Now);

    [Fact]
    public void A_healthy_backup_verifies_and_returns_the_root_thumbprint()
    {
        var root = Root();

        var thumbprint = CeremonyOperations.VerifyRootBackup(
            root.EncryptedKeyBackups[0], First, root.CertificatePem);

        // The value the custodian writes on the ceremony sheet, so it must be
        // the certificate's own thumbprint and not something merely plausible.
        Assert.Equal(root.ThumbprintSha256, thumbprint);
    }

    [Fact]
    public void Every_custodian_can_verify_their_own_copy()
    {
        var root = CeremonyOperations.CreateRootCa(
            "CN=Drill Root CA,O=Test,C=IT", 20, [First, Second, "custodian-three-pass"], Now);

        foreach (var (backup, passphrase) in root.EncryptedKeyBackups.Zip([First, Second, "custodian-three-pass"]))
        {
            Assert.Equal(root.ThumbprintSha256,
                CeremonyOperations.VerifyRootBackup(backup, passphrase, root.CertificatePem));
        }
    }

    [Fact]
    public void Another_custodians_passphrase_does_not_verify_this_backup()
    {
        var root = Root();

        Assert.ThrowsAny<CryptographicException>(() =>
            CeremonyOperations.VerifyRootBackup(root.EncryptedKeyBackups[0], Second, root.CertificatePem));
    }

    [Fact]
    public void A_backup_from_a_different_root_is_reported_even_with_the_right_passphrase()
    {
        // The case main's drill never covered: the passphrase opens the file,
        // but the key inside belongs to another CA - a medium from a previous
        // ceremony, or from the wrong company entirely.
        var ours = Root();
        var other = CeremonyOperations.CreateRootCa("CN=Some Other Root,O=Test,C=IT", 20, [First, Second], Now);

        Assert.ThrowsAny<CryptographicException>(() =>
            CeremonyOperations.VerifyRootBackup(other.EncryptedKeyBackups[0], First, ours.CertificatePem));
    }

    [Fact]
    public void Verification_never_returns_key_material()
    {
        var root = Root();

        var result = CeremonyOperations.VerifyRootBackup(root.EncryptedKeyBackups[0], First, root.CertificatePem);

        // A drill is run by a custodian on a machine that may be less careful
        // than a ceremony host; it must hand back a thumbprint and nothing else.
        Assert.DoesNotContain("PRIVATE KEY", result, StringComparison.Ordinal);
        Assert.DoesNotContain(First, result, StringComparison.Ordinal);
        Assert.Matches("^[0-9A-F]{64}$", result);
    }
}
