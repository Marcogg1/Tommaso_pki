using Innovalift.Pki.CeremonyTool;

namespace Innovalift.Pki.Tests.Ceremony;

/// <summary>
/// Distributing the ceremony output onto the custody media is the step where a
/// slip is unrecoverable: both backups on one medium, or a backup on the wrong
/// custodian's medium, quietly destroys the separation the whole scheme rests
/// on. The tool therefore performs it, verifies it, and refuses the layouts
/// that would break it.
/// </summary>
public class CustodyMediaTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("custody-media-test");

    private string Source
    {
        get
        {
            var source = Path.Combine(_root.FullName, "out");
            if (!Directory.Exists(source))
            {
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "root-ca.pem"), "certificate");
                File.WriteAllText(Path.Combine(source, "root-ca-key-backup-custodian1.p8.pem"), "backup one");
                File.WriteAllText(Path.Combine(source, "root-ca-key-backup-custodian2.p8.pem"), "backup two");
                File.WriteAllText(Path.Combine(source, CeremonyRecord.FileNameFor("root")), "{}");
                File.WriteAllText(Path.Combine(source, CeremonyRecord.TextFileNameFor("root")), "record");
                File.WriteAllBytes(Path.Combine(source, CustodyDocument.FileNameFor(1)), "pdf one"u8.ToArray());
                File.WriteAllBytes(Path.Combine(source, CustodyDocument.FileNameFor(2)), "pdf two"u8.ToArray());
            }

            return source;
        }
    }

    private string Medium(string name)
    {
        var path = Path.Combine(_root.FullName, name);
        Directory.CreateDirectory(path);
        return path;
    }

    public void Dispose() => _root.Delete(recursive: true);

    [Fact]
    public void A_medium_receives_only_its_own_custodian_backup()
    {
        var medium = Medium("m1");

        CustodyMedia.Distribute(Source, custodian: 1, totalCustodians: 2, medium);

        Assert.True(File.Exists(Path.Combine(medium, "root-ca-key-backup-custodian1.p8.pem")));
        Assert.False(File.Exists(Path.Combine(medium, "root-ca-key-backup-custodian2.p8.pem")));
        Assert.True(File.Exists(Path.Combine(medium, CustodyDocument.FileNameFor(1))));
        Assert.False(File.Exists(Path.Combine(medium, CustodyDocument.FileNameFor(2))));
    }

    [Fact]
    public void Both_media_receive_the_public_certificate_and_the_ceremony_record()
    {
        var medium = Medium("m2");

        CustodyMedia.Distribute(Source, custodian: 2, totalCustodians: 2, medium);

        Assert.True(File.Exists(Path.Combine(medium, "root-ca.pem")));
        Assert.True(File.Exists(Path.Combine(medium, CeremonyRecord.FileNameFor("root"))));
        Assert.True(File.Exists(Path.Combine(medium, CeremonyRecord.TextFileNameFor("root"))));
        Assert.True(File.Exists(Path.Combine(medium, "root-ca-key-backup-custodian2.p8.pem")));
    }

    [Fact]
    public void Sending_both_custodians_to_the_same_medium_is_refused()
    {
        var medium = Medium("shared");

        Assert.Throws<InvalidOperationException>(() => CustodyMedia.ValidateDistinct([medium, medium]));
    }

    [Fact]
    public void A_medium_nested_inside_the_other_is_refused()
    {
        // Two paths that are not equal but still land on one physical place.
        var outer = Medium("outer");
        var inner = Path.Combine(outer, "inner");
        Directory.CreateDirectory(inner);

        Assert.Throws<InvalidOperationException>(() => CustodyMedia.ValidateDistinct([outer, inner]));
    }

    [Fact]
    public void Distinct_media_are_accepted()
    {
        CustodyMedia.ValidateDistinct([Medium("a"), Medium("b")]);
    }

    [Fact]
    public void A_medium_already_holding_the_other_custodian_backup_is_refused()
    {
        // Re-running the step after a mix-up must not compound it.
        var medium = Medium("mixed");
        File.WriteAllText(Path.Combine(medium, "root-ca-key-backup-custodian2.p8.pem"), "the other backup");

        var ex = Assert.Throws<InvalidOperationException>(() => CustodyMedia.Distribute(Source, 1, 2, medium));
        Assert.Contains("custodian 2", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Every_copied_file_is_reread_from_the_medium_and_checked()
    {
        var medium = Medium("verified");

        var copied = CustodyMedia.Distribute(Source, custodian: 1, totalCustodians: 2, medium);

        Assert.Equal(5, copied.Count);
        foreach (var name in copied)
        {
            Assert.Equal(
                File.ReadAllBytes(Path.Combine(Source, name)),
                File.ReadAllBytes(Path.Combine(medium, name)));
        }
    }

    [Fact]
    public void A_medium_that_corrupts_what_it_stores_is_reported()
    {
        // Stands in for a failing or full USB stick: the copy appears to
        // succeed but what comes back off the medium differs.
        var medium = Medium("faulty");

        var ex = Assert.Throws<IOException>(() => CustodyMedia.Distribute(Source, custodian: 1, totalCustodians: 2, medium,
            verifyRead: _ => "something else"u8.ToArray()));

        Assert.Contains("verif", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
