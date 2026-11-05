using Innovalift.Pki.RevokeTool;

namespace Innovalift.Pki.Tests.RevokeTool;

public class RevokeClassifierTests
{
    private static readonly DateTimeOffset Cutoff = new(2026, 10, 26, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset ServerNow = Cutoff.AddMinutes(5);

    private static LedgerRecord Record(
        string status = "Issued", DateTimeOffset? issuedAt = null, DateTimeOffset? notAfter = null, string profile = "container-identity-slot1")
        => new("0A0B", profile, "12345-00000001", status, issuedAt ?? Cutoff.AddDays(-1), notAfter ?? Cutoff.AddDays(300));

    [Fact]
    public void A_live_certificate_issued_before_the_cutoff_is_revoked()
        => Assert.Equal(Disposition.Revoke, RevokeClassifier.Classify(Record(), Cutoff, ServerNow, profile: null));

    [Fact]
    public void A_live_certificate_issued_at_or_after_the_cutoff_is_kept()
    {
        Assert.Equal(Disposition.KeptIssuedAfterCutoff, RevokeClassifier.Classify(Record(issuedAt: Cutoff), Cutoff, ServerNow, null));
        Assert.Equal(Disposition.KeptIssuedAfterCutoff, RevokeClassifier.Classify(Record(issuedAt: Cutoff.AddSeconds(1)), Cutoff, ServerNow, null));
    }

    [Fact]
    public void Revoked_and_expired_certificates_are_history()
    {
        Assert.Equal(Disposition.NotLive, RevokeClassifier.Classify(Record(status: "Revoked"), Cutoff, ServerNow, null));
        Assert.Equal(Disposition.NotLive, RevokeClassifier.Classify(Record(status: "Expired"), Cutoff, ServerNow, null));

        // Still marked Issued in the ledger, but past its notAfter: the ledger
        // refines such rows lazily, and nothing is live about them.
        Assert.Equal(Disposition.NotLive, RevokeClassifier.Classify(Record(notAfter: ServerNow.AddSeconds(-1)), Cutoff, ServerNow, null));
    }

    [Fact]
    public void A_profile_filter_keeps_the_other_profiles()
    {
        Assert.Equal(Disposition.Revoke, RevokeClassifier.Classify(Record(), Cutoff, ServerNow, "container-identity-slot1"));
        Assert.Equal(Disposition.KeptOtherProfile, RevokeClassifier.Classify(Record(profile: "container-identity-slot2"), Cutoff, ServerNow, "container-identity-slot1"));
    }

    [Fact]
    public void A_live_certificate_without_a_readable_issue_time_is_never_revoked()
    {
        var record = new LedgerRecord("0A0B", "container-identity-slot1", "12345-00000001", "Issued", null, Cutoff.AddDays(300));
        Assert.Equal(Disposition.KeptUndecidable, RevokeClassifier.Classify(record, Cutoff, ServerNow, null));
    }
}
