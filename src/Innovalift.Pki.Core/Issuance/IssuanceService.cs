using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Ledger;
using Innovalift.Pki.Core.Signing;
using Microsoft.Extensions.Logging;

namespace Innovalift.Pki.Core.Issuance;

/// <summary>The authenticated caller resolved to its configuration entry (spec §7.3).</summary>
public sealed record CallerContext(string ClientName, string CallerIdentity, ClientDefinition Client);

public sealed record SignRequestModel(string Profile, string Csr, string? MetadataJson);

/// <summary>Typed outcome of a sign request; the API layer maps these to spec §8 status codes.</summary>
public abstract record SignOutcome
{
    /// <summary>201 — new certificate issued and recorded.</summary>
    public sealed record Issued(IssuedCertificateRecord Record) : SignOutcome;

    /// <summary>200 — same CN, same public key: the existing live certificate is returned (P9 retry semantics).</summary>
    public sealed record IdempotentHit(IssuedCertificateRecord Record) : SignOutcome;

    /// <summary>409 code=cn_key_mismatch — CN live under a different key (P9).</summary>
    public sealed record CnKeyMismatch(string Cn) : SignOutcome;

    /// <summary>409 code=key_already_bound — key live under a different CN (spec §6.3 per-fingerprint rule).</summary>
    public sealed record KeyAlreadyBound(string Cn, string ExistingCn) : SignOutcome;

    /// <summary>403 code=profile_denied.</summary>
    public sealed record ProfileDenied(string Profile) : SignOutcome;

    /// <summary>403 code=cn_not_authorized (allowlist, spec §7.4).</summary>
    public sealed record CnNotAuthorized(string Cn) : SignOutcome;

    /// <summary>422 code=intake_violation.</summary>
    public sealed record IntakeRejected(IntakeViolation Violation) : SignOutcome;

    /// <summary>429 code=quota_exceeded.</summary>
    public sealed record QuotaExceeded(int DailyQuota) : SignOutcome;
}

/// <summary>
/// Orchestrates a sign request end to end (spec §6.3, §8): authorization,
/// intake, idempotence (P9), per-key uniqueness, allowlist, daily quota,
/// signing, recording and audit. Every path writes an audit event.
/// </summary>
public sealed class IssuanceService(
    PkiOptions options,
    ISigner signer,
    IIssuanceLedger ledger,
    IAuthorizationStore authorizationStore,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    ILogger<IssuanceService>? logger = null)
{
    public const int MetadataMaxBytes = 1024;

    public async Task<SignOutcome> SignAsync(SignRequestModel request, CallerContext caller, CancellationToken ct = default)
    {
        var now = timeProvider.GetUtcNow();

        if (!options.Profiles.TryGetValue(request.Profile, out var profile)
            || !caller.Client.Profiles.Contains(request.Profile, StringComparer.Ordinal))
        {
            await AuditRejectedAsync(caller, request.Profile, cn: null, "profile_denied", now, ct);
            return new SignOutcome.ProfileDenied(request.Profile);
        }

        if (request.MetadataJson is { } metadata && System.Text.Encoding.UTF8.GetByteCount(metadata) > MetadataMaxBytes)
        {
            var violation = new IntakeViolation("metadata_too_large", $"metadata exceeds {MetadataMaxBytes} bytes");
            await AuditRejectedAsync(caller, request.Profile, cn: null, violation.Code, now, ct);
            return new SignOutcome.IntakeRejected(violation);
        }

        var intake = CsrIntakeValidator.Validate(request.Csr, profile);
        if (!intake.IsValid)
        {
            await AuditRejectedAsync(caller, request.Profile, cn: null, intake.Violation!.Code, now, ct);
            return new SignOutcome.IntakeRejected(intake.Violation);
        }

        var csr = intake.Csr!;

        // P9 idempotence first: a retry must succeed even at quota.
        var liveByCn = await ledger.FindLiveByCnAsync(request.Profile, csr.Cn, now, ct);
        if (liveByCn is not null)
        {
            if (liveByCn.PublicKeyFingerprint == csr.PublicKeyFingerprintSha256)
            {
                await AuditAsync(AuditAction.SignIdempotentHit, "ok", caller, request.Profile, csr.Cn, liveByCn.SerialNumber, now, ct);
                return new SignOutcome.IdempotentHit(liveByCn);
            }

            await AuditRejectedAsync(caller, request.Profile, csr.Cn, "cn_key_mismatch", now, ct);
            return new SignOutcome.CnKeyMismatch(csr.Cn);
        }

        // Spec §6.3: one key, at most one live certificate.
        var liveByKey = await ledger.FindLiveByKeyFingerprintAsync(csr.PublicKeyFingerprintSha256, now, ct);
        if (liveByKey is not null)
        {
            // Same CN and profile means this is the caller's own certificate,
            // not someone else's: the lookup by CN above simply had not caught
            // up with it yet. Reporting a key conflict here would answer a
            // plain retry with "your key belongs to another CN" while naming
            // the CN that was asked for.
            if (liveByKey.Cn == csr.Cn && liveByKey.Profile == request.Profile)
            {
                await AuditAsync(AuditAction.SignIdempotentHit, "ok", caller, request.Profile, csr.Cn, liveByKey.SerialNumber, now, ct);
                return new SignOutcome.IdempotentHit(liveByKey);
            }

            await AuditRejectedAsync(caller, request.Profile, csr.Cn, "key_already_bound", now, ct);
            return new SignOutcome.KeyAlreadyBound(csr.Cn, liveByKey.Cn);
        }

        AuthorizationEntry? authorizationEntry = null;
        if (profile.PreAuthorization == PreAuthorizationMode.Allowlist)
        {
            authorizationEntry = await authorizationStore.FindValidEntryAsync(request.Profile, csr.Cn, now, ct);
            if (authorizationEntry is null)
            {
                await AuditRejectedAsync(caller, request.Profile, csr.Cn, "cn_not_authorized", now, ct);
                return new SignOutcome.CnNotAuthorized(csr.Cn);
            }
        }

        var issuedToday = await ledger.CountIssuedTodayAsync(caller.ClientName, DateOnly.FromDateTime(now.UtcDateTime), ct);
        if (issuedToday >= caller.Client.DailyQuota)
        {
            await AuditRejectedAsync(caller, request.Profile, csr.Cn, "quota_exceeded", now, ct);
            return new SignOutcome.QuotaExceeded(caller.Client.DailyQuota);
        }

        // Tombstone-update stale rows so the DB "one live per CN/key" indexes accept the new row.
        await ledger.ExpireStaleAsync(request.Profile, csr.Cn, csr.PublicKeyFingerprintSha256, now, ct);

        var issued = CertificateIssuer.Issue(csr, profile, signer, now, logger);
        using var certificate = issued.Certificate;

        var record = new IssuedCertificateRecord
        {
            Profile = request.Profile,
            Cn = csr.Cn,
            SerialNumber = issued.SerialNumberHex,
            FingerprintSha256 = issued.FingerprintSha256,
            PublicKeyFingerprint = csr.PublicKeyFingerprintSha256,
            Subject = certificate.Subject,
            NotBeforeUtc = certificate.NotBefore.ToUniversalTime(),
            NotAfterUtc = certificate.NotAfter.ToUniversalTime(),
            Status = CertificateStatus.Issued,
            IssuedAtUtc = now,
            ClientName = caller.ClientName,
            CallerIdentity = caller.CallerIdentity,
            MetadataJson = request.MetadataJson,
            CertificatePem = certificate.ExportCertificatePem(),
            ChainPem = BuildChainPem(certificate),
        };

        try
        {
            await ledger.InsertAsync(record, ct);
        }
        catch (LedgerUniquenessException)
        {
            // Lost the race (P9 must survive concurrency, spec §9). Re-read and
            // classify: the DB constraint is the arbiter, we only interpret it.
            var winner = await ledger.FindLiveByCnAsync(request.Profile, csr.Cn, now, ct);
            if (winner is not null)
            {
                if (winner.PublicKeyFingerprint == csr.PublicKeyFingerprintSha256)
                {
                    await AuditAsync(AuditAction.SignIdempotentHit, "ok", caller, request.Profile, csr.Cn, winner.SerialNumber, now, ct);
                    return new SignOutcome.IdempotentHit(winner);
                }

                await AuditRejectedAsync(caller, request.Profile, csr.Cn, "cn_key_mismatch", now, ct);
                return new SignOutcome.CnKeyMismatch(csr.Cn);
            }

            var keyWinner = await ledger.FindLiveByKeyFingerprintAsync(csr.PublicKeyFingerprintSha256, now, ct);
            if (keyWinner is not null)
            {
                // Classify on what the winner is, not on which re-read saw it
                // first. Under load the lookup by CN above can run before the
                // winning row is visible and this one after it, and treating
                // that ordering as meaningful answers "your key is bound to
                // another CN" while naming the very CN that was requested -
                // turning the retry P9 exists for into a 409 that stops a line.
                if (keyWinner.Cn == csr.Cn && keyWinner.Profile == request.Profile)
                {
                    await AuditAsync(AuditAction.SignIdempotentHit, "ok", caller, request.Profile, csr.Cn, keyWinner.SerialNumber, now, ct);
                    return new SignOutcome.IdempotentHit(keyWinner);
                }

                await AuditRejectedAsync(caller, request.Profile, csr.Cn, "key_already_bound", now, ct);
                return new SignOutcome.KeyAlreadyBound(csr.Cn, keyWinner.Cn);
            }

            throw;
        }

        // Pattern entries are reusable until they expire; exact entries are
        // consumed by the first issuance (spec §7.4).
        if (authorizationEntry is { IsPattern: false })
        {
            await authorizationStore.MarkConsumedAsync(authorizationEntry.Id, record.SerialNumber, ct);
        }

        await AuditAsync(AuditAction.Sign, "issued", caller, request.Profile, csr.Cn, record.SerialNumber, now, ct,
            DetailJson(csr));

        return new SignOutcome.Issued(record);
    }

    private string BuildChainPem(X509Certificate2 leaf)
    {
        // Spec §3: consumers receive leaf + intermediate; an incomplete chain
        // is a known failure mode against DPS.
        return leaf.ExportCertificatePem() + "\n" + signer.IssuerCertificate.ExportCertificatePem() + "\n";
    }

    private static string? DetailJson(ValidatedCsr csr)
    {
        if (csr.DiscardedExtensionOids.Count == 0 && csr.DroppedAttributes.Count == 0)
        {
            return null;
        }

        return System.Text.Json.JsonSerializer.Serialize(new
        {
            discardedExtensions = csr.DiscardedExtensionOids,
            droppedAttributes = csr.DroppedAttributes,
        });
    }

    private Task AuditRejectedAsync(CallerContext caller, string? profile, string? cn, string reason, DateTimeOffset now, CancellationToken ct)
        => AuditAsync(AuditAction.SignRejected, reason, caller, profile, cn, serialNumber: null, now, ct);

    private async Task AuditAsync(
        AuditAction action, string outcome, CallerContext caller, string? profile, string? cn,
        string? serialNumber, DateTimeOffset now, CancellationToken ct, string? detailJson = null)
    {
        await auditLog.WriteAsync(new AuditEvent
        {
            TimestampUtc = now,
            Action = action,
            Outcome = outcome,
            ClientName = caller.ClientName,
            CallerIdentity = caller.CallerIdentity,
            Profile = profile,
            Cn = cn,
            SerialNumber = serialNumber,
            DetailJson = detailJson,
        }, ct);
    }
}
