using System.Globalization;
using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Api.Contracts;
using Innovalift.Pki.Api.RateLimiting;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Ledger;

namespace Innovalift.Pki.Api.Endpoints;

public static class CertificateEndpoints
{
    private static readonly string[] RevocationReasons =
        ["keyCompromise", "cessationOfOperation", "superseded", "other"];

    public static IEndpointRouteBuilder MapCertificateEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/certificates").RequireAuthorization(AuthSetup.ApiCallerPolicy);

        group.MapPost("/sign", SignAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Sign))
            .RequireRateLimiting("per-client");

        group.MapGet("/{serialNumber}", GetBySerialAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Read, ClientScopes.Admin));

        group.MapGet("/", QueryAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Read, ClientScopes.Admin));

        group.MapPost("/{serialNumber}/revoke", RevokeAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Admin));

        return app;
    }

    private static async Task<IResult> SignAsync(
        SignRequestDto request, HttpContext httpContext, IssuanceService issuanceService,
        TimeProvider timeProvider, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Profile) || string.IsNullOrWhiteSpace(request.Csr))
        {
            return ApiProblems.Problem(StatusCodes.Status422UnprocessableEntity, ApiProblems.IntakeViolation,
                "Sign request rejected.", "Both 'profile' and 'csr' are required.");
        }

        var caller = httpContext.GetCallerContext();
        var metadataJson = request.Metadata?.GetRawText();
        var outcome = await issuanceService.SignAsync(
            new SignRequestModel(request.Profile, request.Csr, metadataJson), caller, ct);

        return outcome switch
        {
            SignOutcome.Issued issued => Results.Created(
                $"/api/v1/certificates/{issued.Record.SerialNumber}", SignResponseDto.From(issued.Record)),
            SignOutcome.IdempotentHit hit => Results.Ok(SignResponseDto.From(hit.Record)),
            SignOutcome.CnKeyMismatch mismatch => ApiProblems.Problem(
                StatusCodes.Status409Conflict, ApiProblems.CnKeyMismatch,
                "CN already has a live certificate under a different key (P9).",
                $"CN '{mismatch.Cn}' must be revoked before re-issuing with a new key."),
            SignOutcome.KeyAlreadyBound bound => ApiProblems.Problem(
                StatusCodes.Status409Conflict, ApiProblems.KeyAlreadyBound,
                "Public key already bound to a live certificate.",
                $"The CSR key is live under CN '{bound.ExistingCn}'."),
            SignOutcome.ProfileDenied denied => ApiProblems.Problem(
                StatusCodes.Status403Forbidden, ApiProblems.ProfileDenied,
                "Profile not available to this client.",
                $"Profile '{denied.Profile}' is unknown or not assigned to the caller."),
            SignOutcome.CnNotAuthorized cn => ApiProblems.Problem(
                StatusCodes.Status403Forbidden, ApiProblems.CnNotAuthorized,
                "CN is not pre-authorized for this profile (spec §7.4).",
                $"No valid authorization entry for CN '{cn.Cn}'."),
            SignOutcome.IntakeRejected intake => ApiProblems.Problem(
                StatusCodes.Status422UnprocessableEntity, ApiProblems.IntakeViolation,
                "CSR intake violation (spec §6.2).",
                $"{intake.Violation.Code}: {intake.Violation.Detail}",
                violation: intake.Violation.Code),
            SignOutcome.QuotaExceeded quota => QuotaExceeded(httpContext, quota, timeProvider.GetUtcNow()),
            _ => throw new InvalidOperationException($"Unhandled outcome {outcome.GetType().Name}"),
        };
    }

    private static IResult QuotaExceeded(HttpContext httpContext, SignOutcome.QuotaExceeded quota, DateTimeOffset now)
    {
        // The quota counts issuances per UTC day, so it resets at UTC midnight.
        httpContext.Response.Headers.RetryAfter =
            RetryAfter.SecondsUntilNextUtcDay(now).ToString(CultureInfo.InvariantCulture);

        return ApiProblems.Problem(
            StatusCodes.Status429TooManyRequests, ApiProblems.QuotaExceeded,
            "Daily issuance quota exceeded.",
            $"The client's daily quota of {quota.DailyQuota} certificates is exhausted.");
    }

    private static async Task<IResult> GetBySerialAsync(
        string serialNumber, IIssuanceLedger ledger, CancellationToken ct)
    {
        var record = await ledger.GetBySerialAsync(serialNumber, ct);
        return record is null
            ? ApiProblems.Problem(StatusCodes.Status404NotFound, ApiProblems.NotFound, "Certificate not found.")
            : Results.Ok(CertificateRecordDto.From(record));
    }

    private static async Task<IResult> QueryAsync(
        string? cn, string? fingerprint, string? profile, string? status, int? page, int? pageSize,
        IIssuanceLedger ledger, CancellationToken ct)
    {
        CertificateStatus? parsedStatus = null;
        if (status is not null)
        {
            if (!Enum.TryParse<CertificateStatus>(status, ignoreCase: true, out var s))
            {
                return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                    "Invalid status filter.", $"Unknown status '{status}'.");
            }

            parsedStatus = s;
        }

        var records = await ledger.QueryAsync(
            new CertificateQuery(cn, fingerprint, profile, parsedStatus, page ?? 1, pageSize ?? 50), ct);
        return Results.Ok(records.Select(CertificateRecordDto.From).ToList());
    }

    private static async Task<IResult> RevokeAsync(
        string serialNumber, RevokeRequestDto request, HttpContext httpContext,
        IIssuanceLedger ledger, IAuditLog auditLog, TimeProvider timeProvider, CancellationToken ct)
    {
        if (request.Reason is null || !RevocationReasons.Contains(request.Reason, StringComparer.Ordinal))
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Invalid revocation reason.",
                $"reason must be one of: {string.Join("|", RevocationReasons)}.");
        }

        var caller = httpContext.GetCallerContext();
        var now = timeProvider.GetUtcNow();
        var record = await ledger.RevokeAsync(
            new RevocationRequest(serialNumber, request.Reason, request.Note, caller.CallerIdentity, now), ct);
        if (record is null)
        {
            return ApiProblems.Problem(StatusCodes.Status404NotFound, ApiProblems.NotFound, "Certificate not found.");
        }

        await auditLog.WriteAsync(new AuditEvent
        {
            TimestampUtc = now,
            Action = AuditAction.Revoke,
            Outcome = request.Reason,
            ClientName = caller.ClientName,
            CallerIdentity = caller.CallerIdentity,
            Profile = record.Profile,
            Cn = record.Cn,
            SerialNumber = serialNumber,
            DetailJson = request.Note is null ? null : System.Text.Json.JsonSerializer.Serialize(new { note = request.Note }),
        }, ct);

        // Spec §8 note: enforcement against Azure DPS/IoT Hub requires actions
        // in the consuming system; this records the tombstone and unblocks
        // re-issuance (P10, P12).
        return Results.Ok(new
        {
            serialNumber = record.SerialNumber,
            status = record.Status.ToString(),
            revokedAt = record.RevokedAtUtc,
            revocationReason = record.RevocationReason,
            note = "Revocation is recorded in the ledger. Enforcement against consuming systems (e.g. Azure DPS enrollments, IoT Hub identities) requires actions in those systems.",
        });
    }
}
