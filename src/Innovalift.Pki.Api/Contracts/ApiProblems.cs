using Microsoft.AspNetCore.Http;

namespace Innovalift.Pki.Api.Contracts;

/// <summary>
/// RFC 7807 problem details with a stable machine-readable `code` extension
/// (spec §8: typed errors, not naked strings).
/// </summary>
public static class ApiProblems
{
    public const string CnKeyMismatch = "cn_key_mismatch";
    public const string KeyAlreadyBound = "key_already_bound";
    public const string ProfileDenied = "profile_denied";
    public const string CnNotAuthorized = "cn_not_authorized";
    public const string IntakeViolation = "intake_violation";
    public const string QuotaExceeded = "quota_exceeded";
    public const string RateLimited = "rate_limited";
    public const string ClientNotRecognized = "client_not_recognized";
    public const string ScopeDenied = "scope_denied";
    public const string NotFound = "not_found";
    public const string InvalidRequest = "invalid_request";

    /// <param name="violation">
    /// For <see cref="IntakeViolation"/>: the intake rule that failed, as a
    /// machine-readable `violation` member next to `code`.
    /// </param>
    public static IResult Problem(int statusCode, string code, string title, string? detail = null, string? violation = null)
    {
        var extensions = new Dictionary<string, object?> { ["code"] = code };
        if (violation is not null)
        {
            extensions["violation"] = violation;
        }

        return Results.Problem(statusCode: statusCode, title: title, detail: detail, extensions: extensions);
    }
}
