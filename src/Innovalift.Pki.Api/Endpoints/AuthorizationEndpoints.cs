using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Api.Contracts;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Ledger;

namespace Innovalift.Pki.Api.Endpoints;

/// <summary>Pre-authorization allowlist management (spec §7.4, §8).</summary>
public static class AuthorizationEndpoints
{
    public static IEndpointRouteBuilder MapAuthorizationEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/authorizations").RequireAuthorization(AuthSetup.ApiCallerPolicy);

        group.MapPut("/", PutAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Admin));

        group.MapGet("/", GetAsync)
            .AddEndpointFilter(new CallerScopeFilter(ClientScopes.Read, ClientScopes.Admin));

        return app;
    }

    private static async Task<IResult> PutAsync(
        AuthorizationsPutDto request, HttpContext httpContext, PkiOptions options,
        IAuthorizationStore store, IAuditLog auditLog, TimeProvider timeProvider, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Profile) || request.Entries is null)
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Invalid authorization list.", "Both 'profile' and 'entries' are required.");
        }

        if (!options.Profiles.TryGetValue(request.Profile, out var profile))
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Unknown profile.", $"Profile '{request.Profile}' is not configured on this instance.");
        }

        if (profile.PreAuthorization != PreAuthorizationMode.Allowlist)
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Profile does not use pre-authorization.",
                $"Profile '{request.Profile}' has preAuthorization=none (spec §7.4).");
        }

        var invalid = request.Entries.FirstOrDefault(e => string.IsNullOrWhiteSpace(e.Cn) || e.ValidUntil is null);
        if (request.Entries.Count > 0 && invalid is not null)
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Invalid authorization entry.", "Every entry needs 'cn' and 'validUntil'.");
        }

        var caller = httpContext.GetCallerContext();
        var now = timeProvider.GetUtcNow();
        var entries = request.Entries.Select(e => new AuthorizationEntry
        {
            Profile = request.Profile,
            Cn = e.Cn!,
            ValidUntilUtc = e.ValidUntil!.Value,
            CreatedBy = caller.CallerIdentity,
            CreatedAtUtc = now,
        }).ToList();

        await store.ReplaceAsync(request.Profile, entries, ct);

        await auditLog.WriteAsync(new AuditEvent
        {
            TimestampUtc = now,
            Action = AuditAction.AuthorizationChange,
            Outcome = $"replaced:{entries.Count}",
            ClientName = caller.ClientName,
            CallerIdentity = caller.CallerIdentity,
            Profile = request.Profile,
        }, ct);

        return Results.Ok(new { profile = request.Profile, count = entries.Count });
    }

    private static async Task<IResult> GetAsync(
        string? profile, IAuthorizationStore store, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(profile))
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiProblems.InvalidRequest,
                "Missing profile.", "The 'profile' query parameter is required.");
        }

        var entries = await store.GetByProfileAsync(profile, ct);
        return Results.Ok(entries.Select(e => new AuthorizationEntryDto(e.Cn, e.ValidUntilUtc, e.ConsumedBySerialNumber)).ToList());
    }
}
