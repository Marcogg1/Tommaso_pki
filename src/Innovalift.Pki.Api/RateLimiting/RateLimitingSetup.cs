using System.Globalization;
using System.Threading.RateLimiting;
using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Api.Contracts;
using Microsoft.AspNetCore.RateLimiting;

namespace Innovalift.Pki.Api.RateLimiting;

/// <summary>
/// Per-client fixed-window rate limiting (spec §7.3, §7.5: rate and quota
/// are the real bound on a stolen credential). Partitioned by resolved
/// client name; unresolved callers share a minimal partition and are then
/// rejected by the scope filter anyway.
/// </summary>
public static class RateLimitingSetup
{
    public const string PerClientPolicy = "per-client";

    public static IServiceCollection AddPkiRateLimiting(this IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, ct) =>
            {
                var response = context.HttpContext.Response;
                response.StatusCode = StatusCodes.Status429TooManyRequests;

                // The fixed-window limiter reports when its window reopens.
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    response.Headers.RetryAfter = RetryAfter.Seconds(retryAfter).ToString(CultureInfo.InvariantCulture);
                }

                // The content type is passed to the writer: setting it on the
                // response beforehand is overwritten with application/json.
                await response.WriteAsJsonAsync(new
                {
                    type = "https://tools.ietf.org/html/rfc6585#section-4",
                    title = "Per-client rate limit exceeded.",
                    status = StatusCodes.Status429TooManyRequests,
                    code = ApiProblems.RateLimited,
                }, options: null, contentType: "application/problem+json", ct);
            };

            options.AddPolicy(PerClientPolicy, context =>
            {
                var resolver = context.RequestServices.GetRequiredService<ClientResolver>();
                var caller = resolver.Resolve(context.User);
                if (caller is null)
                {
                    // Unrecognized callers: tiny shared bucket; the request is
                    // rejected with 403 by CallerScopeFilter regardless.
                    return RateLimitPartition.GetFixedWindowLimiter("unrecognized", _ =>
                        new FixedWindowRateLimiterOptions
                        {
                            PermitLimit = 10,
                            Window = TimeSpan.FromMinutes(1),
                            QueueLimit = 0,
                        });
                }

                return RateLimitPartition.GetFixedWindowLimiter(caller.ClientName, _ =>
                    new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = Math.Max(1, caller.Client.RateLimitPerMinute),
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                    });
            });
        });

        return services;
    }
}
