using Innovalift.Pki.Api.Contracts;
using Innovalift.Pki.Core.Issuance;

namespace Innovalift.Pki.Api.Auth;

/// <summary>
/// Endpoint filter: resolves the authenticated principal to a configured
/// client (403 client_not_recognized otherwise) and enforces the endpoint's
/// required scope (403 scope_denied). The resolved <see cref="CallerContext"/>
/// is stored in HttpContext.Items for the handler.
/// </summary>
public sealed class CallerScopeFilter(string requiredScope, string? alternativeScope = null) : IEndpointFilter
{
    public const string CallerItemKey = "pki:caller";

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var resolver = context.HttpContext.RequestServices.GetRequiredService<ClientResolver>();
        var caller = resolver.Resolve(context.HttpContext.User);
        if (caller is null)
        {
            return ApiProblems.Problem(StatusCodes.Status403Forbidden, ApiProblems.ClientNotRecognized,
                "Caller is authenticated but not a configured client.");
        }

        var scopes = caller.Client.Scopes;
        if (!scopes.Contains(requiredScope, StringComparer.OrdinalIgnoreCase)
            && (alternativeScope is null || !scopes.Contains(alternativeScope, StringComparer.OrdinalIgnoreCase)))
        {
            return ApiProblems.Problem(StatusCodes.Status403Forbidden, ApiProblems.ScopeDenied,
                $"Client '{caller.ClientName}' lacks the '{requiredScope}' scope.");
        }

        context.HttpContext.Items[CallerItemKey] = caller;
        return await next(context);
    }
}

public static class CallerContextHttpContextExtensions
{
    public static CallerContext GetCallerContext(this HttpContext context)
        => (CallerContext)context.Items[CallerScopeFilter.CallerItemKey]!;
}
