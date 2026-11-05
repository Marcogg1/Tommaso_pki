using Innovalift.Pki.Api.Contracts;
using Innovalift.Pki.Core.Configuration;

namespace Innovalift.Pki.Api.Endpoints;

/// <summary>Anonymous public-material endpoint (spec §8): only public certificates.</summary>
public static class CaEndpoints
{
    public static IEndpointRouteBuilder MapCaEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/ca", (PkiOptions options) =>
        {
            var root = options.Ca.RootPem.Trim();
            var intermediate = options.Ca.IntermediatePem.Trim();
            return Results.Ok(new CaResponseDto(root, intermediate, intermediate + "\n" + root + "\n"));
        }).AllowAnonymous();

        return app;
    }
}
