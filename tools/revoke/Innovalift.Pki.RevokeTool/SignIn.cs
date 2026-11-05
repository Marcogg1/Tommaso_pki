using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

namespace Innovalift.Pki.RevokeTool;

/// <summary>Where the bearer token comes from.</summary>
public interface ITokenSource
{
    Task<string> GetTokenAsync(string audience, CancellationToken ct);
}

/// <summary>
/// <c>--auth az-cli</c>: the token of the account signed in with
/// <c>az login</c>, for operators who prefer it. The API pre-authorizes the
/// Azure CLI, and the instance's client entry for the Azure CLI requires the
/// pki.admin role (docs/operators/revoke-tool.md).
/// </summary>
public sealed class AzureCliTokenSource(string? tenant) : ITokenSource
{
    public async Task<string> GetTokenAsync(string audience, CancellationToken ct)
    {
        var credential = new AzureCliCredential(new AzureCliCredentialOptions { TenantId = tenant });
        var token = await credential.GetTokenAsync(new TokenRequestContext([$"{audience}/.default"]), ct);
        return token.Token;
    }
}

/// <summary>Who the token says the caller is. Reads the claims only, never prints the token.</summary>
public sealed record TokenIdentity(string Account, IReadOnlyList<string> Roles)
{
    public static TokenIdentity From(string token)
    {
        try
        {
            var parts = token.Split('.');
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + ((4 - (payload.Length % 4)) % 4), '=');
            using var document = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            var claims = document.RootElement;

            string? Claim(string name) => claims.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

            var account = Claim("preferred_username") ?? Claim("upn") ?? Claim("unique_name") ?? Claim("oid") ?? "an unnamed account";
            var roles = claims.TryGetProperty("roles", out var r) && r.ValueKind == JsonValueKind.Array
                ? r.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                : [];
            return new TokenIdentity(account, roles);
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or FormatException or JsonException)
        {
            return new TokenIdentity("an account the token does not name", []);
        }
    }
}
