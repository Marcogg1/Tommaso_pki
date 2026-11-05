using Microsoft.Identity.Client;
using Microsoft.Identity.Client.Extensions.Msal;

namespace Innovalift.Pki.RevokeTool;

/// <summary>
/// The tool signs in to Entra ID itself, with MSAL: the device code flow by
/// default, this PC's browser with <c>--auth interactive-browser</c>. No
/// Azure CLI is needed. The public client is the one given with
/// <c>--client-id</c>, and the token is issued by the instance's tenant.
/// </summary>
public sealed class MsalTokenSource(SignInOptions signIn, TokenCacheStore cache, TextWriter prompt) : ITokenSource
{
    public async Task<string> GetTokenAsync(string audience, CancellationToken ct)
    {
        var app = PublicClientApplicationBuilder.Create(signIn.ClientId)
            .WithAuthority(AzureCloudInstance.AzurePublic, signIn.Tenant)
            .WithRedirectUri("http://localhost")
            .Build();

        if (!await cache.TryAttachAsync(app.UserTokenCache))
        {
            prompt.WriteLine("This machine offers no encrypted store for the sign-in, so it lasts for this run only.");
        }

        string[] scopes = [$"{audience}/.default"];

        // One cached account is used without asking again. With none, or with
        // several, the tool asks: it never picks an account on its own.
        var accounts = (await app.GetAccountsAsync()).ToList();
        if (accounts.Count == 1)
        {
            try
            {
                return (await app.AcquireTokenSilent(scopes, accounts[0]).ExecuteAsync(ct)).AccessToken;
            }
            catch (MsalUiRequiredException)
            {
                // Expired or revoked: sign in again below.
            }
        }

        var result = signIn.Mode == AuthMode.InteractiveBrowser
            ? await app.AcquireTokenInteractive(scopes)
                .WithUseEmbeddedWebView(false)
                .WithPrompt(Prompt.SelectAccount)
                .ExecuteAsync(ct)
            : await app.AcquireTokenWithDeviceCode(scopes, code =>
                {
                    prompt.WriteLine(code.Message);
                    return Task.CompletedTask;
                })
                .ExecuteAsync(ct);
        return result.AccessToken;
    }
}

/// <summary>
/// The token cache, kept encrypted under %USERPROFILE%\.innovalift-pki: with
/// DPAPI on Windows, in the keychain on macOS, in the keyring on Linux. It is
/// never a plaintext file: where no encrypted store exists, the sign-in lasts
/// for one run.
/// </summary>
public sealed class TokenCacheStore(string directory)
{
    public const string FileName = "revoke-tool.msal-cache.bin";

    public string Location => directory;

    public static TokenCacheStore Default() => new(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".innovalift-pki"));

    /// <returns>False when this machine cannot keep the cache encrypted: the caller then keeps it in memory only.</returns>
    public async Task<bool> TryAttachAsync(ITokenCache tokenCache)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var helper = await MsalCacheHelper.CreateAsync(Properties());
            helper.VerifyPersistence();
            helper.RegisterCache(tokenCache);
            return true;
        }
        catch (MsalCachePersistenceException)
        {
            return false;
        }
    }

    /// <summary>
    /// <c>--logout</c>: forgets every cached sign-in. An empty cache is
    /// written through the store first, which is what empties the keychain or
    /// the keyring, then the file is deleted, which on Windows is the cache
    /// itself.
    /// </summary>
    public async Task ClearAsync()
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        try
        {
            var helper = await MsalCacheHelper.CreateAsync(Properties());
            helper.SaveUnencryptedTokenCache([]);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // No store this machine can open: the file below is all there is.
        }

        File.Delete(Path.Combine(directory, FileName));
    }

    private StorageCreationProperties Properties() =>
        new StorageCreationPropertiesBuilder(FileName, directory)
            .WithMacKeyChain("Innovalift.Pki.RevokeTool", "TokenCache")
            .WithLinuxKeyring(
                "innovalift.pki.revoke_tool.token_cache",
                MsalCacheHelper.LinuxKeyRingDefaultCollection,
                "Innovalift PKI revoke tool token cache",
                new KeyValuePair<string, string>("Product", "Innovalift.Pki.RevokeTool"),
                new KeyValuePair<string, string>("Version", "1"))
            .Build();
}
