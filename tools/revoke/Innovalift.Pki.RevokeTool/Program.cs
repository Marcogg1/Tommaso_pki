using Innovalift.Pki.RevokeTool;

const string HelpText = """
    Innovalift PKI revoke tool

    Revokes the live certificates of ONE Cloud ID on an instance, so that the
    board can be provisioned again with a new key. It shows what it is about to
    revoke, asks for two confirmations, revokes, and reads the ledger back.

    Usage:
      revoke-tool --cn <Cloud ID> [--base-url <https://instance>] [--pki-app-id <id>]
                  [--tenant <tenant id or domain>] [--client-id <public client id>]
                  [--auth device-code|interactive-browser|az-cli]
                  [--profile <profile>] [--issued-before <time with offset>]
                  [--reason superseded|keyCompromise|cessationOfOperation|other]
                  [--report-only] [--config <file>]
      revoke-tool --logout

      --base-url, --pki-app-id  the instance and its PKI API application id
      --tenant, --client-id     the instance's tenant and the public client the tool
                                signs in as. None of the four has a default. They can
                                also come from a JSON file, by default
                                %USERPROFILE%\.innovalift-pki\revoke.json:
                                { "baseUrl": "https://...", "pkiAppId": "...",
                                  "tenantId": "...", "clientId": "..." }
      --auth                    device-code (default): sign in from any browser with a
                                code. interactive-browser: this PC's browser.
                                az-cli: the account of 'az login' (no --client-id).
      --profile                 revoke under this profile only (default: every profile)
      --issued-before           revoke only certificates issued before this moment
                                (default: when the tool starts, by the instance's clock)
      --report-only             show what would be revoked, change nothing
      --logout                  forget the cached sign-in

    The account needs the pki.admin role on the instance's PKI API. The sign-in
    is cached, encrypted, in %USERPROFILE%\.innovalift-pki, so the next run does
    not ask again. See docs/operators/revoke-tool.md.

    Exit codes: 0 done or nothing to revoke, 1 failed, 2 usage, 3 report only and
    something would be revoked, 4 cancelled at a confirmation.
    """;

var configPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".innovalift-pki", "revoke.json");
for (var i = 0; i < args.Length - 1; i++)
{
    if (args[i] == "--config")
    {
        configPath = args[i + 1];
    }
}

RevokeOptions options;
try
{
    var configJson = File.Exists(configPath) ? File.ReadAllText(configPath) : null;
    options = RevokeOptions.Parse(args, configJson);
}
catch (UsageException ex)
{
    Console.Error.WriteLine(ex.Message);
    return ExitCodes.Usage;
}

if (options.ShowHelp)
{
    Console.WriteLine(HelpText);
    return ExitCodes.Done;
}

var cache = TokenCacheStore.Default();
if (options.Logout)
{
    await cache.ClearAsync();
    Console.WriteLine($"Signed out: the cached sign-in in {cache.Location} is gone.");
    return ExitCodes.Done;
}

var signIn = options.SignIn!;
ITokenSource tokens = signIn.Mode == AuthMode.AzCli
    ? new AzureCliTokenSource(signIn.Tenant)
    : new MsalTokenSource(signIn, cache, Console.Out);

using var http = PkiLedgerClient.CreateHttpClient();
var session = new RevokeSession(
    options,
    tokens,
    token => new PkiLedgerClient(http, options.BaseUrl, token),
    new SystemConsoleIo(),
    TimeProvider.System);

using var cancel = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cancel.Cancel();
};

try
{
    return await session.RunAsync(cancel.Token);
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Interrupted. Whatever was revoked before the interruption stays revoked: run again to see the ledger.");
    return ExitCodes.Failed;
}
