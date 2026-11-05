using System.Globalization;

namespace Innovalift.Pki.RevokeTool;

/// <summary>The console the tool talks through. Abstracted so tests can script it.</summary>
public interface IConsoleIo
{
    TextReader In { get; }
    TextWriter Out { get; }
    TextWriter Error { get; }

    /// <summary>False when input is redirected: confirmations cannot be piped in.</summary>
    bool IsInteractive { get; }
}

public sealed class SystemConsoleIo : IConsoleIo
{
    public TextReader In => Console.In;
    public TextWriter Out => Console.Out;
    public TextWriter Error => Console.Error;
    public bool IsInteractive => !Console.IsInputRedirected;
}

/// <summary>
/// One run: read the ledger for one Cloud ID, show what would be revoked and
/// why, ask twice, revoke, read the ledger again to prove it.
/// </summary>
public sealed class RevokeSession(
    RevokeOptions options,
    ITokenSource tokens,
    Func<string, PkiLedgerClient> clientFactory,
    IConsoleIo console,
    TimeProvider time)
{
    /// <summary>The largest disagreement between this PC and the service tolerated for a typed cutoff.</summary>
    public static readonly TimeSpan MaxClockSkew = TimeSpan.FromSeconds(60);

    private const string Note = "Revoked with the Innovalift PKI revoke tool, to provision the board again.";

    public async Task<int> RunAsync(CancellationToken ct)
    {
        var localNow = time.GetUtcNow();
        if (options.IssuedBefore is { } typed && typed > localNow)
        {
            return Refuse(ExitCodes.Usage, "future_cutoff",
                $"--issued-before {Format(typed)} is in the future: it would bound nothing.");
        }

        string token;
        try
        {
            token = await tokens.GetTokenAsync(options.Audience, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Refuse(ExitCodes.Failed, "sign_in",
                $"No token for {options.Audience}: {FirstLine(ex.Message)} Check the tenant and the client id, and that the "
                + "instance's PKI API authorizes that client (docs/operators/revoke-tool.md).");
        }

        var identity = TokenIdentity.From(token);
        var client = clientFactory(token);

        Line($"Instance : {options.BaseUrl.GetLeftPart(UriPartial.Authority)}");
        Line($"Acting as: {identity.Account} (roles: {(identity.Roles.Count == 0 ? "none" : string.Join(", ", identity.Roles))})");
        Line($"Cloud ID : {options.Cn}{(options.Profile is null ? "" : $", profile {options.Profile} only")}");

        LedgerSnapshot before;
        try
        {
            before = await client.QueryByCnAsync(options.Cn, ct);
        }
        catch (PkiCallException ex)
        {
            return Refuse(ExitCodes.Failed, ex.Code, ex.Message);
        }

        // The cutoff is compared with issue times the service stamped with its
        // own clock. Left to default, it IS the service's clock at the first
        // read, so nothing issued after the tool started is ever revoked. A
        // typed cutoff comes from this PC's clock and is refused when the two
        // disagree.
        DateTimeOffset cutoff;
        string cutoffSource;
        if (options.IssuedBefore is { } explicitCutoff)
        {
            if (before.ServerDate is { } serverDate && (localNow - serverDate).Duration() > MaxClockSkew)
            {
                return Refuse(ExitCodes.Usage, "clock_skew",
                    $"This PC's clock and the instance's differ by {(localNow - serverDate).Duration().TotalSeconds:F0} s, "
                    + $"more than {MaxClockSkew.TotalSeconds:F0} s: a typed --issued-before cannot be trusted. Fix the clock, "
                    + "or leave --issued-before out to use the instance's own clock.");
            }

            cutoff = explicitCutoff;
            cutoffSource = "given with --issued-before";
        }
        else
        {
            cutoff = before.ServerDate ?? localNow;
            cutoffSource = before.ServerDate is null
                ? "this PC's clock at start (the instance sent no time)"
                : "the instance's clock when the tool started";
        }

        Line($"Cutoff   : {Format(cutoff)}, {cutoffSource}. Only certificates issued before it are revoked.");
        Line();

        var serverNow = before.ServerDate ?? localNow;
        var rows = before.Records
            .Select(r => (Record: r, Disposition: RevokeClassifier.Classify(r, cutoff, serverNow, options.Profile)))
            .OrderBy(r => r.Record.IssuedAt ?? DateTimeOffset.MinValue)
            .ToList();
        PrintTable(rows);

        var targets = rows.Where(r => r.Disposition == Disposition.Revoke).Select(r => r.Record).ToList();
        if (targets.Count == 0)
        {
            Line("Nothing to revoke.");
            return ExitCodes.Done;
        }

        if (options.ReportOnly)
        {
            Line($"Report only: {targets.Count} certificate(s) would be revoked. Run without --report-only to revoke them.");
            return ExitCodes.ReportFound;
        }

        if (before.ServerDate is null)
        {
            return Refuse(ExitCodes.Failed, "no_server_clock",
                "The instance sent no Date header, so the cutoff cannot be checked against its clock. Nothing was revoked.");
        }

        if (!console.IsInteractive)
        {
            return Refuse(ExitCodes.Usage, "not_interactive",
                "Revoking needs two confirmations typed at a console. Input is redirected, so nothing was revoked.");
        }

        Explain(identity, targets.Count);

        console.Out.Write($"Revoke {targets.Count} certificate(s) of {options.Cn}? [y/N]: ");
        var first = console.In.ReadLine()?.Trim();
        if (!string.Equals(first, "y", StringComparison.OrdinalIgnoreCase) && !string.Equals(first, "yes", StringComparison.OrdinalIgnoreCase))
        {
            Line();
            Line("Cancelled. Nothing was changed.");
            return ExitCodes.Cancelled;
        }

        console.Out.Write("Type the Cloud ID to confirm: ");
        var second = console.In.ReadLine()?.Trim();
        if (!string.Equals(second, options.Cn, StringComparison.Ordinal))
        {
            Line();
            Line("The Cloud ID typed does not match. Cancelled. Nothing was changed.");
            return ExitCodes.Cancelled;
        }

        Line();
        var failures = new List<string>();
        foreach (var target in targets)
        {
            try
            {
                await client.RevokeAsync(target.SerialNumber, options.Reason, Note, ct);
                Line($"Revoked  : {target.SerialNumber} ({target.Profile})");
            }
            catch (PkiCallException ex)
            {
                failures.Add(target.SerialNumber);
                console.Error.WriteLine($"Not revoked: {target.SerialNumber}: {ex.Message} code={ex.Code}");
            }
        }

        return await VerifyAsync(client, targets, cutoff, failures, ct);
    }

    private async Task<int> VerifyAsync(
        PkiLedgerClient client, IReadOnlyList<LedgerRecord> targets, DateTimeOffset cutoff, List<string> failures, CancellationToken ct)
    {
        LedgerSnapshot after;
        try
        {
            after = await client.QueryByCnAsync(options.Cn, ct);
        }
        catch (PkiCallException ex)
        {
            return Refuse(ExitCodes.Failed, ex.Code, $"The revocations could not be verified: {ex.Message}");
        }

        var serverNow = after.ServerDate ?? time.GetUtcNow();
        var stillLive = after.Records
            .Where(r => RevokeClassifier.Classify(r, cutoff, serverNow, options.Profile) == Disposition.Revoke)
            .Select(r => r.SerialNumber)
            .ToList();
        var notRevoked = targets
            .Where(t => !after.Records.Any(r => r.SerialNumber == t.SerialNumber && string.Equals(r.Status, "Revoked", StringComparison.OrdinalIgnoreCase)))
            .Select(t => t.SerialNumber)
            .ToList();

        if (stillLive.Count == 0 && notRevoked.Count == 0 && failures.Count == 0)
        {
            Line($"Verified : the ledger shows {targets.Count} certificate(s) revoked and none issued before the cutoff still live.");
            Line("The next provisioning of the board can now be issued a new certificate.");
            return ExitCodes.Done;
        }

        return Refuse(ExitCodes.Failed, "verification_failed",
            $"The ledger still shows as live or not revoked: {string.Join(", ", stillLive.Concat(notRevoked).Distinct())}.");
    }

    private void Explain(TokenIdentity identity, int count)
    {
        Line($"About to revoke {count} certificate(s) of Cloud ID {options.Cn}, the rows marked REVOKE above,");
        Line($"on the instance {options.BaseUrl.GetLeftPart(UriPartial.Authority)}, as {identity.Account}.");
        Line();
        Line("What revoking does:");
        Line("  - The instance records each certificate as revoked, with the reason " + options.Reason + ".");
        Line("  - The next provisioning of the board, with its new key, gets a new certificate.");
        Line("What it does not do:");
        Line("  - It does not stop the board. Systems that trust the certificate, such as a DPS or an IoT hub,");
        Line("    keep accepting it until they are told otherwise, in those systems. The instance publishes");
        Line("    no CRL and no OCSP.");
        Line("  - It cannot be undone. A revoked certificate stays revoked.");
        Line();
    }

    private void PrintTable(IReadOnlyList<(LedgerRecord Record, Disposition Disposition)> rows)
    {
        if (rows.Count == 0)
        {
            Line("The ledger holds no certificate for this Cloud ID.");
            return;
        }

        Line($"{"Serial number",-34} {"Profile",-28} {"Issued (UTC)",-20} {"Not after (UTC)",-20} {"Status",-8} Action");
        foreach (var (record, disposition) in rows)
        {
            Line($"{record.SerialNumber,-34} {record.Profile,-28} {Format(record.IssuedAt),-20} {Format(record.NotAfter),-20} {record.Status,-8} {RevokeClassifier.Label(disposition)}");
        }

        Line();
    }

    private int Refuse(int exitCode, string code, string message)
    {
        console.Error.WriteLine($"{message} code={code}");
        return exitCode;
    }

    private void Line(string text = "") => console.Out.WriteLine(text);

    private static string Format(DateTimeOffset? moment)
        => moment?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? "?";

    private static string FirstLine(string text) => text.Split('\n')[0].Trim();
}
