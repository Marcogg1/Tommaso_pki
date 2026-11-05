using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.CeremonyTool;

// Offline ceremony CLI (spec section 10). Every verb here runs on the
// air-gapped host and touches nothing but the local filesystem. The
// Azure-facing verbs live in the separate Innovalift.Pki.CeremonyTool.Azure
// binary, which must never be carried onto the ceremony machine.
//
// Run with no arguments for the guided wizard; the options below stay
// available for scripted use.
//
//   new-root                --subject <dn> [--validity-years 25] --out-dir <dir>
//                           [--from-record <ceremony-record.json>]
//   sign-intermediate       --csr <csr.pem> --root-cert <root.pem> --root-key <key.p8.pem>
//                           [--validity-years 5] --out <intermediate.pem>
//   new-station-credential  --subject <dn> [--validity-days 730] --out-dir <dir>

// A ceremony runs on an air-gapped machine in front of custodians: an
// unhandled stack trace there reads like a broken tool or a damaged backup.
// Every failure has to leave as a sentence the operator can act on.
try
{
    return args.FirstOrDefault() switch
    {
        "new-root" => NewRoot(CommandLine.Options(args)),
        "sign-intermediate" => SignIntermediate(CommandLine.Options(args)),
        "new-station-credential" => NewStationCredential(CommandLine.Options(args)),
        "rewrap-backup" => RewrapBackup(CommandLine.Options(args)),
        "verify-backup" => VerifyBackup(CommandLine.Options(args)),
        null => Menu(),
        _ => Usage(),
    };
}
catch (Exception ex)
{
    Console.Error.WriteLine();
    Console.Error.WriteLine($"The operation stopped: {ex.Message}");
    Console.Error.WriteLine("Note this message on the ceremony sheet. Before retrying, inspect the output");
    Console.Error.WriteLine("directory: a failure part way through can leave incomplete files, and any");
    Console.Error.WriteLine("key material found there must be destroyed rather than reused.");
    return 1;
}

static int Usage()
{
    Console.Error.WriteLine("""
        Innovalift PKI offline ceremony tool (spec section 10). Run on the air-gapped host.

        Run with no arguments for the guided wizard, or pass a verb directly:
          new-root                  --subject "CN=...,O=...,C=.." [--validity-years 25] --out-dir <dir>
                                    [--from-record ceremony-record.json]
          sign-intermediate         --csr csr.pem --root-cert root-ca.pem --root-key root-key.p8.pem
                                    [--validity-years 5] --out intermediate-ca.pem
          new-station-credential    --subject "CN=station-01" [--validity-days 730] --out-dir .
          rewrap-backup             --backup <surviving.p8.pem> --out <rebuilt.p8.pem>
                                    --root-cert root-ca.pem [--adding]
          verify-backup             --backup <key.p8.pem> --root-cert root-ca.pem
                                    [--document CUSTODY-custodianN.pdf]

        The Azure-facing verbs (create-intermediate-key, create-intermediate-csr) live in
        Innovalift.Pki.CeremonyTool.Azure and run on a networked workstation instead.
        """);
    return 2;
}

// Entry point when the operator just runs the binary: the ceremony is rare
// enough that nobody should have to remember the verb names under pressure.
static int Menu()
{
    if (!Interactive.Available)
    {
        return Usage();
    }

    Console.WriteLine("== Innovalift PKI offline ceremony tool ==");
    Console.WriteLine($"Version {ToolVersion()}");
    Console.WriteLine();
    Console.WriteLine("  1  New root CA                 (runbook 01)");
    Console.WriteLine("  2  Sign issuing intermediate   (runbook 02, step 4)");
    Console.WriteLine("  3  New station credential      (runbook 04)");
    Console.WriteLine("  4  Rebuild a lost custody copy (runbook 01, after a recovery)");
    Console.WriteLine("  5  Verify a custody copy       (runbook 01, annual drill)");
    Console.WriteLine("  q  Quit");
    Console.WriteLine();

    while (true)
    {
        Console.Write("Choose: ");
        switch (Console.ReadLine()?.Trim())
        {
            case "1": return NewRoot(new Dictionary<string, string>());
            case "2": return SignIntermediate(new Dictionary<string, string>());
            case "3": return NewStationCredential(new Dictionary<string, string>());
            case "4": return RewrapBackup(new Dictionary<string, string>());
            case "5": return VerifyBackup(new Dictionary<string, string>());
            case "q" or "Q": return 0;
            default: Console.Error.WriteLine("Enter 1, 2, 3, 4, 5 or q."); break;
        }
    }
}

static int NewRoot(Dictionary<string, string> options)
{
    CeremonyRecord? previous = null;
    if (options.TryGetValue("from-record", out var recordPath))
    {
        previous = CeremonyRecord.ReadFrom(recordPath, expectedCeremony: "root");
        Console.WriteLine($"Replaying the parameters of the ceremony held on {previous.CreatedUtc:u}.");
        Console.WriteLine();
    }

    var plan = RootCeremonyPlan.Resolve(options, previous);
    CeremonyParticipants? participants = null;
    var custodianCount = CeremonyOperations.DefaultCustodians;

    if (plan.Missing.Count > 0)
    {
        if (!Interactive.Available)
        {
            Console.Error.WriteLine($"Missing required option(s): {string.Join(", ", plan.Missing.Select(m => "--" + m))}");
            return 2;
        }

        Console.WriteLine("== Root CA ceremony (runbook 01) ==");
        Console.WriteLine();
        plan = AskForRootParameters(plan);
        custodianCount = AskForCustodianCount();
        participants = AskForParticipants(custodianCount);
    }

    if (!RootCeremonyPlan.IsValidSubject(plan.Subject))
    {
        Console.Error.WriteLine($"Not a valid distinguished name: {plan.Subject}");
        return 2;
    }

    var subject = plan.Subject!;
    var outDir = plan.OutDir!;

    Console.WriteLine();
    Console.WriteLine("Review before starting - nothing has been generated yet:");
    Console.WriteLine($"  Subject   : {subject}");
    Console.WriteLine($"  Validity  : {plan.ValidityYears} years");
    Console.WriteLine($"  Key       : {CeremonyAlgorithms.Root.KeyCurve}, {CeremonyAlgorithms.Root.SignatureAlgorithm}");
    Console.WriteLine($"  Custodians: {custodianCount} (each gets a complete copy under their own passphrase)");
    Console.WriteLine($"  Output    : {Path.GetFullPath(outDir)}");
    Console.WriteLine();
    if (Interactive.Available && !Interactive.Confirm("Are these correct?"))
    {
        Console.Error.WriteLine("Ceremony aborted at the review step.");
        return 3;
    }

    Console.WriteLine();
    Console.WriteLine("This machine must be OFFLINE. Confirm no network interfaces are connected.");
    Console.Write("Type OFFLINE to continue: ");
    if (Console.ReadLine()?.Trim() != "OFFLINE")
    {
        Console.Error.WriteLine("Ceremony aborted: offline confirmation not given.");
        return 3;
    }

    // Stated before the first prompt: discovering the rule after typing a
    // passphrase twice is a poor way to learn it, and worse in front of an
    // audience.
    Console.WriteLine();
    Console.WriteLine("Each custodian now enters their own passphrase, twice, at the keyboard.");
    Console.WriteLine("  - at least 16 characters, chosen by that custodian");
    Console.WriteLine("  - nothing is echoed to the screen");
    Console.WriteLine("  - no other custodian and not the operator may see it");
    Console.WriteLine("  - it is never written to the ceremony record or the paper sheet, and");
    Console.WriteLine("    cannot be recovered if lost: the backup it protects is then unusable");
    Console.WriteLine();

    var passphrases = new List<string>(custodianCount);
    for (var i = 1; i <= custodianCount; i++)
    {
        // By name: in a room of several custodians, "custodian 3" is the
        // prompt that gets answered by the wrong person.
        passphrases.Add(PromptPassphrase(participants?.Custodians[i - 1].Name ?? $"custodian {i}"));
    }

    var result = CeremonyOperations.CreateRootCa(subject, plan.ValidityYears, passphrases, DateTimeOffset.UtcNow);

    Directory.CreateDirectory(outDir);
    var certPath = Path.Combine(outDir, "root-ca.pem");
    File.WriteAllText(certPath, result.CertificatePem + "\n");

    var artifactNames = new List<string> { "root-ca.pem" };
    for (var custodian = 1; custodian <= custodianCount; custodian++)
    {
        var name = CustodyMedia.BackupFileNameFor(custodian);
        File.WriteAllText(Path.Combine(outDir, name), result.EncryptedKeyBackups[custodian - 1] + "\n");
        artifactNames.Add(name);
    }

    var record = CeremonyRecord.ForRoot(
        result, subject, plan.ValidityYears, ToolVersion(), ToolSha256(),
        HashArtifacts(outDir, [.. artifactNames]),
        participants);
    WriteRecord(outDir, record);

    // One self-contained document per custodian: what the backup is, how to
    // restore it with standard tooling, and the key itself as QR and as
    // retypable text. Its own hash is not in the record because the document
    // embeds the record - the dependency only runs one way.
    for (var custodian = 1; custodian <= custodianCount; custodian++)
    {
        File.WriteAllBytes(
            Path.Combine(outDir, CustodyDocument.FileNameFor(custodian)),
            CustodyDocument.Render(result.EncryptedKeyBackups[custodian - 1], custodian, record));
    }

    Console.WriteLine($"Custody documents: {custodianCount}, one per custodian");
    Console.WriteLine("                   (print each one and file it with that custodian's medium)");

    Console.WriteLine();
    Console.WriteLine($"Root certificate : {certPath}");
    Console.WriteLine($"Thumbprint SHA256: {result.ThumbprintSha256}");
    Console.WriteLine($"Not before       : {result.NotBeforeUtc:u}");
    Console.WriteLine($"Not after        : {result.NotAfterUtc:u}");
    Console.WriteLine($"All {custodianCount} custodian backups were decrypted and verified against the certificate.");
    var distributed = Interactive.Available && DistributeToMedia(outDir, custodianCount, participants, record);

    Console.WriteLine();
    if (distributed)
    {
        Console.WriteLine("NEXT (runbook 01): hand each medium to its custodian, complete and sign the");
        Console.WriteLine("paper ceremony sheet, then WIPE this working directory and machine.");
    }
    else
    {
        // Generated per custodian: an N=3 ceremony given two-custodian
        // instructions silently leaves the third custodian without a medium.
        Console.WriteLine("NEXT (runbook 01): copy each backup to its own medium and nowhere else -");
        for (var custodian = 1; custodian <= custodianCount; custodian++)
        {
            var label = participants?.Custodians.ElementAtOrDefault(custodian - 1);
            Console.WriteLine(
                $"  {CustodyMedia.BackupFileNameFor(custodian)} + {CustodyDocument.FileNameFor(custodian)}" +
                $" -> {label?.MediumLabel ?? $"PKI-ROOT-{custodian}"}" +
                (label is null ? "" : $" ({label.Name})"));
        }

        Console.WriteLine("plus root-ca.pem and the ceremony record on every medium and on a transfer");
        Console.WriteLine("medium; complete the paper ceremony sheet; then WIPE this working directory");
        Console.WriteLine("and machine.");
    }

    return 0;
}

// Runbook 01 step 6. Done here rather than by hand because a mistyped copy
// that puts both backups on one medium collapses the two recovery paths into
// one, and nothing later would show it.
static bool DistributeToMedia(string outDir, int custodianCount, CeremonyParticipants? participants, CeremonyRecord record)
{
    string Label(int custodian)
        => participants?.Custodians.ElementAtOrDefault(custodian - 1)?.MediumLabel ?? $"PKI-ROOT-{custodian}";

    // Asked for by owner, like every other prompt: the operator is holding a
    // handful of identical-looking sticks and needs to know whose this one is.
    string Owner(int custodian)
        => participants?.Custodians.ElementAtOrDefault(custodian - 1)?.Name ?? $"custodian {custodian}";

    Console.WriteLine();
    Console.WriteLine($"Custody media. Insert all {custodianCount} media now and give their paths (drive");
    Console.WriteLine("letters are fine). Each backup is copied to its own medium only, together with");
    Console.WriteLine("the public certificate, the ceremony record and that custodian's custody");
    Console.WriteLine("document, then read back and verified.");
    Console.WriteLine("Leave the first blank to skip and copy by hand instead.");

    while (true)
    {
        var media = new List<string>(custodianCount);
        for (var custodian = 1; custodian <= custodianCount; custodian++)
        {
            // Only the first prompt offers a way out, and says what taking it
            // means. Once the first medium is given the rest are required:
            // stopping half way would leave some custodians without a copy.
            var prompt = $"Path of medium {Label(custodian)}, for {Owner(custodian)}";
            var path = custodian == 1
                ? Interactive.AskOptional(prompt, "leave blank to copy by hand instead")
                : Interactive.AskOptional(prompt, "required");

            if (path is null)
            {
                if (custodian == 1)
                {
                    return false;
                }

                Console.Error.WriteLine(
                    $"Every custodian needs a medium: {custodianCount} paths, or none at all. Starting over -");
                Console.Error.WriteLine("leave the first blank if you would rather copy the files by hand.");
                break;
            }

            media.Add(path);
        }

        if (media.Count != custodianCount)
        {
            continue;
        }

        try
        {
            CustodyMedia.ValidateDistinct(media);

            var written = new List<IReadOnlyList<string>>(custodianCount);
            for (var custodian = 1; custodian <= custodianCount; custodian++)
            {
                var files = CustodyMedia.Distribute(outDir, custodian, custodianCount, media[custodian - 1]);

                // The binary travels with the media as a convenience. The custody
                // document is the recovery path that does not depend on it.
                if (Environment.ProcessPath is { } toolPath)
                {
                    files = [.. files, .. CustodyMedia.CopyToolTo(media[custodian - 1], toolPath)];
                }

                // Named after its owner, so several media plugged in at once
                // can be told apart from the directory listing alone.
                if (participants?.Custodians.ElementAtOrDefault(custodian - 1) is { } who)
                {
                    var ownerFile = CustodyMedia.OwnerFileNameFor(who);
                    File.WriteAllText(
                        Path.Combine(media[custodian - 1], ownerFile),
                        CustodyMedia.OwnerFileContent(record, custodian));
                    files = [.. files, ownerFile];
                }

                written.Add(files);
            }

            Console.WriteLine();
            for (var custodian = 1; custodian <= custodianCount; custodian++)
            {
                // The resolved path, not what was typed: "E:" means the current
                // directory on E:, which is the root only until something has
                // changed it. The operator has to see where the key actually went.
                Console.WriteLine($"{Label(custodian)} - {Owner(custodian)}");
                Console.WriteLine($"  {Path.GetFullPath(media[custodian - 1])}");
                Console.WriteLine($"  {string.Join(", ", written[custodian - 1])}");
            }

            Console.WriteLine("Every file was read back from its medium and matches. No medium carries");
            Console.WriteLine("another custodian's backup.");
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine(ex.Message);
            Console.Error.WriteLine("The ceremony output is intact in the working directory.");
            if (!Interactive.Confirm("Try the media again?"))
            {
                return false;
            }
        }
    }
}

static RootCeremonyPlan AskForRootParameters(RootCeremonyPlan plan)
{
    // Asked part by part rather than as one distinguished name: the operator
    // should not have to know DN syntax, and composing the parts escapes any
    // comma inside a company name instead of silently splitting the attribute.
    var (previousCn, previousO, previousC) = RootCeremonyPlan.SplitSubject(plan.Subject);

    Console.WriteLine("The subject names this CA inside every certificate it signs. It is built");
    Console.WriteLine("from three parts (spec section 3), asked one at a time.");
    Console.WriteLine();

    Console.WriteLine("O - Organisation: the legal name of the company that owns this CA.");
    Console.WriteLine("    Example: Acme Lifts");
    var organization = Interactive.Ask("Organisation (O)", previousO);

    Console.WriteLine();
    Console.WriteLine("CN - Common name: the name of the certificate authority itself, the one");
    Console.WriteLine("     shown to anyone inspecting a certificate.");
    var commonName = Interactive.Ask(
        "Common name (CN)", previousCn ?? RootCeremonyPlan.SuggestCommonName(organization));

    Console.WriteLine();
    Console.WriteLine("C - Country: two-letter ISO 3166-1 code of the company (IT, DE, FR ...).");
    string? country;
    while (true)
    {
        country = Interactive.Ask("Country (C)", previousC);
        if (RootCeremonyPlan.IsValidCountryCode(country))
        {
            break;
        }

        Console.Error.WriteLine("A country code is exactly two letters, such as IT.");
    }

    var subject = RootCeremonyPlan.BuildSubject(commonName, organization, country);
    Console.WriteLine();
    Console.WriteLine($"Subject: {subject}");
    Console.WriteLine();

    var validityYears = plan.ValidityYears;
    while (true)
    {
        var answer = Interactive.Ask("Validity in years", validityYears.ToString());
        if (int.TryParse(answer, out var parsed) && parsed is > 0 and <= 50)
        {
            validityYears = parsed;
            break;
        }

        Console.Error.WriteLine("Enter a number of years between 1 and 50.");
    }

    var outDir = plan.OutDir;
    while (string.IsNullOrWhiteSpace(outDir))
    {
        outDir = Interactive.Ask("Output directory", outDir ?? Directory.GetCurrentDirectory());
    }

    return new RootCeremonyPlan(subject, validityYears, outDir);
}

// The number of custody copies is a risk decision, not a constant: more
// custodians survive more loss, and each one is another person who can use the
// root alone (spec P13). Two is the default and the floor.
static int AskForCustodianCount()
{
    Console.WriteLine();
    Console.WriteLine("How many custodians will hold a backup of this key?");
    Console.WriteLine("  Each gets a complete copy under their own passphrase, on their own medium.");
    Console.WriteLine("  More custodians means the key survives more losses - and one more person");
    Console.WriteLine("  who can use the root on their own. Two is the usual choice.");

    while (true)
    {
        var answer = Interactive.Ask("Number of custodians", CeremonyOperations.DefaultCustodians.ToString());
        if (int.TryParse(answer, out var count) && count >= CeremonyOperations.MinimumCustodians && count <= 8)
        {
            return count;
        }

        Console.Error.WriteLine($"Enter a number between {CeremonyOperations.MinimumCustodians} and 8.");
    }
}

// Recorded so a future operator knows who was present and which medium holds
// which backup. Passphrases are never asked for here and never stored.
static CeremonyParticipants AskForParticipants(int custodianCount)
{
    Console.WriteLine();
    Console.WriteLine("Ceremony record - who is present and where the backups go. This is what a");
    Console.WriteLine("future operator reads when nobody here is still around to ask.");
    Console.WriteLine("Leave a field blank to skip it. Never enter a passphrase.");
    Console.WriteLine();

    var ceremonyOperator = Interactive.AskOptional("Ceremony operator");

    // Names are required, not optional: from here on every prompt, every
    // document and every medium is labelled with the person rather than an
    // index, because "custodian 3" identifies nobody in a room of five.
    Console.WriteLine();
    Console.WriteLine("Name each custodian. These names are used from now on instead of numbers -");
    Console.WriteLine("in the passphrase prompts, on the printed documents and on the media - so");
    Console.WriteLine("that nobody has to work out who is which number. Use names the people");
    Console.WriteLine("present will recognise.");
    var names = new List<string>(custodianCount);
    for (var i = 1; i <= custodianCount; i++)
    {
        while (true)
        {
            var name = Interactive.Ask($"Name of custodian {i}", null);
            if (!string.IsNullOrWhiteSpace(name))
            {
                names.Add(name);
                break;
            }

            Console.Error.WriteLine("A name is required: an index alone cannot identify who holds a copy.");
        }
    }

    var witness = Interactive.AskOptional("Witness");

    Console.WriteLine();
    Console.WriteLine("Each backup goes on its own removable medium. The label is what is");
    Console.WriteLine("physically written on that medium, so it can be identified in custody");
    Console.WriteLine("without opening it.");
    var custodians = new List<CeremonyCustodian>(custodianCount);
    for (var i = 1; i <= custodianCount; i++)
    {
        custodians.Add(new CeremonyCustodian(
            names[i - 1],
            Interactive.Ask($"Medium label for {names[i - 1]}'s backup", $"PKI-ROOT-{i}")));
    }

    Console.WriteLine();
    Console.WriteLine("The build id ties this ceremony to the pipeline run that produced this");
    Console.WriteLine("binary - in Azure DevOps it is the run name of the build that published the");
    Console.WriteLine("ceremony-tool artifact, of the form yyyyMMdd.N. It is printed on the artifact");
    Console.WriteLine("page next to SHA256SUMS.txt. Recording it lets an auditor fetch exactly this");
    Console.WriteLine("binary years from now and check it against the hash in this record.");
    var buildId = Interactive.AskOptional("Pipeline build id of this tool");

    return new CeremonyParticipants(ceremonyOperator, custodians, witness, buildId);
}

static string PromptPassphrase(string custodian)
{
    while (true)
    {
        Console.Write($"Backup passphrase - {custodian}: ");
        var first = CommandLine.ReadPassword();
        Console.Write($"Repeat passphrase - {custodian}: ");
        var second = CommandLine.ReadPassword();
        if (first != second)
        {
            Console.Error.WriteLine("Passphrases do not match, try again.");
            continue;
        }

        if (first.Length < 16)
        {
            Console.Error.WriteLine("Passphrase must be at least 16 characters, try again.");
            continue;
        }

        return first;
    }
}

static int SignIntermediate(Dictionary<string, string> options)
{
    string csrPath, rootCertPath, rootKeyPath, outPath;
    var validityYears = options.TryGetValue("validity-years", out var v) ? int.Parse(v) : 5;
    CeremonyParticipants? participants = null;

    if (options.ContainsKey("csr"))
    {
        csrPath = CommandLine.Require(options, "csr");
        rootCertPath = CommandLine.Require(options, "root-cert");
        rootKeyPath = CommandLine.Require(options, "root-key");
        outPath = CommandLine.Require(options, "out");
    }
    else
    {
        if (!Interactive.Available)
        {
            Console.Error.WriteLine("Missing required option(s): --csr, --root-cert, --root-key, --out");
            return 2;
        }

        Console.WriteLine("== Issuing intermediate signing (runbook 02, step 4) ==");
        Console.WriteLine();
        csrPath = AskForExistingFile("CSR from the online step", "intermediate.csr.pem");
        rootCertPath = AskForExistingFile("Root certificate", "root-ca.pem");
        rootKeyPath = AskForExistingFile("Custodian key backup", "root-ca-key-backup-custodian1.p8.pem");
        outPath = Interactive.Ask("Write the intermediate to", "intermediate-ca.pem");
        while (true)
        {
            var answer = Interactive.Ask("Validity in years", validityYears.ToString());
            if (int.TryParse(answer, out var parsed) && parsed is > 0 and <= 20)
            {
                validityYears = parsed;
                break;
            }

            Console.Error.WriteLine("Enter a number of years between 1 and 20.");
        }

        // Only the custodian who brought the key takes part in a signing, so
        // the record for it names one, not the whole custody set.
        participants = new CeremonyParticipants(
            Operator: Interactive.AskOptional("Ceremony operator"),
            Custodians:
            [
                new CeremonyCustodian(
                    Interactive.Ask("Name of the custodian providing the backup", "(not recorded)"),
                    Interactive.AskOptional("Medium label used")),
            ],
            Witness: Interactive.AskOptional("Witness"),
            ToolBuildId: Interactive.AskOptional("Pipeline build id of this tool"));

        Console.WriteLine();
        Console.WriteLine("Review before signing - nothing has been signed yet:");
        Console.WriteLine($"  CSR       : {Path.GetFullPath(csrPath)}");
        Console.WriteLine($"  Root cert : {Path.GetFullPath(rootCertPath)}");
        Console.WriteLine($"  Root key  : {Path.GetFullPath(rootKeyPath)}");
        Console.WriteLine($"  Validity  : {validityYears} years");
        Console.WriteLine($"  Output    : {Path.GetFullPath(outPath)}");
        Console.WriteLine();
        if (!Interactive.Confirm("Are these correct?"))
        {
            Console.Error.WriteLine("Aborted at the review step.");
            return 3;
        }
    }

    var rootCertPem = File.ReadAllText(rootCertPath);
    var csrPem = File.ReadAllText(csrPath);
    var rootKeyPem = File.ReadAllText(rootKeyPath);

    string intermediatePem;
    while (true)
    {
        Console.Write("Root key backup passphrase: ");
        var passphrase = CommandLine.ReadPassword();

        try
        {
            intermediatePem = CeremonyOperations.SignIntermediate(
                csrPem, rootCertPem, rootKeyPem, passphrase, validityYears, DateTimeOffset.UtcNow);
            break;
        }
        catch (CryptographicException)
        {
            // Wrong passphrase for this backup. Nothing has been signed and the
            // backup is untouched, so the operator can simply try again -
            // mistyping under pressure must not end the ceremony.
            Console.Error.WriteLine();
            Console.Error.WriteLine("That passphrase does not open this backup. Nothing has been signed.");
            Console.Error.WriteLine("Each backup opens only with its own custodian's passphrase - check that");
            Console.Error.WriteLine("the medium and the custodian present belong together.");
            if (!Interactive.Available)
            {
                return 4;
            }

            if (!Interactive.Confirm("Try again?"))
            {
                Console.Error.WriteLine("Aborted.");
                return 4;
            }
        }
        catch (InvalidOperationException ex)
        {
            // The passphrase worked but the key is not the one that signed the
            // root certificate: retrying cannot help, the wrong file was supplied.
            Console.Error.WriteLine();
            Console.Error.WriteLine($"This key backup does not belong to the root certificate provided: {ex.Message}");
            Console.Error.WriteLine($"  Root certificate : {Path.GetFullPath(rootCertPath)}");
            Console.Error.WriteLine($"  Key backup       : {Path.GetFullPath(rootKeyPath)}");
            return 4;
        }
    }

    File.WriteAllText(outPath, intermediatePem + "\n");

    var outDir = Path.GetDirectoryName(Path.GetFullPath(outPath))!;
    var record = CeremonyRecord.ForIntermediate(
        intermediatePem, rootCertPem, validityYears, ToolVersion(), ToolSha256(), DateTimeOffset.UtcNow,
        HashArtifacts(outDir, Path.GetFileName(outPath)), participants);
    WriteRecord(outDir, record);

    Console.WriteLine($"Intermediate certificate written: {outPath}");
    Console.WriteLine($"Thumbprint SHA256: {record.ThumbprintSha256}");
    Console.WriteLine("Next: carry it back, store it in the instance configuration (Pki:Ca:IntermediatePem),");
    Console.WriteLine("and remove any temporary ceremony permissions (runbook 02 checklist).");
    return 0;
}

// Runbook 01, after a recovery. One custody path has been lost; this rebuilds
// it from the surviving backup under a new custodian's passphrase.
static int RewrapBackup(Dictionary<string, string> options)
{
    string backupPath, outPath;
    string? rootCertPath = options.GetValueOrDefault("root-cert");
    var adding = options.ContainsKey("adding");

    if (options.ContainsKey("backup"))
    {
        backupPath = CommandLine.Require(options, "backup");
        outPath = CommandLine.Require(options, "out");

        // Required on the scripted path too, not just when the wizard asks:
        // rebuilding a custody path around a file nobody proved is this CA's
        // key produces a medium that looks right and opens nothing.
        rootCertPath = CommandLine.Require(options, "root-cert");

        // Refuse before a passphrase is even typed. Pointed at the surviving
        // custodian's own file this would re-encrypt it under a stranger's
        // passphrase and lock that custodian out of their own medium.
        if (File.Exists(outPath))
        {
            Console.Error.WriteLine($"Refusing to overwrite an existing file: {Path.GetFullPath(outPath)}");
            Console.Error.WriteLine("Choose a path that does not exist, or move the existing file aside.");
            return 3;
        }
    }
    else
    {
        if (!Interactive.Available)
        {
            Console.Error.WriteLine("Missing required option(s): --backup, --out, --root-cert [--adding]");
            return 2;
        }

        Console.WriteLine("== Rebuild a lost custody copy (runbook 01) ==");
        Console.WriteLine();
        Console.WriteLine("Use this after a recovery, when only one custody path is left. It takes the");
        Console.WriteLine("surviving backup and re-encrypts it under a new custodian's passphrase, so");
        Console.WriteLine("there are two independent paths again. The key is never written out in the");
        Console.WriteLine("clear at any point.");
        Console.WriteLine();
        Console.WriteLine("Both custodians must be present: the surviving one enters their existing");
        Console.WriteLine("passphrase, the new one enters theirs. Neither should see the other's.");
        Console.WriteLine();

        Console.WriteLine("Is this REPLACING a copy that was lost, or ADDING a further custodian?");
        Console.WriteLine("Both are legitimate; they differ in what has to be written down afterwards.");
        adding = Interactive.Confirm("Adding a further custodian (n = replacing a lost one)?");
        Console.WriteLine();

        backupPath = AskForExistingFile("Surviving backup file", "root-ca-key-backup-custodian1.p8.pem");
        rootCertPath = AskForExistingFile("Root certificate (to check the backup is this CA's key)", "root-ca.pem");
        outPath = Interactive.Ask("Write the rebuilt backup to", "root-ca-key-backup-custodian2.p8.pem");

        if (File.Exists(outPath) && !Interactive.Confirm($"{outPath} exists. Overwrite it?"))
        {
            Console.Error.WriteLine("Aborted.");
            return 3;
        }
    }

    var backupPem = File.ReadAllText(backupPath);
    var certPem = rootCertPath is null ? null : File.ReadAllText(rootCertPath);

    while (true)
    {
        Console.Write("Passphrase of the SURVIVING backup: ");
        var current = CommandLine.ReadPassword();

        Console.WriteLine();
        Console.WriteLine("Now the new custodian sets their own passphrase (at least 16 characters,");
        Console.WriteLine("not shared with anyone, never written down here).");
        var replacement = PromptPassphrase("new custodian");

        try
        {
            var rewrapped = CeremonyOperations.RewrapBackup(backupPem, current, replacement, certPem);
            File.WriteAllText(outPath, rewrapped + "\n");

            Console.WriteLine();
            Console.WriteLine($"Rebuilt backup written: {Path.GetFullPath(outPath)}");
            Console.WriteLine("It was decrypted and checked against the original key before being written.");
            Console.WriteLine();
            Console.WriteLine("NEXT: put this file on a fresh medium of its own, with root-ca.pem and the");
            Console.WriteLine("ceremony record; label it, and give it to that custodian.");
            Console.WriteLine();

            // The count of custody copies is a security fact: a record that
            // says two while three exist hides a person who can sign, and one
            // that says three while two exist sends a future operator looking
            // for a copy that is not there.
            if (adding)
            {
                Console.WriteLine("You have ADDED a custody copy. The key can now be recovered by one more");
                Console.WriteLine("person - and used by one more person, alone. Update the ceremony record");
                Console.WriteLine("and every printed custody document to state the new number of custodians:");
                Console.WriteLine("a record that understates it conceals who can sign with this root.");
            }
            else
            {
                Console.WriteLine("You have REPLACED a custody copy. Destroy the medium of the lost path if");
                Console.WriteLine("it still exists, and record on the ceremony sheet that the custodian for");
                Console.WriteLine("that copy has changed - the count stays the same, the person does not.");
            }

            return 0;
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Rewrap verification failed", StringComparison.Ordinal))
        {
            // Not a typo: the new backup did not come back holding the original
            // key. Retrying would just repeat it, and this is the one failure
            // in this verb that must stop the ceremony rather than loop.
            Console.Error.WriteLine();
            Console.Error.WriteLine("REBUILD FAILED, and not because of the passphrase:");
            Console.Error.WriteLine($"  {ex.Message}");
            Console.Error.WriteLine("Nothing has been written. Do not retry - the surviving backup is still");
            Console.Error.WriteLine("intact, so use it to rebuild on a different machine and note this on the");
            Console.Error.WriteLine("ceremony sheet.");
            return 5;
        }
        catch (CryptographicException)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine("That passphrase does not open the surviving backup. Nothing has been written.");
            if (!Interactive.Available || !Interactive.Confirm("Try again?"))
            {
                return 4;
            }
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine(ex.Message);
            Console.Error.WriteLine($"  Backup      : {Path.GetFullPath(backupPath)}");
            Console.Error.WriteLine($"  Certificate : {(rootCertPath is null ? "(none given)" : Path.GetFullPath(rootCertPath))}");
            return 4;
        }
    }
}

// Runbook 01, annual drill. Proves a custodian's medium and passphrase still
// open their backup while the OTHER copies still exist - which is the whole
// point: it is the check that stops "one custodian lost" from quietly becoming
// "all lost". Writes nothing and returns no key material.
static int VerifyBackup(Dictionary<string, string> options)
{
    string backupPath, rootCertPath;
    var documentPath = options.GetValueOrDefault("document");

    if (options.ContainsKey("backup"))
    {
        backupPath = CommandLine.Require(options, "backup");
        rootCertPath = CommandLine.Require(options, "root-cert");
    }
    else
    {
        if (!Interactive.Available)
        {
            Console.Error.WriteLine("Missing required option(s): --backup, --root-cert [--document]");
            return 2;
        }

        Console.WriteLine("== Custody verification drill (runbook 01) ==");
        Console.WriteLine();
        Console.WriteLine("Checks that this custodian's medium and passphrase still open their backup,");
        Console.WriteLine("and that it is still the key of this root. Nothing is written or changed.");
        Console.WriteLine("Do this while the other copies still exist: a backup found dead during a");
        Console.WriteLine("real recovery is one nobody can replace any more.");
        Console.WriteLine();

        backupPath = AskForExistingFile("Backup file on the medium", "root-ca-key-backup-custodian1.p8.pem");
        rootCertPath = AskForExistingFile("Root certificate", "root-ca.pem");
        documentPath = Interactive.AskOptional(
            "Printed custody document to check as well", "leave blank to check only the medium");
    }

    Console.Write("Custodian passphrase: ");
    var passphrase = CommandLine.ReadPassword();

    string thumbprint;
    try
    {
        thumbprint = CeremonyOperations.VerifyRootBackup(
            File.ReadAllText(backupPath), passphrase, File.ReadAllText(rootCertPath));
    }
    catch (Exception ex) when (ex is CryptographicException or InvalidOperationException)
    {
        Console.Error.WriteLine();
        Console.Error.WriteLine($"VERIFICATION FAILED: {ex.Message}");
        Console.Error.WriteLine("Treat this copy as lost. Rebuild it now from a custodian whose copy still");
        Console.Error.WriteLine("opens (menu entry 4, or rewrap-backup) - while one still does.");
        return 4;
    }

    Console.WriteLine();
    Console.WriteLine("VERIFIED: the medium and this passphrase open the backup, and the key is");
    Console.WriteLine("still the one in the root certificate.");
    Console.WriteLine($"Root thumbprint SHA256: {thumbprint}");

    var paperOk = true;
    if (!string.IsNullOrWhiteSpace(documentPath))
    {
        paperOk = VerifyPaperCopy(documentPath, backupPath);
    }
    else
    {
        Console.WriteLine();
        Console.WriteLine("The printed custody document was not checked. Paper is the copy that");
        Console.WriteLine("outlives the flash memory, so it is worth verifying at the same time:");
        Console.WriteLine("re-run with --document, and scan the QR with a phone to confirm it reads.");
    }

    Console.WriteLine();
    Console.WriteLine("Record the date, the custodian and this thumbprint on the ceremony sheet.");
    return paperOk ? 0 : 5;
}

// The paper copy fails differently from the medium - a smudged line, a QR that
// no longer scans - so the drill checks it as its own thing. The document
// carries the backup as numbered text with per-line check codes, so it can be
// re-read and compared against the file byte for byte.
static bool VerifyPaperCopy(string documentPath, string backupPath)
{
    Console.WriteLine();
    Console.WriteLine($"Checking the printed document: {Path.GetFullPath(documentPath)}");

    if (!File.Exists(documentPath))
    {
        Console.Error.WriteLine("  NOT FOUND. The paper copy is missing from this medium.");
        return false;
    }

    try
    {
        var recovered = CustodyDocument.ExtractPaperBackup(File.ReadAllBytes(documentPath));
        var onMedium = File.ReadAllText(backupPath).ReplaceLineEndings("\n").Trim();

        if (recovered.ReplaceLineEndings("\n").Trim() != onMedium)
        {
            Console.Error.WriteLine("  MISMATCH: the text printed in the document does not reconstruct the");
            Console.Error.WriteLine("  backup on this medium. One of the two is not what it should be.");
            return false;
        }

        Console.WriteLine("  OK: the printed text reconstructs this exact backup, line check codes included.");
        Console.WriteLine("  Still scan the QR with a phone - that is the part this cannot check.");
        return true;
    }
    catch (Exception ex) when (ex is InvalidOperationException or IOException)
    {
        Console.Error.WriteLine($"  UNREADABLE: {ex.Message}");
        return false;
    }
}

static string AskForExistingFile(string label, string suggestion)
{
    while (true)
    {
        var path = Interactive.Ask(label, suggestion);
        if (File.Exists(path))
        {
            return path;
        }

        Console.Error.WriteLine($"No such file: {Path.GetFullPath(path)}");
    }
}

static int NewStationCredential(Dictionary<string, string> options)
{
    string subject, outDir;
    var validityDays = options.TryGetValue("validity-days", out var v) ? int.Parse(v) : 730;

    if (options.ContainsKey("subject"))
    {
        subject = CommandLine.Require(options, "subject");
        outDir = CommandLine.Require(options, "out-dir");
    }
    else
    {
        if (!Interactive.Available)
        {
            Console.Error.WriteLine("Missing required option(s): --subject, --out-dir");
            return 2;
        }

        Console.WriteLine("== Station credential (runbook 04) ==");
        Console.WriteLine();
        subject = Interactive.Ask("Subject", "CN=station-01");
        outDir = Interactive.Ask("Output directory", Directory.GetCurrentDirectory());
        validityDays = int.TryParse(Interactive.Ask("Validity in days", validityDays.ToString()), out var parsed)
            ? parsed
            : validityDays;
    }

    Console.Write("PFX passphrase for the station bundle: ");
    var passphrase = CommandLine.ReadPassword();

    var (certPem, keyPem, pfx, thumbprint) =
        CeremonyOperations.CreateStationCredential(subject, validityDays, passphrase, DateTimeOffset.UtcNow);

    Directory.CreateDirectory(outDir);
    var baseName = new X500DistinguishedName(subject).Name.Replace("CN=", "").Split(',')[0];
    File.WriteAllText(Path.Combine(outDir, $"{baseName}.pem"), certPem + "\n");
    File.WriteAllText(Path.Combine(outDir, $"{baseName}.key.pem"), keyPem + "\n");
    File.WriteAllBytes(Path.Combine(outDir, $"{baseName}.pfx"), pfx);

    Console.WriteLine($"Station credential written to {outDir} ({baseName}.pem/.key.pem/.pfx)");
    Console.WriteLine();
    Console.WriteLine("Add this client entry to the PKI instance configuration (spec section 7.3):");
    Console.WriteLine($$"""
        {
          "Name": "{{baseName}}",
          "Auth": { "Type": "mtls", "Thumbprint": "{{thumbprint}}" },
          "Profiles": ["container-identity"],
          "RateLimitPerMinute": 6,
          "DailyQuota": 100
        }
        """);
    Console.WriteLine();
    Console.WriteLine("Revocation = remove the thumbprint from configuration (runbook 04). Deliver the PFX");
    Console.WriteLine("and its passphrase over separate channels; delete the local .key.pem after delivery.");
    return 0;
}

static void WriteRecord(string outDir, CeremonyRecord record)
{
    record.WriteTo(outDir);
    Console.WriteLine();
    Console.WriteLine($"Ceremony record  : {Path.Combine(outDir, record.FileName)}");
    Console.WriteLine($"                   {Path.Combine(outDir, record.TextFileName)} (print and file with the paper sheet)");
}

static IReadOnlyList<CeremonyArtifact> HashArtifacts(string outDir, params string[] fileNames)
    => [.. fileNames.Select(name => new CeremonyArtifact(
        name,
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(outDir, name))))))];

static string ToolVersion()
    => Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";

// Lets the record state which binary produced it, so it can be checked
// against SHA256SUMS.txt and the pipeline log years later.
static string? ToolSha256()
{
    try
    {
        var path = Environment.ProcessPath;
        return path is null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    }
    catch (IOException)
    {
        return null;
    }
    catch (UnauthorizedAccessException)
    {
        return null;
    }
}
