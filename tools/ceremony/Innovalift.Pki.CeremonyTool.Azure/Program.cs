using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Innovalift.Pki.CeremonyTool;
using Innovalift.Pki.Infrastructure.Signing;

// Online half of the ceremony CLI (spec section 10.2). These verbs need Key
// Vault, so they run on a networked workstation and authenticate via
// DefaultAzureCredential (az login / managed identity). The offline verbs are
// in Innovalift.Pki.CeremonyTool, which is the only binary carried to the
// air-gapped host.
//
//   create-intermediate-key   --vault <uri> --key-name <name> [--hsm]
//   create-intermediate-csr   --key-id <kv key id> --subject <dn> --out <csr.pem>

return args.FirstOrDefault() switch
{
    "create-intermediate-key" => CreateIntermediateKey(CommandLine.Options(args)),
    "create-intermediate-csr" => CreateIntermediateCsr(CommandLine.Options(args)),
    _ => Usage(),
};

static int Usage()
{
    Console.Error.WriteLine("""
        Innovalift PKI Azure ceremony tool (spec section 10.2). Run on a networked workstation.

        Usage:
          create-intermediate-key   --vault https://<vault>.vault.azure.net --key-name <name> [--hsm]
          create-intermediate-csr   --key-id <key id> --subject "CN=...,O=...,C=.." --out csr.pem

        The offline verbs (new-root, sign-intermediate, new-station-credential) live in
        Innovalift.Pki.CeremonyTool and run on the air-gapped host instead.
        """);
    return 2;
}

static int CreateIntermediateKey(Dictionary<string, string> options)
{
    var vault = CommandLine.Require(options, "vault");
    var keyName = CommandLine.Require(options, "key-name");

    var client = new KeyClient(new Uri(vault), new DefaultAzureCredential());
    var keyOptions = new CreateEcKeyOptions(keyName, hardwareProtected: options.ContainsKey("hsm"))
    {
        CurveName = KeyCurveName.P256,
        Exportable = false,
        KeyOperations = { KeyOperation.Sign, KeyOperation.Verify },
    };

    var key = client.CreateEcKey(keyOptions).Value;
    Console.WriteLine($"Created key : {key.Id}");
    Console.WriteLine($"Curve       : {key.Key.CurveName}");
    Console.WriteLine("Exportable  : false (spec P3 — the key can never leave the vault)");
    Console.WriteLine();
    Console.WriteLine("Next: create-intermediate-csr with this key id, then carry the CSR to the offline machine.");
    return 0;
}

static int CreateIntermediateCsr(Dictionary<string, string> options)
{
    var keyId = CommandLine.Require(options, "key-id");
    var subject = CommandLine.Require(options, "subject");
    var outPath = CommandLine.Require(options, "out");

    var credential = new DefaultAzureCredential();
    var keyUri = new Uri(keyId);
    var keyClient = new KeyClient(new Uri(keyUri.GetLeftPart(UriPartial.Authority)), credential);
    var keyName = keyUri.Segments[2].TrimEnd('/');
    var key = keyClient.GetKey(keyName).Value;

    using var publicEcdsa = key.Key.ToECDsa();
    // Round-trip through a CertificateRequest to obtain the PublicKey shape.
    var template = new CertificateRequest(new X500DistinguishedName(subject), publicEcdsa, HashAlgorithmName.SHA256);
    var generator = new KeyVaultSignatureGenerator(new CryptographyClient(keyUri, credential), template.PublicKey);

    var csrPem = CeremonyOperations.BuildIntermediateCsr(template.PublicKey, generator, subject);
    File.WriteAllText(outPath, csrPem + "\n");
    Console.WriteLine($"CSR written : {outPath}");
    Console.WriteLine("Next: carry this CSR to the offline machine and run sign-intermediate there with");
    Console.WriteLine("Innovalift.Pki.CeremonyTool (runbook 02).");
    return 0;
}
