using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Innovalift.Pki.Infrastructure.Signing;

namespace Innovalift.Pki.Tests.Signing;

/// <summary>
/// Marks a test that needs a real Key Vault. Skipped unless
/// PKI_TEST_KEYVAULT_KEY_ID is set (spec §12: CI without cloud credentials
/// stays green and honest about what it skipped).
/// </summary>
public sealed class KeyVaultFactAttribute : FactAttribute
{
    public KeyVaultFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PKI_TEST_KEYVAULT_KEY_ID")))
        {
            Skip = "PKI_TEST_KEYVAULT_KEY_ID not set — Key Vault integration tests skipped.";
        }
    }
}

public class KeyVaultSignerTests
{
    [KeyVaultFact]
    public void Kv_signed_chain_validates_cryptographically()
    {
        var keyId = Environment.GetEnvironmentVariable("PKI_TEST_KEYVAULT_KEY_ID")!;
        var keyUri = new Uri(keyId);
        var vaultUri = new Uri(keyUri.GetLeftPart(UriPartial.Authority));
        var keyName = keyUri.Segments[2].TrimEnd('/');

        var credential = new DefaultAzureCredential();
        var keyClient = new KeyClient(vaultUri, credential);
        using var kvPublicKey = keyClient.GetKey(keyName).Value.Key.ToECDsa();
        var cryptoClient = new CryptographyClient(keyUri, credential);

        var now = DateTimeOffset.UtcNow;
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;

        // Self-signed CA whose public key is the KV key and whose signature
        // comes from the KV data-plane sign operation.
        var caRequest = new CertificateRequest(
            new X500DistinguishedName("CN=KV Integration CA"), kvPublicKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var generator = new KeyVaultSignatureGenerator(cryptoClient, caRequest.PublicKey);
        using var caCert = caRequest.Create(
            new X500DistinguishedName("CN=KV Integration CA"), generator, now.AddMinutes(-5), now.AddHours(1), serial);

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            new X500DistinguishedName("CN=kv-integration-leaf"), leafKey, HashAlgorithmName.SHA256);
        serial[15] ^= 0xFF;
        using var leaf = leafRequest.Create(caCert.SubjectName, generator, now.AddMinutes(-5), now.AddMinutes(30), serial);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(caCert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

        Assert.True(chain.Build(leaf), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }
}
