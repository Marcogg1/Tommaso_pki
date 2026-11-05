using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Azure.Security.KeyVault.Keys.Cryptography;
using Innovalift.Pki.Core.Signing;

namespace Innovalift.Pki.Infrastructure.Signing;

/// <summary>
/// X509SignatureGenerator backed by the Key Vault data-plane sign operation
/// (spec §7.2): the service hashes the TBS certificate locally, sends only
/// the digest, and receives an ES256 signature. Key material never leaves
/// the vault.
/// </summary>
public sealed class KeyVaultSignatureGenerator(CryptographyClient cryptographyClient, PublicKey issuerPublicKey)
    : X509SignatureGenerator
{
    private const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";

    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm != HashAlgorithmName.SHA256)
        {
            throw new NotSupportedException($"Only SHA-256 (ES256) is supported; got {hashAlgorithm.Name}.");
        }

        // AlgorithmIdentifier { algorithm ecdsa-with-SHA256 } — no parameters (RFC 5758 §3.2).
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(EcdsaWithSha256Oid);
        }

        return writer.Encode();
    }

    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm != HashAlgorithmName.SHA256)
        {
            throw new NotSupportedException($"Only SHA-256 (ES256) is supported; got {hashAlgorithm.Name}.");
        }

        var digest = SHA256.HashData(data);
        var result = cryptographyClient.Sign(SignatureAlgorithm.ES256, digest);
        return EcdsaSignatureEncoding.IeeeP1363ToDer(result.Signature);
    }

    protected override PublicKey BuildPublicKey() => issuerPublicKey;
}

/// <summary>
/// Production <see cref="ISigner"/>: issuing intermediate certificate from
/// configuration (public), private key held non-exportable in Azure Key
/// Vault and used via the data-plane sign permission only (spec P3, §7.2).
/// </summary>
public sealed class KeyVaultSigner : ISigner
{
    private readonly KeyVaultSignatureGenerator _generator;

    public KeyVaultSigner(CryptographyClient cryptographyClient, X509Certificate2 intermediateCertificate)
    {
        IssuerCertificate = intermediateCertificate;
        _generator = new KeyVaultSignatureGenerator(cryptographyClient, intermediateCertificate.PublicKey);
    }

    public static KeyVaultSigner Create(string keyVaultKeyId, TokenCredential credential, string intermediatePem)
    {
        var client = new CryptographyClient(new Uri(keyVaultKeyId), credential);
        var certificate = X509Certificate2.CreateFromPem(intermediatePem);
        return new KeyVaultSigner(client, certificate);
    }

    public X509Certificate2 IssuerCertificate { get; }

    public X509SignatureGenerator SignatureGenerator => _generator;
}
