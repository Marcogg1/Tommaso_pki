using System.Security.Cryptography.X509Certificates;

namespace Innovalift.Pki.Core.Signing;

/// <summary>
/// The signing seam (spec §12): abstracts where the issuing intermediate's
/// private key lives. Production uses Azure Key Vault (the service never sees
/// key material, spec §7.2); tests use an in-memory ephemeral chain.
/// </summary>
public interface ISigner
{
    /// <summary>The issuing intermediate CA certificate (public part only).</summary>
    X509Certificate2 IssuerCertificate { get; }

    /// <summary>Signature generator bound to the intermediate's private key.</summary>
    X509SignatureGenerator SignatureGenerator { get; }
}
