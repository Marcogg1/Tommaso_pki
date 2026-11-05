using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Innovalift.Pki.Core.Signing;

/// <summary>
/// In-memory <see cref="ISigner"/> for tests and local development
/// (spec §12). Builds a complete ephemeral chain shaped exactly like the
/// production one (spec §3): P-384 offline-style root, P-256 issuing
/// intermediate with pathlen:0.
/// </summary>
public sealed class EphemeralSigner : ISigner, IDisposable
{
    private readonly ECDsa _intermediateKey;

    private EphemeralSigner(X509Certificate2 root, X509Certificate2 intermediate, ECDsa intermediateKey)
    {
        RootCertificate = root;
        IssuerCertificate = intermediate;
        _intermediateKey = intermediateKey;
    }

    /// <summary>The ephemeral root CA certificate, for chain validation in tests.</summary>
    public X509Certificate2 RootCertificate { get; }

    public X509Certificate2 IssuerCertificate { get; }

    public X509SignatureGenerator SignatureGenerator => X509SignatureGenerator.CreateForECDsa(_intermediateKey);

    /// <param name="intermediateLifetime">
    /// How long the intermediate lives from now. Defaults to five years, the
    /// shape of the production chain; a shorter value lets tests exercise the
    /// issuer-lifetime ceiling in <see cref="Issuance.CertificateIssuer"/>.
    /// </param>
    public static EphemeralSigner CreateTestChain(
        string rootSubject = "CN=Ephemeral Test Root CA",
        string intermediateSubject = "CN=Ephemeral Test Issuing CA",
        TimeSpan? intermediateLifetime = null)
    {
        var now = DateTimeOffset.UtcNow;

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var rootRequest = new CertificateRequest(
            new X500DistinguishedName(rootSubject), rootKey, HashAlgorithmName.SHA384);
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));
        rootRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        rootRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        var root = rootRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(20));

        var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var intermediateRequest = new CertificateRequest(
            new X500DistinguishedName(intermediateSubject), intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        intermediateRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        intermediateRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        intermediateRequest.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;

        var intermediate = intermediateRequest.Create(
            root.SubjectName,
            X509SignatureGenerator.CreateForECDsa(rootKey),
            now.AddMinutes(-5),
            intermediateLifetime is { } lifetime ? now.Add(lifetime) : now.AddYears(5),
            serial);

        // Root private key is discarded here — mirrors the offline-root model.
        return new EphemeralSigner(root, intermediate, intermediateKey);
    }

    public void Dispose()
    {
        _intermediateKey.Dispose();
        IssuerCertificate.Dispose();
        RootCertificate.Dispose();
    }
}
