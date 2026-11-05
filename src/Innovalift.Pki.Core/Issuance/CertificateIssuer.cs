using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Signing;
using Microsoft.Extensions.Logging;

namespace Innovalift.Pki.Core.Issuance;

public sealed record IssuedCertificateData(
    X509Certificate2 Certificate,
    string SerialNumberHex,
    string FingerprintSha256);

/// <summary>
/// Builds and signs leaf certificates (spec §3, §6.2). All policy is imposed
/// by the CA: the CSR contributes only the public key and the filtered
/// subject. Never copies CSR-requested extensions.
/// </summary>
public static class CertificateIssuer
{
    private static readonly Dictionary<string, Oid> EkuNameToOid = new(StringComparer.OrdinalIgnoreCase)
    {
        ["clientAuth"] = new Oid("1.3.6.1.5.5.7.3.2"),
        ["serverAuth"] = new Oid("1.3.6.1.5.5.7.3.1"),
    };

    private static readonly Dictionary<string, string> AttributeNameToOid = new(StringComparer.OrdinalIgnoreCase)
    {
        ["O"] = "2.5.4.10",
        ["C"] = "2.5.4.6",
        ["serialNumber"] = "2.5.4.5",
        ["OU"] = "2.5.4.11",
        ["ST"] = "2.5.4.8",
        ["L"] = "2.5.4.7",
    };

    /// <summary>
    /// Margin kept between a leaf's notAfter and the issuing CA's own notAfter.
    /// A leaf that ends at the very instant the issuer does is a boundary case
    /// for every validator that has to agree on the clock; a day of slack costs
    /// nothing and removes the argument.
    /// </summary>
    private static readonly TimeSpan IssuerExpiryMargin = TimeSpan.FromDays(1);

    public static IssuedCertificateData Issue(
        ValidatedCsr csr,
        ProfileDefinition profile,
        ISigner signer,
        DateTimeOffset nowUtc,
        ILogger? logger = null)
    {
        using var publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(csr.SubjectPublicKeyInfo, out _);

        var subject = BuildSubject(csr);
        var request = new CertificateRequest(subject, publicKey, HashAlgorithmName.SHA256);

        // Imposed extensions (spec §6.2 rule 5).
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, false, 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            BuildEkuCollection(profile), critical: false));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                signer.IssuerCertificate, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        // Spec §6.2 rule 7: clock-skew tolerant validity window.
        var notBefore = nowUtc.AddMinutes(-5);
        var requestedNotAfter = nowUtc.AddDays(profile.ValidityDays);
        var notAfter = ClampToIssuerLifetime(csr, profile, signer, notBefore, requestedNotAfter, logger);

        var serial = GenerateSerialNumber();

        var certificate = request.Create(
            signer.IssuerCertificate.SubjectName,
            signer.SignatureGenerator,
            notBefore,
            notAfter,
            serial);

        var fingerprint = Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
        return new IssuedCertificateData(certificate, Convert.ToHexString(serial), fingerprint);
    }

    /// <summary>
    /// A leaf must never outlive the CA that signed it. The profile's
    /// ValidityDays is a request, not a guarantee: DPS rebuilds and validates
    /// the whole chain at every (re)provisioning, so a leaf still inside its
    /// own window but past the intermediate's notAfter is dead in the field
    /// while looking perfectly valid here. The intermediate is therefore the
    /// ceiling, and the profile may ask for the maximum the chain allows.
    /// </summary>
    private static DateTimeOffset ClampToIssuerLifetime(
        ValidatedCsr csr,
        ProfileDefinition profile,
        ISigner signer,
        DateTimeOffset notBefore,
        DateTimeOffset requestedNotAfter,
        ILogger? logger)
    {
        var issuerNotAfter = new DateTimeOffset(signer.IssuerCertificate.NotAfter.ToUniversalTime());
        var ceiling = issuerNotAfter - IssuerExpiryMargin;

        if (ceiling >= requestedNotAfter)
        {
            return requestedNotAfter;
        }

        if (ceiling <= notBefore)
        {
            // Nothing usable can be issued: the issuing CA is at (or past) the
            // end of its life. Failing here is the honest outcome — the
            // alternative is handing the line a certificate that no consumer
            // will accept, with nothing pointing at why.
            throw new InvalidOperationException(
                $"Issuing CA '{signer.IssuerCertificate.Subject}' expires at {issuerNotAfter:u}, "
                + "too soon to issue a usable certificate. Renew the intermediate (runbook 02).");
        }

        logger?.LogInformation(
            "Leaf validity clamped to the issuing CA lifetime: CN {Cn} asked for {ValidityDays} days "
            + "(notAfter {RequestedNotAfter:u}), issued with notAfter {NotAfter:u}; issuing CA expires {IssuerNotAfter:u}.",
            csr.Cn,
            profile.ValidityDays,
            requestedNotAfter,
            ceiling,
            issuerNotAfter);

        return ceiling;
    }

    /// <summary>
    /// Spec §3: CSPRNG serial, ≥64 bits entropy, positive, ≤20 octets.
    /// 16 random octets with the sign bit cleared → 127 bits of entropy.
    /// </summary>
    private static byte[] GenerateSerialNumber()
    {
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F; // positive INTEGER
        serial[0] |= 0x01; // never zero in the leading octet's low bits — avoids an all-zero serial
        return serial;
    }

    private static X500DistinguishedName BuildSubject(ValidatedCsr csr)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(csr.Cn);
        foreach (var attribute in csr.RetainedAttributes)
        {
            if (!AttributeNameToOid.TryGetValue(attribute.Key, out var oid))
            {
                throw new InvalidOperationException($"Unsupported retained subject attribute '{attribute.Key}'.");
            }

            builder.Add(oid, attribute.Value);
        }

        return builder.Build();
    }

    private static OidCollection BuildEkuCollection(ProfileDefinition profile)
    {
        var collection = new OidCollection();
        foreach (var eku in profile.Eku)
        {
            if (EkuNameToOid.TryGetValue(eku, out var known))
            {
                collection.Add(known);
            }
            else if (eku.Contains('.'))
            {
                collection.Add(new Oid(eku));
            }
            else
            {
                throw new InvalidOperationException($"Unknown EKU '{eku}' in profile configuration.");
            }
        }

        return collection;
    }
}
