using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Innovalift.Pki.Core.Configuration;

namespace Innovalift.Pki.Core.Issuance;

/// <summary>Stable intake violation codes surfaced as 422 details (spec §6.2, §8).</summary>
public static class IntakeViolationCodes
{
    public const string InvalidEncoding = "invalid_encoding";
    public const string SignatureInvalid = "signature_invalid";
    public const string KeyTypeRejected = "key_type_rejected";
    public const string CnMissing = "cn_missing";
    public const string CnPatternMismatch = "cn_pattern_mismatch";
    public const string SubjectInvalid = "subject_invalid";
}

public sealed record IntakeViolation(string Code, string Detail);

/// <summary>
/// The outcome of CSR intake: either a validated request or a typed violation.
/// Requested extensions and non-allowed subject attributes are never errors —
/// they are discarded and reported for audit logging (spec §6.2 rules 5–6).
/// </summary>
public sealed record ValidatedCsr(
    string Cn,
    IReadOnlyList<KeyValuePair<string, string>> RetainedAttributes,
    byte[] SubjectPublicKeyInfo,
    string PublicKeyFingerprintSha256,
    IReadOnlyList<string> DiscardedExtensionOids,
    IReadOnlyList<string> DroppedAttributes);

public sealed record IntakeResult
{
    public ValidatedCsr? Csr { get; init; }
    public IntakeViolation? Violation { get; init; }
    public bool IsValid => Violation is null && Csr is not null;

    public static IntakeResult Valid(ValidatedCsr csr) => new() { Csr = csr };
    public static IntakeResult Invalid(string code, string detail) => new() { Violation = new IntakeViolation(code, detail) };
}

/// <summary>
/// Enforces the normative CSR intake rules of spec §6.2 for a profile.
/// Accepts PEM or DER (raw PEM string, base64-of-PEM, or base64-of-DER).
/// </summary>
public static class CsrIntakeValidator
{
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string P256CurveOid = "1.2.840.10045.3.1.7";

    private static readonly Dictionary<string, string> AttributeNameToOid = new(StringComparer.OrdinalIgnoreCase)
    {
        ["O"] = "2.5.4.10",
        ["C"] = "2.5.4.6",
        ["serialNumber"] = "2.5.4.5",
        ["OU"] = "2.5.4.11",
        ["ST"] = "2.5.4.8",
        ["L"] = "2.5.4.7",
    };

    private static readonly Dictionary<string, string> OidToAttributeName =
        AttributeNameToOid.ToDictionary(kvp => kvp.Value, kvp => kvp.Key, StringComparer.Ordinal);

    private const string CnOid = "2.5.4.3";

    public static IntakeResult Validate(string csr, ProfileDefinition profile)
    {
        // Rule 1: accept PEM or DER.
        byte[] der;
        try
        {
            der = DecodeToDer(csr);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or CryptographicException)
        {
            return IntakeResult.Invalid(IntakeViolationCodes.InvalidEncoding, "CSR is neither valid PEM nor valid base64/DER PKCS#10.");
        }

        // Rule 2: signature must verify (proof of possession). Load once with
        // signature validation; on failure retry without it to distinguish a
        // bad signature from a malformed request.
        CertificateRequest request;
        try
        {
            request = CertificateRequest.LoadSigningRequest(
                der,
                HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        }
        catch (CryptographicException)
        {
            try
            {
                _ = CertificateRequest.LoadSigningRequest(
                    der,
                    HashAlgorithmName.SHA256,
                    CertificateRequestLoadOptions.SkipSignatureValidation | CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            }
            catch (CryptographicException)
            {
                return IntakeResult.Invalid(IntakeViolationCodes.InvalidEncoding, "CSR could not be parsed as PKCS#10.");
            }

            return IntakeResult.Invalid(IntakeViolationCodes.SignatureInvalid, "CSR signature verification failed (proof of possession).");
        }

        // Rule 3: key must match the profile key type (EC P-256 in every v1 profile).
        if (!string.Equals(profile.KeyType, "EC-P256", StringComparison.OrdinalIgnoreCase))
        {
            return IntakeResult.Invalid(IntakeViolationCodes.KeyTypeRejected, $"Profile key type '{profile.KeyType}' is not supported by this service version.");
        }

        if (request.PublicKey.Oid.Value != EcPublicKeyOid)
        {
            return IntakeResult.Invalid(IntakeViolationCodes.KeyTypeRejected, $"CSR key algorithm '{request.PublicKey.Oid.Value}' rejected; profile requires EC P-256.");
        }

        using (var ecdsa = ECDsa.Create())
        {
            try
            {
                ecdsa.ImportSubjectPublicKeyInfo(request.PublicKey.ExportSubjectPublicKeyInfo(), out _);
            }
            catch (CryptographicException)
            {
                return IntakeResult.Invalid(IntakeViolationCodes.KeyTypeRejected, "CSR EC public key could not be imported.");
            }

            var curveOid = ecdsa.ExportParameters(false).Curve.Oid;
            if (curveOid.Value != P256CurveOid)
            {
                return IntakeResult.Invalid(IntakeViolationCodes.KeyTypeRejected, $"CSR EC curve '{curveOid.Value ?? curveOid.FriendlyName}' rejected; profile requires P-256.");
            }
        }

        // Subject parsing: exactly one CN; other attributes filtered by profile.
        string? cn = null;
        var retained = new List<KeyValuePair<string, string>>();
        var dropped = new List<string>();
        var allowedOids = profile.SubjectAttributesAllowed
            .Where(a => AttributeNameToOid.ContainsKey(a))
            .Select(a => AttributeNameToOid[a])
            .ToHashSet(StringComparer.Ordinal);

        foreach (var rdn in request.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
            {
                return IntakeResult.Invalid(IntakeViolationCodes.SubjectInvalid, "Multi-valued RDNs are not accepted.");
            }

            var oid = rdn.GetSingleElementType().Value;
            var value = rdn.GetSingleElementValue();
            if (oid is null || value is null)
            {
                return IntakeResult.Invalid(IntakeViolationCodes.SubjectInvalid, "Subject RDN could not be read.");
            }

            if (oid == CnOid)
            {
                if (cn is not null)
                {
                    return IntakeResult.Invalid(IntakeViolationCodes.SubjectInvalid, "Subject contains more than one CN.");
                }

                cn = value;
            }
            else if (allowedOids.Contains(oid))
            {
                var name = OidToAttributeName.TryGetValue(oid, out var friendly) ? friendly : oid;
                retained.Add(new KeyValuePair<string, string>(name, value));
            }
            else
            {
                // Rule 6: dropped, not an error. Reported for the audit log.
                dropped.Add(OidToAttributeName.TryGetValue(oid, out var friendly) ? friendly : oid);
            }
        }

        // Rule 4: CN must exist and match the profile pattern.
        if (string.IsNullOrEmpty(cn))
        {
            return IntakeResult.Invalid(IntakeViolationCodes.CnMissing, "Subject contains no CN.");
        }

        if (!Regex.IsMatch(cn, profile.CnPattern, RegexOptions.None, TimeSpan.FromSeconds(1)))
        {
            return IntakeResult.Invalid(IntakeViolationCodes.CnPatternMismatch, $"CN does not match the profile pattern '{profile.CnPattern}'.");
        }

        // Rule 5: CSR-requested extensions are ignored entirely; collect for logging.
        var discardedExtensions = request.CertificateExtensions
            .Select(e => e.Oid?.Value ?? "unknown")
            .ToList();

        var spki = request.PublicKey.ExportSubjectPublicKeyInfo();
        var fingerprint = Convert.ToHexString(SHA256.HashData(spki));

        return IntakeResult.Valid(new ValidatedCsr(
            cn,
            retained,
            spki,
            fingerprint,
            discardedExtensions,
            dropped));
    }

    private static byte[] DecodeToDer(string csr)
    {
        var trimmed = csr.Trim();
        if (trimmed.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return DecodePem(trimmed);
        }

        var bytes = Convert.FromBase64String(trimmed);
        var asText = TryGetAscii(bytes);
        if (asText is not null && asText.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return DecodePem(asText);
        }

        return bytes;
    }

    private static byte[] DecodePem(string pem)
    {
        var fields = PemEncoding.Find(pem);
        var label = pem[fields.Label];
        if (label != "CERTIFICATE REQUEST" && label != "NEW CERTIFICATE REQUEST")
        {
            throw new CryptographicException($"Unexpected PEM label '{label}'.");
        }

        return Convert.FromBase64String(pem[fields.Base64Data].ToString());
    }

    private static string? TryGetAscii(byte[] bytes)
    {
        // A DER PKCS#10 always starts with 0x30 (SEQUENCE); PEM text never does.
        if (bytes.Length == 0 || bytes[0] == 0x30)
        {
            return null;
        }

        try
        {
            return Encoding.ASCII.GetString(bytes);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
