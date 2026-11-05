using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Innovalift.Pki.Tests.TestHelpers;

/// <summary>Builders for PKCS#10 test inputs (intake fuzz set, spec §12).</summary>
public static class TestCsr
{
    public static (string Pem, ECDsa Key) EcP256(string subject = "CN=device-0001", Action<CertificateRequest>? mutate = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA256);
        mutate?.Invoke(request);
        return (request.CreateSigningRequestPem(), key);
    }

    public static string EcP256Pem(string subject = "CN=device-0001", Action<CertificateRequest>? mutate = null)
    {
        var (pem, key) = EcP256(subject, mutate);
        key.Dispose();
        return pem;
    }

    public static string EcP256Der(string subject = "CN=device-0001")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA256);
        return Convert.ToBase64String(request.CreateSigningRequest());
    }

    public static string EcP384Pem(string subject = "CN=device-0001")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA384);
        return request.CreateSigningRequestPem();
    }

    public static string RsaPem(string subject = "CN=device-0001")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSigningRequestPem();
    }

    public static string TamperedSignaturePem(string subject = "CN=device-0001")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA256);
        var der = request.CreateSigningRequest();
        der[^1] ^= 0x01; // flip one bit inside the signature BIT STRING
        return new string(PemEncoding.Write("CERTIFICATE REQUEST", der));
    }

    public static string WithRequestedExtensionsPem(string subject = "CN=device-0001")
    {
        return EcP256Pem(subject, request =>
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1")], // serverAuth
                critical: false));
        });
    }

    public static string SubjectWithAttributes(string cn, (string Oid, string Value)[] extraAttributes)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(cn);
        foreach (var (oid, value) in extraAttributes)
        {
            builder.Add(oid, value);
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(builder.Build(), key, HashAlgorithmName.SHA256);
        return request.CreateSigningRequestPem();
    }
}
