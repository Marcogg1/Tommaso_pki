using System.Text;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Tests.TestHelpers;

namespace Innovalift.Pki.Tests.Issuance;

public class CsrIntakeValidatorTests
{
    private static readonly ProfileDefinition StrictProfile = new()
    {
        KeyType = "EC-P256",
        CnPattern = "^[a-z0-9-]{1,64}$",
        SubjectAttributesAllowed = [],
        Eku = ["clientAuth"],
    };

    private static readonly ProfileDefinition ContainerProfile = StrictProfile with
    {
        SubjectAttributesAllowed = ["O", "C", "serialNumber"],
    };

    [Fact]
    public void Valid_p256_pem_csr_passes()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.EcP256Pem("CN=device-0001"), StrictProfile);

        Assert.True(result.IsValid);
        Assert.Equal("device-0001", result.Csr!.Cn);
        Assert.Empty(result.Csr.RetainedAttributes);
        Assert.Equal(64, result.Csr.PublicKeyFingerprintSha256.Length);
    }

    [Fact]
    public void Der_base64_csr_passes()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.EcP256Der("CN=device-0002"), StrictProfile);

        Assert.True(result.IsValid);
        Assert.Equal("device-0002", result.Csr!.Cn);
    }

    [Fact]
    public void Base64_wrapped_pem_csr_passes()
    {
        var pem = TestCsr.EcP256Pem("CN=device-0003");
        var wrapped = Convert.ToBase64String(Encoding.ASCII.GetBytes(pem));

        var result = CsrIntakeValidator.Validate(wrapped, StrictProfile);

        Assert.True(result.IsValid);
        Assert.Equal("device-0003", result.Csr!.Cn);
    }

    [Fact]
    public void Rsa_csr_is_rejected()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.RsaPem(), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.KeyTypeRejected, result.Violation!.Code);
    }

    [Fact]
    public void Wrong_curve_is_rejected()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.EcP384Pem(), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.KeyTypeRejected, result.Violation!.Code);
    }

    [Fact]
    public void Uppercase_cn_is_rejected()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.EcP256Pem("CN=Device-0001"), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.CnPatternMismatch, result.Violation!.Code);
    }

    [Fact]
    public void Oversized_cn_is_rejected()
    {
        var cn = new string('a', 65);
        var result = CsrIntakeValidator.Validate(TestCsr.EcP256Pem($"CN={cn}"), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.CnPatternMismatch, result.Violation!.Code);
    }

    [Fact]
    public void Missing_cn_is_rejected()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.EcP256Pem("O=acme"), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.CnMissing, result.Violation!.Code);
    }

    [Fact]
    public void Garbage_input_is_invalid_encoding()
    {
        var result = CsrIntakeValidator.Validate("not-a-csr-at-all!!", StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.InvalidEncoding, result.Violation!.Code);
    }

    [Fact]
    public void Valid_base64_of_garbage_is_invalid_encoding()
    {
        var garbage = Convert.ToBase64String([0x30, 0x03, 0x02, 0x01, 0xFF]);
        var result = CsrIntakeValidator.Validate(garbage, StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.InvalidEncoding, result.Violation!.Code);
    }

    [Fact]
    public void Tampered_signature_fails_proof_of_possession()
    {
        var result = CsrIntakeValidator.Validate(TestCsr.TamperedSignaturePem(), StrictProfile);

        Assert.False(result.IsValid);
        Assert.Equal(IntakeViolationCodes.SignatureInvalid, result.Violation!.Code);
    }

    [Fact]
    public void Requested_extensions_are_discarded_not_rejected()
    {
        // Spec §6.2 rule 5: a CSR asking for CA:true or serverAuth is not an
        // error — the request is discarded and logged.
        var result = CsrIntakeValidator.Validate(TestCsr.WithRequestedExtensionsPem(), StrictProfile);

        Assert.True(result.IsValid);
        Assert.Equal(2, result.Csr!.DiscardedExtensionOids.Count);
        Assert.Contains("2.5.29.19", result.Csr.DiscardedExtensionOids); // basicConstraints
    }

    [Fact]
    public void Disallowed_subject_attributes_are_dropped()
    {
        var pem = TestCsr.SubjectWithAttributes("device-0004",
            [("2.5.4.10", "Acme"), ("2.5.4.6", "IT"), ("2.5.4.5", "SN-1")]);

        var result = CsrIntakeValidator.Validate(pem, StrictProfile);

        Assert.True(result.IsValid);
        Assert.Empty(result.Csr!.RetainedAttributes);
        Assert.Equal(3, result.Csr.DroppedAttributes.Count);
    }

    [Fact]
    public void Allowed_subject_attributes_are_retained()
    {
        var pem = TestCsr.SubjectWithAttributes("device-0005",
            [("2.5.4.10", "Acme"), ("2.5.4.6", "IT"), ("2.5.4.5", "SN-1"), ("2.5.4.11", "Unit")]);

        var result = CsrIntakeValidator.Validate(pem, ContainerProfile);

        Assert.True(result.IsValid);
        Assert.Equal(3, result.Csr!.RetainedAttributes.Count);
        Assert.Contains(result.Csr.RetainedAttributes, a => a.Key == "O" && a.Value == "Acme");
        Assert.Contains(result.Csr.RetainedAttributes, a => a.Key == "C" && a.Value == "IT");
        Assert.Contains(result.Csr.RetainedAttributes, a => a.Key == "serialNumber" && a.Value == "SN-1");
        Assert.Equal(["OU"], result.Csr.DroppedAttributes);
    }

    [Fact]
    public void Same_key_yields_same_fingerprint_different_keys_differ()
    {
        var (pem1, key) = TestCsr.EcP256("CN=device-a");
        using var _ = key;
        var request2 = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=device-b"), key,
            System.Security.Cryptography.HashAlgorithmName.SHA256);
        var pem2 = request2.CreateSigningRequestPem();
        var pem3 = TestCsr.EcP256Pem("CN=device-a");

        var r1 = CsrIntakeValidator.Validate(pem1, StrictProfile);
        var r2 = CsrIntakeValidator.Validate(pem2, StrictProfile);
        var r3 = CsrIntakeValidator.Validate(pem3, StrictProfile);

        Assert.Equal(r1.Csr!.PublicKeyFingerprintSha256, r2.Csr!.PublicKeyFingerprintSha256);
        Assert.NotEqual(r1.Csr.PublicKeyFingerprintSha256, r3.Csr!.PublicKeyFingerprintSha256);
    }
}
