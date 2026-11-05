using System.Text.Json;
using System.Text.Json.Serialization;
using Innovalift.Pki.Core.Ledger;

namespace Innovalift.Pki.Api.Contracts;

public sealed record SignRequestDto(
    [property: JsonPropertyName("profile")] string? Profile,
    [property: JsonPropertyName("csr")] string? Csr,
    [property: JsonPropertyName("metadata")] JsonElement? Metadata);

public sealed record SignResponseDto(
    [property: JsonPropertyName("serialNumber")] string SerialNumber,
    [property: JsonPropertyName("fingerprintSha256")] string FingerprintSha256,
    [property: JsonPropertyName("certificatePem")] string CertificatePem,
    [property: JsonPropertyName("chainPem")] string ChainPem,
    [property: JsonPropertyName("notBefore")] DateTimeOffset NotBefore,
    [property: JsonPropertyName("notAfter")] DateTimeOffset NotAfter,
    [property: JsonPropertyName("cn")] string Cn,
    [property: JsonPropertyName("profile")] string Profile)
{
    public static SignResponseDto From(IssuedCertificateRecord record) => new(
        record.SerialNumber,
        record.FingerprintSha256,
        record.CertificatePem,
        record.ChainPem,
        record.NotBeforeUtc,
        record.NotAfterUtc,
        record.Cn,
        record.Profile);
}

/// <summary>Ledger record projection — public data only (spec §8: there is no private material to leak).</summary>
public sealed record CertificateRecordDto(
    [property: JsonPropertyName("serialNumber")] string SerialNumber,
    [property: JsonPropertyName("fingerprintSha256")] string FingerprintSha256,
    [property: JsonPropertyName("profile")] string Profile,
    [property: JsonPropertyName("cn")] string Cn,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("notBefore")] DateTimeOffset NotBefore,
    [property: JsonPropertyName("notAfter")] DateTimeOffset NotAfter,
    [property: JsonPropertyName("issuedAt")] DateTimeOffset IssuedAt,
    [property: JsonPropertyName("clientName")] string ClientName,
    [property: JsonPropertyName("revokedAt")] DateTimeOffset? RevokedAt,
    [property: JsonPropertyName("revocationReason")] string? RevocationReason,
    [property: JsonPropertyName("certificatePem")] string CertificatePem,
    [property: JsonPropertyName("chainPem")] string ChainPem,
    [property: JsonPropertyName("metadata")] JsonElement? Metadata)
{
    public static CertificateRecordDto From(IssuedCertificateRecord record) => new(
        record.SerialNumber,
        record.FingerprintSha256,
        record.Profile,
        record.Cn,
        record.Subject,
        record.Status.ToString(),
        record.NotBeforeUtc,
        record.NotAfterUtc,
        record.IssuedAtUtc,
        record.ClientName,
        record.RevokedAtUtc,
        record.RevocationReason,
        record.CertificatePem,
        record.ChainPem,
        record.MetadataJson is null ? null : JsonSerializer.Deserialize<JsonElement>(record.MetadataJson));
}

public sealed record RevokeRequestDto(
    [property: JsonPropertyName("reason")] string? Reason,
    [property: JsonPropertyName("note")] string? Note);

public sealed record AuthorizationEntryDto(
    [property: JsonPropertyName("cn")] string? Cn,
    [property: JsonPropertyName("validUntil")] DateTimeOffset? ValidUntil,
    [property: JsonPropertyName("consumedBySerialNumber")] string? ConsumedBySerialNumber = null);

public sealed record AuthorizationsPutDto(
    [property: JsonPropertyName("profile")] string? Profile,
    [property: JsonPropertyName("entries")] List<AuthorizationEntryDto>? Entries);

public sealed record CaResponseDto(
    [property: JsonPropertyName("rootPem")] string RootPem,
    [property: JsonPropertyName("intermediatePem")] string IntermediatePem,
    [property: JsonPropertyName("chainPem")] string ChainPem);
