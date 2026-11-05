using System.Text;
using Innovalift.Pki.Core.Configuration;
using Microsoft.Extensions.Configuration;

namespace Innovalift.Pki.Tests.Configuration;

public class OptionsBindingTests
{
    private const string SampleJson = """
        {
          "Pki": {
            "Profiles": {
              "device-cloud-identity": {
                "KeyType": "EC-P256",
                "SignatureAlgorithm": "ES256",
                "ValidityDays": 365,
                "Eku": ["clientAuth"],
                "CnPattern": "^[a-z0-9-]{1,64}$",
                "SubjectAttributesAllowed": [],
                "PreAuthorization": "none"
              },
              "container-identity": {
                "ValidityDays": 180,
                "SubjectAttributesAllowed": ["O", "C", "serialNumber"],
                "PreAuthorization": "allowlist"
              }
            },
            "Clients": [
              {
                "Name": "backend-workload",
                "Auth": { "Type": "entra", "AppId": "11111111-2222-3333-4444-555555555555", "Role": "pki.sign" },
                "Profiles": ["device-cloud-identity", "container-identity"],
                "RateLimitPerMinute": 30,
                "DailyQuota": 500,
                "Scopes": ["sign", "read", "admin"]
              },
              {
                "Name": "station-contractor-01",
                "Auth": { "Type": "mtls", "Thumbprint": "AABBCC" },
                "Profiles": ["container-identity"]
              }
            ],
            "Ca": {
              "RootPem": "-----BEGIN CERTIFICATE-----root-----END CERTIFICATE-----",
              "IntermediatePem": "-----BEGIN CERTIFICATE-----int-----END CERTIFICATE-----",
              "KeyVaultKeyId": "https://kv.vault.azure.net/keys/int-ca/1"
            }
          }
        }
        """;

    private static PkiOptions Bind()
    {
        var config = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(SampleJson)))
            .Build();
        return PkiConfigurationLoader.Load(config);
    }

    [Fact]
    public void Binds_profiles_with_explicit_and_default_values()
    {
        var options = Bind();

        Assert.Equal(2, options.Profiles.Count);
        var cloud = options.Profiles["device-cloud-identity"];
        Assert.Equal("EC-P256", cloud.KeyType);
        Assert.Equal(365, cloud.ValidityDays);
        Assert.Equal(["clientAuth"], cloud.Eku);
        Assert.Equal(PreAuthorizationMode.None, cloud.PreAuthorization);
        Assert.Empty(cloud.SubjectAttributesAllowed);

        var container = options.Profiles["container-identity"];
        Assert.Equal("EC-P256", container.KeyType); // default
        Assert.Equal(180, container.ValidityDays);
        Assert.Equal(["O", "C", "serialNumber"], container.SubjectAttributesAllowed);
        Assert.Equal(PreAuthorizationMode.Allowlist, container.PreAuthorization);
    }

    [Fact]
    public void Binds_clients_with_auth_mapping_and_defaults()
    {
        var options = Bind();

        var backend = options.Clients[0];
        Assert.Equal("backend-workload", backend.Name);
        Assert.Equal("entra", backend.Auth.Type);
        Assert.Equal("11111111-2222-3333-4444-555555555555", backend.Auth.AppId);
        Assert.Equal("pki.sign", backend.Auth.Role);
        Assert.Equal(30, backend.RateLimitPerMinute);
        Assert.Equal(500, backend.DailyQuota);
        Assert.Equal(["sign", "read", "admin"], backend.Scopes);

        var station = options.Clients[1];
        Assert.Equal("mtls", station.Auth.Type);
        Assert.Equal("AABBCC", station.Auth.Thumbprint);
        Assert.Equal(6, station.RateLimitPerMinute);   // default
        Assert.Equal(100, station.DailyQuota);         // default
        Assert.Equal([ClientScopes.Sign], station.Scopes); // default sign-only
    }

    [Fact]
    public void Binds_ca_options()
    {
        var options = Bind();

        Assert.Contains("root", options.Ca.RootPem);
        Assert.Contains("int", options.Ca.IntermediatePem);
        Assert.Equal("https://kv.vault.azure.net/keys/int-ca/1", options.Ca.KeyVaultKeyId);
    }
}
