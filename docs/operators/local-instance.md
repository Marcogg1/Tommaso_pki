# Local Instance for Client Smoke Tests

Audience: developers of a client of this service, such as the provisioning
station's in-station PKI client (`pki_http`), who need a real instance to
call without issuing certificates from a real CA.

A local instance runs the service from source on a developer PC with:

- an **ephemeral CA**, generated in memory at every start. Nothing is signed by
  a company CA and no Key Vault is involved.
- a **SQLite** ledger in a local file, recreated at every start.
- **Entra ID** authentication against a tenant of your choice, so the client
  presents the same delegated token it would present to a real instance.
- no Azure resource of any kind.

It answers exactly as a deployed instance does (`docs/api/sign-api-contract.md`)
with the differences listed in section 5. Never use this configuration outside
a developer PC: production requires `Pki:Ca:KeyVaultKeyId` and SQL Server.

## 1. Prerequisites

- A clone of this repository and the .NET SDK pinned by `global.json`.
  The first build restores the NuGet packages, which needs network access.
- PowerShell 7 (`pwsh`).
- A tenant prepared as in `tools/entra-probe/README.md`, sections 2 and 3: the
  *Innovalift PKI API* registration (`<PARTNER: PKI API application id>`), the `access_as_user`
  scope consented to the station client, and the `pki.sign` role assigned to
  the operator who signs in to the station. Section 4 of that document is the
  quickest way to check the tenant before involving the station.
- Network access to `login.microsoftonline.com`. The service downloads the
  tenant's signing keys from there to validate tokens.

## 2. Start

From the root of the repository:

```powershell
./tools/local-instance/Start-LocalPki.ps1 -TenantId "<PARTNER: tenant id>" -PkiAppId "<PARTNER: PKI API application id>" -ClientAppId "<PROVIDER: station client id>"
```

The script sets the configuration as environment variables of its own process,
deletes the previous local ledger and runs the service in the foreground. Stop
it with Ctrl+C. Options:

| Parameter | Default | Meaning |
|---|---|---|
| `-ProfileNames` | `container-identity-slot1` | the profiles to configure, as an array or a comma-separated list. Each is EC P-256, ES256, `clientAuth`, 365 days, CN pattern `^[a-z0-9-]{1,64}$`, CN-only subject, no allowlist |
| `-ClientAppId` | required: `<PROVIDER: station client id>` | the calling application of the single client entry (the station's public client) |
| `-Role` | `pki.sign` | the app role the token must carry |
| `-RateLimitPerMinute`, `-DailyQuota` | `30`, `1000` | the client entry's limits |
| `-DatabasePath` | `%TEMP%\innovalift-pki-local.db` | the SQLite ledger, deleted at every start |
| `-Scheme` | `https` | `https` listens on `https://localhost:7225` and `http://localhost:5037`, `http` on `http://localhost:5037` only |

The client entry holds the `sign` and `read` scopes, so the smoke test can also
read back what it issued with `GET /api/v1/certificates/{serialNumber}`.

Check that it is up:

```powershell
Invoke-RestMethod http://localhost:5037/health      # Healthy
```

## 3. Pin the ephemeral CA

The issuing intermediate is new at **every start**, so a client that pins it
must re-pin after each restart. The fingerprint a client pins is the SHA-256
of the intermediate's DER (sign API contract, section 8):

```powershell
$ca = Invoke-RestMethod http://localhost:5037/api/v1/ca
$intermediate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($ca.intermediatePem)
[Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($intermediate.RawData)).ToLowerInvariant()
```

The subject of the ephemeral intermediate is `CN=Ephemeral Test Issuing CA`,
which makes it impossible to mistake for a company CA.

## 4. Point the client at it

| Setting of a `pki_http` CA entry | Value |
|---|---|
| base URL | `https://localhost:7225`, or `http://localhost:5037` if the client accepts plain HTTP on the local machine |
| scope | `api://<PARTNER: PKI API application id>/access_as_user` |
| profile | one of `-ProfileNames` |
| intermediate fingerprint | the value of section 3 |

**TLS trust.** `https://localhost:7225` is served with the ASP.NET Core
development certificate of the PC. Whether a client trusts it depends on its
TLS stack, not on this service:

- Python's standard library on Windows uses the Windows certificate store, so
  it trusts the development certificate once `dotnet dev-certs https --trust`
  has been run on that PC.
- `requests` and `httpx` use their own CA bundle and do not trust it. Give such
  a client the public development certificate as an extra trust anchor for
  this entry only. Do not set `REQUESTS_CA_BUNDLE` globally: it replaces the
  default bundle and breaks every other HTTPS call the client makes, Entra ID
  included.

The public development certificate can be exported without its private key:

```powershell
$dev = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Extensions.Oid.Value -contains "1.3.6.1.4.1.311.84.1.1" } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
Set-Content -Path "$env:TEMP\aspnet-dev-cert.pem" -Value $dev.ExportCertificatePem() -Encoding ascii
```

If the command finds no certificate, `dotnet dev-certs https` creates one.

## 5. Differences from a deployed instance

| Item | Local instance | Deployed instance |
|---|---|---|
| CA | ephemeral, new at every start | the company chain from the ceremonies (runbooks 01 and 02) |
| Ledger | SQLite file, recreated at every start | Azure SQL, kept forever |
| Errors | `ASPNETCORE_ENVIRONMENT=Development`: a `400` or a `500` carries a diagnostic body | no body (sign API contract, section 6) |
| Health | `/health/ready` checks the ledger only | the ledger and Key Vault |
| Telemetry | none | Application Insights |

Status codes, problem codes, the chain order, idempotency and the rate limit
and quota behave as on a deployed instance.

## 6. Smoke test checklist

With the station configured as in section 4 and an operator signed in:

1. A job that certifies one slot ends with the certificate issued (`201`).
2. The same job repeated returns the same serial number (`200`, idempotency).
3. The deposited chain is the leaf followed by the ephemeral intermediate, and
   it matches the pin.
4. After a restart of the local instance, without re-pinning, the client
   refuses the new chain (the pin is load-bearing).
5. An operator without the `pki.sign` role is refused before any certificate is
   issued.

Without the station, `tools/entra-probe/probe_silent_token.py` with
`--pki-base-url http://localhost:5037` checks the token against the local
instance: `422 intake_violation` means the instance accepted it.
