# Operating an Instance

Audience: the team that runs an instance after the deployment guide. Commands
use the variables set in the deployment guide ("How to read this guide").
Backups and restores are in the deployment guide, section 10.

## 1. Monitoring

### 1.1 Health

| Endpoint | Meaning |
|---|---|
| `GET /health/live` | the process runs. The liveness probe |
| `GET /health/ready` | SQL and Key Vault answer, each within 5 seconds. The readiness probe: an instance that is not ready gets no traffic |
| `GET /health` | both, for people |

```powershell
$AppFqdn = az resource show -g $Rg -n $App --resource-type Microsoft.App/containerApps `
    --query properties.configuration.ingress.fqdn -o tsv
Invoke-RestMethod "https://$AppFqdn/health"
```

### 1.2 Requests

Every request is in Application Insights (`<prefix>-appi`). In the portal,
open it, then *Logs*, and run for example:

```kusto
requests
| where timestamp > ago(1d) and url endswith "/api/v1/certificates/sign"
| summarize count() by resultCode, bin(timestamp, 1h)
| order by timestamp asc
```

What to look for:

| Result code | Meaning | Action |
|---|---|---|
| `201`, `200` | issued, or a repeated job | none |
| `403` | a caller without the role, profile or scope | the operator's role assignment or the client entry |
| `409` | a key conflict, usually a board whose key store was reset | section 2 |
| `429` | rate limit or daily quota | deployment guide, section 7.5 |
| `5xx` | the ledger or Key Vault failed, or the intermediate is about to expire | `GET /health`, then the exceptions table (`exceptions` in Logs) |

### 1.3 The abnormal-issuance alert

The template creates an alert rule that fires when the sign requests of 15
minutes exceed `abnormalIssuanceThreshold`. It mails the addresses in
`alertEmailReceivers` (deployment guide, section 3.4). With an empty list, the
default, it **notifies nobody**: review its history (the alert rule in the
portal, then *History*) after every production batch.

### 1.4 Capacity and expiry

- **Ledger size**: `az sql db list-usages -g $Rg -s $Sql -n pki-ledger -o table`.
  Move to Standard S0 well before the Basic tier's 2 GB (deployment guide,
  section 9).
- **The intermediate's expiry**: every leaf is clamped to one day before the
  intermediate's `notAfter`, so as the intermediate ages new leaves get
  shorter. Rotate it (section 3.1) before its remaining lifetime falls below
  the longest `ValidityDays` of your profiles.

  ```powershell
  $ca = Invoke-RestMethod "https://$AppFqdn/api/v1/ca"
  ([System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($ca.intermediatePem)).NotAfter
  ```

- **Access**: review who holds `pki.sign` and `pki.admin` on the *Innovalift
  PKI API* enterprise application at least once a year, and whenever someone
  leaves the line.

## 2. Revocation

### 2.1 When

- A device is scrapped, lost or compromised.
- A board's key store was reset, so the same CN comes back with a new key and
  the station gets `409 cn_key_mismatch`. The old certificate must be revoked
  before the board can be certified again.

### 2.2 What it does and does not do

A revocation records a tombstone in the ledger and lets the CN be issued again
under a new key. It publishes no CRL or OCSP, and Azure DPS and IoT Hub do not
consult the ledger: disabling the device there is a separate action in the
system that trusts the certificate (runbook 03).

### 2.3 The admin caller

Revocation needs a caller whose client entry holds the `admin` scope. The
station's entry holds `sign` only, by design.

> **Not yet proven.** The path below follows the service's authorization rules
> (sign API contract, section 3) but has not yet been run against a real
> instance. Rehearse it on a test instance before the first production batch.

1. On the *Innovalift PKI API* registration, add a second app role: display
   name `PKI administrator`, value `pki.admin`, allowed member types
   *Users/Groups*. Assign it to the people who operate the PKI.
2. Under *Expose an API > Authorized client applications*, add the Azure
   CLI's public client, `04b07795-8ddb-461a-bbee-02f9e1bf7b46`, for the
   `access_as_user` scope. This lets those people call the API through that
   client: with the revoke tool (section 2.4), which signs in through it
   without needing the Azure CLI, or with `az rest`.
3. Add these entries to `instanceEnv` in the instance parameters, upload the
   new secure file and run the pipeline:

   ```jsonc
   { "name": "Pki__Clients__1__Name", "value": "pki-operators" },
   { "name": "Pki__Clients__1__Auth__Type", "value": "entra" },
   { "name": "Pki__Clients__1__Auth__AppId", "value": "04b07795-8ddb-461a-bbee-02f9e1bf7b46" },
   { "name": "Pki__Clients__1__Auth__Role", "value": "pki.admin" },
   { "name": "Pki__Clients__1__Scopes__0", "value": "read" },
   { "name": "Pki__Clients__1__Scopes__1", "value": "admin" }
   ```

### 2.4 Revoking

Use the revoke tool, `docs/operators/revoke-tool.md`. It revokes the live
certificates of one Cloud ID, shows what it is about to revoke, asks for two
confirmations, and reads the ledger back to verify. It is published by the
build pipeline as the `revoke-tool` artifact, with its SHA-256:

```powershell
.\Innovalift.Pki.RevokeTool.exe --cn "<PARTNER: the board's CN, its Cloud ID>" --report-only
.\Innovalift.Pki.RevokeTool.exe --cn "<PARTNER: the board's CN, its Cloud ID>"
```

Then repeat the station job for that board: it gets a new certificate.

The same two calls can be made by hand with `az rest`, signed in with
`az login` as a holder of `pki.admin`:

```powershell
$PkiAudience = "api://<PARTNER: PKI API application id>"
$Cn = "<PARTNER: the board's CN, its Cloud ID>"

# Find the live certificate of the CN. The status filter runs in the CLI:
# an "&" in the URL would be cut by the az command wrapper on Windows.
az rest --method get --resource $PkiAudience `
    --url "https://$AppFqdn/api/v1/certificates?cn=$Cn" `
    --query "[?status=='Issued'].{serial:serialNumber, notAfter:notAfter, profile:profile}"

# Revoke it. Reasons: keyCompromise, cessationOfOperation, superseded, other.
$Serial = "<PARTNER: serialNumber from the answer above>"
Set-Content -Path revoke.json -Value '{"reason":"superseded","note":"key store reset on the line"}'
az rest --method post --resource $PkiAudience `
    --url "https://$AppFqdn/api/v1/certificates/$Serial/revoke" `
    --headers "Content-Type=application/json" --body "@revoke.json"
```

## 3. Rotation

### 3.1 The issuing intermediate

Every five years or so, or at once if its key is suspected compromised:

1. Run runbook 02 for a new key and a new intermediate certificate.
2. Wire the new intermediate into every consuming system (runbook 03), for
   example upload and verify it on the DPS. Keep the old one there as long as
   devices carry leaves it signed.
3. Put the new `keyVaultKeyId` and `intermediatePem` into the instance
   parameters file, upload it as the pipeline's secure file, and run the
   pipeline. The what-if shows the change before the approval.
4. **At the same time, re-pin every station**: each `pki_http` entry gets the
   new `ca_fingerprint_sha256` (`docs/operators/station-ca-entry.md`,
   section 2). Until a station is re-pinned it refuses every new certificate.
   A board whose live certificate was issued under the old intermediate gets
   that certificate back on a repeated job, and the re-pinned station refuses
   it: revoke it first (section 2), then repeat the job.

### 3.2 The root

Every twenty-five years, or at once if a custody copy is suspected compromised
(runbook 01). A new root means a new intermediate under it (3.1), and every
system that trusted the old root must be given the new one.

### 3.3 Nothing else rotates

No secret exists anywhere in an instance: the service reaches SQL and Key
Vault with its managed identity, the pipeline signs in with workload identity
federation, and the stations use delegated tokens. The PKI API registration
has no client secret. The Key Vault key is rotated only by runbook 02, never
with the vault's own key rotation, which would leave the intermediate
certificate bound to the old key.
