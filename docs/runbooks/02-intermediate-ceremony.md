# Runbook 02 — Issuing Intermediate Creation

Creates the online issuing intermediate whose private key lives inside Azure
Key Vault, non-exportable, and is only ever used through the data-plane sign
operation (spec P3, §7.2, §10.2).

## Prerequisites

- The company Key Vault deployed by `iac/main.bicep` (RBAC, purge protection).
- The root ceremony completed (runbook 01): `root-ca.pem` and a custodian
  backup + passphrase available for step 4.
- Two build artifacts from your "PKI - Build and Deploy" pipeline, each with
  its own `SHA256SUMS.txt` (without the pipeline, publish both with its
  `dotnet publish` commands and record their hashes, as runbook 01 describes):
  - `ceremony-tool-azure` (`Innovalift.Pki.CeremonyTool.Azure.exe`) for the
    online steps 1–2, on a networked workstation. `dotnet run` from the repo
    works too.
  - `ceremony-tool` (`Innovalift.Pki.CeremonyTool.exe`) for the offline
    signing in step 4, hash-verified per runbook 01. This is the only binary
    that goes to the air-gapped machine: it carries no Azure SDK and needs
    no SDK to run.
- An operator account with **temporary** role assignments on the vault:
  *Key Vault Crypto Officer* (create key) and *Key Vault Crypto User* (sign
  the CSR). These grants are removed in step 6 — no human keeps standing
  crypto permissions (spec §7.2).

## Procedure

1. **Create the key (non-exportable, inside the vault):**

   ```bash
   dotnet run --project tools/ceremony/Innovalift.Pki.CeremonyTool.Azure -- create-intermediate-key --vault https://<vault>.vault.azure.net --key-name intermediate-ca
   ```

   Records the printed key id (`https://<vault>.vault.azure.net/keys/intermediate-ca/<version>`).

2. **Create the CSR over the vault key** (signed via the KV data plane — the
   same `ISigner` seam the service uses):

   ```bash
   dotnet run --project tools/ceremony/Innovalift.Pki.CeremonyTool.Azure -- create-intermediate-csr --key-id <key id from step 1> --subject "CN=<Company> Issuing CA,O=<Company>,C=<CC>" --out intermediate.csr.pem
   ```

3. Carry `intermediate.csr.pem` and a copy of the offline CeremonyTool to the
   **offline machine** together with `root-ca.pem` and the custodian's key
   backup medium.

4. **Sign offline** (~5 years, `CA:true pathlen:0`, spec §3) — on the
   air-gapped machine, with the hash-verified self-contained binary:

   ```
   .\Innovalift.Pki.CeremonyTool.exe
   ```

   Choose "Sign issuing intermediate" and answer the prompts; the tool checks
   each file exists as it is entered and shows a review screen before anything
   is signed. The options can also be passed directly:

   ```
   .\Innovalift.Pki.CeremonyTool.exe sign-intermediate --csr intermediate.csr.pem --root-cert root-ca.pem --root-key root-ca-key-backup-custodian1.p8.pem --out intermediate-ca.pem
   ```

   The tool verifies that the key matches the root certificate and that the
   CSR signature is valid before signing, and writes `ceremony-record.json`
   and `ceremony-record.txt` beside the certificate — subject, validity,
   thumbprint, issuing root, and the tool that produced it. File the printed
   copy with the ceremony records. Return the backup medium to custody.

5. **Install the certificate** in the instance configuration:
   - `Pki:Ca:IntermediatePem` = content of `intermediate-ca.pem`
   - `Pki:Ca:RootPem` = content of `root-ca.pem`
   - `Pki:Ca:KeyVaultKeyId` = key id from step 1

   Put them in the `keyVaultKeyId`, `rootPem` and `intermediatePem` parameters
   of the **instance parameters file** (deployment guide, section 3.1), upload
   the new version as the pipeline's secure file and run the pipeline, or
   deploy by hand (deployment guide, section 3.3). `main.bicep` turns the three
   parameters into the container app's `Pki__Ca__*` environment variables, and
   that file is the single source for them. All three are public: two
   certificates and a key *reference*. The private key stays in Key Vault and
   appears nowhere.

   Setting the variables directly on the container app instead works until the
   next deployment and then silently undoes itself: with the parameters still
   empty in the parameters file, `main.bicep` omits those environment variables
   altogether and the service goes back to having no chain. The failure surfaces
   later, as a service that will not start, with nothing pointing at the deploy
   that caused it.

   Then confirm against the running service, not against the configuration:

   ```bash
   curl https://<app fqdn>/health          # Healthy
   curl https://<app fqdn>/api/v1/ca       # must serve the ceremony's own certificates
   ```

   Compare the served `rootPem` with the thumbprint on the ceremony record. A
   service answering with *some* chain is not evidence it is answering with
   *yours*.

6. **Remove the temporary role assignments** granted in the prerequisites.

   The resource group carries a `CanNotDelete` lock (`main.bicep`), and that
   lock blocks *every* delete in its scope — including role assignments, which
   have nothing to do with deleting resources. Removing the grants therefore
   takes four steps, and the lock must go back immediately: between the first
   command and the last, the PKI resources are deletable.

   ```bash
   az lock delete --name <prefix>-do-not-delete --resource-group <rg>
   az role assignment delete --assignee <operator object id> --role "Key Vault Crypto Officer" --scope <vault resource id>
   az role assignment delete --assignee <operator object id> --role "Key Vault Crypto User" --scope <vault resource id>
   az lock create --name <prefix>-do-not-delete --resource-group <rg> --lock-type CanNotDelete --notes "PKI resources outlive application environments (spec section 4). Remove the lock deliberately before any teardown."
   ```

   Without the lock removed the second command fails with `ScopeLocked`, whose
   message is about deleting resources and says nothing about role assignments.
   The obvious reading is that the revocation is not allowed, and the easy way
   out is to skip it — leaving a human with permanent signing rights over the
   issuing CA. Two safeguards defeating one another is exactly how a control
   quietly stops being applied, so do not treat this step as optional.

   Verify by behaviour, not by listing: the operator must now get `Forbidden`
   from `az keyvault key list --vault-name <vault>`. The only remaining crypto
   principal on the vault must be the service's managed identity with
   *Key Vault Crypto User* (checklist item, spec §10.2).

7. Wire the consuming systems (runbook 03) and restart the service. Verify
   `GET /health` is healthy and `GET /api/v1/ca` serves the new chain.

## Rotation

Repeat this runbook before the intermediate expires (~5 years). DPS-consuming
environments then need one upload+verify of the new intermediate per
environment (spec §1.2); leaves in the field keep validating until they renew.
