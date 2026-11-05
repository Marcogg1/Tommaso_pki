# Innovalift PKI Service

Standalone certificate authority service for the companies of the Innovalift
platform. One codebase; each company deploys its own instance with its own,
fully independent trust chain (offline root, Azure Key Vault-held issuing
intermediate).

**Start here:**

- [`docs/release-notes.md`](docs/release-notes.md): what this release contains,
  what it requires, and its known gaps.
- [`docs/operators/deployment-guide.md`](docs/operators/deployment-guide.md):
  deploying an instance of your own, from an empty subscription to the first
  issued certificate.
- [`docs/operators/it-manager-guide.md`](docs/operators/it-manager-guide.md):
  the Entra set-up of your tenant and the provisioning station's connection to
  your instance, for your IT manager.
- [`docs/api/sign-api-contract.md`](docs/api/sign-api-contract.md): the API
  that clients depend on.

The design specification,
[`docs/specs/2026-09-01-pki-service-design.md`](docs/specs/2026-09-01-pki-service-design.md),
gives the rationale behind the design. Where it and the documents above
differ on how to deploy or operate an instance, the documents above apply.

## Repository layout

| Path | Content |
|---|---|
| `src/Innovalift.Pki.Core` | Domain: profiles, CSR intake, issuance, `ISigner` seam, ledger ports |
| `src/Innovalift.Pki.Infrastructure` | EF Core ledger (SQL Server migrations), Azure Key Vault signer |
| `src/Innovalift.Pki.Api` | Minimal API host: endpoints, Entra/OIDC/mTLS auth, rate limits, quotas |
| `tests/` | Unit + integration tests (`dotnet test`; Key Vault set skips without credentials) |
| `tools/ceremony/` | Ceremony tools: offline root, Key Vault intermediate, station credentials (not usable on Azure Container Apps) |
| `tools/revoke/` | Revoke tool: revokes the certificates of one Cloud ID, for boards provisioned again |
| `tools/sql-bootstrap/` | Idempotent creation of the service's database user |
| `tools/entra-probe/` | Entra set-up for the provisioning station's callers, and a probe that checks it |
| `tools/local-instance/` | A local instance for client tests |
| `iac/` | Bicep templates: container registry, Key Vault, SQL, Container App, App Insights, alerts, locks |
| `azure-pipelines.yml`, `pipelines/` | The deployment pipeline of an instance, and a build-only pipeline |
| `docs/api/` | The sign API contract |
| `docs/operators/` | Deployment, operations, the station's CA entry, the revoke tool, the local instance |
| `docs/runbooks/` | Root/intermediate ceremonies, consumer wiring, station credentials (mutual TLS, runbook 04: does not work on Azure Container Apps) |
| `docs/specs/` | The design specification |

## Quick start (development)

```bash
dotnet test
```

Run the API locally with an ephemeral in-memory CA and a SQLite ledger
(never for production):

```bash
dotnet run --project src/Innovalift.Pki.Api -- --Pki:UseEphemeralSigner=true --Pki:Database:Provider=Sqlite
```

For a configured local instance that a client can call with real Entra
tokens, see [`docs/operators/local-instance.md`](docs/operators/local-instance.md).

## Ground rules

- All code, comments, documentation and commit messages in English.
- Changes are made through pull requests in the development repository and
  reach companies as releases (`docs/release-notes.md`). A company's copy
  carries no change of its own (deployment guide, section 3.2, step 10).
- No private key material in the repository, ever (see spec §7.6).
