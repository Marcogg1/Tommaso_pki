# Innovalift PKI - Release Notes

## 0.1.1 (beta)

The first release published to the companies of the Innovalift platform. It is
a **beta**: the service, its templates and its documents are complete for one
company to deploy an instance of its own and certify the slots of its boards
from a provisioning station, but the full path has not yet been run end to
end in a company's own tenant and subscription (see *Known gaps*). Deploy it on
a test instance first.

### Contents

- The PKI service: the sign API (`docs/api/sign-api-contract.md`), the anonymous
  CA endpoint `GET /api/v1/ca` that serves the instance's chain, revocation
  and the issuance ledger on Azure SQL.
- The Azure footprint as Bicep templates (`iac/`) and a deployment pipeline
  (`azure-pipelines.yml`) that takes the instance's configuration from the
  Azure DevOps project, never from the repository. The ledger's service tier
  is a parameter, `sqlSkuName`: `Basic` (2 GB) by default, `S0` (250 GB) when
  the ledger grows (deployment guide, section 9). The abnormal-issuance alert
  mails the addresses in `alertEmailReceivers`, empty by default (deployment
  guide, section 3.4).
- The ceremony tools and runbooks for the offline root and the Key Vault
  intermediate (`tools/ceremony/`, `docs/runbooks/01` and `02`).
- The Entra set-up for the provisioning station's callers, with a probe that
  checks it (`tools/entra-probe/`).
- The revoke tool, for boards that are provisioned again
  (`docs/operators/revoke-tool.md`).
- The deployment guide, the IT manager's guide to the tenant and station
  set-up, the operations guide, and the provisioning station's CA entry
  (`docs/operators/`).

### Requirements

- A paid Azure subscription and an Entra tenant of your own (deployment
  guide, section 2).
- For the pipeline: an Azure DevOps organisation and project of your own, with
  a Microsoft-hosted parallel job (deployment guide, section 2.4). Request it
  first: the free grant takes a few business days.
- The .NET SDK pinned by `global.json` (10.0), the Azure CLI, PowerShell 7,
  and Python 3.11 with `msal` for the token probe.
- The provisioning station's values from the platform provider: its client id
  and its sign-in scope (`<PROVIDER: ...>` in the documents), and your tenant
  set up for the station's own sign-in (deployment guide, section 2.2).

### Known gaps

- **End-to-end dry run not yet run.** No company has yet deployed this release
  in its own tenant and subscription and certified a board against it from a
  station, following only these documents. Parts of the path have been
  checked separately (the build and tests, the station's silent token in a
  test tenant, a local instance); the whole sequence has not. Report every
  step that fails or needs knowledge
  the documents do not give to the platform provider.
- **Revocation and the revoke tool not yet proven.** The admin caller
  (`docs/operators/operations.md`, section 2.3) and the revoke tool's sign-in
  have not yet been run against a real instance. Rehearse a revocation on a
  test instance before the first production batch: a `409 cn_key_mismatch`
  during production is resolved by a revocation.
- **Cross-tenant station token.** The station obtains the token for your PKI
  silently, through the platform provider's multi-tenant client. Entra may
  refuse this in some tenants (`AADSTS650057`); the probe of
  `tools/entra-probe/README.md` detects it before the station depends on it.
  Run it in your tenant before the first station job.
- **No mutual TLS on Azure Container Apps.** Station credentials over mTLS
  (runbook 04) do not work on this hosting: stations authenticate with Entra
  tokens.
- **Fixed names in the pipeline.** The variable group, the secure file and the
  environment have fixed names (deployment guide, section 2.4), and the
  pipeline runs on Microsoft-hosted agents only.
