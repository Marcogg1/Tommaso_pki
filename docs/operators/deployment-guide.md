# Innovalift PKI Service - Per-Company Deployment Guide

Audience: the operations team of a company deploying **its own** instance
(spec P1: one codebase, one instance per company, no shared instance), in its
own Entra tenant and Azure subscription. Nothing in this guide assumes access
to another company's tenant, subscription or pipeline. Read the design
specification for the rationale. This guide is the "how".

Companion documents:

- `docs/operators/it-manager-guide.md`: the Entra work of this guide in the
  order your IT manager meets it, with the hand-offs between the IT manager,
  the platform engineer and the station maintainer.
- `docs/api/sign-api-contract.md`: what the service answers, and the identity
  it accepts.
- `docs/runbooks/01` to `03`: the root and intermediate ceremonies and the
  wiring of the systems that trust your chain.
- `tools/entra-probe/README.md`: the exact Entra steps for the provisioning
  station's callers, and a probe that checks them.
- `docs/operators/operations.md`: revocation, rotation and monitoring of a
  running instance.
- `docs/operators/station-ca-entry.md`: the provisioning station's CA entry
  for an instance.
- `docs/operators/revoke-tool.md`: revoking the certificates of a board that
  is provisioned again.
- `docs/operators/local-instance.md`: a local instance for client tests.

## How to read this guide

Every command is PowerShell 7 with the Azure CLI. Two kinds of value appear
in angle brackets:

- `<PARTNER: ...>`: a value your company chooses or reads from its own tenant
  and subscription.
- `<PROVIDER: ...>`: a value the platform provider gives you with the
  provisioning station. It is also in the station's configuration.

Set the values of your instance once per PowerShell session. Every later
command uses these variables, and `<prefix>` in the text stands for
`$Prefix`:

```powershell
$Prefix   = "<PARTNER: name prefix, 3 to 20 lowercase letters, digits or hyphens>"
$Location = "<PARTNER: Azure region, for example westeurope>"
$Registry = "<PARTNER: container registry name, 5 to 50 letters and digits>"
$Version  = "<PARTNER: image tag, for example the release version>"
$Rg  = "$Prefix-rg"
$Sql = "$Prefix-sql"
$App = "$Prefix-app"
```

## 1. What you will end up with

- A dedicated resource group holding: a container registry, a Key Vault
  (purge-protected), Azure SQL (the issuance ledger, on the Basic tier by
  default), a Container App running the service with a managed identity that
  can only *sign* with the vault key, Application Insights with an
  abnormal-issuance alert, and a delete lock (spec section 4).
- Your company's own two-level chain: an offline root and a Key Vault
  intermediate (spec section 3). No other company can issue certificates your
  systems trust (spec P2).
- An *Innovalift PKI API* registration in your Entra tenant, through which the
  provisioning station's operators obtain the token the service accepts.

## 2. Prerequisites

### 2.1 Azure subscription

- A **paid** subscription. Azure Container Registry pauses ACR Tasks on
  subscriptions funded by free credits (free trial, student and promotional
  credits), and `az acr build` then fails with `TasksOperationsNotAllowed`.
  Section 4 gives the alternative with Docker.
- On the resource group: **Owner**, or Contributor together with User Access
  Administrator. The template creates role assignments and a delete lock,
  which Contributor alone cannot do. Creating the resource group needs
  Contributor on the subscription.
- The resource providers the template uses, registered once per subscription:

  ```powershell
  foreach ($ns in "Microsoft.App", "Microsoft.ContainerRegistry", "Microsoft.KeyVault",
                  "Microsoft.Sql", "Microsoft.OperationalInsights", "Microsoft.Insights",
                  "Microsoft.ManagedIdentity") {
      az provider register --namespace $ns
  }
  ```

- A region that offers Azure Container Apps and Azure SQL Database to your
  subscription. Some regions refuse new SQL servers for new subscriptions
  (`RegionDoesNotAllowProvisioning`). If the deployment fails with that error,
  choose another region or ask Azure support for capacity.

### 2.2 Entra ID

- A security group for SQL administration (`sqlEntraAdminGroupObjectId`). Its
  members apply migrations (section 5). If a pipeline applies them, its service
  principal must be a member too (section 3.2, step 3). An operator who
  applies migrations by hand must be a member as well. To create the group and
  add yourself:

  ```powershell
  $SqlAdminGroupName = "<PARTNER: SQL admin group name>"
  $SqlAdminGroupId = az ad group create --display-name $SqlAdminGroupName `
      --mail-nickname $SqlAdminGroupName --query id -o tsv
  az ad group member add --group $SqlAdminGroupId `
      --member-id (az ad signed-in-user show --query id -o tsv)
  ```

  If the group already exists, read its id instead:

  ```powershell
  $SqlAdminGroupId = az ad group show --group $SqlAdminGroupName --query id -o tsv
  ```

  `$SqlAdminGroupName` and `$SqlAdminGroupId` are the
  `sqlEntraAdminGroupName` and `sqlEntraAdminGroupObjectId` of your
  parameters file (section 3.1).
- An administrator able to register applications and grant consent
  (Application Administrator or Cloud Application Administrator) for
  sections 2.5 and 7.4, and for the pipeline's service connection
  (section 3.2, step 3): its automatic set-up registers an application in
  your tenant, which fails with insufficient privileges where users may not
  register applications. The person who creates the service connection then
  needs one of these roles. Otherwise the administrator registers the
  application, and the service connection is created with the manual
  workload identity federation option on that registration.
- Your tenant set up for the provisioning station's own sign-in: the consent
  to the station application and the station roles assigned to the people who
  sign in. The station's partner guide, which the platform provider supplies
  with the station, describes this set-up. It is independent of this service,
  but every station job, and the probe of section 8, fails without it. To
  check it, run the pre-check of `tools/entra-probe/README.md`, section 4.

### 2.3 Tools

- A copy of this repository: imported into your Azure DevOps project when the
  pipeline deploys the instance (section 3.2), or cloned when you deploy by
  hand (section 3.3). Your parameters file stays outside it (section 3.1).
- Azure CLI.
- The .NET SDK pinned by `global.json`, for migrations, the SQL bootstrap tool
  and, if you do not run the pipeline, to publish the ceremony tools. The
  offline steps of the ceremonies need no SDK: they run self-contained
  binaries (runbooks 01 and 02). The online steps of runbook 02 are written as
  `dotnet run` from a clone, and need it.
- Docker, only if ACR Tasks are not available to you (section 4).
- Python 3.11 or later with the `msal` package, for the token probe
  (`tools/entra-probe/README.md`, section 4).

### 2.4 Azure DevOps

Only for the pipeline (section 3.2). You run the pipeline in an Azure DevOps
organisation and project of your own, on a copy of this repository imported
there.

- **Microsoft-hosted parallelism.** Every job of the pipeline runs on a
  Microsoft-hosted `ubuntu-latest` agent. A new Azure DevOps organisation has
  no hosted parallel job until Microsoft grants one: until then every run
  stays queued, or fails with "No hosted parallelism has been purchased or
  granted". Request the free grant for private projects at
  <https://aka.ms/azpipelines-parallelism-request> (the answer takes a few
  business days), or buy a Microsoft-hosted parallel job under *Organization
  settings > Billing*. Do this first: it is the longest wait of the whole
  deployment.
- **Permissions.** Project Administrator on the project, to create the
  service connection, the library items, the environment and the pipeline.
- **Fixed names.** The pipeline expects the names below exactly, and the
  repository's own tests check the variable group and the secure file. Create the items with these
  names, and do not edit `azure-pipelines.yml` in your copy: a copy that
  carries no change of its own takes every later release as it is
  (section 3.2, step 10).

  | Item | Name |
  |---|---|
  | Variable group | `pki-instance` |
  | Secure file | `pki-instance.parameters.json` |
  | Environment | `pki-production` |
  | Pipeline YAML | `/azure-pipelines.yml` |

### 2.5 The Innovalift PKI API registration

Register the *Innovalift PKI API* application in your tenant **before** you
write the parameters file: its application id goes into the file
(section 3.1, step 4), and the service validates every token against it. Follow
`tools/entra-probe/README.md`, section 2, steps 1 to 6, and record:

```powershell
$TenantId = "<PARTNER: tenant id>"
$PkiAppId = "<PARTNER: PKI API application id>"
```

The role assignments (step 7 of that section) and the consent of the station
client (its section 3) belong to section 7.4 and can wait until the
ceremonies are done.

### 2.6 Names

`namePrefix` (3 to 20 characters) names every resource:
`<prefix>-kv`, `<prefix>-sql`, `<prefix>-app`, `<prefix>-id` and so on. Three of
the names are **globally unique** across Azure, so choose a prefix of your
own:

| Resource | Rule |
|---|---|
| Key Vault `<prefix>-kv` | 3 to 24 characters, globally unique. With purge protection, a deleted vault's name stays reserved for 90 days |
| SQL server `<prefix>-sql` | globally unique (it becomes a DNS name) |
| Container registry (`containerRegistryName`) | 5 to 50 letters and digits, no hyphen, globally unique |

## 3. Deploy the Azure footprint

### 3.1 Prepare your parameters file

The template reads every instance value from one parameters file. That file is
**yours** and stays **outside the repository**: the repository carries only
`iac/main.parameters.example.json`, and `.gitignore` refuses any other
`iac/*.parameters.json`. Nobody commits an instance's configuration, so nobody
needs a copy with changes of its own to deploy an instance.

1. Copy `iac/main.parameters.example.json` to a file of your own, outside the
   repository, named `pki-instance.parameters.json`.
2. Fill in `namePrefix`, `containerImage` (`<PARTNER: registry>.azurecr.io/innovalift-pki:<PARTNER: tag>`),
   `containerRegistryName`, `sqlEntraAdminGroupObjectId`,
   `sqlEntraAdminGroupName` and `abnormalIssuanceThreshold` (section 7.5).
3. Leave `keyVaultKeyId`, `rootPem` and `intermediatePem` **empty**. They are
   filled after the ceremonies (runbook 02, step 5).
4. In `instanceEnv`, keep only the `Authentication__Entra__*` entries for the
   first deployment, and **no client entries**. They take `$TenantId` and
   `api://$PkiAppId` from the registration of section 2.5. With an empty
   `keyVaultKeyId` the service runs in bootstrap mode, on an ephemeral
   in-memory CA that changes at every restart. Without client entries nobody
   can sign against it. The example file also shows the target profile and
   the station's client entry: take them out for now, and add them back after
   the ceremonies (section 7).

Nothing in this file is secret, and nothing anywhere in this deployment is: the
service reaches SQL and Key Vault with its managed identity, and the pipeline
signs in with workload identity federation. The values are visible in the
Azure deployment history. Keep the file where your team keeps operational
records, and treat every change to it as a change to the instance.

### 3.2 Option A - pipeline

`azure-pipelines.yml` runs on every commit to `main`, and on demand:

- build and test;
- a read-only what-if of the instance against your parameters (every run);
- registry deploy (`iac/acr.bicep`), `az acr build`, footprint deploy
  (`iac/main.bicep`), on `main` only;
- explicit EF migrations and the idempotent SQL user bootstrap
  (`tools/sql-bootstrap`), on `main` only.

Every stage is safe to re-run, and unchanged infrastructure is a no-op. The
pipeline takes nothing that identifies your instance from the repository.

Do the steps below **in this order**, in the Azure DevOps project of
section 2.4. The pipeline needs the variable group, the secure file and the
environment from its very first run: a run that does not find the variable
group fails before any stage starts ("Variable group was not found or is not
authorized"), and a run that does not find the environment creates it
**without** an approval check (step 7).

1. **Resource group.** The pipeline does not create it:

   ```powershell
   az group create --name $Rg --location $Location
   ```

2. **Container registry, once.** The what-if of the Validate stage runs before
   the Deploy stage, and the template refers to the registry as an existing
   resource. Create the registry once by hand, from a clone of the repository,
   so that the first what-if finds it. The Deploy stage deploys the same
   template on every run, which is then a no-op:

   ```powershell
   az deployment group create --resource-group $Rg `
       --template-file iac/acr.bicep --parameters registryName=$Registry
   ```

3. **Service connection.** *Project settings > Service connections > New
   service connection > Azure Resource Manager*, with an automatic app
   registration and workload identity federation as its credential, scope
   level *Subscription*, your subscription and the resource group of step 1.
   Scoping it to the resource group keeps its service principal off the rest
   of the subscription. Leave *Grant access permission to all pipelines*
   cleared: step 9 authorizes this pipeline only. Then open the new
   connection's details, follow the link to its app registration, record the
   application (client) id, and give the service principal what the template
   and the Migrate stage need: Owner on the resource group (the template
   creates role assignments and a delete lock) and membership of the SQL
   admin group (section 2.2):

   ```powershell
   $PipelineAppId = "<PARTNER: application id of the service connection's service principal>"
   $PipelineSpId = az ad sp show --id $PipelineAppId --query id -o tsv
   az role assignment create --assignee-object-id $PipelineSpId `
       --assignee-principal-type ServicePrincipal --role Owner `
       --scope (az group show --name $Rg --query id -o tsv)
   az ad group member add --group $SqlAdminGroupId --member-id $PipelineSpId
   ```

4. **Repository.** *Repos > Files*: create an empty repository, then *Import*,
   with the clone URL of the Innovalift PKI repository that the platform
   provider gave you. Azure DevOps forks a repository only within one
   organisation, so the copy in yours is an import. Do not commit to this copy
   (step 10).
5. **Secure file.** *Pipelines > Library > Secure files > + Secure file*:
   upload your parameters file (section 3.1), named exactly
   `pki-instance.parameters.json`.
6. **Variable group.** *Pipelines > Library > + Variable group*, named exactly
   `pki-instance`, with these variables:

   | Variable | Value |
   |---|---|
   | `serviceConnection` | the name of the service connection of step 3 |
   | `resourceGroup` | the resource group of step 1 |
   | `namePrefix` | the same `namePrefix` as in the parameters file |
   | `acrName` | the same `containerRegistryName` as in the parameters file, and the registry of step 2 |

7. **Environment and its approval.** *Pipelines > Environments > New
   environment*, named exactly `pki-production`, resource *None*. On the new
   environment, *Approvals and checks > + > Approvals*: add the people who may
   approve a deployment of the PKI, and create the check. The Deploy stage, and
   the Migrate stage behind it, then run only after one of them approves the
   specific run. Builds, tests and the what-if always run.

   Create the environment and its check **before** the first run. If the
   pipeline runs first, Azure DevOps creates `pki-production` on its own, with
   no check, and the Deploy and Migrate stages of that run and every later
   one reach your PKI resource group without anybody approving them. If that
   happened, add the check at once, and review what the unapproved runs
   deployed.
8. **Pipeline.** *Pipelines > New pipeline > Azure Repos Git*, the repository
   of step 4, *Existing Azure Pipelines YAML file*, branch `main`, path
   `/azure-pipelines.yml`. Choose *Save* from the menu of the *Run* button: do
   not run it yet. Then rename it *PKI - Build and Deploy* (*Pipelines*, the
   pipeline's *...* menu, *Rename/move*): runbooks 01 and 02 refer to it by
   that name.

   This is the first, and for an instance the only, pipeline to create. Its
   Test stage also publishes the workstation tools (the `ceremony-tool`,
   `ceremony-tool-azure` and `revoke-tool` artifacts). Do not create a
   pipeline on `pipelines/build.yml` in this project: it runs on every commit
   to `main` as well, and would build every release a second time.
9. **First run.** *Run pipeline* on `main`. The run stops at once with "This
   pipeline needs permission to access resources before this run can
   continue": choose *View*, then *Permit* for the variable group, the secure
   file and the service connection, and later for the environment when the
   Deploy stage reaches it. Each permission is asked once. The Test and
   Validate stages then run; read the what-if output of the Validate stage.
   The Deploy stage waits for the approval of step 7. After the approval the
   footprint is deployed and the Migrate stage applies the migrations and
   creates the service's database user (section 5). The service runs in
   bootstrap mode until the ceremonies (section 3.1, step 4): continue with
   section 6.
10. **Later releases.** A copy that carries no commit of its own takes each
    new release as a fast-forward, which then runs the pipeline:

    ```powershell
    git clone "<PARTNER: clone URL of your copy>" innovalift-pki
    Set-Location innovalift-pki
    git remote add innovalift "<PROVIDER: clone URL of the Innovalift PKI repository>"
    git fetch innovalift
    git merge --ff-only innovalift/main
    git push origin main
    ```

    If `--ff-only` refuses, your copy has a commit of its own, and no longer
    takes releases as they are. Remove that commit rather than merging around
    it.

To change the instance (a profile, a client, the chain after the
ceremonies), replace the secure file with the new version and run the
pipeline. The what-if stage shows the change before anyone approves it.

`pipelines/build.yml` builds and tests, and publishes the same workstation
tools, without any of the above: no variable group, secure file, service
connection or environment. It is for a project that only builds the service,
never for the project that deploys an instance (step 8).

### 3.3 Option B - manual

```powershell
az group create --name $Rg --location $Location
az deployment group create --resource-group $Rg `
    --template-file iac/acr.bicep --parameters registryName=$Registry
az acr build --registry $Registry --image "innovalift-pki:$Version" .
az deployment group create --resource-group $Rg --template-file iac/main.bicep `
    --parameters "@<PARTNER: path of your pki-instance.parameters.json>" `
    --parameters containerImage="$Registry.azurecr.io/innovalift-pki:$Version"
```

`--parameters` points at **your** parameters file (section 3.1), outside the
repository. Keep the deployment name the template's default (`main`):
section 5 reads its outputs.

The service starts, and its readiness probe reports the database as
unreachable until section 5 is done. That is expected. If the first revision
cannot pull its image, the identity's pull permission, created by the same
deployment, had not propagated yet: run the deployment again a few minutes
later.

### 3.4 Parameter notes

- `internalOnlyIngress`: `true` removes the public endpoint, so that only
  workloads inside the Container Apps environment reach the service. An
  instance called by provisioning stations from a production line keeps
  `false`: the stations reach it over the internet and authenticate with
  Entra tokens (section 7.4).
- `sqlSkuName`: the ledger's service tier. `Basic`, the default, caps the data
  at 2 GB; `S0` (Standard) caps it at 250 GB, at a higher price. Start on
  `Basic`: section 7.5 sizes the ledger, and section 9 gives the move. A
  parameters file without this entry deploys `Basic`, so keep the entry once
  the instance has moved.
- `abnormalIssuanceThreshold`: see section 7.5.
- `alertEmailReceivers`: the addresses the abnormal-issuance alert mails, for
  example `[ "pki-alerts@contoso.example" ]`. Prefer a shared mailbox to a
  person's address: the addresses travel in your parameters file and are
  visible in the deployment history. Check that your mail filters let Azure
  Monitor's senders through. The default, an empty list, creates no action
  group, and the alert then notifies nobody (section 9).

  **Azure sends each new address a one-time passcode when the deployment saves
  the action group. Someone who reads that mailbox must confirm it within 30
  minutes, or the address receives no alerts.** If the passcode expires, open
  the action group in the portal and select *Resend*. An address already
  confirmed in your tenant is not asked again.

## 4. Build and push the image

```powershell
az acr build --registry $Registry --image "innovalift-pki:$Version" .
```

Without ACR Tasks (section 2.1), build and push with Docker:

```powershell
az acr login --name $Registry
docker build -t "$Registry.azurecr.io/innovalift-pki:$Version" .
docker push "$Registry.azurecr.io/innovalift-pki:$Version"
```

The release version is in `Directory.Build.props` (semantic version, spec
section 11) and in `docs/release-notes.md`. The pipeline tags the image with
its run's build id, and with `latest`.

## 5. Apply database migrations (explicit, never on service start)

The service **refuses** to auto-migrate (spec section 9). The pipeline's
Migrate stage does this section for you. By hand, from a workstation:

1. Sign in with an account that is a member of the SQL admin group:
   `az login`.
2. Allow your workstation through the SQL firewall. The server accepts only
   connections from Azure services by default.

   ```powershell
   $MyIp = "<PARTNER: public IP address of this workstation>"
   az sql server firewall-rule create -g $Rg -s $Sql -n operator-workstation `
       --start-ip-address $MyIp --end-ip-address $MyIp
   ```

3. Apply the migrations:

   ```powershell
   dotnet tool restore
   dotnet ef database update --project src/Innovalift.Pki.Infrastructure `
       --connection "Server=tcp:$Sql.database.windows.net,1433;Database=pki-ledger;Authentication=Active Directory Default;Encrypt=True;"
   ```

4. Create the service's database user, once per instance. The service signs in
   with its user-assigned managed identity, named `<prefix>-id`:

   ```powershell
   $IdentityClientId = az deployment group show -g $Rg -n main `
       --query properties.outputs.identityClientId.value -o tsv
   dotnet run --project tools/sql-bootstrap -- `
       --server "$Sql.database.windows.net" --database pki-ledger `
       --identity-name "$Prefix-id" --identity-client-id $IdentityClientId
   ```

   The tool is idempotent and grants `db_datareader` and `db_datawriter` only.
   The service needs no DDL rights at runtime. `--print-only` shows the T-SQL
   without connecting.

5. Remove the firewall rule. The resource group's delete lock blocks the
   deletion of child resources too, so take the lock off for the one command
   and put it back at once, as runbook 02 (step 6) does for role assignments:

   ```powershell
   az lock delete --name "$Prefix-do-not-delete" --resource-group $Rg
   az sql server firewall-rule delete -g $Rg -s $Sql -n operator-workstation
   az lock create --name "$Prefix-do-not-delete" --resource-group $Rg --lock-type CanNotDelete `
       --notes "PKI resources outlive application environments (spec section 4). Remove the lock deliberately before any teardown."
   ```

`GET /health/ready` turns healthy once the user exists.

## 6. Run the ceremonies

1. Root ceremony: runbook `docs/runbooks/01-root-ceremony.md` (offline).
2. Intermediate ceremony: runbook `docs/runbooks/02-intermediate-ceremony.md`
   (creates the non-exportable vault key and its CSR, signs it offline). Its
   prerequisites include temporary vault roles for the operator who runs it,
   which the runbook removes at its step 6. Grant them before it, as an Owner
   of the resource group:

   ```powershell
   $VaultId = az keyvault show --name "$Prefix-kv" --query id -o tsv
   $OperatorId = az ad signed-in-user show --query id -o tsv
   foreach ($role in "Key Vault Crypto Officer", "Key Vault Crypto User") {
       az role assignment create --assignee-object-id $OperatorId `
           --assignee-principal-type User --role $role --scope $VaultId
   }
   ```
3. Consumer wiring: runbook `docs/runbooks/03-consumer-wiring.md`.

Mutual TLS for station callers (runbook 04) does **not** work on Azure
Container Apps: the ingress terminates TLS and the service does not read the
forwarded client certificate. Stations authenticate with Entra tokens
(section 7.4).

## 7. Configure the instance

All configuration lives in the standard .NET configuration system:
`appsettings.json` defaults, overridden per deployment by environment
variables (`Pki__Profiles__...`). No value is a secret (section 3.1).

### 7.1 Where instance configuration lives

Instance configuration travels through the `instanceEnv` parameter of
`iac/main.bicep`: an array of `{ name, value }` objects, kept in your
parameters file (section 3.1), that the template appends verbatim to the
container app's environment. The pipeline passes that file unchanged, so a new
version of the secure file followed by an approved run is the whole delivery
path for a profile, a client or the authentication mechanism.

```jsonc
"instanceEnv": {
  "value": [
    { "name": "Authentication__Entra__TenantId", "value": "<PARTNER: tenant id>" },
    { "name": "Pki__Profiles__container-identity-slot1__ValidityDays", "value": "365" },
    { "name": "Pki__Clients__0__Name", "value": "<client name>" }
  ]
}
```

The double underscore is the .NET configuration path separator, so
`Pki__Clients__0__Name` binds to `Pki:Clients:0:Name`. Only non-secret values
belong here: the values are visible in the Azure deployment history.

**Do not set these directly on the container app.** It works until the next
deployment and then silently undoes itself: with the value absent from the
parameters file, `main.bicep` omits that environment variable
altogether and the instance goes back to having no profile, no client or no
authentication mechanism. The failure surfaces later, as callers that used to
work being answered `403 client_not_recognized` or `401`, with nothing pointing
at the deployment that caused it. This is the same trap runbook 02 records for
the chain PEMs and the Key Vault key id.

### 7.2 Reference

The configuration of an instance that certifies partner slots for provisioning
stations, written as JSON for readability. In `instanceEnv` each leaf becomes
one entry, for example `Pki__Clients__0__Auth__AppId`.

```jsonc
{
  "Pki": {
    "Profiles": {
      "container-identity-slot1": {          // one profile per certified slot
        "KeyType": "EC-P256",
        "SignatureAlgorithm": "ES256",
        "ValidityDays": 365,
        "Eku": ["clientAuth"],
        "CnPattern": "^[a-z0-9-]{1,64}$",     // the default: the board serial passes
        "SubjectAttributesAllowed": [],       // the issued leaf carries the CN only
        "PreAuthorization": "None"            // or "Allowlist" (spec section 7.4)
      }
    },
    "Clients": [
      {
        "Name": "provisioning-station",
        "Auth": { "Type": "entra", "AppId": "<PROVIDER: station client id>", "Role": "pki.sign" },
        "Profiles": ["container-identity-slot1"],
        "RateLimitPerMinute": 20,             // section 7.5
        "DailyQuota": 720,                    // section 7.5
        "Scopes": ["sign"]
      },
      {
        "Name": "pki-operators",
        "Auth": { "Type": "entra", "AppId": "<PARTNER: operator client application id>", "Role": "pki.admin" },
        "Profiles": [],
        "Scopes": ["read", "admin"]
      }
    ],
    "Ca": {
      "RootPem": "-----BEGIN CERTIFICATE-----...",
      "IntermediatePem": "-----BEGIN CERTIFICATE-----...",
      "KeyVaultKeyId": "https://<prefix>-kv.vault.azure.net/keys/intermediate-ca/<key version>"
    }
  },
  "Authentication": {
    "Entra": { "TenantId": "<PARTNER: tenant id>", "Audience": "api://<PARTNER: PKI API application id>" }
  }
}
```

`Pki:Ca` is not written in `instanceEnv`: the template builds it from the
`keyVaultKeyId`, `rootPem` and `intermediatePem` parameters. An OIDC identity
provider can be configured instead of, or beside, Entra
(`Authentication:Oidc` with `Authority` and `Audience`, and client entries of
type `oidc`).

Semantics (spec section 7.3):

- `Scopes` gate endpoint groups: `sign` for `POST /certificates/sign`, `read`
  for certificate and authorization queries, `admin` for revocation and
  allowlist management.
- `Profiles` gate which issuance policies the client may use, independently
  of scopes.
- An Entra caller is matched to the first entry whose `AppId` equals the
  token's calling application and whose `Role` the token carries
  (`docs/api/sign-api-contract.md`, section 3).
- `RateLimitPerMinute` (fixed window) and `DailyQuota` (UTC day) bound the
  blast radius of a stolen credential (spec section 7.5). An idempotent retry
  of an already issued certificate is **not** blocked by the quota (spec P9).
- Keep `SubjectAttributesAllowed` empty. The issued leaf then carries the CN
  only, and the `O`, `C` and `serialNumber` a CSR may contain are dropped
  without error. The provisioning station checks the CN and the key of the
  leaf, nothing else of the subject.

### 7.3 Slot-0 note (all companies)

"Slot 0 belongs to the platform provider" is enforced by trust topology first
(spec section 5.3): an instance other than the provider's simply must not
configure a cloud-identity profile. Levels 2 and 3 (profile and station
configuration) are UX guardrails, not the security boundary. The security
boundary is that your intermediate is not trusted by the provider's DPS.

### 7.4 Station callers: the Entra registration

The provisioning station signs its operators in with its own multi-tenant
public client (`<PROVIDER: station client id>`) and asks Entra for a
token for your PKI silently, on the operator's account. Your tenant needs,
once:

1. An *Innovalift PKI API* app registration (single tenant), with the
   Application ID URI `api://<its application id>`, a delegated scope
   `access_as_user`, an app role `pki.sign`, and *Assignment required* set on
   its enterprise application. You created it in section 2.5.
2. The role `pki.sign` assigned to the operators allowed to certify.
3. The station client consented to the `access_as_user` scope on behalf of all
   users. The portal cannot do this for an API the client does not list, so
   the grant is created with the Azure CLI.

`tools/entra-probe/README.md` gives every step, and its probe confirms that the
station's silent token is issued and carries what the service checks. Then:

- `Authentication__Entra__TenantId`: your tenant id.
- `Authentication__Entra__Audience`: `api://<PARTNER: PKI API application id>`.
- The `provisioning-station` client entry of section 7.2.

Revoking certificates and managing allowlists need a separate client entry
with the `admin` scope, for the people who operate the PKI.
`docs/operators/operations.md`, section 2.3, describes one way, not yet proven
on a real instance: a `pki.admin` role on the same registration and the Azure
CLI as the calling application. The revoke tool
(`docs/operators/revoke-tool.md`) signs in through that same client. Rehearse
a revocation before the first production batch: a `409 cn_key_mismatch`
during production is resolved by a revocation (sign API contract, section 6).

### 7.5 Sizing rate limits and quotas

Every caller that resolves to the same client entry shares its rate limit and
its quota. With the `provisioning-station` entry of section 7.2, that is every
operator of every station of your line.

| Input | Meaning |
|---|---|
| `bays` | the bays of all stations that share the entry |
| `slots` | the certified slots per board, one issuance and one profile each (at most 15: the board's key store holds 16 keys, slot 0 included) |
| `boards` | the boards certified per day, at peak |

- `RateLimitPerMinute` >= 1.5 x `bays` x `slots`. In the worst case every bay
  reaches its certificate step in the same minute. The limit counts every
  sign request, idempotent retries and refusals included.
- `DailyQuota` >= 1.2 x `boards` x `slots`. The quota counts issuances
  (`201`) per UTC day. Retries answered `200` do not count, re-issues after a
  key change do.
- `abnormalIssuanceThreshold` (sign requests in 15 minutes): above the normal
  peak, for example 1.5 x 15 x `bays` x `slots`, so that the alert means
  something other than a busy shift.
- The ledger: about 10 KB per issued certificate, so the 2 GB of the Basic
  tier hold about 200,000 certificates. At `boards` x `slots` issuances a day
  that is 200,000 / (`boards` x `slots`) days. Plan the move to Standard S0
  (section 9) well before.

Example: two stations of two bays each, two certified slots per board, 300
boards a day. `RateLimitPerMinute` >= 12, set 20. `DailyQuota` >= 720.
`abnormalIssuanceThreshold` = 180. The Basic ledger fills in about 330 days.

The code defaults, 6 requests per minute and 100 issuances per day, apply to
an entry that sets neither. Set both explicitly on every entry.

## 8. Verify

- `GET /health` returns healthy. This is the human-facing aggregate. The probes
  use `GET /health/live` (process only, liveness) and `GET /health/ready` (SQL
  and Key Vault, each check bounded at 5 seconds, readiness). The App Insights
  alert rule watches request telemetry, not the health endpoints.
- `GET /api/v1/ca` (anonymous) serves **your** chain. Compare the SHA-256 of
  the served intermediate with the `Thumbprint SHA256` line of the
  intermediate ceremony record (runbook 02, step 4):

  ```powershell
  $AppFqdn = az resource show -g $Rg -n $App --resource-type Microsoft.App/containerApps `
      --query properties.configuration.ingress.fqdn -o tsv
  $ca = Invoke-RestMethod "https://$AppFqdn/api/v1/ca"
  $intermediate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($ca.intermediatePem)
  [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($intermediate.RawData)).ToLowerInvariant()
  ```

  The ceremony record prints the same SHA-256 in upper case. Compare them
  without regard to case.

  This value is also the pin every provisioning station records: the station
  maintainer reads it from `GET /api/v1/ca` when configuring the station's CA
  entry, and records it only after confirming it against this ceremony record
  (sign API contract, section 8). A station never re-pins on its own.
- The token check: `tools/entra-probe/probe_silent_token.py` with
  `--pki-base-url "https://$AppFqdn"` answers `PASS` after a `422
  intake_violation`, which proves the service accepts the station's token
  without issuing anything.
- The station's CA entry. With the three values above (the ingress host name
  `$AppFqdn`, the scope `api://<PARTNER: PKI API application id>/access_as_user`
  of section 7.4, and the pin confirmed against the ceremony record), the
  station maintainer adds one `pki_http` entry per certified slot to the
  station's configuration, as `docs/operators/station-ca-entry.md` describes.
  The station refuses to start on an entry that breaks a rule of that page.
- The first issuance: a station job that certifies one slot returns `201`. The
  same job repeated returns `200` and the same serial number (P9 in action).

## 9. Operating notes

- **Revocation** (`POST /api/v1/certificates/{serial}/revoke`, `admin` scope)
  records a tombstone and unblocks re-issuance. Enforcement against DPS or IoT
  Hub happens in the consuming system (spec P12, runbook 03).
- **Status values**: `Issued`, `Revoked`, `Expired`. `Expired` is a tombstone
  refinement this implementation applies to stale rows during issuance, so the
  database can enforce "one live certificate per CN and per key" with filtered
  unique indexes (spec section 9 allows the refinement, and nothing is ever
  deleted, spec P10).
- **Ledger retention**: keep forever (spec P10, spec section 14, point 3:
  confirm that no conflicting data policy applies to your company). See
  section 10 for backups.
- **Ledger size**: the database runs on the tier `sqlSkuName` selects
  (section 3.4). `Basic`, the default, caps data at 2 GB. A full ledger rejects
  inserts, and issuance stops (spec P11). As a rough estimate, budget about
  10 KB per issued certificate (each row stores the leaf and chain PEMs, plus
  its audit events), which is in the order of 200,000 certificates on `Basic`
  (section 7.5). Check the actual usage periodically rather than relying on
  this figure:

  ```powershell
  az sql db list-usages -g $Rg -s $Sql -n pki-ledger -o table
  ```

  **Move to `S0` (250 GB) when the usage passes half of the cap**, between
  production batches:

  1. Set `sqlSkuName` to `S0` in your parameters file, and replace the secure
     file with the new version (section 3.2).
  2. Run the pipeline and read the what-if of the Validate stage. The line of
     `databases/pki-ledger` shows a change of `sku` and `maxSizeBytes`, and
     nothing else.
  3. Approve the Deploy stage. The move is online and typically takes less than
     five minutes. At the switch, open connections drop and the database is
     unavailable, generally for less than 30 seconds and often for only a few.
     A sign request caught by the switch fails: repeat the job.
  4. Check the result:

     ```powershell
     az sql db show -g $Rg -s $Sql -n pki-ledger --query "{sku:sku.name, tier:sku.tier, maxSizeBytes:maxSizeBytes}" -o table
     ```

  Going back to `Basic` is refused while the data use more than 2 GB.

  Never scale the database by hand: the next deployment sets it back to the
  tier in your parameters file, and fails if the data no longer fit that tier.
  Do not edit `iac/main.bicep` in your copy either: a copy with changes of its
  own stops taking releases as they are (section 3.2, step 10).
- **The abnormal-issuance alert** mails the addresses in `alertEmailReceivers`
  (section 3.4), through the action group `<PARTNER: namePrefix>-alerts`. With
  an empty list it fires in the portal and notifies nobody: review the alert
  history after every production batch. To check that an address receives, use
  *Test* on the action group in the portal. Change the list in your parameters
  file, and do not link an action group by hand: the next deployment removes
  it from the rule. Emptying the list unlinks the rule, and the action group
  stays, unused.
- **Certificates issued outside the process**: for direct-topology companies
  this remains an operational concern of the consuming systems (spec section
  7.5).
- **Delegated or offline issuance is out of scope in v1** (spec P11): if the
  service is unreachable, the line stops. The client and profile model is the
  seam where a future short-lived delegated credential would land.
- **Local development**: `docs/operators/local-instance.md` runs the service
  with an ephemeral CA and a SQLite ledger. Never set `Pki:UseEphemeralSigner`
  or the SQLite provider in production, which requires `Pki:Ca:KeyVaultKeyId`.

## 10. Backup and restore

| What | Protection | Restore |
|---|---|---|
| Ledger (Azure SQL) | automated backups with point-in-time restore over the last 7 days (the maximum on the Basic tier), and the delete lock | see below |
| Ledger, long term | none until you configure long-term retention | see below |
| Intermediate key (Key Vault) | soft delete for 90 days and purge protection. The key is non-exportable | recover a deleted key or vault within 90 days. Otherwise a new intermediate |
| Root key | the custody media and paper copies of runbook 01 | runbook 01 |
| Configuration | your parameters file, kept outside the repository (section 3.1), and the pipeline's secure file | redeploy (section 3) |
| Container App, registry, monitoring | none needed: they hold no state | redeploy (section 3) |

**Long-term retention of the ledger.** Point-in-time restore covers seven days.
The ledger is kept forever (spec P10), so configure long-term retention once,
for example monthly backups for a year and yearly backups for ten years (the
maximum):

```powershell
az sql db ltr-policy set -g $Rg -s $Sql -n pki-ledger `
    --monthly-retention P12M --yearly-retention P10Y --week-of-year 1
```

The policy is not part of the template, and a deployment does not change it.
Record it in your operations log. Long-term backups survive even the deletion
of the SQL server.

**Restoring the ledger.** A restore creates a new database on the same server.
It never overwrites the existing one. The line stops for the duration.

1. Stop the service, so that nothing is issued while the ledger is replaced.
   The rename of step 3 also needs exclusive access to the database:

   ```powershell
   $Revision = az containerapp revision list -g $Rg -n $App `
       --query "[?properties.active].name" -o tsv
   az containerapp revision deactivate -g $Rg -n $App --revision $Revision
   ```

2. Restore to a point in time before the incident:

   ```powershell
   az sql db restore -g $Rg -s $Sql -n pki-ledger --dest-name pki-ledger-restored `
       --time "<PARTNER: UTC time before the incident, for example 2026-10-07T08:00:00Z>"
   ```

   From a long-term backup, use `az sql db ltr-backup restore` instead.

3. Swap the names, connected to the server as a member of the SQL admin group
   (section 5, with the same firewall rule):

   ```sql
   ALTER DATABASE [pki-ledger] MODIFY NAME = [pki-ledger-replaced];
   ALTER DATABASE [pki-ledger-restored] MODIFY NAME = [pki-ledger];
   ```

   The service's database user lives inside the database, so the restored copy
   already has it.

4. Every certificate issued after the restore point is missing from the
   restored ledger. Reconcile them from Application Insights (the sign
   requests) and from the consuming systems before production resumes.
   Otherwise the service no longer knows that those keys and CNs are live.

5. Start the service again:
   `az containerapp revision activate -g $Rg -n $App --revision $Revision`.

**Losing the intermediate key.** A deleted key or vault is recoverable for 90
days (`az keyvault key recover`, `az keyvault recover`). Beyond that, or if the
vault's region is lost, run runbook 02 again for a new intermediate and wire
it into the consuming systems (runbook 03). Certificates already issued stay
valid for as long as the consumers keep trusting the old intermediate.
`az keyvault key backup` produces a backup that can be restored only into a
vault of the same subscription and the same Azure geography, so it does not
protect against the loss of either.
