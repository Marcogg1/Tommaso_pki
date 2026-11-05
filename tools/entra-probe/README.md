# Entra probe: silent PKI token through the station client

The provisioning station signs its operators in once, for the platform
provider's backend scope, with its multi-tenant public client. When a partner runs its own
instance of this service, the station's in-station PKI client (`pki_http`)
calls that instance with a second delegated token: one for the PKI API that
the partner registers in its own tenant. The station acquires that token
silently, inside a job, with no operator in front of a browser.

This folder proves that the sequence works in a given tenant before the
station depends on it. It contains:

- the Entra configuration the tenant administrator performs once
  (sections 2 and 3), which is also what a partner performs for its own
  instance.
- `probe_silent_token.py`, which reproduces the station's sequence and
  checks the result (section 4).

The probe never prints, logs or stores the access token. It prints only the
claims the PKI checks.

## 1. Values used below

| Placeholder | Meaning |
|---|---|
| `<PARTNER: tenant id>` | Directory (tenant) id of the tenant that hosts the PKI API |
| `<PARTNER: PKI API application id>` | Application (client) id of the PKI API registration, created in step 2.1 |
| `<PARTNER: operator account>` | A user of that tenant who signs in to the station |

Values the platform provider gives you with the station (they are also in the
`entra` block of the station's configuration):

| Placeholder | Meaning |
|---|---|
| `<PROVIDER: station client id>` | the station's public client id (`client_id`) |
| `<PROVIDER: station sign-in scope>` | the scope the station requests at sign-in (`backend_scope`), of the form `api://<backend application id>/access_as_user` |
| `<PROVIDER: backend application id>` | the application id inside that scope |

Fixed values:

| Item | Value |
|---|---|
| PKI delegated scope | `access_as_user` |
| PKI app role | `pki.sign` |

Every step in sections 2 and 3 is a write in the tenant's Entra directory and
is performed by an administrator of that tenant (Application Administrator or
Cloud Application Administrator is sufficient).

## 2. Register the PKI API (Microsoft Entra admin center)

1. **App registrations > New registration.** Name: `Innovalift PKI API`.
   Supported account types: *Accounts in this organizational directory only
   (single tenant)*. No redirect URI. Record the *Application (client) ID* as
   `<PARTNER: PKI API application id>`.
2. **Expose an API > Application ID URI > Add.** Accept the proposed value
   `api://<PARTNER: PKI API application id>` and save.
3. **Expose an API > Add a scope.** Scope name `access_as_user`. Who can
   consent: *Admins only*. Admin consent display name: `Request certificates
   from the Innovalift PKI`. Admin consent description: `Allows the
   application to submit certificate signing requests to the Innovalift PKI
   on behalf of the signed-in user.` State: *Enabled*.
4. **App roles > Create app role.** Display name `PKI signer`. Allowed member
   types: *Users/Groups*. Value `pki.sign`. Description: `May request device
   certificates from the Innovalift PKI.` Enable it.
5. **Manifest.** Set `requestedAccessTokenVersion` (under `api`) to `2` and
   save. The service accepts version 1 tokens as well. Version 2 is
   recommended so that the calling application appears in the `azp` claim.
6. **Enterprise applications > Innovalift PKI API > Properties.** Set
   *Assignment required?* to *Yes* and save. With assignment required, a user
   without the role cannot obtain a token for the PKI at all, instead of
   obtaining a token the PKI then refuses.
7. **Enterprise applications > Innovalift PKI API > Users and groups > Add
   user/group.** Select `<PARTNER: operator account>` (or a group of operators) and the role
   `PKI signer`. Assign.

## 3. Consent the station client to the PKI scope

The station client is registered in the platform provider's tenant and cannot list the
PKI API among its required permissions, because that API exists only in this
tenant. The portal's *Grant admin consent* button covers only the permissions
an application lists, so the grant is created directly, once, with the Azure
CLI signed in to this tenant as an administrator.

1. Sign in with a separate Azure CLI profile, so that the sign-in this
   administrator already uses for other tenants stays untouched, and
   confirm that the station client has a service principal in this tenant
   (it does once any user of the tenant has signed in to a station):

   ```powershell
   $env:AZURE_CONFIG_DIR = "$env:USERPROFILE\.azure-pki-probe"
   az login --tenant "<PARTNER: tenant id>" --allow-no-subscriptions
   $stationSp = az ad sp show --id "<PROVIDER: station client id>" --query id -o tsv
   ```

   `AZURE_CONFIG_DIR` applies to this PowerShell window only. Run every
   command of this section in the same window. If `az ad sp show` reports
   that no service principal exists, create it with
   `az ad sp create --id "<PROVIDER: station client id>"` and repeat it.

2. Grant the scope on behalf of all users of the tenant:

   ```powershell
   $pkiSp = az ad sp show --id "<PARTNER: PKI API application id>" --query id -o tsv
   az ad app permission grant --id $stationSp --api $pkiSp --scope access_as_user
   ```

3. Verify the grant:

   ```powershell
   az rest --method GET --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$stationSp'"
   ```

   The result contains a grant with `resourceId` equal to `$pkiSp`,
   `consentType` `AllPrincipals` and `scope` `access_as_user`.

Do not use the portal's *Grant admin consent* button on the station's
enterprise application afterwards. Granting tenant-wide admin consent from
the portal can replace the existing tenant-wide grants of that application
with the permissions it lists, which would remove this one. If it happens,
repeat step 2. The probe detects the loss (`consent_required`).

The tenant must also be set up for the station's own sign-in (the backend
scope consented, the provisioning roles assigned). That configuration is
unchanged by this document.

## 4. Run the probe

The probe needs Python 3.11 or later and the `msal` package
(`python -m pip install msal`, in a virtual environment of its own).

Pre-check: the probe's first step is the station's own sign-in, for the
platform provider's backend scope. It works only in a tenant already set up for the
station, which includes a service principal for the backend API. In the
window of section 3:

```powershell
az ad sp show --id "<PROVIDER: backend application id>" --query id -o tsv
```

If this reports that no service principal exists, the tenant has not been
set up for the station's sign-in yet. Complete that set-up first: a failure
of the probe's step `[1/3]` in such a tenant says nothing about the silent
PKI token.

From the root of this repository:

```powershell
python tools\entra-probe\probe_silent_token.py `
    --tenant "<PARTNER: tenant id>" --pki-app-id "<PARTNER: PKI API application id>" `
    --client-id "<PROVIDER: station client id>" `
    --login-scope "<PROVIDER: station sign-in scope>"
```

1. The probe prints a device code and a URL. Open the URL, enter the code and
   sign in as `<PARTNER: operator account>`. This is the station's sign-in, for the backend
   scope only.
2. The probe then requests a token for `api://<PARTNER: PKI API application id>/access_as_user`
   silently, from the refresh token of that sign-in, and prints the claims the
   PKI checks.

Pass: the last line reads `PASS`, and the printed claims show `tid` equal to
`<PARTNER: tenant id>`, `aud` equal to `<PARTNER: PKI API application id>`, `azp` equal to the station
client id, `roles` containing `pki.sign` and `scp` containing
`access_as_user`. The exit code is 0.

Optional, with a PKI instance configured for this tenant (an instance whose
`Authentication:Entra` names `<PARTNER: tenant id>` and `api://<PARTNER: PKI API application id>`, and whose
client entry names the station client and the role `pki.sign` with the `sign`
scope): add `--pki-base-url https://<instance>`. The probe sends a sign
request with no profile and no CSR. A `422 intake_violation` answer proves
that the instance accepts the token, and nothing is issued or recorded. Plain `http`
is accepted only for an instance on the local machine.

## 5. Negative control

A pass proves more when the same probe fails without the consent. Run the
probe once after section 3, step 1, and **before** step 2: it must fail at
`[2/3]` with an `AADSTS65001` description (no consent). Then perform steps 2
and 3 and run it again: it must pass.

## 6. Failures and their meaning

| Output | Meaning | Remedy |
|---|---|---|
| `FAIL the account signed in to tenant ...` | the operator signed in with an account of another tenant | sign in with an account of `<PARTNER: tenant id>` |
| `FAIL silent acquisition: ... AADSTS65001` | no consent of the station client to the PKI scope in this tenant | section 3, step 2 |
| `FAIL silent acquisition: ... AADSTS50105` | the operator is not assigned to the PKI API (assignment required) | section 2, step 7 |
| `FAIL silent acquisition: ... AADSTS500011` | the PKI API was not found in the tenant (wrong application id, or no service principal) | section 2, steps 1 and 2 |
| `FAIL silent acquisition: ... AADSTS65005` | the scope does not exist on the PKI API | section 2, step 3 |
| `FAIL silent acquisition: ... AADSTS650057` | Entra refuses the resource because the station client's registration does not list it, despite the grant | this is the outcome the probe exists to detect: record it and report it to the platform provider, since the delegated-token design does not work in this tenant |
| `FAIL roles does not contain pki.sign` | the role was not assigned, or the assignment has no role | section 2, step 7 |
| `FAIL PKI answered 401` | the instance's tenant or audience differs from the token | the instance's `Authentication:Entra` settings |
| `FAIL PKI answered 403 client_not_recognized` | no client entry matches the station client id and the role | the instance's `Pki:Clients` entry |

## 7. Undo

To remove what sections 2 and 3 created: delete the grant
(`az rest --method DELETE --url https://graph.microsoft.com/v1.0/oauth2PermissionGrants/<grant id>`)
and delete the *Innovalift PKI API* app registration. Neither affects the
station's own sign-in.
