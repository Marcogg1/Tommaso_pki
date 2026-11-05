# The Revoke Tool

Audience: developers and operators who provision the same board more than
once. When a board's key store is reset, for example by flashing it again, the
board comes back with the same Cloud ID and a new key, and the station is
refused `409 cn_key_mismatch`: the Cloud ID still has a live certificate under
the old key. That certificate has to be revoked before the board can be
certified again. The revoke tool does this for one Cloud ID per run, shows
what it is about to revoke, asks for two confirmations, and reads the ledger
back to prove the result.

The tool signs in to Entra ID itself. It needs no Azure CLI and, as the
published executable, no .NET installation.

> **Not yet proven.** The sign-in path below follows the service's
> authorization rules (sign API contract, section 3) but has not yet been run
> against a real instance. Rehearse it on a test instance before the first
> production batch.

## 1. Before the first run

### 1.1 On the instance, once

The instance's operator sets up the admin caller described in
`docs/operators/operations.md`, section 2.3: the `pki.admin` app role on the
*Innovalift PKI API* registration, the Azure CLI's public client authorized
for the API, and a client entry with the `read` and `admin` scopes. The same
setup serves the tool.

### 1.2 For each person who runs the tool

The person's account needs the `pki.admin` role on the *Innovalift PKI API*
registration (*Enterprise applications > Innovalift PKI API > Users and
groups*). Without it, the instance answers `403 client_not_recognized`.

### 1.3 The four values

The tool has no default instance and no default sign-in. It needs:

| Value | Option | Configuration key | Where it comes from |
|---|---|---|---|
| The instance's address | `--base-url` | `baseUrl` | `https://` followed by the instance's host name, no path |
| The PKI API application id | `--pki-app-id` | `pkiAppId` | the *Innovalift PKI API* registration (deployment guide, section 7) |
| The tenant | `--tenant` | `tenantId` | the instance's tenant, as its id or a domain such as `contoso.onmicrosoft.com` |
| The public client id | `--client-id` | `clientId` | see section 1.4 |

The tenant must be the instance's own. A multi-tenant alias such as
`organizations` is refused, because the token would then be issued by the
account's home tenant, which the instance does not trust.

### 1.4 Which client id

**Recommended: the Azure CLI's public client, `04b07795-8ddb-461a-bbee-02f9e1bf7b46`.**
It is the same in every tenant, and section 1.1 already authorizes it on the
PKI API and gives it a client entry. No new registration is needed. The tool
uses it only as the application it signs in through: the Azure CLI itself is
not involved.

**Alternative: a public client of your own.** Use one when your tenant's
policy prefers its own registrations.

1. Register a new application, single tenant, for example
   `<PARTNER: name> PKI revoke tool`.
2. Under *Authentication*, add the platform *Mobile and desktop applications*
   with the redirect URI `http://localhost`, and set *Allow public client
   flows* to *Yes*.
3. On the *Innovalift PKI API* registration, under *Expose an API >
   Authorized client applications*, add the new application id for the
   `access_as_user` scope.
4. Add a client entry for it, as in `docs/operators/operations.md`,
   section 2.3, step 3, with the next free index, the name `pki-revoke-tool`
   and the new application id as `Auth__AppId`. Upload the new secure file and
   run the pipeline.

## 2. Getting the tool

### 2.1 The published executable

Every run of the build pipeline publishes an artifact named **`revoke-tool`**
with two files:

- `Innovalift.Pki.RevokeTool.exe`: self-contained for 64-bit Windows, no .NET
  installation needed.
- `SHA256SUMS.txt`: its SHA-256, recorded by the same pipeline run.

Download the artifact from the run's page (*Related > Published*), or with the
Azure DevOps extension of the Azure CLI:

```powershell
az pipelines runs artifact download --run-id <PARTNER: pipeline run id> `
    --artifact-name revoke-tool --path .\revoke-tool
```

Check the executable against `SHA256SUMS.txt` before the first run:

```powershell
$Expected = (Get-Content .\revoke-tool\SHA256SUMS.txt).Split(' ')[0]
$Actual = (Get-FileHash .\revoke-tool\Innovalift.Pki.RevokeTool.exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($Actual -ne $Expected) { throw "The executable does not match SHA256SUMS.txt. Do not run it." }
```

### 2.2 From the sources

On any operating system with the .NET SDK named in `global.json`, from a
clone of this repository:

```powershell
dotnet run --project tools/revoke/Innovalift.Pki.RevokeTool -- --cn "<PARTNER: the board's Cloud ID>" --report-only
```

Everything after `--` goes to the tool. The rest of this page writes
`revoke-tool` for either form.

## 3. The configuration file

Put the four values of section 1.3 in `%USERPROFILE%\.innovalift-pki\revoke.json`
(on macOS and Linux, `~/.innovalift-pki/revoke.json`) so that each run needs
only the Cloud ID:

```json
{
  "baseUrl": "https://<PARTNER: the instance's host name>",
  "pkiAppId": "<PARTNER: PKI API application id>",
  "tenantId": "<PARTNER: tenant id or domain>",
  "clientId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
}
```

An option on the command line wins over the file. `--config <file>` reads
another file, for example one per instance.

## 4. Running it

### 4.1 Signing in

On the first run the tool prints a line such as:

```text
To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD1234 to authenticate.
```

Open the page in any browser, on this PC or another device, enter the code
and sign in with the account that holds `pki.admin`. The tool then prints the
account it acts as, and never the token.

The sign-in is cached, encrypted, in `%USERPROFILE%\.innovalift-pki`, so the
next runs do not ask again until it expires. On Windows the cache is
protected with DPAPI for the signed-in Windows user, on macOS it is kept in
the keychain, on Linux in the keyring. It is never written in plain text:
where no encrypted store exists, the tool says so and the sign-in lasts for
that run only.

| Option | Effect |
|---|---|
| `--auth device-code` | the default, as above |
| `--auth interactive-browser` | signs in with this PC's browser instead. Use it when the tenant blocks the device code flow, which a Conditional Access policy can do |
| `--auth az-cli` | uses the account already signed in with `az login`, for operators who prefer the Azure CLI. `--client-id` is not used, and `--tenant`, when given, makes the Azure CLI issue the token from that tenant |
| `--logout` | forgets the cached sign-in. Run it before signing in as another account |

### 4.2 Report first

```powershell
revoke-tool --cn "<PARTNER: the board's Cloud ID>" --report-only
```

The tool names the instance, the account and the Cloud ID, then lists every
certificate the ledger holds for that Cloud ID, each with what a run would do
to it:

| Action | Meaning |
|---|---|
| `REVOKE` | live, issued before the cutoff: a run revokes it |
| `KEPT (issued after the cutoff)` | live, but issued after the cutoff (section 4.4) |
| `KEPT (another profile)` | live under a profile other than `--profile` |
| `KEPT (issue time unreadable)` | live, but the ledger's issue time cannot be read, so the tool cannot place it against the cutoff |
| `history` | already revoked or expired |

Nothing is changed. The exit code is 3 when there is something to revoke and
0 when there is not.

### 4.3 Revoking

```powershell
revoke-tool --cn "<PARTNER: the board's Cloud ID>"
```

The tool prints the same table, then, before asking anything, an explanation
that names the instance and the account in one line, and says what revoking
does and does not do:

- The instance records each certificate as revoked, and the next provisioning
  of the board gets a new certificate.
- It does not stop the board. Azure DPS, IoT Hub and any other system that
  trusts the certificate keep accepting it until they are told otherwise
  (runbook 03). The instance publishes no CRL and no OCSP.
- It cannot be undone.

It then asks twice:

```text
Revoke 1 certificate(s) of <Cloud ID>? [y/N]:
Type the Cloud ID to confirm:
```

Any answer other than `y` or `yes` to the first question, or a Cloud ID typed
differently from `--cn`, cancels the run with nothing changed. The
confirmations must be typed at a console: with redirected input the tool
refuses to revoke.

After revoking, the tool reads the ledger again and prints `Verified` when
every certificate it revoked shows as revoked and none issued before the
cutoff is still live. Then repeat the station job for the board: it gets a
new certificate.

### 4.4 The cutoff

Only certificates issued before the cutoff are revoked. By default the cutoff
is the instance's own clock when the tool starts, read from its first answer.
A certificate issued while the tool waits for its confirmations, for example
because the line provisioned the board again in the meantime, is therefore
never revoked.

`--issued-before <time>` sets the cutoff explicitly. The time needs an offset,
for example `2026-10-26T08:00:00+01:00` or `2026-10-26T07:00:00Z`, because the
ledger records issue times in UTC. The tool refuses a cutoff in the future,
and refuses an explicit cutoff when this PC's clock and the instance's differ
by more than 60 seconds.

### 4.5 Profiles

By default the tool revokes the live certificates of the Cloud ID under every
profile together, which is what a board provisioned again needs.
`--profile <profile>` limits the run to one profile.

`--reason` records why: `superseded` (the default), `keyCompromise`,
`cessationOfOperation` or `other`.

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | revoked and verified, or nothing to revoke |
| 1 | failed: a refusal by the instance, a failed verification, a network or sign-in failure, or an interruption |
| 2 | a usage or configuration error, a refused cutoff, or input that is not a console |
| 3 | `--report-only`, and at least one certificate would be revoked |
| 4 | cancelled at a confirmation, nothing changed |

## 6. When it refuses

Every refusal is one line on the error output that ends with `code=<code>`.

| Code | Meaning and remedy |
|---|---|
| `sign_in` | no token was issued. Check `--tenant` and `--client-id`, and that the PKI API authorizes that client (section 1.4). With `--auth az-cli`, sign in with `az login` first |
| `unauthorized` | the instance refused the token (`401`): it was issued for another tenant or audience. Check `--tenant` and `--pki-app-id` |
| `client_not_recognized` | the account does not hold `pki.admin`, or the instance has no client entry for the client id (section 1) |
| `scope_denied` | the client entry lacks the `read` or `admin` scope |
| `redirect` | the instance answered with a redirect, which the tool never follows: the token is sent to the configured address only. Check `--base-url` |
| `future_cutoff`, `clock_skew` | the explicit cutoff is refused (section 4.4). Leave `--issued-before` out to use the instance's clock |
| `no_server_clock` | the instance's answer carried no time, so the cutoff cannot be checked. Nothing was revoked |
| `not_interactive` | input is redirected, so the confirmations cannot be typed. Nothing was revoked |
| `verification_failed` | the ledger read after revoking still shows a certificate as live or not revoked. Run the tool again with `--report-only` to see the ledger |
| `unreachable`, `timeout` | the instance did not answer |

If a run is interrupted with Ctrl+C, whatever was revoked before the
interruption stays revoked. Run the tool again to see the ledger.
