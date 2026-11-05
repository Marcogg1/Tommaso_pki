# Tenant and Station Set-up - IT Manager

Audience: the IT manager of a company that runs its own instance of the
Innovalift PKI, in the company's own Entra tenant. This page gives the order of
the Entra work, who owns each step, which values pass between people, and how
each step is checked. Every procedure lives in the page this one links to; this
page does not repeat it.

## 0. Who does what

| Role | Owns | Document |
|---|---|---|
| IT manager | the company's Entra tenant: registrations, roles, consent, groups | this page |
| Platform engineer | the Azure DevOps project, the pipeline and the instance | `docs/operators/deployment-guide.md` |
| Station maintainer | the provisioning station's installation and configuration | the station's partner guide, supplied by the platform provider with the station |

One person may hold several roles. The Entra steps below need the directory
role **Application Administrator** or **Cloud Application Administrator**
(deployment guide, section 2.2).

Values in angle brackets follow the deployment guide's convention
(deployment guide, *How to read this guide*):

- `<PROVIDER: ...>` comes from the platform provider with the station, and is
  also in the station's configuration: the station client id, the station
  sign-in scope and the backend application id.
- `<PARTNER: ...>` is a value of your company: from your tenant, or handed to
  you by the platform engineer.

## 1. The station's own sign-in

**When:** first, before anything else on this page. It does not depend on the
PKI.

**What:** consent to the station application in your tenant, and the station
roles for the people who sign in to the station. The station's partner guide
describes both (section 1.1 of that guide). The first sign-in to a station
also creates the station client's service principal in your tenant, which
section 5 below needs.

**Check:** the pre-check of `tools/entra-probe/README.md`, section 4. The
backend application's service principal exists in your tenant. Without it,
every later check on this page fails for a reason unrelated to the PKI.

## 2. Register the Innovalift PKI API

**When:** before the deployment. The platform engineer's parameters file
carries the application id, and the instance validates every token against it.

**What:** `tools/entra-probe/README.md`, section 2, steps 1 to 6: the
registration (single tenant), its Application ID URI, the delegated scope
`access_as_user`, the app role `pki.sign`, the token version, and *Assignment
required* on its enterprise application.

**Hand-off:** give the platform engineer the tenant id and the application id
of the registration (deployment guide, sections 2.5 and 3.1).

**Check:** the registration's Application ID URI is
`api://<PARTNER: PKI API application id>`, and *Assignment required?* reads
*Yes*.

## 3. What the platform engineer may ask you for

During the deployment, two Entra items may fall to you:

- **The SQL admin group.** A security group whose members apply the database
  migrations: the operator who applies them by hand, and the pipeline's
  service principal. Deployment guide, section 2.2, gives the commands, and
  section 3.2, step 3, adds the service principal.
- **The pipeline's service connection.** Its automatic set-up registers an
  application in your tenant. Where users may not register applications, the
  person who creates it needs one of the directory roles of section 0, or you
  register the application and the platform engineer uses the manual workload
  identity federation option (deployment guide, sections 2.2 and 3.2,
  step 3).

## 4. The people allowed to certify

**When:** once the instance is deployed and before the first station job.
New operators are added the same way at any time.

**What:** assign the role `pki.sign` on the *Innovalift PKI API* enterprise
application to each operator who runs station jobs, or to a group of them
(`tools/entra-probe/README.md`, section 2, step 7). If the station runs
machine-driven jobs under a designated line identity, that identity needs the
role too (`docs/operators/station-ca-entry.md`, section 3).

Because *Assignment required* is set (section 2), a person without the role
obtains no token for the PKI at all. The station shows the job as refused
with `auth_required` or `client_not_recognized` (section 9).

## 5. Consent of the station client to the PKI scope

**When:** after section 1 (the station client's service principal must
exist) and section 2, before the first station job.

**What:** a tenant-wide grant of the scope `access_as_user` to the station
client, made with the Azure CLI, because the portal's consent button covers
only the permissions an application lists, and the station client cannot list
an API that exists only in your tenant (`tools/entra-probe/README.md`,
section 3).

**Check:** step 3 of that section shows the grant. Do not use the portal's
*Grant admin consent* button on the station's enterprise application
afterwards: it can remove this grant (same section).

## 6. Prove it: the probe

**When:** after sections 4 and 5. Run it once without the instance, and again
with the instance's address once the platform engineer has deployed it.

**What:** `tools/entra-probe/README.md`, section 4. The probe signs in as an
operator, as the station does, and requests the PKI token silently.

**Hand-off:** the platform engineer gives you the instance's host name
(deployment guide, section 8).

**Check:**

- Without the instance: the last line reads `PASS`, with the claims that
  section lists.
- With `--pki-base-url`: `PASS` after a `422 intake_violation`, which proves
  that the instance accepts the token and issues nothing.
- Optional negative control: `tools/entra-probe/README.md`, section 5.

An `AADSTS650057` failure means the delegated-token design does not work in
your tenant. Record it and report it to the platform provider (same README,
section 6).

## 7. The station's CA entry

**When:** after the probe passes with the instance, and after the intermediate
ceremony.

**What:** the station maintainer adds one entry of kind `pki_http` per
certified slot to the station's configuration
(`docs/operators/station-ca-entry.md`, section 1; the station's partner guide,
sections 11.2 and 11.3).

**Hand-off:** the entry needs three values:

| Value | From |
|---|---|
| The instance's host name | the platform engineer (deployment guide, section 8) |
| The scope `api://<PARTNER: PKI API application id>/access_as_user` | you (section 2) |
| The pin, the SHA-256 of the issuing intermediate | the station maintainer reads it from the instance and writes it only **after** comparing it with the intermediate ceremony record, which the platform engineer keeps (`docs/operators/station-ca-entry.md`, section 2) |

**Check:** the station starts with the entry (it refuses to start on an entry
that breaks a rule), and a job that certifies one slot returns its certificate
(deployment guide, section 8).

## 8. The people who revoke (optional)

**When:** before the first production batch. A board whose key store was
reset is refused `409 cn_key_mismatch` until its old certificate is revoked.

**What:** a second app role `pki.admin` on the *Innovalift PKI API*
registration, assigned to the people who operate the PKI, and the Azure CLI's
public client authorized for the API (`docs/operators/operations.md`,
section 2.3). The platform engineer adds the matching client entry to the
instance. The revoke tool signs in through the same client
(`docs/operators/revoke-tool.md`).

This path has not yet been proven on a real instance: rehearse a revocation on
a test instance first (release notes, known gaps).

## 9. When something fails

| Symptom | Where to look |
|---|---|
| The station refuses the sign-in, or shows no role | the station's partner guide, section 5; section 1 above |
| The probe fails with an `AADSTS` code | `tools/entra-probe/README.md`, section 6 |
| The probe or a job reports `401` | the instance's `Authentication:Entra` settings: the platform engineer (deployment guide, section 7.4) |
| `client_not_recognized` | the operator's `pki.sign` role (section 4), or the instance's client entry (deployment guide, section 7.2) |
| The station does not start after the CA entry was added | `docs/operators/station-ca-entry.md`, section 1 |
| A job is refused by the instance (`CA_REJECTED`) | `docs/operators/station-ca-entry.md`, section 4; the station's partner guide, section 11.4 |

## 10. Undo

To retire an instance's Entra set-up: delete the consent grant of section 5 and
the *Innovalift PKI API* registration (`tools/entra-probe/README.md`,
section 7). Neither affects the station's own sign-in of section 1.
