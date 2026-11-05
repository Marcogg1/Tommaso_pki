# Innovalift PKI Service - Sign API Contract (v1)

Status: **frozen** as version 1. Every statement below was
checked against the code and, where noted, against the running service in
the test host.

Consumers that depend on this contract: the provisioning station's
in-station PKI client (`pki_http`), and any other workload configured as a
client of an instance. Section 12 lists the change rules.

This document supersedes section 8 of the design specification
(`docs/specs/2026-09-01-pki-service-design.md`) for the routes it covers.
Where the two differ, this document describes what the service does.

## 1. Routes in scope

| Route | Purpose | Authentication | Endpoint scope |
|---|---|---|---|
| `POST /api/v1/certificates/sign` | issue a leaf certificate for a CSR | bearer token | `sign` |
| `GET /api/v1/ca` | the instance's public CA certificates, for pinning | anonymous | none |
| `GET /api/v1/certificates/{serialNumber}` | one ledger record | bearer token | `read` or `admin` |
| `POST /api/v1/certificates/{serialNumber}/revoke` | record a revocation | bearer token | `admin` |

Out of scope here, unchanged: `GET /api/v1/certificates` (ledger query),
`PUT` and `GET /api/v1/authorizations` (allowlist management) and the health
endpoints. The single-entry `POST /api/v1/authorizations` described in the
design specification is not implemented.

## 2. Conventions

- Request bodies are JSON (`Content-Type: application/json`), UTF-8.
- Successful responses are `application/json; charset=utf-8`. Error responses
  are RFC 7807 problem details (`application/problem+json`) carrying a stable
  machine-readable `code` member, except where section 6 says otherwise.
  Clients switch on the HTTP status and `code`, never on `title` or `detail`,
  which are human-readable and may change.
- Timestamps are ISO 8601 with an explicit offset, always UTC, for example
  `2026-10-07T10:55:19+00:00`.
- `serialNumber`, `fingerprintSha256`: uppercase hexadecimal, no separators.
- PEM text uses LF line endings.

## 3. Authentication and caller identity

An instance authenticates callers with an Entra ID bearer token (OIDC bearer
tokens are also supported for other identity providers). Mutual TLS is
implemented but **does not work** on the Azure Container Apps deployment,
because the ingress terminates TLS and the service does not read the
forwarded client certificate (runbook 04).

### 3.1 What the service checks in an Entra token

1. Signature and lifetime, against the keys of
   `https://login.microsoftonline.com/<tenant>/v2.0`.
2. Issuer: `https://login.microsoftonline.com/<tenant>/v2.0` (v2 token) or
   `https://sts.windows.net/<tenant>/` (v1 token), where `<tenant>` is the
   instance's single configured tenant. Tokens of any other tenant are
   refused with `401`.
3. Audience: the configured audience, in either spelling
   (`api://<application id>` or the bare application id).
4. The calling application, from `azp` (v2) or `appid` (v1), and the role
   claim (`roles`) are matched against the instance's client entries
   (`Pki:Clients`). The first entry whose `AppId` equals the calling
   application and whose `Role` is present in `roles` becomes the caller.
   No match: `403 client_not_recognized`.
5. The entry's `Scopes` must contain the route's endpoint scope, otherwise
   `403 scope_denied`. Its `Profiles` must contain the requested profile,
   otherwise `403 profile_denied`.

The delegated scope claim (`scp`) is **not** checked. The scope exists so that
a client can be granted consent to request a token for the PKI. The
authorization decision rests on the calling application and the role.

The ledger records, for every issuance, the client entry name and the
caller's object id (`oid`), so a delegated token attributes the issuance to
the signed-in operator.

### 3.2 Identity of an instance called by provisioning stations

An instance a company deploys in its own tenant, set up as in
`tools/entra-probe/README.md`:

| Item | Value |
|---|---|
| Tenant | the company's tenant |
| Audience (App ID URI) | `api://<PKI application id>` of the company's own *Innovalift PKI API* registration |
| Delegated scope | `access_as_user`, consented to the station public client by the company's administrator |
| App role | `pki.sign`, assigned to the operators allowed to certify. The registration requires assignment |
| Client entry (recommended) | `AppId` = `<PROVIDER: station client id>`, `Role` = `pki.sign`, `Scopes` = `sign` only, one profile per certified slot, limits sized as in the deployment guide |

An instance may instead accept the audience and the role of an API its callers
already hold tokens for, so that one access token serves both. The client
entry then names that API's role. Whatever role is chosen, the scopes of the
entry decide what its holders can do: an entry with `admin` lets every holder
of the role revoke certificates and replace allowlists.

## 4. `POST /api/v1/certificates/sign`

### 4.1 Request

```json
{
  "profile": "container-identity-slot1",
  "csr": "<PKCS#10 as PEM, base64 of the PEM, or base64 of the DER>",
  "metadata": { "jobId": "...", "stationId": "...", "slot": 3, "source": "station-pki-http" }
}
```

| Field | Required | Rules |
|---|---|---|
| `profile` | yes | a profile configured on the instance and listed in the caller's client entry |
| `csr` | yes | see 4.2 |
| `metadata` | no | see section 7 |

A missing or blank `profile` or `csr` is refused with `422 intake_violation`.

### 4.2 CSR requirements

- PKCS#10, as PEM (`CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST`), as
  base64 of that PEM, or as base64 of the DER.
- The signature must verify (proof of possession). An ECDSA P-256 CSR signed
  with SHA-256 (ES256) is the expected form.
- The key must be EC P-256. Every other key type or curve is refused.
- The subject must contain exactly one CN, and no multi-valued RDN.
- The CN must match the profile's `CnPattern`. The default is
  `^[a-z0-9-]{1,64}$`: lowercase letters, digits and hyphens. A Cloud ID such
  as `12345-00000001` matches.
- Subject attributes other than CN are **kept only if the profile lists them**
  in `SubjectAttributesAllowed` (`O`, `C`, `serialNumber`, `OU`, `ST`, `L`)
  and are otherwise dropped without error. The recommended profiles list
  none: **the issued leaf then carries the CN only**, and the `O`, `C` and
  `serialNumber` of the CSR are dropped.
- Extensions requested in the CSR are ignored. The CA imposes every
  extension of the leaf (4.4).
- CSR attributes are not required. No challenge password is read.

### 4.3 Responses

| Status | Meaning | Body | Headers |
|---|---|---|---|
| `201 Created` | a new certificate was issued and recorded | the response object below | `Location: /api/v1/certificates/<serialNumber>` |
| `200 OK` | idempotent hit (4.5): the live certificate already issued for this key, profile and CN | the same response object, unchanged | none added |

Response object:

| Field | Type | Content |
|---|---|---|
| `serialNumber` | string | uppercase hex, 32 characters (16 octets) |
| `fingerprintSha256` | string | SHA-256 of the leaf's DER, uppercase hex |
| `certificatePem` | string | the leaf, one PEM block, **no** trailing newline |
| `chainPem` | string | the leaf, then the issuing intermediate (see below) |
| `notBefore` | timestamp | issuance time minus 5 minutes |
| `notAfter` | timestamp | see 4.4 |
| `cn` | string | the CN, as in the CSR |
| `profile` | string | the profile, as requested |

`chainPem` is exactly `certificatePem + "\n" + <issuing intermediate PEM> +
"\n"`: **leaf first, issuing intermediate second, root excluded**, each block
followed by one LF. This is the chain file a device presents. The root is
never part of it. `GET /api/v1/ca` has a different `chainPem` (section 8) that
must not be handed to a device.

### 4.4 The issued leaf

- X.509 v3, signed by the instance's issuing intermediate with ECDSA SHA-256.
- Subject: as described in 4.2. Issuer: the intermediate's subject.
- Validity: from issuance minus 5 minutes to issuance plus the profile's
  `ValidityDays`, **clamped** to one day before the intermediate's own
  `notAfter`. When the
  intermediate is too close to expiry to issue anything usable, the request
  fails with `500` (section 6).
- Extensions, all imposed by the CA: basic constraints `CA:false` (critical),
  key usage `digitalSignature` (critical), extended key usage from the profile
  (`clientAuth` by default), subject key identifier, authority key identifier.

### 4.5 Idempotency

The idempotency key is **(profile, CN, public key)**, not the CSR bytes. When
a live certificate (status `Issued`, `notAfter` in the future) exists for the
requested profile and CN under the same public key, the service returns it
with `200` and the same body as the original `201`. In particular:

- The same CSR sent twice returns `201` and then `200` with the same
  `serialNumber`. A new CSR over the same key, same CN and same profile also
  returns `200`: a board that regenerates its CSR without changing its key is
  a retry.
- The check runs **before** the allowlist and the daily quota, so a retry
  succeeds at quota and after the allowlist entry was consumed, and it does
  not consume quota.
- The `metadata` of the retry is not stored. The ledger keeps the metadata of
  the request that issued the certificate.
- The hit is returned to any client of the instance that has access to the
  profile and presents the same key and CN, not only to the client that
  issued it.
- Two concurrent requests for the same key, profile and CN produce one
  certificate: the database's unique indexes decide, and the other request
  receives `200` with the winner's certificate.
- After the live certificate expires or is revoked, the same key, profile and
  CN issue a **new** certificate (`201`).

A different key for a CN that already has a live certificate under the same
profile is refused (`409 cn_key_mismatch`), as is a key that already has a
live certificate under another CN or profile (`409 key_already_bound`).

## 5. Order of evaluation

A request is evaluated in this order. The first failing step decides the
answer.

1. Authentication (`401`)
2. The per-client rate limit (`429 rate_limited`)
3. Body parsing (`400`, `415`)
4. Client resolution and endpoint scope (`403 client_not_recognized`,
   `403 scope_denied`)
5. Required fields (`422 intake_violation`)
6. Profile access (`403 profile_denied`)
7. Metadata size and CSR intake (`422 intake_violation`)
8. Idempotency and uniqueness (`200`, `409 cn_key_mismatch`,
   `409 key_already_bound`)
9. Allowlist, for a profile in allowlist mode (`403 cn_not_authorized`)
10. Daily quota (`429 quota_exceeded`)
11. Issuance (`201`)

## 6. Error codes

| HTTP | `code` | Retry? | Meaning |
|---|---|---|---|
| 400 | none | no | the body is not valid JSON. No defined body |
| 401 | none | after a new sign-in | no token, or the token is invalid, expired, or of another tenant or audience. No body, and a `WWW-Authenticate` header |
| 403 | `client_not_recognized` | no | the token is valid but no client entry matches the calling application **and** role. With a delegated operator token this most often means the operator does not hold the role. On an instance whose API registration requires assignment, such an operator cannot obtain a token at all and the client sees a token acquisition failure instead |
| 403 | `scope_denied` | no | the client entry lacks the route's endpoint scope |
| 403 | `profile_denied` | no | the profile is unknown on the instance or not listed in the client entry |
| 403 | `cn_not_authorized` | no | the profile is in allowlist mode and has no valid entry for the CN |
| 404 | `not_found` | no | `GET` and `revoke` only: no certificate with that serial number |
| 409 | `cn_key_mismatch` | no | the CN has a live certificate under this profile with a different key. Resolved by revoking that certificate (`admin` scope) or by signing with the original key |
| 409 | `key_already_bound` | no | the key has a live certificate under another CN or profile |
| 415 | none | no | the request is not `application/json`. No body |
| 422 | `intake_violation` | no | the request or the CSR breaks an intake rule. `detail` starts with a sub-code: `invalid_encoding`, `signature_invalid`, `key_type_rejected`, `cn_missing`, `cn_pattern_mismatch`, `subject_invalid`, `metadata_too_large`. A missing `profile` or `csr` has no sub-code. The same sub-code is also sent as a `violation` member, which clients may switch on |
| 429 | `rate_limited` | yes | the client entry's per-minute limit is exhausted (fixed one-minute window) |
| 429 | `quota_exceeded` | not before the next UTC day | the client entry's daily issuance quota is exhausted |
| 500 | none | yes | an internal failure: the ledger or Key Vault unreachable, or the issuing intermediate too close to expiry to issue. No defined body |
| 502, 503, 504 | none | yes | produced by the hosting platform, not by the service |

`Retry-After` is sent with both `429` answers, as delta-seconds rounded up and
never 0. On `429 rate_limited` it carries the seconds until the rate-limit
window reopens. On `429 quota_exceeded` it carries the seconds until the next
UTC midnight. Clients still treat the header as optional, since a proxy in
front of an instance may drop it: when it is absent, back off (for example
1, 2, 4 and 8 seconds) inside their own time budget.

## 7. `metadata`

- Optional. Any JSON value up to **1024 bytes** of UTF-8 as sent. Larger is
  refused with `422 intake_violation` (`metadata_too_large`).
- **Stored verbatim and not validated**: the service checks neither the keys
  nor the type. It is returned by `GET /api/v1/certificates/{serialNumber}`.
- It must contain **no personal data**. The caller's identity is already
  recorded by the service.
- Keys used by the station's `pki_http` client, accepted as named:

  | Key | Content |
  |---|---|
  | `jobId` | the station job that requested the certificate |
  | `stationId` | the station's identifier |
  | `slot` | the board slot the certificate is for |
  | `source` | `"station-pki-http"` |

## 8. `GET /api/v1/ca`

Anonymous. Returns the instance's public CA certificates:

| Field | Content |
|---|---|
| `rootPem` | the company root CA certificate |
| `intermediatePem` | the issuing intermediate, the issuer of every leaf |
| `chainPem` | `intermediatePem + "\n" + rootPem + "\n"`: intermediate first, then root |

**Pinning.** A client pins the issuing intermediate: the SHA-256 of the DER
encoding of `intermediatePem`, compared as hexadecimal without regard to case.
The service does not return the fingerprint. The client computes it, and an
operator confirms it out of band (for example against the intermediate
ceremony record) before recording it. A leaf is accepted when it is signed by
the pinned intermediate and the returned `chainPem` of the sign response ends
with it. That is the rule the station's `pki_http` client applies.

After an intermediate rotation (runbook 02) the pin changes. A certificate
issued before the rotation and returned again as an idempotent hit (4.5)
still carries the old intermediate in its `chainPem`.

## 9. `GET /api/v1/certificates/{serialNumber}`

Scope `read` or `admin`. `200` returns the ledger record: `serialNumber`,
`fingerprintSha256`, `profile`, `cn`, `subject`, `status` (`Issued`, `Revoked`
or `Expired`), `notBefore`, `notAfter`, `issuedAt`, `clientName`, `revokedAt`,
`revocationReason`, `certificatePem`, `chainPem`, `metadata`. `404 not_found`
otherwise. Use the serial number exactly as returned by the sign response: the
lookup is an exact match, and depending on the database collation a
lowercase serial may not be found.

## 10. `POST /api/v1/certificates/{serialNumber}/revoke`

Scope `admin`. Body:

```json
{ "reason": "keyCompromise", "note": "optional free text" }
```

`reason` is one of `keyCompromise`, `cessationOfOperation`, `superseded`,
`other`. Anything else is `400 invalid_request`. Revoking an already revoked
certificate is a no-op. `200` returns `serialNumber`, `status`, `revokedAt`,
`revocationReason` and a `note` reminding that enforcement happens in the
consuming systems. `404 not_found` for an unknown serial number.

A revocation is recorded in the ledger and unblocks re-issuance for the CN
under a new key. The service publishes no CRL or OCSP in v1, and Azure DPS and
IoT Hub do not consult it: disabling the device there is the consuming
system's action (runbook 03).

## 11. Rate limits and quotas

- Both are **per client entry**. Every caller that resolves to the same entry
  shares them: with the partner client entry of 3.2, that is every operator
  of every station of the partner's line.
- The rate limit is a fixed one-minute window over every request to
  `POST /sign` from the entry, whatever the outcome, idempotent hits and
  refusals included.
- The daily quota counts certificates issued (`201`) by the entry per UTC
  day. Idempotent hits do not count.
- Code defaults: 6 requests per minute and 100 issuances per day, applied to
  an entry that sets neither. Authenticated callers that resolve to no entry
  share one bucket of 10 requests per minute before being refused `403`.
  Instances set their own values per entry (deployment guide, section 7.5).

## 12. Change rules

- Additive changes (a new optional request field, a new response member, a
  new header, a new problem `code` for a condition that previously produced
  `500`) may ship without notice to consumers, who must ignore unknown
  members.
- Any other change to the routes, fields, status codes, codes, chain order or
  idempotency rule above is a breaking change: it requires a new version of
  this document agreed with the consumers before the code merges.
