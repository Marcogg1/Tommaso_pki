# Innovalift PKI Service — Design Specification

| | |
|---|---|
| **Product name** | Innovalift PKI Service |
| **Repository** | `innovalift-pki` (this repository) |
| **Tech stack** | .NET 10 (LTS) minimal API, EF Core, Azure Key Vault, container image + Bicep |
| **Audience** | Engineers who deploy, operate or integrate the service |

> **Reading this document.** This document gives the design of the service and
> the rationale behind it. It can be read on its own: it restates what it needs
> from the products the service works with (the platform provider's IoT backend,
> the provisioning station app). The sign API contract
> (`docs/api/sign-api-contract.md`) lists what the service implements, and
> applies where the two differ on a route it covers.

---

## 1. Background

### 1.1 The group and its product family

Innovalift is a group of companies linked by
know-how and financially, but **operating on distinct, independent fronts**.
The group shares software as *products*: a common backend platform, a common
frontend, a factory **provisioning station** application, and a mobile app.
Each company deploys and operates its own instances.

This repository adds one more shared product to that family: a **certificate
authority service** ("the PKI service"). Like the station, it is one codebase
that every company deploys and operates **independently** — there is no shared
group instance and no multi-tenancy inside one instance.

### 1.2 The device ecosystem this serves (context, not scope)

The primary consumer is the group's IoT device line:

- Devices are Variscite **i.MX 93** boards with an EdgeLock secure enclave.
  Private keys are generated **inside the enclave and never leave it**
  (hardware ceiling: 16 keys per device). A host daemon (`keyd`) exposes
  per-slot keys; issuance is therefore **CSR-based by necessity**: nothing can
  be pre-generated, because the key is born inside the device.
- The factory **provisioning station** (a Python desktop app, separate
  product) drives the board over serial: it requests a CSR for a given slot
  (`KEY_CSR` command; the board returns a PEM CSR whose subject the operator
  sets: `CN`, plus optional `O`, `C`, `serialNumber`).
- **Slot semantics**: slot 0 is the device's *cloud identity* toward the
  platform provider's IoT platform (the leaf CN becomes the Azure DPS registration ID and
  IoT Hub device ID). Slots 1+ are container identities (each container is an
  independent TLS client, one container = one cloud/tenant). **Slot 0 is
  reserved to the platform provider**; other group companies use slots 1 and above.
- On the provider's cloud side, devices authenticate to Azure DPS/IoT Hub via
  **X.509 CA-signed attestation through a DPS enrollment group**: the
  environment's DPS holds an uploaded-and-verified copy of the issuing
  intermediate CA certificate, and any leaf chaining to it can provision.
  Renewing leaves requires no DPS change; trusting a new CA is one
  upload+verify operation per environment. Other companies wire their own
  clouds analogously — that wiring is **their** concern, outside this product.

### 1.3 Requirements

This product gives each company a production certificate authority of its own.
Its requirements:

1. Certificate issuance is needed by **multiple group companies**, not only
   the platform provider.
2. The provisioning station is supplied to the other companies, and it is the
   station that talks to the certificate server in their case.
3. Each company's trust domain must be **cryptographically isolated**: a
   container/application of company B must not be able to authenticate against
   company A's servers, and vice versa — not by configuration discipline, but
   by construction.
4. Companies may also reuse their authority for **future services unrelated to
   the group**, so nothing in the trust design may assume a group-wide trust
   anchor.
5. The service must be protected: each company deploys its own instance, and
   issuance must never be publicly reachable without strong caller identity.

---

## 2. Decisions

| # | Decision | Rationale |
|---|---|---|
| **P1** | **Standalone product, deployed per company.** One codebase; each company runs its own instance with its own keys. No shared instance, no in-instance multi-tenancy. | Code shared by copies that each carry their own changes diverges over time, and a PKI must not diverge. Shared-by-service would couple independent companies to one operator. Product-per-company gives one stable codebase and full operational independence. |
| **P2** | **Per-company independent roots. No group root.** Each company owns a complete chain: its own offline root and its own issuing intermediate. | Inside Azure DPS the trust pin is the uploaded intermediate, but any *future* service validating "chain to a trusted root" would accept every group company's leaf if a shared root sat in its trust store. Independent roots make cross-company authentication impossible by construction. Also: full organizational independence (ceremony, custody, rotation, revocation) and freedom to reuse the authority outside the group context. |
| **P3** | **Root key offline; intermediate key in Azure Key Vault, non-exportable, used via the data-plane `sign` operation only.** | The root signs exactly one thing (the intermediate) and lives through an offline ceremony. The intermediate signs daily and must be online — Key Vault keeps it usable but not stealable: even a fully compromised service host can request signatures, never the key. |
| **P4** | **One call topology at the PKI: direct.** Every station calls `/sign` directly (mTLS station credential or OIDC operator). Companies **with** a registry (the platform provider) gate issuance through *reservation*: their backend authorizes the job, reserves the CN, and pre-authorizes that CN on the PKI allowlist (§7.4) before the station signs; the station then records the issued certificate back to the backend. Companies without a registry use the allowlist as a standalone gate, or none. | One station code path for every company (the station's CaProvider always speaks to the PKI directly); the company backend is not a signing proxy. Ledger-vs-registry drift is handled by explicit reconciliation (§5.4) built on P9 idempotence, instead of being prevented by proxying every sign call. |
| **P5** | **Hard scope boundary: this service is a pure PKI actor.** It signs, records, revokes (as a record), audits, and enforces caller quotas. It knows nothing about work orders, device registries, claim codes, models, or lots. | Those are company business concepts, different per company (the platform provider has a registry and work orders; others may have nothing). Absorbing them turns this into a second backend and kills reusability. Company-specific gates live in the company backend (§5.1) or in the optional pre-authorization list (§7.4). |
| **P6** | **Caller authentication per role.** Stations (sign): **both** mTLS per-station client certificates **and** configurable OIDC in v1, with mTLS not available on Azure Container Apps (runbook 04). Company backend (the platform provider's): Entra ID client credentials / managed identity holding **only** `authorize` + `read` — never sign, never admin, and exact-CN reservations only (§7.4 least privilege). | Stations at third-party factories need either an IdP the company chooses (OIDC → named operators, per-person audit and revocation) or an IdP-independent path (mTLS station certificate). The backend's only PKI privilege is feeding the pre-authorization allowlist: a compromised backend identity can authorize CNs but never sign; stolen station credentials are bounded by rate limits, quotas and the allowlist. |
| **P7** | **Azure Key Vault is the only key custody backend.** No pluggable KMS abstraction. | All group companies deploy on Azure. The signer stays internally testable (an interface with a KV implementation and an in-memory test implementation, §12), and no other custody backend is designed, documented or promised. |
| **P8** | **.NET 10 (LTS) minimal API; container image as the deploy artifact; Bicep module for the Azure footprint.** | Group know-how is .NET (the IoT backend platform); the Azure SDK for Key Vault is first-class there. A container plus a Bicep module is the same "product you deploy yourself" shape as the rest of the family. |
| **P9** | **One CN = one certificate (idempotent issuance).** A second CSR for an already-issued CN: if the public key matches an existing **live** certificate for that CN → return the existing certificate (`200`, retry semantics). If the key differs → `409`. | Lost response + station retry, scrapped unit with a reused serial, allocator bug — all three lead to duplicate identities. Two certificates with one CN mean two devices fighting over one IoT Hub identity; the symptom appears months later and is nearly undiagnosable. The issuing service is the final arbiter. |
| **P10** | **Revocation and removal are tombstones, never deletes.** Revoking marks the record; nothing is ever erased from the issuance ledger. | A deleted row loses the memory that an identity existed, re-opening P9. Rows are cheap; identity ambiguity is not. |
| **P11** | **Fail-stop issuance in v1; the delegated-issuance seam stays open.** If the service or connectivity is down, the production line stops. No deferred or offline issuance in v1. However, the profile model (§6) must be able to express a future *short-lived delegated issuance credential* for a station, and nothing in v1 may foreclose it. | Buffering means devices leave the line uncertified. The group also requires offline factory testing including certificates, so any future offline design uses short-lived delegated issuance. v1 does not build it, and v1 must not make it impossible. |
| **P12** | **Revocation in v1 = ledger record + audit + query API. No CRL/OCSP distribution.** | The primary consumers (Azure DPS / IoT Hub) do not consume CRLs; effective revocation levers there are per-device actions in the consuming system (disable the DPS individual enrollment, disable the hub identity), which belong to company backends. Publishing CRLs for future non-IoT uses is a clean later increment over the same ledger (non-goal §13). |
| **P13** | **Root key custody optimises for survival, not for dual control.** The root private key is backed up as **N complete copies — two by default, two minimum** — each encrypted with a different custodian's passphrase (AES-256-CBC, PBKDF2-HMAC-SHA384). **Any one copy alone reconstructs the key**: one custodian's medium plus that custodian's passphrase is sufficient. There is no secret splitting and no operation requiring two people. Each copy is also printed for paper custody (§10.1). N is chosen per ceremony and **must be stated in the ceremony record and on every custody document**: a company with three sites may want three copies. | The dominant risk over a twenty-five-year root lifetime is *losing* the key — dead flash memory, a forgotten passphrase, a custodian who leaves, a fire in one location — not a custodian abusing it. Independent recovery paths address that directly, and more of them survive more loss. The accepted cost is explicit and scales with N: **any single custodian can use the root alone**, so N copies mean N people who can each act unilaterally, and N media that are each sufficient if stolen. That is why the count is a recorded decision rather than an implementation detail — a document stating two while three exist conceals a person who can sign. Dual control, if required, is to be imposed on *physical* custody (two-person safe access, tamper-evident seals, access log), never by splitting the secret: Shamir-style sharing would buy dual control at the price of the property that matters most here — a backup that is a standard PKCS#8 file, recoverable in 2051 with any tooling of the day and no software of this product. |

---

## 3. Trust architecture

Each company instance owns exactly one chain:

```
Company Root CA        — OFFLINE. EC P-384, ECDSA-SHA384. Validity 25 years.
                          Key generated at an offline ceremony (§10), never
                          touches Azure. Signs exactly one thing: the
                          intermediate. Self-signed, basicConstraints CA:true.
  └── Issuing Intermediate CA
                        — ONLINE via Key Vault. EC P-256 key created INSIDE
                          Key Vault (non-exportable), certificate signed by
                          the offline root. Validity ~5 years.
                          basicConstraints CA:true pathlen:0.
        └── Leaf certificates — EC P-256, ECDSA-SHA256, validity per
                          profile (default ~1 year). clientAuth EKU.
                          CA:false.
```

Notes and constraints:

- **Curve/algorithm rationale**: leaves are EC P-256 / ECDSA-SHA256 because
  that is what the device enclaves produce and what Azure DPS/IoT Hub accept.
  The intermediate is P-256 so its KV
  signing operation is ES256. The root is P-384 for a longer security margin;
  it only ever signs the intermediate, so its cost is irrelevant. Mixed-curve
  chains validate fine everywhere that matters here. These are defaults —
  the ceremony tooling takes them as parameters.
- **Validity is set by each instance's profiles.** CA/Browser Forum ballot
  SC-081 (47-day server certs by 2029) binds *publicly-trusted TLS server*
  certificates. A private CA issuing *client* certificates is not subject to it,
  and IoT Hub imposes no validity ceiling on device certificates. The defaults
  do not follow public-web rules.
- **Chain distribution**: consumers receive `leaf + intermediate` as the
  chain (this matches the deployed device convention, where an incomplete
  chain — leaf only — is a known, diagnosed failure mode against DPS). The
  root is distributed separately via the CA endpoint (§8) for the rare
  consumers that want to pin it.
- **Serial numbers**: CSPRNG, at least 64 bits of entropy, positive, ≤ 20
  octets (RFC 5280). Never sequential.
- **Issued-certificate extensions are imposed by the CA, never copied from
  the CSR** (§6.2).

The future *birth certificate / operational certificate* two-tier scheme
(a very-long-validity factory certificate whose only privilege is requesting
short-lived operational certificates — designed to break the renewal deadlock
for devices that sit powered off past expiry) is NOT in v1 scope, but the
profile model (§6) is precisely the mechanism that will express it later:
it would be one more profile with different validity and a
request-only-usage marker. Profiles stay general enough that adding such a
profile is configuration plus policy code, not an architectural change.

---

## 4. Deployment model

- One instance per company, in that company's Azure subscription.
- **Dedicated resource group** — never the application environment's RG. The
  PKI's lifecycle (decades) and RBAC (minimal) are the opposite of an app
  environment's (months, broad contributor). Application environments get
  created and destroyed; the PKI is the fixed point that survives them.
- Azure footprint (Bicep module in this repo, §11):
  - **Key Vault** with RBAC authorization, soft-delete, **purge protection**.
    Holds the intermediate key (and nothing else of the app's).
  - **Azure SQL** (Basic tier by default, always on) for the issuance ledger
    (§9). The serverless tier does not suit it: the readiness probe opens a SQL
    connection every 15 seconds, so the database would never auto-pause and
    would bill its minimum compute continuously, at many times the price of
    Basic. Basic caps the ledger at 2 GB, and an instance approaching the cap
    scales up online to Standard S0 (deployment guide §9).
  - **Container host** for the service (Azure Container Apps recommended)
    with a **managed identity** granted exactly *Key Vault Crypto User* on
    the key (sign only — not officer, not administrator).
  - **Application Insights** for logs/metrics/alerts.
  - **Public ingress is the norm**: with stations
    signing directly (P4), every instance — the provider's included — is reachable
    by factory stations and therefore relies on §7 (mTLS/OIDC, per-client
    rate limits and quotas, allowlist gating), not on network isolation.
    Private networking remains an option only where every station sits
    inside the company network.
  - **Delete locks** on the resource group.
- The service must be **self-sufficient in security**: designed as if always
  internet-facing (auth, rate limits, quotas in-process), then deployed
  privately where possible. Never assume an API gateway in front — not every
  company runs one.

---

## 5. Call topologies

### 5.1 Reserve-then-direct-sign (companies with a registry)

The design for a company that keeps a device registry. Its reservation call,
`POST /api/v1/authorizations`, is not implemented in this release: the sign API
contract lists what is.

```
provisioning station ──(company API, operator login)──▶ company backend
        │                                                   │ 1. authorize (work orders — company logic)
        │                                                   │ 2. reserve: serial→CN mapping, registry row
        │                                                   └─(Entra, authorize scope)──▶ PKI POST /authorizations
        │                                                        (pre-authorize CN, validUntil = reservation TTL)
        ├──(mTLS station cert, or OIDC operator)──▶ PKI service /sign  (CSR slot 0)
        │        ◀── leaf + chain
        └──(company API)──▶ company backend: record issued cert (serial, fingerprint)
```

*Station identity toward this service (informative):* where the station
authenticates with OIDC, it presents the **same operator session it already
holds with the company backend** (the station's existing Entra device-code
login) — this service is configured with that authority and audience (§7.1).
No second login is designed or expected; the mTLS station credential remains
the IdP-independent alternative.

The backend keeps everything company-specific — work-order authorization,
serial→CN mapping, claim codes, the registry row — but does not proxy the
sign call. It *reserves*: it pre-authorizes the reserved CN on this service's
allowlist (§7.4) with a `validUntil` tied to its own reservation window, then
hands the station back to the PKI. The station signs directly (one station
code path for every company) and finally records the
issued certificate back to the backend. Ledger-vs-registry consistency is
handled by reconciliation (§5.4), with P9 idempotence as the retry basis.

For reference (informative, this lives in the provider's backend and not in
this service): the provider's backend exposes a reservation endpoint to stations that
checks the serial against open work-order ranges, enforces the deterministic
serial→CN mapping, generates the claim code, writes the device-registry row,
and calls `POST /api/v1/authorizations` on this service with the reserved CN;
plus a recording endpoint the station calls after issuance with the returned
serial number and fingerprint. Errors it maps for stations: `403` serial
outside any open range. The PKI's own errors (`403 cn_not_authorized` for a
missing/expired reservation, `409 cn_key_mismatch` per P9) reach the station
directly from `/sign`.

### 5.2 Direct (companies without a registry)

```
provisioning station ──(mTLS station cert, or OIDC operator token)──▶ PKI service /sign
```

The station reads the CSR from the board (slot ≥ 1), sends it, receives
`leaf + chain`, injects it into the device. No registration side effects —
the company's asset management, if any, is not this service's concern. The
optional pre-authorization list (§7.4) is available for companies that want a
production gate without owning a backend.

### 5.3 Slot-0 exclusivity — how it is actually enforced

"Slot 0 belongs to the platform provider" is enforced at three independent levels, strongest
first:

1. **Trust topology (cryptographic, absolute)**: only the provider's intermediate
   is trusted by the provider's DPS. A slot-0 CSR signed by another company's
   instance yields a certificate that is *inert* against the provider's cloud.
   Cross-company isolation rests entirely here (P2, independent roots).
2. **Profile + allowlist configuration (this service)**: on the provider's
   instance, the cloud-identity profile is assigned only to the provider's own
   authenticated station/operator credentials (§7.3 client→profile mapping),
   and every slot-0 CN must additionally be pre-authorized by the provider's
   backend at reservation time (§7.4). Other companies' instances simply do not
   configure a cloud-identity profile.
3. **Station configuration (convenience)**: the station build/config for
   other companies offers slots from 1 up.

Level 1 means levels 2–3 are UX guardrails, not security boundaries.

### 5.4 Reconciliation: ledger vs company registry

With the station between "sign" and "record", a crash or link loss can leave
a certificate **issued but never recorded** in the company registry. This is
an accepted, recoverable state — not a fault to prevent by proxying:

- **Retry is always safe (P9).** The station retries `/sign` with the same
  CSR: same CN + same key returns `200` with the *same* certificate; then it
  retries the record call. Both operations are idempotent end to end.
- **The ledger is the source of truth for what was issued.** Every issuance
  writes the caller identity and the consumed allowlist entry
  (`consumedBySerialNumber`, §9), so an unrecorded certificate is always
  attributable to its reservation.
- **The company backend reconciles**, on its own schedule, by querying
  `GET /api/v1/certificates?cn=…` — hence the `read` scope on the backend
  identity (§7.4) — for reservations that never received a record call, and
  completing the registry row from the ledger data.
- **Revoking an orphan is an operator action, never the backend's.**
  Revocation requires `admin`, which the backend identity must never hold
  (§7.4). Where reconciliation concludes that a certificate must not stand
  (wrong device, scrapped unit), it *reports*; a human revokes with an admin
  credential per the operator documentation. The reconciliation cadence and
  policy are company logic (P5) — this service only guarantees the queryable
  ledger and idempotent retry semantics that make reconciliation
  deterministic.

---

## 6. Issuance profiles

A **profile** is a named issuance policy in the instance configuration. Every
sign request names exactly one profile; caller identities are mapped to the
profiles they may use (§7.3).

### 6.1 Profile definition (configuration schema)

```jsonc
{
  "profiles": {
    "device-cloud-identity": {              // example: the provider's slot-0 profile
      "keyType": "EC-P256",                 // required CSR key type
      "signatureAlgorithm": "ES256",
      "validityDays": 365,
      "eku": ["clientAuth"],
      "cnPattern": "^[a-z0-9-]{1,64}$",    // regex the CN must match
      "subjectAttributesAllowed": [],       // which CSR subject attrs besides CN survive
      "preAuthorization": "none"            // "none" | "allowlist" (§7.4)
    },
    "container-identity": {                  // example: generic slot ≥1 profile
      "keyType": "EC-P256",
      "signatureAlgorithm": "ES256",
      "validityDays": 365,
      "eku": ["clientAuth"],
      "cnPattern": "^[a-z0-9-]{1,64}$",
      "subjectAttributesAllowed": ["O", "C", "serialNumber"],
      "preAuthorization": "allowlist"
    }
  }
}
```

Rationale for `subjectAttributesAllowed`: the board's CSR subject is set by
the station operator (`CN` + optional `O`, `C`, `serialNumber` — this is the
shipped station/board behavior). The cloud-identity profile strips everything
but CN (the CN *is* the cloud identity; nothing else belongs there); the
container profile lets partners carry their organization attributes.

### 6.2 CSR intake rules (normative, enforced for every profile)

These rules define what this product accepts:

1. CSR is accepted in PEM or DER.
2. CSR signature must verify (proof of possession of the private key).
3. Key must match the profile `keyType` (EC P-256 in every v1 profile;
   reject RSA and other curves).
4. CN must match the profile `cnPattern`. The canonical group pattern is
   lowercase `[a-z0-9-]` — lowercase because the CN becomes a cloud identity
   in systems that are case-sensitive-but-lowercase-normalizing.
5. **CSR-requested extensions are ignored entirely.** The CA imposes policy:
   EKU from the profile, `basicConstraints CA:false`,
   `keyUsage digitalSignature`, SKI/AKI computed by the CA. A CSR asking for
   `CA:true` or serverAuth EKU is not an error — its request is simply
   discarded (log it).
6. Subject attributes other than CN are dropped unless listed in
   `subjectAttributesAllowed`.
7. Validity: `notBefore = now - 5 min` (clock-skew tolerance; factory boards
   are a known clock-skew environment), `notAfter = now + validityDays`.

### 6.3 Idempotence and conflict semantics (P9)

Per profile, keyed by CN:

- No live certificate for CN → sign, record, return `201`.
- Live certificate exists, **same public key** as the CSR → return the
  existing certificate, `200`. (Retry after a lost response; also the
  renewal-over-same-key case.)
- Live certificate exists, **different public key** → `409` with a typed
  error. Resolution is a human decision (revoke first, then re-issue).
- "Live" means: issued, not revoked, not expired. A revoked or expired
  certificate for a CN does not block issuance of a new one (that IS the
  re-issue path), but the ledger keeps every historical row (P10).

The service also tracks **per-key-fingerprint** state: one key, at most one live
certificate. Any future renewal flow needs this tracking, and it bounds live
certificates by the device's hardware key ceiling by construction.

---

## 7. Security

### 7.1 Caller authentication

Instance configuration selects the enabled mechanisms; all can coexist:

- **Entra ID (workload)** — for the company backend feeding the
  pre-authorization list (§5.1). Standard JWT bearer validation against the
  company tenant; the caller is an app registration / managed identity.
  Authorization: token must carry the configured app role (e.g.
  `pki.authorize`), and the client entry grants `authorize` + `read` only —
  never `sign`, never `admin` (§7.4 least privilege).
- **OIDC (operator)** — for direct topology with named humans. Configurable
  authority/audience (any compliant IdP, typically the company's Entra).
  Authorization: configured role/claim. Gives per-person audit and per-person
  revocation.
- **mTLS (station)** — for direct topology without an IdP dependency. Not
  available on Azure Container Apps, where the ingress terminates TLS (runbook
  04). The
  station holds a client certificate issued at delivery time. v1 uses a flat
  allowlist of client-certificate thumbprints in configuration (runbook 04), so
  revoking a single station is a config/data change, not a redeploy. These
  station credentials are *service access* credentials;
  they are unrelated to the device chain and MUST NOT be issued from the
  company's device intermediate.

Anonymous access: only `GET /health` and `GET /api/v1/ca`.

### 7.2 Key custody

- Intermediate key: created **inside** Key Vault (`exportable = false`), EC
  P-256. The service's managed identity holds *Key Vault Crypto User* on that
  key — the data-plane `sign` permission and nothing else. No human keeps
  standing crypto permissions; ceremony-time grants are temporary (§10).
- The service never sees key material. It builds the TBS certificate, hashes
  it, sends the digest to Key Vault, receives the signature (ES256; note KV
  returns raw `r||s` — DER-encode it for the certificate), assembles the DER.
  In .NET this is `System.Security.Cryptography.X509Certificates.CertificateRequest`
  plus a custom `X509SignatureGenerator` backed by
  `Azure.Security.KeyVault.Keys.Cryptography.CryptographyClient`. This is a
  known, documented pattern, behind the `ISigner` seam (§12), with no bespoke
  ASN.1 writer.
- Root key: never in Azure. Offline ceremony artifacts only (§10).

### 7.3 Authorization model

Configuration maps caller identities to profiles and limits:

```jsonc
{
  "clients": [
    {
      // Reservation caller: reserves exact CNs and reads the ledger for
      // reconciliation (§5.4). Cannot sign, cannot revoke (§7.4).
      "name": "provider-backend",
      "auth": { "type": "entra", "appId": "<guid>", "role": "pki.authorize" },
      "profiles": ["device-cloud-identity"],
      "scopes": ["authorize", "read"],
      "rateLimitPerMinute": 60,
      "dailyQuota": 1000
    },
    {
      // The provider's factory station: signs slot 0, only for pre-authorized CNs.
      "name": "provider-station-01",
      "auth": { "type": "mtls", "thumbprint": "<sha256>" },
      "profiles": ["device-cloud-identity"],
      "scopes": ["sign"],
      "rateLimitPerMinute": 30,
      "dailyQuota": 500
    },
    {
      "name": "station-contractor-01",
      "auth": { "type": "mtls", "thumbprint": "<sha256>" },
      "profiles": ["container-identity"],
      "scopes": ["sign"],
      "rateLimitPerMinute": 6,
      "dailyQuota": 100
    }
  ]
}
```

### 7.4 Pre-authorization list

A profile with `"preAuthorization": "allowlist"` only signs CNs present in
the authorization list (exact CNs or bounded patterns, each entry with
`validUntil`). It serves two cases:

- **Standalone gate** (companies without a backend): an operator uploads the
  list in bulk (`PUT /api/v1/authorizations`, §8).
- **Reservation gate** (companies with a registry, §5.1): the company backend adds one entry
  per reserved CN at reservation time (`POST /api/v1/authorizations`), so the
  allowlist *is* the production gate for slot-0 issuance.

Entry lifetime and consumption:

- `validUntil` is set by the caller and **must be tied to the backend's
  reservation window** — the reservation TTL plus a margin for the station's
  job (suggested: reservation TTL + 1 h). Long-lived entries defeat the
  gate; the entry is a permission to issue *now*, not a standing grant.
- An **exact-CN entry is consumable once**: issuance sets
  `consumedBySerialNumber` (§9) and the entry stops authorizing. Bounded
  *pattern* entries stay reusable until they expire (lot-style gates) and are
  restricted to `admin` — see least privilege below.
- **Re-reserving an existing valid entry extends, never shortens.** A backend
  retrying a job near the end of its reservation window posts the same
  (profile, CN) with a later `validUntil`: the entry is kept and its
  `validUntil` moves to the later of the two values. An earlier `validUntil`
  is ignored. This makes reservation retries safe without letting a caller
  silently cut a window short mid-job.
- A second `/sign` for a consumed CN is decided by P9, not by the allowlist:
  same public key → `200` with the existing certificate (retry semantics);
  different key → `409 cn_key_mismatch`.
- An **expired, unconsumed entry needs no cleanup**: it simply stops
  authorizing (`403 cn_not_authorized`). The backend re-authorizes the CN
  when the job is retried — reservation logic stays entirely on its side.

**Least privilege (normative).** Writing the allowlist is gated by a distinct
`authorize` scope. A company backend identity holds **`authorize` and
`read`, and nothing else**: never `sign`, never `admin`. `read` is required
for reconciliation (§5.4) and is harmless — the ledger holds public
certificates and issuance metadata, no key material exists to leak (§8).
Signing remains exclusively with station credentials (mTLS/OIDC); revocation
and bulk list replacement remain with `admin`, held by operators only.

**The `authorize` scope may create exact-CN entries only (normative).**
Bounded *pattern* entries are a standing grant over a whole CN space: a
pattern entry plus any stolen station credential removes the per-CN gate
entirely, which would defeat the reservation model. Patterns therefore
require `admin` and the bulk `PUT` (the standalone-gate case, where an
operator deliberately opens a lot). A `POST /api/v1/authorizations` carrying
a pattern under the `authorize` scope is rejected (`400 invalid_request`,
§8). A compromised backend identity can therefore reserve individual CNs and
read the ledger, but never open a CN space and never mint a certificate.

This is a *subset* of what a work-order system does, offered as product
configuration — it deliberately knows nothing about lots, models or
serialization schemes beyond the CN string (P5).

### 7.5 Threat model

| Attack | Control |
|---|---|
| Intermediate key theft | Key not exportable; KV data-plane sign only; even full host compromise yields signatures, not the key (P3) |
| Root key theft | Root is offline; ceremony runbook with custody copies, each encrypted with its own custodian's passphrase (P13, §10) |
| Stolen station credential / operator account | Per-credential rate limit + daily quota; optional allowlist with `validUntil`; per-issuance named audit; single-credential revocation |
| Cross-company impersonation | Impossible by construction: independent roots (P2); a foreign-signed cert is inert (§5.3) |
| Silent over-production | Quota counters + alert on abnormal issuance rate (App Insights alert rule in the Bicep module) |
| Duplicate identity (retry, serial reuse, allocator bug) | P9 idempotence + `409` on key mismatch; per-fingerprint uniqueness |
| Certificate issued outside the process | Where a company backend reserves CNs, the pre-authorization gate (§7.4) means no slot-0 certificate exists without a backend reservation; consuming systems still detect anomalies (twin-vs-registry sync reports "unknown device"), and §5.4 reconciliation surfaces issued-but-unrecorded certificates. Companies using no allowlist keep this as their operational concern |
| Stolen backend (reservation) identity | Holds `authorize` + `read` only: it can reserve individual CNs and read the public ledger, but never sign and never revoke (§7.4 least privilege). It cannot create *pattern* entries — those need `admin` — so it cannot open a CN space for a stolen station credential to exploit. Reserved-but-unsigned CNs are visible in the allowlist and expire on their own |
| Replay / tampering of requests | TLS everywhere; JWT audience/expiry validation; mTLS binds the channel |
| Service host compromise | Managed identity has sign-only on one key; SQL holds no secrets beyond the ledger. Blast radius: an attacker can sign until detected → rate/quota/alerting are the real bound |

### 7.6 Repository hygiene

- **No key material, ever, in the repo.** `.gitignore` covers `*.key`,
  `secrets/` and ceremony working directories. Public certificates
  (roots, intermediates) are fine and useful to commit for each company's
  *test* chain only; production public certs live with the deployment, not
  the codebase.
- All code, comments, docs, commit messages in **English**.
- All changes go through pull requests, under the repository's branch policy.
  No direct pushes to the default branch.

---

## 8. API surface (v1)

Base path `/api/v1`. JSON bodies. Errors use RFC 7807 problem details with a
stable `code` field (typed errors, not naked strings).

```
POST /api/v1/certificates/sign
     auth: any configured client with access to {profile}
     { "profile": "container-identity",
       "csr": "<base64 PEM or DER>",
       "metadata": { "stationId": "...", "note": "..." } }   // optional, free-form, ≤1KB, audited
  201 { "serialNumber", "fingerprintSha256", "certificatePem",
        "chainPem",                 // leaf + intermediate
        "notBefore", "notAfter", "cn", "profile" }
  200 same body — idempotent retry (P9: same CN, same public key)
  409 code=cn_key_mismatch — CN live under a different key (P9)
  403 code=profile_denied | cn_not_authorized (allowlist, §7.4)
  422 code=intake_violation — details name the violated rule (§6.2)
  429 code=quota_exceeded | rate_limited

GET  /api/v1/certificates/{serialNumber}
GET  /api/v1/certificates?cn=&fingerprint=&profile=&status=&page=&pageSize=
     auth: pki.read (or pki.admin)
  200 ledger records (never the private material — there is none to leak)

POST /api/v1/certificates/{serialNumber}/revoke
     auth: pki.admin
     { "reason": "keyCompromise|cessationOfOperation|superseded|other", "note": "..." }
  200 tombstoned (P10, P12). Idempotent. NOTE in response and docs:
      enforcement against Azure DPS/IoT Hub requires actions in the
      consuming system; this records and unblocks re-issuance.

POST /api/v1/authorizations                      // §7.4 reservation gate (§5.1)
     auth: authorize scope (backend identity; never sign/admin)
     { "profile": "device-cloud-identity", "cn": "...", "validUntil": "..." }
  201 entry created
  200 entry already present and still valid — idempotent per (profile, cn);
      validUntil is extended to the later of the two values, never shortened
  409 code=cn_already_consumed — the entry was already used by an issuance;
      resolution is P9 (retry /sign) or revoke-then-reserve
  400 code=invalid_request — unknown profile, profile not allowlist-gated,
      missing/past validUntil, or a pattern CN (patterns require admin
      and the bulk PUT, §7.4)

PUT  /api/v1/authorizations                      // bulk replacement (standalone gate)
     auth: pki.admin
     { "profile": "...", "entries": [ { "cn": "...", "validUntil": "..." } ] }
GET  /api/v1/authorizations?profile=
     auth: read (or admin)

GET  /api/v1/ca
  200 { "rootPem", "intermediatePem", "chainPem" }   // public certs, anonymous

GET  /health                                      // anonymous, liveness + KV/SQL reachability
```

Explicitly absent, by P5: anything named work-order, registry, claim, device,
model, lot. The `metadata` bag exists so callers can correlate audit rows
with their own systems without this service modeling their concepts.

---

## 9. Persistence (issuance ledger)

EF Core, Azure SQL. In outline (the implementation refines it, for example with
the `Expired` status, deployment guide section 9):

- `IssuedCertificates`: id, profile, cn, serialNumber (unique),
  fingerprintSha256 (unique), publicKeyFingerprint, subject, notBefore,
  notAfter, status (Issued|Revoked), revokedAtUtc?, revocationReason?,
  issuedAtUtc, clientName, callerIdentity (Entra oid/appId | OIDC sub | mTLS
  thumbprint), metadataJson, certificatePem, chainPem.
- `AuthorizationEntries` (allowlist): profile, cn, validUntil, createdBy,
  createdAtUtc, consumedBySerialNumber?.
- `AuditEvents` (append-only): timestampUtc, action (Sign|SignIdempotentHit|
  SignRejected|Revoke|AuthorizationChange), outcome, clientName,
  callerIdentity, profile, cn?, serialNumber?, detailJson.

Rules: unique filtered index enforcing "one live certificate per (profile,
cn)" and "one live certificate per key fingerprint" at the database level —
P9 must survive concurrent requests, not rely on application checks alone.
Migrations ship in-repo; the deploy runbook applies them explicitly (never
auto-migrate on service start).

---

## 10. Ceremony tooling and runbooks

Under `tools/ceremony/` + `docs/runbooks/`:

1. **Root ceremony runbook + tool** (a self-contained .NET binary, runnable fully
   offline): generate root key (EC P-384) on an air-gapped machine, self-sign the
   root certificate (25 years), produce one encrypted backup per custodian (P13),
   output the public root PEM. The tool must never require network access.
2. **Intermediate creation runbook + tool**: create the KV key
   (EC P-256, `exportable=false`, purge-protected vault); produce a CSR over
   the KV key (CSR signed via KV data-plane — same `ISigner` seam); carry the
   CSR to the offline machine; sign it with the root (~5y, CA:true
   pathlen:0); return and store the intermediate certificate in service
   configuration. Temporary human crypto-permissions used during the ceremony
   are removed at the end (checklist item).
3. **Consumer wiring runbook** (informative): how a company points its cloud
   at the new chain — for Azure IoT: upload + verify the intermediate on the
   environment's DPS and create/point the enrollment group. (Where this
   automation already exists in a company's IaC, the runbook just states what the
   consuming side must do, whatever its tooling.)
4. **Station credential runbook** (direct topology): issue/revoke mTLS
   station credentials (§7.1).

Each company executes the ceremonies **itself**, for its own chain. The
runbooks are the product feature that makes that safe and repeatable.

---

## 11. Repository layout and delivery

```
innovalift-pki/
├── src/Innovalift.Pki.Api/          # minimal API host: endpoints, auth, DI
├── src/Innovalift.Pki.Core/         # domain: profiles, intake validation,
│                                    #   issuance logic, ISigner, ledger interfaces
├── src/Innovalift.Pki.Infrastructure/ # EF Core (ledger), KV signer, migrations
├── tests/                           # unit + integration (§12)
├── tools/ceremony/                  # ceremony tools (§10)
├── iac/                             # Bicep module: KV, SQL, Container App,
│                                    #   App Insights, alert rules, locks
├── docs/specs/                      # this document
├── docs/runbooks/                   # §10 runbooks
└── docs/operators/                  # per-company deployment & config guide
```

- Deploy artifact: one container image (multi-stage Dockerfile in repo) +
  the Bicep module + a parameter file per deployment.
- Configuration (profiles, clients, CA chain, connection references) via
  standard .NET configuration: `appsettings.json` defaults + environment
  overrides; secrets (SQL connection) via Key Vault references / managed
  identity, never in files.
- Versioning: semantic version in the csproj + image tag; every release bumps
  it.

## 12. Testing strategy

- **`ISigner` seam**: `KeyVaultSigner` (production) and `EphemeralSigner`
  (in-memory `ECDsa`, tests). All issuance logic is tested against the
  ephemeral signer; the KV implementation gets a thin integration test set
  runnable against a dev Key Vault (skipped when no KV configured — CI
  without cloud credentials stays green and honest about what it skipped).
- **Certificate correctness tests**: issued certs validated with
  `X509Chain` against the test chain, and field-by-field assertions
  (EKU, KU, CA:false, SKI/AKI, serial entropy, validity window, subject
  stripping per profile).
- **P9 concurrency test**: two simultaneous sign requests for the same CN —
  exactly one `201`, the DB constraint is the arbiter.
- **Intake fuzz set**: RSA CSR, wrong curve, uppercase CN, CA:true request,
  serverAuth EKU request, oversized CN, DER and PEM inputs, bad signature
  (proof-of-possession failure).
- **Auth matrix tests**: each mechanism × profile mapping × quota/rate
  behavior.
- Full gate: `dotnet test` on the solution; keep tests hermetic (no network
  beyond the optional KV integration set).

## 13. Non-goals (v1)

- CRL/OCSP distribution (P12) — later increment over the same ledger.
- EST/ACME protocols.
- Work orders, device registry, claim codes, serial→CN mapping (company
  backend concerns, P5).
- Delegated/offline issuance (P11 — seam only).
- Birth/operational two-tier certificates (§3 — profile system must merely
  not preclude them).
- Any UI. API + runbooks only.
- Multi-tenancy inside one instance (P1).
- Custody backends other than Azure Key Vault (P7).

## 14. Settled points and one open question

1. Production names are per instance, derived from `namePrefix` (deployment
   guide, section 2.6).
2. mTLS station credentials use a thumbprint allowlist in v1 (runbook 04
   documents issuance and revocation). A mini-CA remains a later swap behind
   the same client model.
3. **Open question: retention and legal requirements on the audit ledger.** The
   default is to keep it forever (P10). Each company confirms that no data
   policy of its own conflicts with that.
4. Every station signs directly (§5.1), so which profiles the provider assigns
   to which of its own station credentials is configuration (§7.3), with no
   architectural implication.
5. A company backend's reservation TTL for its pre-authorization entries is its
   own operational choice, recorded in its own configuration. This design
   requires "reservation window + margin" and suggests TTL + 1 h.
