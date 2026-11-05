# Runbook 03 — Consumer Wiring (informative)

How a company points its cloud at a chain issued by its PKI instance
(spec §10.3). This runbook is informative: the consuming side's tooling is
the company's own concern (spec P5); this states **what** must happen,
whatever the tooling.

## Azure IoT (DPS + IoT Hub)

Devices authenticate via X.509 CA-signed attestation through a DPS enrollment
group (spec §1.2): DPS trusts the **issuing intermediate**, and any leaf
chaining to it can provision.

Per environment (dev/test/prod):

1. **Upload the intermediate certificate** to the environment's DPS
   (*Certificates* → *Add*), from `GET /api/v1/ca` (`intermediatePem`) or the
   ceremony output.
2. **Verify** it. Portal/CLI support automatic verification for uploaded CA
   certificates; if proof-of-possession is required, note that the
   intermediate's key can still sign through the service — but the standard
   "verified" toggle on upload is the expected path.
3. **Create (or point) the enrollment group** at the verified certificate.
4. Renewal of leaves requires **no** DPS change. Trusting a **new**
   intermediate (rotation) is one upload+verify per environment (spec P2 note).

Where this wiring already exists in a company's infrastructure as code, this
runbook is the reference for what that code must keep doing after a chain
cutover.

## Chain handed to devices

Consumers receive `leaf + intermediate` as `chainPem` in the sign response
(spec §3). An incomplete chain (leaf only) is a known, diagnosed failure mode
against DPS — always inject the full `chainPem`, not `certificatePem` alone.

The root is deliberately not part of the device chain; consumers that want to
pin it fetch it from `GET /api/v1/ca` (`rootPem`).

## Other clouds / future services

Any system that validates "chains to a trusted anchor" should trust the
company's **own** root or intermediate only. Because every company has an
independent root (spec P2), adding a group partner's CA to a trust store is
never required and never correct.

## Revocation reality (spec P12)

This service records revocations; it does not distribute CRLs in v1. Azure
DPS / IoT Hub do not consume CRLs. Effective revocation levers live in the
consuming system and belong to the company backend:

- disable the DPS individual enrollment / registration record,
- disable or delete the IoT Hub device identity.

Companies wiring non-IoT consumers must plan their own enforcement path until
CRL/OCSP distribution ships as a later increment.
