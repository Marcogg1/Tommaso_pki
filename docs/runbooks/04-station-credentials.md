# Runbook 04 — Station mTLS Credentials (direct topology)

Issues and revokes the client certificates provisioning stations use to call
a direct-topology instance (spec §5.2, §7.1, §10.4).

> **This path is not functional on the Container Apps deployment.** `AuthSetup` reads the client certificate from
> `HttpContext.Connection.ClientCertificate`, which is only populated when TLS
> terminates in the application itself. Azure Container Apps terminates TLS at
> the ingress and forwards the client certificate in the
> `X-Forwarded-Client-Cert` header (`Hash=..;Cert="..";Chain=".."`) instead.
> The service has no middleware reading that header, so a station presenting a
> valid certificate authenticates as nobody and is answered `401`.
>
> Implementing the forwarding is not a one-line change: the header must be
> trusted **only** when the request comes from the ingress, otherwise any
> caller able to reach the service can assert any certificate and the
> thumbprint allowlist below stops being a control at all.
>
> Until that lands, the working mechanism on the deployed instance is the Entra
> bearer path (`Pki:Clients:*:Auth:Type = entra`, deployment guide section 7.4). This
> runbook remains correct for a direct-topology instance that terminates TLS
> itself.

**v1 design** (spec §14, point 2): station
credentials are **self-signed certificates matched by SHA-256 thumbprint
allowlist** in the instance configuration. Revoking a single station is a
configuration change, not a redeploy of code. A mini-CA can replace this
scheme later without touching the service's auth model (the `mtls` client
entry would simply switch from thumbprint to issuer validation).

These are **service-access** credentials. They are unrelated to the device
chain and MUST NOT be issued from the company's device intermediate
(spec §7.1).

## Issue a credential

1. Generate:

   ```bash
   dotnet run --project tools/ceremony/Innovalift.Pki.CeremonyTool -- new-station-credential --subject "CN=station-contractor-01" --validity-days 730 --out-dir ./station-out
   ```

   Outputs: `station-contractor-01.pem`, `.key.pem`, `.pfx` (passphrase
   prompted) and the ready-to-paste client configuration block with the
   SHA-256 thumbprint.

2. Add the printed client entry to the instance configuration
   (`Pki:Clients`, spec §7.3). Set `Profiles`, `RateLimitPerMinute` and
   `DailyQuota` to match the expected production volume of that station —
   the quota is the blast-radius bound if the credential is stolen
   (spec §7.5).

3. Restart/roll the Container App revision so the configuration is live.

4. Deliver the `.pfx` to the station operator and the passphrase over a
   **separate channel**. Delete the local `.key.pem` and `.pfx` copies.

5. Verify from the station: a `POST /api/v1/certificates/sign` with the
   station certificate returns `201` (or `403 cn_not_authorized` until the
   allowlist for its profile is loaded — that is the expected gate, spec §7.4).

## Revoke a credential

1. Remove (or comment out) the station's client entry from `Pki:Clients`.
2. Roll the Container App revision. The station's next call fails with
   `403 client_not_recognized`. No code deploy involved.
3. Record the removal (who/why/when) in the company's operational log; the
   service's own audit ledger keeps every issuance that credential performed.

## Rotation

Issue the replacement first (new thumbprint entry alongside the old), deploy
the new PFX to the station, then remove the old entry. Overlap keeps the
line running (spec P11: fail-stop means credential gaps stop production).
