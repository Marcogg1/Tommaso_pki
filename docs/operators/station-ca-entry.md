# The Provisioning Station's CA Entry for an Instance

Audience: whoever configures the provisioning stations that certify a slot
against an instance of this service. The station's own guide covers its
installation and sign-in. This page covers the one block that connects a
station to an instance: a CA entry of kind `pki_http` in the `ca` section of
the station's configuration (`station.json`).

## 1. The entry

One entry per certified slot. For slot 1:

```json
"ca": {
  "pki-slot1": {
    "kind": "pki_http",
    "base_url": "https://<PARTNER: PKI host name>",
    "scope": "api://<PARTNER: PKI API application id>/access_as_user",
    "profile": "container-identity-slot1",
    "slots": [1],
    "ca_fingerprint_sha256": "<PARTNER: SHA-256 of the issuing intermediate, 64 hexadecimal digits>",
    "timeout_seconds": 60
  }
}
```

The station refuses to start, with a message naming the entry, when any rule
below is broken. A typo never degrades into a silent default.

| Key | Required | Rule |
|---|---|---|
| `kind` | yes | `pki_http` |
| `base_url` | yes | the instance's origin, **https only** (the operator's token travels on it), no path. A trailing `/` is removed. The station adds `/api/v1/certificates/sign` and `/api/v1/ca` itself. For a Container Apps instance it is `https://` followed by the app's ingress host name (deployment guide, section 8) |
| `scope` | yes | one value, no spaces: `api://<PKI API application id>/access_as_user`, the delegated scope of the instance's API registration (deployment guide, section 7.4) |
| `profile` | yes | the instance profile this entry signs under. It must exist on the instance and be listed in the station's client entry (deployment guide, section 7.2) |
| `slots` | yes | a non-empty list of slot numbers from 0 to 100, without repetition. Bind each entry to the slot it certifies, normally one: `[1]` |
| `ca_fingerprint_sha256` | yes | the pin, see section 2 |
| `timeout_seconds` | no | an integer from 1 to 300, default 60: the whole budget for one certificate, retries included. A bay is held for all of it |
| `tls_ca_file` | no | a PEM file of CA certificates to trust for the instance's **TLS** certificate, absolute or relative to the configuration file. Not needed for a Container Apps instance on its default domain, whose certificate chains to a public root |

No other key is accepted. Two `pki_http` entries may not sign under the same
profile of the same instance: the instance keeps one live certificate per
profile and CN, and the CN is the same on every slot of a board, so the second
slot would be refused `409 cn_key_mismatch`. Each certified slot needs its own
profile on the instance and its own entry here.

## 2. The pin

`ca_fingerprint_sha256` is the SHA-256 of the instance's **issuing
intermediate** certificate (its DER encoding). The station checks every
certificate it receives against it: the leaf must be signed by that
intermediate and the returned chain must end with it.

The station never pins on its own. A maintainer records the value once:

1. Read the intermediate from the instance and compute its SHA-256:

   ```powershell
   $ca = Invoke-RestMethod "https://<PARTNER: PKI host name>/api/v1/ca"
   $intermediate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($ca.intermediatePem)
   [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($intermediate.RawData)).ToLowerInvariant()
   ```

2. Compare it with the `Thumbprint SHA256` line of the intermediate ceremony
   record (runbook 02). They must be equal, without regard to case. Only then
   write it into the entry. A value read from the service alone would pin
   whatever answered.

The station accepts the value in either case and with colons or spaces, and
stores it as 64 lower-case hexadecimal digits.

After an intermediate rotation the pin changes, on every station, at the time
the new intermediate goes live (`docs/operators/operations.md`, section 3).

## 3. The token

The entry carries no credential. For each certificate the station acquires a
delegated token for `scope` silently, on the account of the operator who runs
the job (or of the station's designated line identity, for machine-driven
jobs). It works when the instance's tenant is set up as in
`tools/entra-probe/README.md`: the API registration, the scope consented to the
station's client, and the `pki.sign` role assigned to the operator.

## 4. What the operator sees

The station maps the instance's answers (sign API contract, section 6):

| Instance answer | Job outcome |
|---|---|
| `201`, or `200` for a repeated job | the certificate is installed |
| a refusal with a problem `code` (`403`, `409`, `422`, `429 quota_exceeded`) | the job fails `CA_REJECTED`, with the instance's code as `signerCode` |
| `401`, or no token available without a new sign-in | `CA_REJECTED` with `signerCode` `auth_required`: sign in again, or check the consent and the role in the tenant |
| unreachable, `5xx`, a timeout, or `429 rate_limited` past the budget | `CA_UNAVAILABLE`, after retries inside `timeout_seconds` |

The most common refusals and their cause on the instance:

| `signerCode` | Cause |
|---|---|
| `client_not_recognized` | the operator lacks the `pki.sign` role, or the instance has no client entry for the station's client and that role |
| `profile_denied` | the entry's `profile` does not exist on the instance, or the station's client entry does not list it |
| `cn_key_mismatch` | the board's CN already has a live certificate under another key on this profile: a board whose key store was reset. Resolved by revoking the old certificate with the revoke tool (`docs/operators/revoke-tool.md`), then repeating the job |
| `quota_exceeded` | the client entry's daily quota is spent (deployment guide, section 7.5) |
| `intake_violation` | the CSR breaks an intake rule. The `violation` member names which |
