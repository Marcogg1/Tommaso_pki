# Runbook 01 — Root CA Ceremony

Creates the company root CA (spec §3, §10.1). Each company executes this
ceremony **itself**, for its own chain — there is no group root (spec P2).

The root key signs exactly one thing (the issuing intermediate) and then goes
back to cold storage. It never touches Azure or any networked machine.

## Roles

| Role | Responsibility |
|---|---|
| Ceremony operator | Runs the script, handles the air-gapped machine |
| Custodian *i* | Holds passphrase *i* and backup medium *i* (two by default, see below) |
| Witness (recommended) | Countersigns the ceremony record |

Custodians must not share passphrases with each other or with the operator.

## What this custody scheme does and does not protect against

Read this before running the ceremony; it is the decision recorded as spec P13.

**Each medium carries a complete copy of the root key**, encrypted with its own
custodian's passphrase. These are not halves of a secret: any one copy on its
own reconstructs the key. Recovery needs **one** custodian's medium **and**
that same custodian's passphrase.

The number of custodians (N) is chosen at ceremony time — **two by default and
two minimum**, more if the company wants to survive more loss. N is recorded in
the ceremony record and printed on every custody document, and it must stay
true: a document stating two while three copies exist conceals a person who can
sign with this root.

| Consequence | |
|---|---|
| ✅ **Survives loss.** | A destroyed medium, a forgotten passphrase, a custodian who leaves, a fire in one location — any single failure leaves the other paths intact, and more custodians survive more of them. |
| ❌ **No dual control.** | A single custodian can reconstruct and use the root alone, without the others' knowledge or consent — and this cost grows with N: three custodians are three people who can each act unilaterally. |

This is deliberate: over a root that lives twenty-five years, losing the key
is the likelier
risk. Where dual control is also required, impose it on **physical** custody —
two-person safe access, tamper-evident seals, an access log — never by
splitting the secret, which would forfeit the ability to recover the backup
with standard tooling decades from now.

### When the key is unrecoverable

Recovery needs a matching pair. Note the third row: it is the least intuitive.

With the default of two custodians:

| Lost | Recoverable? |
|---|---|
| Medium 1, **or** passphrase 1 | Yes — via medium 2 + passphrase 2 |
| Medium 2, **or** passphrase 2 | Yes — via medium 1 + passphrase 1 |
| **Medium 1 *and* passphrase 2** | **No** — an intact medium and a valid passphrase remain, but they are not a pair |
| Both passphrases, or both media | No |

With more custodians the rule is the same: the key survives as long as **one**
custodian still has both their medium and their passphrase.

**Compromise is not loss, and the response is the opposite one.** If a medium
or a passphrase falls into the wrong hands, the key must be treated as
compromised: a new root ceremony and re-trust as above, **plus revocation of
what the old chain signed**. Rebuilding a custody path is the answer to losing
a copy; it does nothing about a copy someone else now holds.

If the root is lost: issued certificates keep working and the intermediate
stays valid until it expires, but no replacement intermediate can ever be
signed. At that point the only remedy is a new root ceremony followed by
redistributing the new trust anchor to **every device in the field**.

### Rebuilding a lost custody path

After any recovery the scheme is down to a single path, one failure away from
total loss, so the second path must be rebuilt. Run the tool and choose
"Rebuild a lost custody copy" (or `rewrap-backup`):

```
.\Innovalift.Pki.CeremonyTool.exe rewrap-backup --backup <surviving.p8.pem> --out <rebuilt.p8.pem> --root-cert root-ca.pem
```

The surviving custodian enters their existing passphrase and the new custodian
sets theirs; both must be present, and neither sees the other's. The key is
decrypted and re-encrypted **in memory only** — it is never written out in the
clear, which is the difference between this and doing it by hand with two
OpenSSL commands and a temporary file. Given `--root-cert` it also refuses a
backup that is not this CA's key, so a rebuilt path cannot be built around the
wrong file.

Run it on the **air-gapped machine**, with the surviving custodian and the
incoming one both present, after verifying the offline state and the tool hash
as in the Prerequisites. Bring: the surviving custodian's medium, `root-ca.pem`,
the hash-verified binary, and a **new blank medium** for the incoming custodian.

Then: put the rebuilt backup on that new medium with `root-ca.pem`, the ceremony
record and that custodian's `CUSTODY-custodianN.pdf`, label it, and hand it over.
**Destroy the replaced medium physically** — shred or degauss; a wipe is not
sufficient for a medium leaving the company. Record on the ceremony sheet: date,
outgoing and incoming custodian, medium labels, the root thumbprint printed by
the tool, and the witnesses. Then wipe the working machine.

Nothing about the procedure is specific to loss: it equally covers a
*precautionary* rotation, when a custodian changes role or a passphrase is
suspected weak.

The same verb also **adds** a custodian rather than replacing one — just keep
the original copy instead of destroying it. The tool asks which of the two you
are doing, because what must be written down differs:

- **Replacing**: destroy the medium of the lost path if it still exists, and
  record on the ceremony sheet that the custodian for that copy has changed.
  The count of copies is unchanged.
- **Adding**: the count of copies has changed, so the ceremony record and every
  printed custody document must be updated to state the new N. One more person
  can now recover the key — and one more person can use it alone.

## Prerequisites

- A machine with **all network interfaces disabled** (Wi-Fi off, no Ethernet).
  A freshly imaged Windows laptop is acceptable. No runtime or SDK is
  required: the ceremony tool is a self-contained single-file binary.
- The `ceremony-tool` build artifact from your "PKI - Build and Deploy"
  pipeline (`Innovalift.Pki.CeremonyTool.exe` + `SHA256SUMS.txt`) — the
  offline binary, which contains no Azure or database code. The separate
  `ceremony-tool-azure` artifact is for runbook 02 and must not be brought
  onto this machine. Copy it via a clean USB medium.
  **Verify the hash on the offline machine** before
  running: `Get-FileHash .\Innovalift.Pki.CeremonyTool.exe -Algorithm SHA256`
  must match `SHA256SUMS.txt`, which in turn must match the pipeline log of
  the build that produced it (record the build id on the ceremony sheet).
  A company that does not run the pipeline publishes the binary itself, on a
  trusted networked build machine, with the `dotnet publish` command of the
  pipeline's Test stage (`tools/ceremony/Innovalift.Pki.CeremonyTool`,
  self-contained `win-x64` single file). It then records on the ceremony
  sheet the commit it built and the SHA-256 printed by `Get-FileHash` on that
  machine, in place of the build id.
- One dedicated removable medium (USB) per custodian, labeled `PKI-ROOT-1`,
  `PKI-ROOT-2`, ... — two unless the company has decided otherwise.
- A printed copy of this runbook and a ceremony record sheet.

## Procedure

1. Boot the air-gapped machine. Verify offline state:
   `Get-NetAdapter | Where-Object Status -eq 'Up'` must return nothing
   (or check adapter state in Settings on a locked-down machine).
2. Verify the tool hash (see prerequisites), then run the tool with no
   arguments and choose "New root CA". It asks for each parameter in turn,
   validates the subject as it is entered, and records who is present:

   ```
   .\Innovalift.Pki.CeremonyTool.exe
   ```

   Everything can also be passed directly, for a rehearsal or a scripted run:

   ```
   .\Innovalift.Pki.CeremonyTool.exe new-root --subject "CN=<Company> Root CA,O=<Company>,C=<CC>" --out-dir D:\ceremony
   ```

   Defaults: EC P-384, ECDSA-SHA384, 25-year validity (spec §3;
   `--validity-years` if a company decides otherwise). When repeating a
   ceremony years later, `--from-record <ceremony-record-root.json>` restores
   the parameters of the previous one, so nothing has to be remembered;
   explicit options still override it. It replays the *parameters*, never the
   key: the result is a new root with a new key and a new thumbprint, which is
   what a rotation needs. A lost root is not recoverable from a record.
3. Check the review screen. Nothing has been generated at this point — the
   ceremony can still be abandoned without consequence. Then type `OFFLINE`
   at the confirmation prompt.
4. The tool asks how many custodians will hold a copy (two by default, two
   minimum). Each custodian then enters their own passphrase in turn: at least
   16 characters, chosen by that custodian, seen by nobody else, and never
   written on the ceremony record or the paper sheet.
5. The tool writes to the output directory:
   - `root-ca.pem` — public root certificate (distribute freely)
   - `root-ca-key-backup-custodianN.p8.pem` — one per custodian, each
     encrypted with that custodian's passphrase
   - `ceremony-record-root.json` — the parameters used, for `--from-record` later
   - `ceremony-record-root.txt` — the same, formatted to print and file
   - `CUSTODY-custodianN.pdf` — one self-contained custody document per
     custodian (step 7)

   and **verifies both backups automatically** (each is decrypted and checked
   against the certificate key before the tool reports success; a
   verification failure aborts the ceremony — destroy all outputs and
   restart).

   The record holds public values only: subject, validity, algorithms and
   their parameters, the certificate thumbprint, the SHA-256 of every file
   produced, the tool version and its own SHA-256, plus the names and media
   labels entered at step 2. **Passphrases are never written to it**, and are
   never written on the paper sheet either.
6. **Distribution to the custody media.** Insert every medium and give the tool
   their paths when it asks. It copies each backup to its own medium only,
   together with the public certificate, the ceremony record, that custodian's
   custody document and a copy of the tool, then **reads every file back off
   the medium and verifies it** — a failing or full device is caught here,
   with the custodians still present. It refuses two paths that are the same
   place or nested, and refuses a medium already holding the other custodian's
   backup.

   Each medium ends up with:

   | File | |
   |---|---|
   | `root-ca-key-backup-custodianN.p8.pem` | that custodian's encrypted backup — **never the other's** |
   | `root-ca.pem` | public root certificate |
   | `ceremony-record-root.json` / `.txt` | what was done, in machine and human form |
   | `CUSTODY-custodianN.pdf` | self-contained custody document (see step 7) |
   | `tool/` | the ceremony binary and its `SHA256SUMS.txt` |

   Leave the first path blank to copy by hand instead; the layout above still
   applies, and with more than two custodians note that **no** medium may carry
   another custodian's backup — the tool checks all of them, a human copying by
   hand has to.
7. **Paper custody.** Print `CUSTODY-custodianN.pdf` for each custodian and
   file it with that custodian's medium. Each document is self-contained: it
   explains what the backup is, how to restore it **using only OpenSSL**, and
   carries the encrypted key twice — as a QR code at error-correction level H
   and as numbered text lines with per-line check codes for retyping. Flash
   memory left unpowered does not last a root's lifetime; paper does.

   The document is safe to print because what it contains is still encrypted:
   without that custodian's passphrase it is unusable. It does **not** name the
   other custodian or the other medium, so a stolen copy does not lead to the
   second one.
8. Print `ceremony-record-root.txt` and file it as the ceremony sheet. Check it
   against what the tool printed, add the tool build id if it was not entered
   at step 2, and have all present sign it.
9. **Wipe the working machine.** The output directory is the only place
   where both custodian backups exist side by side, which is exactly what the
   custody separation is built to prevent: it must not survive the ceremony.
   At minimum securely delete it; a full reimage is recommended. Nothing here
   is archived — what is kept are the two media and the signed paper sheet.

## Custody

- Each medium with its own custodian, in separate locked locations (different
  buildings if possible).
- The printed custody document for each custodian is stored with, or
  separately from, that custodian's medium — separately is stronger, since
  medium and print then fail independently.
- The signed ceremony sheet is filed with company management.
- Re-verify each medium periodically (readable, and the backup still opens
  with its passphrase): unpowered flash memory degrades over years, so plan on
  rewriting the media every 2-3 years. The printed copy is the hedge against
  exactly this.
- The root key is needed again only to: sign a replacement intermediate
  (runbook 02, roughly every 5 years) or cross-sign during root rotation.

### Annual verification drill

Once a year **each** custodian proves independently that their medium and
passphrase still work. This is what catches a dead USB stick, bit rot or a
forgotten passphrase **while the other copies are still there to rebuild
from** — the failure that otherwise turns "one custodian lost" into "all
lost", years later and with nobody left to ask.

Run the tool and choose "Verify a custody copy", or pass it directly:

```
.\Innovalift.Pki.CeremonyTool.exe verify-backup --backup D:\root-ca-key-backup-custodian1.p8.pem --root-cert D:\root-ca.pem --document D:\CUSTODY-custodian1.pdf
```

The tool prints `VERIFIED` and the root thumbprint, or fails loudly. Nothing is
written and no key material is returned — only the thumbprint, for the sheet.

Give it `--document` and it checks the **printed copy** too, re-reading the
numbered backup lines out of the PDF and confirming they still reconstruct the
backup on the medium, check codes included. Paper fails differently from flash
— a fold, a smudge, a photocopy of a photocopy — and none of that shows up when
the file on the stick still opens. The one thing the tool cannot check is
whether the QR still scans: do that with a phone, at the same time.

Record date, custodian, medium label and outcome on the ceremony sheet.

**A failed drill is a lost backup.** Rebuild that copy immediately from a
custodian whose copy still opens, using the procedure above — while one still
does.

## Outputs used later

- `root-ca.pem` → instance configuration `Pki:Ca:RootPem` and the `/api/v1/ca`
  endpoint (spec §8).
