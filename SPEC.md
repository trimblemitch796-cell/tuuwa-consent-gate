# Tuuwa consent gate — design spec (v0.1)

## 1. Purpose

A photo of a person belongs, in the sense that matters, to that person. Tuuwa puts
the decision about editing it back with them, on their own machine, **before** the
edit happens. It is small, offline and open source so anyone can read exactly what
it does.

Principles: *ego removed* (the gate decides by rules, not by who is asking),
*connection over power* (consent is a relationship the subject can end at any time),
*rejuvenation over extraction* (nothing is collected, sent or monetised).

## 2. Threat model

**Protects against (when the edit tool cooperates):**

| Threat | What Tuuwa does |
| --- | --- |
| Someone on a shared machine runs an AI edit, face swap or "undress"-style tool on a protected photo | The wrapped tool asks first; no grant for `face_swap`/`ai_edit` → HOLD, tool never runs |
| An edit pipeline (script, plugin, local model) processes photos in bulk | `guard()` / `@requires_consent` raise before each image is touched |
| A re-saved, resized or recompressed copy is used to dodge the check | Perceptual hash (pHash) recognises near-copies as the same photo |
| Consent given once is assumed forever | Every grant has a mandatory expiry (max 366 days) and can be revoked |
| Consent is "widened" by editing the record | Records are Ed25519-signed; any change invalidates the whole record |
| Someone writes consent "as" the subject | Only keys pinned in the local trust file count; a new key cannot re-use a pinned name |
| A group photo is edited with one person's permission | Every protected person in the photo must grant the edit |
| Broken input tricks the gate open | Any error, unreadable image or malformed record fails closed (HOLD) |

**Out of scope / cannot stop** — stated plainly:

- **It is not DRM.** It cannot follow a photo to another device, a website or a
  cloud service, and cannot stop a tool that never asks it.
- Anyone with the same OS account can delete Tuuwa's files, edit the code, or
  bypass the wrapper. Deleting a revocation record could revive a grant until its
  expiry; keep grants short.
- It cannot tell who is at the keyboard. `--to` (grantee) is recorded for the
  subject's own memory, not enforced.
- Heavy edits (large crops, strong filters, generative re-draws) can move the
  perceptual hash far enough that the edited output is no longer recognised.
- It cannot detect deepfakes made from scratch, and does not watermark or detect
  anything in the wild.
- A false perceptual match on an unrelated photo is possible; it fails safe (HOLD).

Tuuwa is a **cooperative gate on the subject's own machine** — a clear, signed
"no" that honest tools respect and that makes accidental or casual misuse stop.

## 3. Consent records

All state is plain JSON in `~/.tuuwa/` (or `$TUUWA_HOME`):

```
~/.tuuwa/
  keys/<subject>.pem          Ed25519 private key, file mode 0600, never leaves the machine
  trusted_subjects.json       pinned public keys {subject: hex}
  records/<kind>-<id>.json    signed protect / grant / revoke records
```

Every record carries `tuuwa` (format version), `kind`, `record_id`, `subject`,
`key_id` (first 16 hex of SHA-256 of the public key), `issued_at`, and an
`signature` over the canonical JSON of all other fields (sorted keys, no
whitespace, UTF-8, no NaN).

| Kind | Extra fields | Meaning |
| --- | --- | --- |
| `protect` | `image` (fingerprint), `note` | "This is me. Hold every edit." |
| `grant` | `image`, `edits` (list), `grantee`, `expires_at`, `note` | "These edits, until then." |
| `revoke` | `revokes` (grant id) **or** `image` | "Withdraw that grant" / "withdraw every grant on this photo" |

**Fingerprint** = `{sha256, phash}`: exact SHA-256 of the file plus a 64-bit
perceptual hash. Two fingerprints match when the SHA-256 is equal or the pHash
Hamming distance ≤ 8 (configurable).

**Edit types** are lowercase tokens. Suggested vocabulary: `crop resize rotate color
filter retouch background composite face_swap ai_edit ai_generate metadata publish`.
There is **no wildcard**: every edit type must be named.

Records are per image. A per-person mode (consent covering every photo that a local
face-recognition step matches to the subject) is a possible later option, but it
adds a face model and biometric data, so it is deliberately left out of v0.1.

## 4. Enforcement

The decision for `(image, edit)` at time `now`:

1. Validate the edit token; fingerprint the image. Failure → HOLD.
2. Load records; keep only those whose signature verifies against a **pinned** key
   and whose `issued_at` is not in the future (5 min skew).
3. *Authorities* = subjects with a valid protect or grant record matching the image.
   None → **UNKNOWN**, which is HOLD in strict mode (default) and ALLOW only when the
   caller opts into `strict=False` / `--lenient`.
4. For **each** authority there must be a grant that matches the image, lists the
   edit, has not expired, is not revoked by id, and is not older than an
   image-wide revocation by that subject. Any authority without one → HOLD.
5. Otherwise ALLOW, with the grant ids used and the earliest expiry, plus an audit trail.

Ways to put the gate in front of an edit:

- **CLI:** `tuuwa check IMG --edit E` (exit 0 ALLOW, 1 HOLD, 2 error) for scripts and
  hooks; `tuuwa run IMG --edit E -- CMD…` runs the command only on ALLOW.
- **Python:** `check()` returns a `Decision`; `guard()` raises `ConsentHold`;
  `@requires_consent("edit")` wraps an edit function so its body never runs without consent.
- **Pipelines:** an AI-edit pipeline (local diffusion, inpainting, face tools) calls
  `guard()` on its input image as step zero.
- **Optional file watcher (not in v0.1):** a watcher could warn when a new file in a
  folder matches a protected photo with no grant. It can only notice after the fact,
  so it is an alarm, not a gate.

## 5. Flows

**Grant:** `tuuwa init` once → `tuuwa protect photo` → `tuuwa grant photo --edit crop
--expires 7d --to "name"`. The subject runs these with their own key; nothing is sent.

**Revoke:** `tuuwa revoke --grant ID` (one grant) or `tuuwa revoke --image photo` (every
earlier grant on that photo). Revocation wins immediately on the next check. A fresh
grant issued after an image-wide revoke works again — consent can be renewed.

**Group photo:** each person protects the photo with their own key; an edit needs a
grant from all of them.

**Sharing consent between machines** (later): copy the subject's public key into the
other machine's trust file and copy the signed records. The signatures still prove
who consented; no server is involved.

## 6. Privacy

- No network calls, no cloud, no telemetry, no analytics, no update pings.
- Records store hashes of images, never the images themselves.
- Private keys stay in `keys/` with mode 0600. (Passphrase-protected keys are a
  planned improvement.)
- Everything is readable JSON so the subject can inspect or delete it.

## 7. What v0.1 includes

Python 3.10+, dependencies Pillow, ImageHash, cryptography. CLI `tuuwa`
(`init protect grant revoke check run list`), Python API (`check guard
requires_consent`), pytest suite covering grant, expiry, revocation, re-saved copies,
group photos, tampering, unpinned keys, forged names, future-dated records and
garbage input.

## 8. Later

Passphrase-protected keys; append-only hash-chained record log (so deleting a
revocation is detectable); per-person mode; GIMP/Krita plugin and ComfyUI node that
call `guard()`; the alarm-only watcher; exporting a signed consent bundle.
