# Fitting Tuuwa into SYNTH_SHAI as a HOLD-style gate

Read-only review of [SYNTH_SHAI](https://github.com/trimblemitch796-cell/SYNTH_SHAI)
at `main` `7695b93` (PR #137) and [Synth_shai_](https://github.com/trimblemitch796-cell/Synth_shai_)
(README only). Nothing was pushed to either repo; this is a proposal.

## Why it fits

SYNTH_SHAI's gates share one shape: untrusted data in, **`"144 HOLD"` by default**,
`REVIEW_REQUIRED` at best, never approval, every crash fails closed, trust material
(pinned keys, DB paths, clocks) comes from the trusted host, never from the request.
Tuuwa already follows that shape: deny by default, pinned Ed25519 keys, signed
records, any error → HOLD.

It also fills a gap SYNTH_SHAI names itself. `docs/THREAT_MODEL.md` says consent
"is also a plain dictionary; nothing proves a real human wrote it" (consent row,
line 42), lists "Fake people… consent… not tied to a cryptographic identity"
(line 61), and marks **"Ed25519-signed consent, approvals and audit entries, with
operator keys pinned in trusted config — Not done"** (line 71). Tuuwa's records are
exactly that, for image edits.

## Main integration point: `ushai_catharsis.py` → `EthicalEvidence.consent_verified`

`USHAICatharsis.assess()` already has a consent gate:

```python
self.audit.append("222 OBSERVE RAW / 333 DEFINE PROBLEM / 333000 RECORD: consent checked")
if not evidence.consent_verified:
    return self.hold("Consent unverified")
```

Today `consent_verified` is a bare bool the caller asserts. For any request that
edits an image of a person, it should come from Tuuwa instead. Proposed new module
in SYNTH_SHAI (style matches `verification/__init__.py` and `offline_approval_v1.py`):

```python
# consent_image_gate_v1.py  (proposed)
"""Offline image-edit consent gate. Returns only 144 HOLD or REVIEW_REQUIRED."""
from tuuwa import check

HOLD = "144 HOLD"
REVIEW_REQUIRED = "REVIEW_REQUIRED"

def assess_image_edit(image_path, edit, *, tuuwa_home):
    """tuuwa_home comes from trusted config, never from the request."""
    try:
        if not isinstance(tuuwa_home, str) or not tuuwa_home:
            return HOLD, ()
        d = check(image_path, edit, home=tuuwa_home, strict=True)
        return (REVIEW_REQUIRED if d.allowed else HOLD), d.audit
    except Exception:
        return HOLD, ()

def consent_verified_for(image_path, edit, *, tuuwa_home):
    """Feed EthicalEvidence.consent_verified with a real signed-consent result."""
    status, _ = assess_image_edit(image_path, edit, tuuwa_home=tuuwa_home)
    return status == REVIEW_REQUIRED
```

Caller side:

```python
evidence = EthicalEvidence(
    intent_defined=True,
    consent_verified=consent_verified_for(img, "ai_edit", tuuwa_home=TRUSTED_HOME),
    evidence_verified=..., contradiction_found=..., harmful_consequence_found=...,
    uncertainty_resolved=...)
USHAICatharsis().assess(evidence)   # -> "144 HOLD" with "Consent unverified" if Tuuwa held
```

Tuuwa's ALLOW maps to `REVIEW_REQUIRED`, **not** approval — it only says "the person
in the photo consented to this kind of edit". The rest of CATHARSIS and the human
still decide. This keeps SYNTH_SHAI's rule that verification ≠ permission
(README `2, "Foundational distinctions").

## Second point: MANIAC `maniac/evidence.py` → `_check_permissions()`

`check_evidence(bundle, clock, …)` reads `bundle["consent"]` as a dict with
`allowed_actions` and a finite `expires_at`, deny by default (`_check_permissions`,
around line 194). A trusted adapter can build that dict from a Tuuwa `Decision` rather
than accepting it from the caller:

```python
d = check(img, "ai_edit", home=TRUSTED_HOME)
consent = ({"allowed_actions": ["image_edit:ai_edit"], "expires_at": d.expires_at}
           if d.allowed else None)            # None -> "consent missing" -> HOLD
bundle = {..., "action": "image_edit:ai_edit", "consent": consent}
```

`Decision.expires_at` is the earliest expiry among the grants used, so MANIAC's
existing expiry check stays meaningful. This matches `docs/TRUST_BOUNDARIES.md`'s
ask that "a trusted adapter must bind request… consent… to the same canonical
action… and lifetime".

## Pattern references (no change needed)

| SYNTH_SHAI | Tuuwa equivalent |
| --- | --- |
| `offline_approval_v1.validate_once()`: pinned Ed25519 keys from the trusted host, expiry, revocation table, fail closed | `records.verify_record()` + `keys.load_trusted()`; revoke records; `check()` never raises |
| `offline_operator_admin_v2.py` signed revocation | `tuuwa revoke` (signed revoke record) |
| `shai_v31_bridge.TrustConfig`: envelope can never add keys | Records signed by unpinned keys are ignored; a pinned name can't be re-pinned to a new key |
| `verification/__init__.py` "presence only, not approval" | `Decision.allowed` is consent, not permission to deploy |

## Tests and CI in SYNTH_SHAI (if adopted)

- Add `test_consent_image_gate_v1.py` (unittest, like `test_ushai_catharsis.py`):
  unregistered image → HOLD; protected, no grant → HOLD; grant for `crop` but request
  `ai_edit` → HOLD; valid grant → `REVIEW_REQUIRED`; revoked → HOLD; tampered record →
  HOLD; missing `tuuwa_home` → HOLD; and a CATHARSIS test where the Tuuwa result drives
  `"144 HOLD: Consent unverified"`.
- `.github/workflows/verification.yml` runs `python -m unittest discover`, so a
  root-level `test_*.py` is picked up automatically. Add `tuuwa-consent-gate` (Pillow,
  ImageHash; `cryptography` is already used) to `requirements.txt` / `requirements-lock.txt`.
- Add a row to `docs/VERIFIED_CORE.md` under "Keep" only after CI passes, with the usual
  caveat: offline, cooperative, consequential use stays at `144 HOLD`.

## Synth_shai_

The `Synth_shai_` repo currently holds only a README with an early presence-only
`verify_result()` sketch that returns `"144 HOLD"` or `"REVIEW_REQUIRED"` — the same
contract `assess_image_edit()` returns, so it would slot in there unchanged.
