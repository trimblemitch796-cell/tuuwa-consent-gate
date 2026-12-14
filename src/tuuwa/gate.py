"""The consent gate: decide ALLOW or HOLD before an edit runs.

Rules (deny by default):
  * An image is protected if any valid protect or grant record matches its fingerprint.
  * Every subject who protects the image is an authority over it (group photos need
    every person). Each authority must hold a valid, unexpired, unrevoked grant that
    lists this exact edit type.
  * An image nobody has registered is UNKNOWN. In strict mode (the default) that is HOLD.
  * Any error, bad record or unreadable image fails closed to HOLD.
"""
import functools
import inspect
import time
from dataclasses import dataclass, field

from . import keys, records
from .fingerprint import DEFAULT_THRESHOLD, fingerprint, same_image

ALLOW = "ALLOW"
HOLD = "HOLD"


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    image: str = ""
    edit: str = ""
    grant_ids: tuple = ()
    audit: tuple = field(default_factory=tuple)
    expires_at: float = 0.0  # earliest expiry among the grants used (0 when HOLD)

    @property
    def allowed(self):
        return self.status == ALLOW


class ConsentHold(PermissionError):
    """Raised by guard() when an edit has no consent. The edit must not run."""

    def __init__(self, decision):
        super().__init__("Tuuwa HOLD: %s (%s on %s)" % (decision.reason, decision.edit, decision.image))
        self.decision = decision


def check(image, edit, *, home=None, strict=True, now=None, threshold=DEFAULT_THRESHOLD):
    """Return a Decision. Never raises for bad input; it holds instead."""
    now = time.time() if now is None else now
    audit = ["PAUSE: edit %r requested" % (edit,)]

    def hold(reason):
        audit.append("HOLD: " + reason)
        return Decision(HOLD, reason, str(image), str(edit), (), tuple(audit))

    try:
        if not isinstance(edit, str) or not records.EDIT_RE.fullmatch(edit):
            return hold("edit type is not a valid token")
        root = keys.home(home)
        try:
            fp = fingerprint(image)
        except Exception as exc:  # unreadable, not an image, missing
            return hold("cannot fingerprint image (%s)" % type(exc).__name__)
        audit.append("FINGERPRINT: sha256 %s… phash %s" % (fp["sha256"][:12], fp["phash"]))

        trusted = keys.load_trusted(root)
        valid = [r for r in records.load_all(root) if records.verify_record(r, trusted, now)]
        audit.append("RECORDS: %d valid signed records" % len(valid))

        matching = [r for r in valid if r["kind"] in ("protect", "grant")
                    and same_image(r.get("image"), fp, threshold)]
        authorities = sorted({r["subject"] for r in matching})
        if not authorities:
            if strict:
                return hold("image is not registered with Tuuwa (strict mode)")
            audit.append("UNKNOWN: not registered; strict mode off")
            return Decision(ALLOW, "image not registered (strict mode off)", str(image), edit,
                            (), tuple(audit))
        audit.append("AUTHORITIES: " + ", ".join(authorities))

        revoked_ids = {(r["subject"], r["revokes"]) for r in valid
                       if r["kind"] == "revoke" and isinstance(r.get("revokes"), str)}
        image_revokes = [r for r in valid if r["kind"] == "revoke" and "image" in r
                         and same_image(r["image"], fp, threshold)]

        used = []
        expiries = []
        for subject in authorities:
            ok = None
            for g in matching:
                if g["kind"] != "grant" or g["subject"] != subject:
                    continue
                if (subject, g["record_id"]) in revoked_ids:
                    continue
                if any(rv["subject"] == subject and rv["issued_at"] >= g["issued_at"] for rv in image_revokes):
                    continue
                exp = g.get("expires_at")
                if type(exp) not in (int, float) or exp <= now:
                    continue
                if not isinstance(g.get("edits"), list) or edit not in g["edits"]:
                    continue
                ok = g
                break
            if ok is None:
                return hold("no current consent from %r for %r" % (subject, edit))
            audit.append("CONSENT: %s granted %r (grant %s)" % (subject, edit, ok["record_id"]))
            used.append(ok["record_id"])
            expiries.append(float(ok["expires_at"]))

        audit.append("ALLOW")
        return Decision(ALLOW, "every subject consented", str(image), edit, tuple(used), tuple(audit),
                        min(expiries))
    except Exception as exc:  # anything unexpected fails closed
        return hold("internal error (%s)" % type(exc).__name__)


def guard(image, edit, **kwargs):
    """Raise ConsentHold unless the edit is allowed. Call it before the edit runs."""
    decision = check(image, edit, **kwargs)
    if not decision.allowed:
        raise ConsentHold(decision)
    return decision


def requires_consent(edit, image_arg="image", **check_kwargs):
    """Decorator: the wrapped edit function runs only after guard() passes.

        @requires_consent("retouch")
        def retouch(image, strength=0.5): ...
    """
    def wrap(fn):
        sig = inspect.signature(fn)
        if image_arg not in sig.parameters:
            raise TypeError("%s has no parameter %r" % (fn.__name__, image_arg))

        @functools.wraps(fn)
        def inner(*args, **kwargs):
            bound = sig.bind(*args, **kwargs)
            guard(bound.arguments[image_arg], edit, **check_kwargs)
            return fn(*args, **kwargs)
        return inner
    return wrap
