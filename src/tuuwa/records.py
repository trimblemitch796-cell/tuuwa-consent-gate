"""Signed consent records: protect, grant, revoke. Stored as local JSON files."""
import json
import math
import re
import time
import uuid

from . import keys

VERSION = 1
KINDS = ("protect", "grant", "revoke")
EDIT_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
MAX_GRANT_SECONDS = 366 * 24 * 3600
CLOCK_SKEW = 300

# Common edit types. Any lowercase token is allowed; there is deliberately no wildcard.
KNOWN_EDITS = ("crop", "resize", "rotate", "color", "filter", "retouch", "background",
               "composite", "face_swap", "ai_edit", "ai_generate", "metadata", "publish")


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _signed(root, subject, body):
    private = keys.load_private(root, subject)
    body = dict(body, tuuwa=VERSION, subject=subject, record_id=uuid.uuid4().hex)
    signature, kid = keys.sign(private, canonical(dict(body, key_id=keys.key_id(
        private.public_key().public_bytes_raw()))))
    body["key_id"] = kid
    body["signature"] = signature
    return body


def _validate_edits(edits):
    edits = sorted(set(edits or ()))
    if not edits or not all(isinstance(e, str) and EDIT_RE.fullmatch(e) for e in edits):
        raise ValueError("edits must be lowercase tokens such as crop, color, ai_edit")
    return edits


def make_protect(root, subject, fp, now=None, note=""):
    now = time.time() if now is None else now
    return _signed(root, subject, {"kind": "protect", "image": fp, "issued_at": now, "note": str(note)})


def make_grant(root, subject, fp, edits, expires_at, grantee="anyone", now=None, note=""):
    now = time.time() if now is None else now
    if not isinstance(expires_at, (int, float)) or not math.isfinite(expires_at):
        raise ValueError("a grant needs a finite expiry")
    if not now < expires_at <= now + MAX_GRANT_SECONDS:
        raise ValueError("expiry must be in the future and at most 366 days away")
    return _signed(root, subject, {"kind": "grant", "image": fp, "edits": _validate_edits(edits),
                                   "grantee": str(grantee), "issued_at": now,
                                   "expires_at": float(expires_at), "note": str(note)})


def make_revoke(root, subject, grant_id=None, fp=None, now=None, note=""):
    now = time.time() if now is None else now
    if (grant_id is None) == (fp is None):
        raise ValueError("revoke exactly one of: a grant id, or every grant on an image")
    body = {"kind": "revoke", "issued_at": now, "note": str(note)}
    if grant_id is not None:
        if not isinstance(grant_id, str) or not re.fullmatch(r"[0-9a-f]{32}", grant_id):
            raise ValueError("grant id must be 32 hex characters")
        body["revokes"] = grant_id
    else:
        body["image"] = fp
    return _signed(root, subject, body)


def save(root, record):
    path = root / "records" / ("%s-%s.json" % (record["kind"], record["record_id"]))
    path.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    return path


def verify_record(record, trusted, now=None):
    """Return True only for a well-formed record signed by a pinned subject key."""
    now = time.time() if now is None else now
    try:
        if type(record) is not dict or record.get("tuuwa") != VERSION or record.get("kind") not in KINDS:
            return False
        subject = record.get("subject")
        pub = trusted.get(subject)
        if pub is None or record.get("key_id") != keys.key_id(pub):
            return False
        issued = record.get("issued_at")
        if type(issued) not in (int, float) or not math.isfinite(issued) or issued > now + CLOCK_SKEW:
            return False
        signature = record.get("signature")
        if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{128}", signature):
            return False
        body = {k: v for k, v in record.items() if k != "signature"}
        return keys.verify(pub, signature, canonical(body))
    except (TypeError, ValueError):
        return False


def load_all(root):
    """Every record file. Unreadable files are returned as None and later ignored."""
    out = []
    for path in sorted((root / "records").glob("*.json")):
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            out.append(None)
    return out
