"""Local Ed25519 keys for subjects. Private keys never leave TUUWA_HOME."""
import hashlib
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SUBJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def home(path=None):
    """Where Tuuwa keeps keys and records. Default ~/.tuuwa, or $TUUWA_HOME."""
    root = Path(path or os.environ.get("TUUWA_HOME") or Path.home() / ".tuuwa")
    (root / "keys").mkdir(parents=True, exist_ok=True)
    (root / "records").mkdir(parents=True, exist_ok=True)
    return root


def valid_subject(subject):
    return isinstance(subject, str) and SUBJECT_RE.fullmatch(subject) is not None


def key_id(public_bytes):
    return hashlib.sha256(public_bytes).hexdigest()[:16]


def _public_bytes(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _trusted_path(root):
    return root / "trusted_subjects.json"


def load_trusted(root):
    """Pinned subject public keys: {subject: public_key_hex}. Missing or bad file = none."""
    try:
        data = json.loads(_trusted_path(root).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for subject, pub in data.items():
        if valid_subject(subject) and isinstance(pub, str) and re.fullmatch(r"[0-9a-f]{64}", pub):
            out[subject] = bytes.fromhex(pub)
    return out


def pin_subject(root, subject, public_bytes):
    trusted = {s: p.hex() for s, p in load_trusted(root).items()}
    existing = trusted.get(subject)
    if existing is not None and existing != public_bytes.hex():
        raise ValueError("subject %r is already pinned to a different key" % subject)
    trusted[subject] = public_bytes.hex()
    _trusted_path(root).write_text(json.dumps(trusted, indent=2, sort_keys=True), encoding="utf-8")


def init_subject(root, subject):
    """Create (or reuse) the subject's keypair and pin its public key. Returns key id."""
    if not valid_subject(subject):
        raise ValueError("subject must be lowercase letters, digits, '.', '_' or '-'")
    path = root / "keys" / (subject + ".pem")
    if path.exists():
        private = load_private(root, subject)
    else:
        private = Ed25519PrivateKey.generate()
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
    pub = _public_bytes(private)
    pin_subject(root, subject, pub)
    return key_id(pub)


def load_private(root, subject):
    if not valid_subject(subject):
        raise ValueError("invalid subject")
    path = root / "keys" / (subject + ".pem")
    if not path.exists():
        raise FileNotFoundError("no key for %r; run: tuuwa init --subject %s" % (subject, subject))
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("key is not Ed25519")
    return key


def sign(private_key, payload_bytes):
    return private_key.sign(payload_bytes).hex(), key_id(_public_bytes(private_key))


def verify(public_bytes, signature_hex, payload_bytes):
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(bytes.fromhex(signature_hex), payload_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
