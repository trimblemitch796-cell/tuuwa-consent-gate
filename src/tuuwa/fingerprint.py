"""Image fingerprints: exact SHA-256 of the file plus a 64-bit perceptual hash.

The perceptual hash lets the gate recognise a protected photo after it has been
re-saved, resized or lightly edited. A false match fails closed (HOLD).
"""
import hashlib
from pathlib import Path

import imagehash
from PIL import Image

DEFAULT_THRESHOLD = 8  # max Hamming distance (of 64 bits) to count as the same image


def fingerprint(path):
    data = Path(path).read_bytes()
    with Image.open(path) as img:
        img.load()
        phash = str(imagehash.phash(img.convert("RGB")))
    return {"sha256": hashlib.sha256(data).hexdigest(), "phash": phash}


def distance(phash_a, phash_b):
    return imagehash.hex_to_hash(phash_a) - imagehash.hex_to_hash(phash_b)


def same_image(fp_a, fp_b, threshold=DEFAULT_THRESHOLD):
    try:
        if fp_a["sha256"] == fp_b["sha256"]:
            return True
        return distance(fp_a["phash"], fp_b["phash"]) <= threshold
    except (KeyError, TypeError, ValueError):
        return False
