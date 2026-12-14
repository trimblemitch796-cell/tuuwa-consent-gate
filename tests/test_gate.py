import json
import time

import pytest
from PIL import Image

from tuuwa import ALLOW, HOLD, ConsentHold, check, guard, keys, records, requires_consent
from tuuwa.fingerprint import fingerprint


def protect(home, subject, img):
    records.save(home, records.make_protect(home, subject, fingerprint(img)))


def grant(home, subject, img, edits, seconds=3600, now=None):
    rec = records.make_grant(home, subject, fingerprint(img), edits,
                             (now or time.time()) + seconds, now=now)
    records.save(home, rec)
    return rec


def test_unregistered_image_holds_in_strict_mode(home, photo):
    d = check(photo, "crop", home=home)
    assert d.status == HOLD and "not registered" in d.reason


def test_unregistered_image_allowed_when_lenient(home, photo):
    assert check(photo, "crop", home=home, strict=False).status == ALLOW


def test_protected_image_holds_every_edit(home, photo):
    protect(home, "mitch", photo)
    for edit in ("crop", "ai_edit", "face_swap"):
        assert check(photo, edit, home=home).status == HOLD


def test_grant_allows_only_listed_edits(home, photo):
    protect(home, "mitch", photo)
    g = grant(home, "mitch", photo, ["crop", "color"])
    d = check(photo, "crop", home=home)
    assert d.status == ALLOW and d.grant_ids == (g["record_id"],)
    assert d.expires_at == g["expires_at"]
    assert check(photo, "color", home=home).allowed
    assert check(photo, "ai_edit", home=home).status == HOLD


def test_no_wildcard_grant(home, photo):
    with pytest.raises(ValueError):
        records.make_grant(home, "mitch", fingerprint(photo), ["*"], time.time() + 60)


def test_grant_expires(home, photo):
    now = time.time()
    grant(home, "mitch", photo, ["crop"], seconds=60, now=now)
    assert check(photo, "crop", home=home, now=now + 30).allowed
    assert check(photo, "crop", home=home, now=now + 61).status == HOLD


def test_grant_requires_finite_bounded_expiry(home, photo):
    fp = fingerprint(photo)
    for bad in (float("inf"), float("nan"), time.time() - 1, time.time() + 400 * 86400):
        with pytest.raises(ValueError):
            records.make_grant(home, "mitch", fp, ["crop"], bad)


def test_revoke_by_grant_id(home, photo):
    g = grant(home, "mitch", photo, ["crop"])
    assert check(photo, "crop", home=home).allowed
    records.save(home, records.make_revoke(home, "mitch", grant_id=g["record_id"]))
    assert check(photo, "crop", home=home).status == HOLD


def test_revoke_every_grant_on_image(home, photo):
    grant(home, "mitch", photo, ["crop"])
    grant(home, "mitch", photo, ["color"])
    records.save(home, records.make_revoke(home, "mitch", fp=fingerprint(photo)))
    assert check(photo, "crop", home=home).status == HOLD
    assert check(photo, "color", home=home).status == HOLD


def test_new_grant_after_image_revoke_works(home, photo):
    now = time.time()
    grant(home, "mitch", photo, ["crop"], now=now - 10)
    records.save(home, records.make_revoke(home, "mitch", fp=fingerprint(photo), now=now - 5))
    grant(home, "mitch", photo, ["crop"], now=now)
    assert check(photo, "crop", home=home).allowed


def test_resaved_copy_still_protected(home, photo, tmp_path):
    protect(home, "mitch", photo)
    copy = tmp_path / "copy.jpg"
    Image.open(photo).convert("RGB").resize((100, 100)).save(copy, quality=85)
    assert fingerprint(copy)["sha256"] != fingerprint(photo)["sha256"]
    assert check(copy, "ai_edit", home=home).status == HOLD
    assert "not registered" not in check(copy, "ai_edit", home=home).reason


def test_different_image_not_matched(home, photo, other):
    protect(home, "mitch", photo)
    assert "not registered" in check(other, "crop", home=home).reason


def test_group_photo_needs_every_subject(home, photo):
    keys.init_subject(home, "hope")
    protect(home, "mitch", photo)
    protect(home, "hope", photo)
    grant(home, "mitch", photo, ["crop"])
    d = check(photo, "crop", home=home)
    assert d.status == HOLD and "hope" in d.reason
    grant(home, "hope", photo, ["crop"])
    assert check(photo, "crop", home=home).allowed


def test_tampered_grant_is_ignored(home, photo):
    protect(home, "mitch", photo)
    g = grant(home, "mitch", photo, ["crop"])
    path = home / "records" / ("grant-%s.json" % g["record_id"])
    data = json.loads(path.read_text())
    data["edits"] = ["crop", "face_swap"]
    path.write_text(json.dumps(data))
    assert check(photo, "face_swap", home=home).status == HOLD
    assert check(photo, "crop", home=home).status == HOLD  # whole record now invalid


def test_record_from_unpinned_key_is_ignored(home, photo, tmp_path):
    other_home = keys.home(tmp_path / "elsewhere")
    keys.init_subject(other_home, "mallory")
    rec = records.make_grant(other_home, "mallory", fingerprint(photo), ["face_swap"], time.time() + 60)
    records.save(home, rec)
    protect(home, "mitch", photo)
    assert check(photo, "face_swap", home=home).status == HOLD


def test_forged_subject_name_is_ignored(home, photo, tmp_path):
    other_home = keys.home(tmp_path / "elsewhere")
    keys.init_subject(other_home, "mitch")  # same name, different key
    records.save(home, records.make_grant(other_home, "mitch", fingerprint(photo), ["crop"], time.time() + 60))
    assert check(photo, "crop", home=home).status == HOLD


def test_cannot_repin_subject_to_new_key(home):
    with pytest.raises(ValueError):
        keys.pin_subject(home, "mitch", b"\x01" * 32)


def test_garbage_inputs_fail_closed(home, photo, tmp_path):
    (home / "records" / "junk.json").write_text("{not json")
    bad = tmp_path / "notimage.png"
    bad.write_text("hello")
    assert check(bad, "crop", home=home).status == HOLD
    assert check(tmp_path / "missing.png", "crop", home=home).status == HOLD
    assert check(photo, "Crop!", home=home).status == HOLD
    assert check(photo, None, home=home).status == HOLD


def test_future_dated_record_ignored(home, photo):
    future = time.time() + 3600
    rec = records.make_grant(home, "mitch", fingerprint(photo), ["crop"], future + 60, now=future)
    records.save(home, rec)
    assert check(photo, "crop", home=home).status == HOLD


def test_guard_raises_before_edit(home, photo):
    protect(home, "mitch", photo)
    with pytest.raises(ConsentHold) as err:
        guard(photo, "retouch", home=home)
    assert err.value.decision.status == HOLD


def test_decorator_blocks_then_allows(home, photo):
    ran = []

    @requires_consent("retouch", home=home)
    def retouch(image, strength=0.5):
        ran.append(strength)
        return "done"

    protect(home, "mitch", photo)
    with pytest.raises(ConsentHold):
        retouch(photo, strength=0.9)
    assert ran == []  # the edit never ran
    grant(home, "mitch", photo, ["retouch"])
    assert retouch(image=photo) == "done" and ran == [0.5]


def test_decorator_needs_image_parameter():
    with pytest.raises(TypeError):
        requires_consent("crop")(lambda path: None)
