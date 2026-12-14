"""tuuwa command line. Exit codes: 0 = ALLOW / done, 1 = HOLD, 2 = usage or error."""
import argparse
import json
import re
import subprocess
import sys
import time

from . import keys, records
from .fingerprint import fingerprint
from .gate import check

UNITS = {"m": 60, "h": 3600, "d": 86400}


def parse_duration(text):
    m = re.fullmatch(r"(\d+)([mhd])", text or "")
    if not m:
        raise argparse.ArgumentTypeError("use a duration like 30m, 12h or 7d")
    return int(m.group(1)) * UNITS[m.group(2)]


def _print(obj, as_json):
    if as_json:
        print(json.dumps(obj, indent=2, sort_keys=True))
    else:
        for k, v in obj.items():
            print("%s: %s" % (k, v))


def main(argv=None):
    p = argparse.ArgumentParser(prog="tuuwa", description="Local consent gate for images of people.")
    p.add_argument("--home", help="data folder (default $TUUWA_HOME or ~/.tuuwa)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create your signing key and pin it")
    s.add_argument("--subject", required=True)

    s = sub.add_parser("protect", help="register an image of you as protected (all edits held)")
    s.add_argument("image")
    s.add_argument("--subject", required=True)
    s.add_argument("--note", default="")

    s = sub.add_parser("grant", help="allow specific edits on an image, until an expiry")
    s.add_argument("image")
    s.add_argument("--subject", required=True)
    s.add_argument("--edit", action="append", required=True, help="repeat for each edit type")
    s.add_argument("--expires", type=parse_duration, required=True, help="e.g. 7d (max 366d)")
    s.add_argument("--to", dest="grantee", default="anyone", help="who it is for (recorded, not enforced)")
    s.add_argument("--note", default="")

    s = sub.add_parser("revoke", help="withdraw a grant, or every grant on an image")
    s.add_argument("--subject", required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--grant", dest="grant_id")
    g.add_argument("--image")

    s = sub.add_parser("check", help="ask the gate before editing")
    s.add_argument("image")
    s.add_argument("--edit", required=True)
    s.add_argument("--lenient", action="store_true", help="allow images nobody registered")

    s = sub.add_parser("run", help="run an edit command only if the gate allows it: tuuwa run IMG --edit E -- CMD...")
    s.add_argument("image")
    s.add_argument("--edit", required=True)
    s.add_argument("--lenient", action="store_true")

    sub.add_parser("list", help="show local records")

    argv = list(sys.argv[1:] if argv is None else argv)
    command = []
    if "--" in argv:  # everything after -- is the wrapped edit command
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
    try:
        root = keys.home(a.home)
        if a.cmd == "init":
            kid = keys.init_subject(root, a.subject)
            _print({"subject": a.subject, "key_id": kid, "home": str(root)}, a.json)
            return 0
        if a.cmd == "protect":
            rec = records.make_protect(root, a.subject, fingerprint(a.image), note=a.note)
            records.save(root, rec)
            _print({"protected": a.image, "record_id": rec["record_id"]}, a.json)
            return 0
        if a.cmd == "grant":
            rec = records.make_grant(root, a.subject, fingerprint(a.image), a.edit,
                                     time.time() + a.expires, grantee=a.grantee, note=a.note)
            records.save(root, rec)
            _print({"grant_id": rec["record_id"], "edits": ",".join(rec["edits"]),
                    "expires_at": time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(rec["expires_at"]))}, a.json)
            return 0
        if a.cmd == "revoke":
            fp = fingerprint(a.image) if a.image else None
            rec = records.make_revoke(root, a.subject, grant_id=a.grant_id, fp=fp)
            records.save(root, rec)
            _print({"revoked": a.grant_id or a.image, "record_id": rec["record_id"]}, a.json)
            return 0
        if a.cmd in ("check", "run"):
            d = check(a.image, a.edit, home=root, strict=not a.lenient)
            if a.cmd == "check" or not d.allowed:
                _print({"status": d.status, "reason": d.reason, "edit": d.edit, "image": d.image}, a.json)
            if not d.allowed:
                return 1
            if a.cmd == "check":
                return 0
            cmd = command
            if not cmd:
                print("tuuwa run: no command given", file=sys.stderr)
                return 2
            return subprocess.call(cmd)
        if a.cmd == "list":
            trusted = keys.load_trusted(root)
            for r in records.load_all(root):
                ok = records.verify_record(r, trusted)
                if not isinstance(r, dict):
                    print("INVALID unreadable record")
                    continue
                print("%s %-7s %s %s %s" % ("ok     " if ok else "INVALID", r.get("kind"), r.get("record_id"),
                                           r.get("subject"), ",".join(r.get("edits", []))))
            return 0
    except (ValueError, FileNotFoundError, OSError) as exc:
        print("tuuwa: %s" % exc, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
