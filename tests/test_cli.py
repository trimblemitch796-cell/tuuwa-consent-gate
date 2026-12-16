import sys

from tuuwa.cli import main


def run(home, *args):
    return main(["--home", str(home), *args])


def test_cli_full_flow(tmp_path, photo, capsys):
    home = tmp_path / "h"
    assert run(home, "init", "--subject", "mitch") == 0
    assert run(home, "protect", str(photo), "--subject", "mitch") == 0
    assert run(home, "check", str(photo), "--edit", "crop") == 1
    assert run(home, "--json", "grant", str(photo), "--subject", "mitch", "--edit", "crop",
               "--expires", "1d") == 0
    out = capsys.readouterr().out
    import json
    grant_id = json.loads(out[out.index("{"):])["grant_id"]
    assert run(home, "check", str(photo), "--edit", "crop") == 0
    assert run(home, "check", str(photo), "--edit", "ai_edit") == 1
    assert run(home, "revoke", "--subject", "mitch", "--grant", grant_id) == 0
    assert run(home, "check", str(photo), "--edit", "crop") == 1
    assert run(home, "list") == 0


def test_cli_run_wraps_command(tmp_path, photo):
    home = tmp_path / "h"
    marker = tmp_path / "ran.txt"
    cmd = [sys.executable, "-c", "open(%r,'w').write('x')" % str(marker)]
    run(home, "init", "--subject", "mitch")
    run(home, "protect", str(photo), "--subject", "mitch")
    assert run(home, "run", str(photo), "--edit", "crop", "--", *cmd) == 1
    assert not marker.exists()
    run(home, "grant", str(photo), "--subject", "mitch", "--edit", "crop", "--expires", "1h")
    assert run(home, "run", str(photo), "--edit", "crop", "--", *cmd) == 0
    assert marker.exists()


def test_cli_errors_exit_2(tmp_path, photo):
    home = tmp_path / "h"
    assert run(home, "protect", str(photo), "--subject", "nobody") == 2
    run(home, "init", "--subject", "mitch")
    assert run(home, "revoke", "--subject", "mitch", "--grant", "nothex") == 2
