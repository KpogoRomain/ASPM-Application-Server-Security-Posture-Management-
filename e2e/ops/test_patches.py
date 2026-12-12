"""Step C: the patch PROPOSALS (never applied by WP6) still apply cleanly to the project's own setup.sh and aspmctl, and the result is valid shell."""
import shutil
import subprocess

import pytest

from conftest import ROOT

CASES = [("setup.sh", "deploy/patches/setup-sh-web.patch"), ("aspmctl", "deploy/patches/aspmctl-backup-identity.patch")]


@pytest.mark.parametrize("target,patch", CASES)
def test_patch_applies_cleanly_to_a_copy_and_leaves_valid_shell(tmp_path, target, patch):
    if not (ROOT / target).is_file():
        pytest.skip(f"{target} is not in this tree")
    shutil.copy2(ROOT / target, tmp_path / target)
    before = (ROOT / target).read_bytes()
    r = subprocess.run(["patch", "-p1", "--no-backup-if-mismatch"], cwd=tmp_path, stdin=open(ROOT / patch), capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / target).read_bytes() != before
    assert subprocess.run(["bash", "-n", str(tmp_path / target)], capture_output=True).returncode == 0
    assert (ROOT / target).read_bytes() == before, "the tree's own file must stay untouched"


def test_aspmctl_patch_changes_only_the_help_line_and_the_state_copy():
    lines = (ROOT / "deploy/patches/aspmctl-backup-identity.patch").read_text().splitlines()
    removed = [l for l in lines if l.startswith("-") and not l.startswith("---")]
    added = "\n".join(l for l in lines if l.startswith("+") and not l.startswith("+++"))
    assert len(removed) == 2 and any("aspmctl backup" in l for l in removed) and any('cp "$dd/state.db"' in l for l in removed), removed
    assert "deploy/bin/aspm-web backup" in added and "FAILED" in added
    assert "docker compose down" not in added and "rm -rf" not in added


def test_state_db_copy_in_the_patch_is_a_consistent_sqlite_backup(tmp_path):
    """A SQLite database in WAL mode keeps recent writes in state.db-wal: `cp state.db` misses them, the patch's backup does not."""
    import sqlite3
    patch = (ROOT / "deploy/patches/aspmctl-backup-identity.patch").read_text()
    py = patch[patch.index("python3 - \"$dd/state.db\""):]
    code = "\n".join(l[1:] for l in py.splitlines()[1:py.splitlines().index("+PY")])   # the heredoc body, patch prefix removed
    assert "src.backup(dst)" in code
    db = tmp_path / "state.db"
    live = sqlite3.connect(db)
    live.execute("PRAGMA journal_mode=WAL")
    live.execute("PRAGMA wal_autocheckpoint=0")
    live.execute("CREATE TABLE t (x)")
    live.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(500)])
    live.commit()                                           # committed, but still in state.db-wal while `live` stays open
    plain = tmp_path / "plain.db"
    plain.write_bytes(db.read_bytes())                      # what `cp state.db` gives
    out = tmp_path / "state-backup.db"
    r = subprocess.run(["python3", "-c", code, str(db), str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    got = sqlite3.connect(out).execute("SELECT count(*) FROM t").fetchone()[0]
    assert got == 500
    try:
        lost = sqlite3.connect(plain).execute("SELECT count(*) FROM t").fetchone()[0]
    except sqlite3.DatabaseError:
        lost = 0
    assert lost < 500, "the test must prove that a plain copy loses data (otherwise it proves nothing)"
    live.close()
