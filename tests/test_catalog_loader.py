"""Catalogue manifests against the REAL loader (needs the project's dependencies, e.g. pydantic)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import catalog as C  # noqa: E402
from aspm.manifests import load_manifests  # noqa: E402

CATALOG = ROOT / "catalog" / "manifest.yml"


def _write_all(tmp_path, pin):
    for e in C.parse_catalog(CATALOG):
        if e.runnable and e.status != "ALREADY-SHIPPED":
            text, _ = C.transform(e)
            (tmp_path / f"{e.name}.yml").write_text(text.replace(":PIN", f":{pin}") if pin else text)


def test_only_unpinned_catalogue_manifests_are_rejected(tmp_path):
    _write_all(tmp_path, None)
    manifests, errors = load_manifests(tmp_path)
    expected = {e.name for e in C.parse_catalog(CATALOG) if e.runnable and ":PIN" in C.clean_image(e.image)}
    assert set(errors) == {f"{n}.yml" for n in expected}, errors     # nothing else is wrong with any manifest
    assert all("pinned" in m or "PIN" in m for m in errors.values())


def test_every_catalogue_manifest_loads_once_pinned(tmp_path):
    _write_all(tmp_path, "1.0.0")
    manifests, errors = load_manifests(tmp_path)
    assert not errors, errors
    assert len(manifests) == len([e for e in C.parse_catalog(CATALOG) if e.runnable and e.status != "ALREADY-SHIPPED"])


def test_stdout_capture_tools_carry_stdout_to(tmp_path):
    _write_all(tmp_path, "1.0.0")
    manifests, _ = load_manifests(tmp_path)
    for e in C.parse_catalog(CATALOG):
        if e.runnable and e.status == "NEEDS-STDOUT-CAPTURE":
            steps = [s for p in manifests[e.name].profiles.values() for s in p.steps]
            assert any(s.stdout_to for s in steps), e.name
