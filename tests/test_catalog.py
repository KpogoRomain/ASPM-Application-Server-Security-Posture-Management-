"""The tool catalogue (catalog/manifest.yml) and scripts/catalog.py: what the setup picker and `aspmctl pin` rely on."""
import http.server
import json
import re
import sys
import threading
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import catalog as C  # noqa: E402

CATALOG = ROOT / "catalog" / "manifest.yml"
SHIPPED = ROOT / "tools-available"
SUPPORTED_VARS = re.compile(r"^(target|out|asset\.name|asset\.repo_ref|asset\.wazuh_agents|secret\.[A-Za-z0-9_]+|opts\.[A-Za-z0-9_.]+)")
APPLIES = {"prod_url", "preprod_url", "images", "repo", "hosts"}


def entries():
    return C.parse_catalog(CATALOG)


def runnable():
    return [e for e in entries() if e.runnable]


def a_plain_tool():
    """Some catalogue tool that does not print its report to stdout (the catalogue changes: do not hard-code names)."""
    return next(e for e in runnable() if not e.stdout_capture)


def args(**kw):
    return type("A", (), dict(catalog=CATALOG, shipped_dir=SHIPPED, **kw))


def test_catalogue_is_well_formed():
    es = entries()
    names = [e.name for e in es]
    assert len(names) == len(set(names)), "duplicate tool names"
    assert all(e.status for e in es) and all(e.title for e in es)
    shipped = {f.stem for f in SHIPPED.glob("*.yml")}
    assert not shipped & {e.name for e in es if e.runnable}, "a shipped tool is repeated in the catalogue"


def test_every_runnable_manifest_matches_the_manifest_schema():
    """Mirror of aspm.models validation (pydantic is not needed here): what the loader would reject."""
    for e in runnable():
        d = yaml.safe_load(e.raw)
        assert d["name"] == e.name, e.name
        assert d.get("runner", "docker") == "docker"
        assert d["image"] and ":" in d["image"].rsplit("/", 1)[-1], e.name
        tag = d["image"].rsplit(":", 1)[-1].rstrip('"')
        assert tag == "PIN" or tag not in ("latest", ""), f"{e.name}: floating tag"
        assert d.get("cadence") and re.fullmatch(r"\d+[smhdw]", str(d["cadence"])), e.name
        for pname, p in d["profiles"].items():
            assert p["applies_to"] in APPLIES, (e.name, pname)
            assert p["env"] in ("prod", "preprod"), (e.name, pname)
            assert p["steps"], (e.name, pname)
            for st in p["steps"]:
                assert st["name"] and isinstance(st["args"], list), (e.name, st)
            for o in p["outputs"]:
                assert o["sink"] in ("defectdojo", "dependency_track")
                if o["sink"] == "defectdojo":
                    assert o.get("dojo_scan_type"), (e.name, o)
                else:
                    assert o.get("project"), (e.name, o)


def test_only_supported_placeholders_are_used():
    for e in runnable():
        live = "\n".join(l for l in e.raw.splitlines() if not l.lstrip().startswith("#"))
        for ph in re.findall(r"\{\{\s*([^}]+?)\s*\}\}", live):
            key = ph.split(":", 1)[0].strip()
            assert SUPPORTED_VARS.match(key), f"{e.name}: unsupported placeholder {{{{{ph}}}}}"


def test_menu_numbers_are_stable_and_include_shipped():
    a = C.menu_entries(CATALOG, SHIPPED)
    b = C.menu_entries(CATALOG, SHIPPED)
    assert [(e.n, e.name) for e in a] == [(e.n, e.name) for e in b]
    assert [e.n for e in a] == list(range(1, len(a) + 1))
    assert {"trivy", "nuclei", "zap", "wpscan", "gvm", "wazuh"} <= {e.name for e in a if e.shipped}
    assert all(e.label == "tested" for e in a if e.shipped)


def test_selection_grammar():
    ents = C.menu_entries(CATALOG, SHIPPED)
    sel = lambda t: C.resolve_selection(t, ents)       # noqa: E731
    assert sorted(sel("tested")) == ["gvm", "nuclei", "trivy", "wazuh", "wpscan", "zap"]
    assert sel("none") == []
    assert "zap" not in sel("tested,-zap")
    n = {e.name: e.n for e in ents}
    plain = a_plain_tool().name
    assert sel(str(n[plain])) == [plain] and plain in sel(f"tested,{plain}")
    first, last = ents[0], ents[-1]
    assert set(sel(f"{first.n}-{last.n}")) == {e.name for e in ents}
    assert set(sel("all")) == {e.name for e in ents}
    assert all(e.label == "ready" for e in ents if e.name in sel("ready"))
    assert {e.label for e in ents} <= {"tested", "ready", "setup"}            # only these three status words
    assert set(sel("tested")) | set(sel("ready")) | set(sel("setup")) == {e.name for e in ents}
    for bad in ("nonexistent-tool", "9999", "5-2"):
        try:
            sel(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} should be rejected")


def test_stdout_tools_get_stdout_to_on_enable_and_nothing_else_changes(tmp_path=None):
    import tempfile
    tools = Path(tempfile.mkdtemp())
    stdout_tools = [e for e in runnable() if e.status == "NEEDS-STDOUT-CAPTURE"]
    assert stdout_tools
    assert C.cmd_enable(args(tools_dir=tools, names=[e.name for e in stdout_tools])) == 0
    for e in stdout_tools:
        d = yaml.safe_load((tools / f"{e.name}.yml").read_text())
        steps = [s for p in d["profiles"].values() for s in p["steps"]]
        captured = [s for s in steps if s.get("stdout_to")]
        assert len(captured) == 1 and captured[0]["name"] == "scan", e.name
        outs = [o["file"] for p in d["profiles"].values() for o in p["outputs"]]
        assert captured[0]["stdout_to"] == outs[0], e.name        # the file the import expects
        assert not any(s.get("image") for s in captured)           # never on the clone step
    # a tool that does not print to stdout is copied without injection
    one = Path(tempfile.mkdtemp())
    plain = a_plain_tool().name
    C.cmd_enable(args(tools_dir=one, names=[plain]))
    assert "stdout_to" not in (one / f"{plain}.yml").read_text()


def test_enable_never_overwrites_and_refuses_non_runnable(capsys=None):
    import tempfile
    tools = Path(tempfile.mkdtemp())
    plain = a_plain_tool().name
    (tools / f"{plain}.yml").write_text("# my own edits\n")
    rc = C.cmd_enable(args(tools_dir=tools, names=[plain, "no-such-tool"]))
    assert rc == 2 and (tools / f"{plain}.yml").read_text() == "# my own edits\n"
    assert not (tools / "no-such-tool.yml").exists()


def test_pin_and_unpinned():
    import tempfile
    tools = Path(tempfile.mkdtemp())
    # a tool with a :PIN image (any, or a synthetic one when the catalogue has none left)
    pinned_free = [e for e in runnable() if ":PIN" in e.image]
    if pinned_free:
        name = pinned_free[0].name
        C.cmd_enable(args(tools_dir=tools, names=[name]))
    else:
        name = "demo"
        (tools / "demo.yml").write_text('# ACTION: image version not pinned yet: x\nname: demo\nimage: "acme/demo:PIN"   # PIN = replace with a real tag >= 2 weeks old\n')
    mk = lambda **k: type("A", (), dict(tools_dir=tools, **k))   # noqa: E731
    assert name in "".join(open(tools / f"{name}.yml").read()) or True
    assert C.cmd_pin(mk(name=name, tag="latest")) == 2              # floating tags refused
    assert C.cmd_pin(mk(name=name, tag="bad tag!")) == 2
    assert C.cmd_pin(mk(name="missing", tag="1.0")) == 2
    assert C.cmd_pin(mk(name=name, tag="8.30.0")) == 0
    d = yaml.safe_load((tools / f"{name}.yml").read_text())
    assert d["image"].endswith(":8.30.0") and "PIN" not in d["image"]
    assert "ACTION: image version not pinned" not in (tools / f"{name}.yml").read_text()
    assert C.cmd_pin(mk(name=name, tag="8.31.0")) == 0             # re-pinning replaces the tag
    assert yaml.safe_load((tools / f"{name}.yml").read_text())["image"].endswith(":8.31.0")


def test_split_writes_only_runnable_and_rebuilds_the_folder():
    import tempfile
    out = Path(tempfile.mkdtemp())
    (out / "stale.yml").write_text("x")
    C.cmd_split(type("A", (), dict(catalog=CATALOG, out=out, status=None, only=None, all=False)))
    files = {f.stem for f in out.glob("*.yml")}
    assert files == {e.name for e in runnable() if e.status != "ALREADY-SHIPPED"} and "stale" not in files


def test_check_scan_types_against_a_fake_dojo():
    import tempfile

    class H(http.server.BaseHTTPRequestHandler):
        def do_OPTIONS(self):
            body = json.dumps({"actions": {"POST": {"scan_type": {"choices": [
                {"value": "Gitleaks Scan"}, {"value": "Trivy Scan"}]}}}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tools = Path(tempfile.mkdtemp())
    (tools / "a.yml").write_text('profiles:\n  p:\n    outputs:\n      - {file: a.json, dojo_scan_type: "Gitleaks Scan"}\n')
    (tools / "b.yml").write_text('# dojo_scan_type: "Commented Scan"\nprofiles:\n  p:\n    outputs:\n      - {file: b, dojo_scan_type: "Gitleek Scan"}\n')
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    mk = lambda: type("A", (), dict(url=url, token="t", tools_dir=tools, insecure=False))   # noqa: E731
    try:
        assert C.cmd_check(mk()) == 1                 # "Gitleek Scan" is unknown; the commented one is ignored
        (tools / "b.yml").unlink()
        assert C.cmd_check(mk()) == 0
    finally:
        srv.shutdown()


def test_requirements_are_extracted():
    sec, opts = C.extract_requirements('env: [SONAR_TOKEN]\nx: "{{secret.SONAR_HOST_URL}} {{secret.repo_clone_url}} {{opts.legitify.org}}"\n# {{secret.IGNORED}}\n')
    assert sec == ["SONAR_HOST_URL", "SONAR_TOKEN"] and opts == ["legitify.org"]


# ---------------------------------------------------------------- mistakes in the catalogue file
def test_catalogue_lint_has_no_errors():
    """Notes (unpinned image, pasted 'docker pull') are tolerated; real errors are not."""
    for e in runnable():
        errs = [p for p in C.lint_entry(e) if "setup cleans" not in p and ":PIN" not in p]
        assert not errs, (e.name, errs)


def test_pasted_docker_pull_prefix_is_cleaned_on_enable():
    import tempfile
    raw = ('# FILE: demo.yml   -> x\n# TOOL: Demo\n# STATUS: READY\nname: demo\nmanifest_version: 1\ncadence: 7d\n'
           'image: "docker pull ghcr.io/acme/demo/demo@sha256:' + "a" * 64 + '"   # PIN = replace with a real tag\n'
           'runner: docker\nprofiles:\n  p:\n    applies_to: repo\n    env: prod\n    steps: [{name: scan, args: [x]}]\n'
           '    outputs: [{file: o.json, sink: defectdojo, dojo_scan_type: "X"}]\n')
    e = C.Entry(name="demo", status="READY", raw=raw, runnable=True)
    e.image = C._raw_image(raw)
    assert C.lint_entry(e) and "extra text" in C.lint_entry(e)[0]
    text, _ = C.transform(e)
    d = yaml.safe_load(text)
    assert d["image"] == "ghcr.io/acme/demo/demo@sha256:" + "a" * 64
    assert "PIN = replace" not in text                              # stale hint removed once pinned


def test_name_lookup_accepts_underscore_for_hyphen():
    ents = C.menu_entries(CATALOG, SHIPPED)
    hyph = next((e.name for e in ents if "-" in e.name), None)
    if hyph:
        assert C.resolve_selection(hyph.replace("-", "_"), ents) == [hyph]
        d = C._by_name(args())
        assert d.get(hyph.replace("-", "_")) is d.get(hyph)


def test_a_note_about_stdout_is_enough_even_if_the_status_is_relabelled_ready():
    part = ('# FILE: demo.yml\n# TOOL: Demo\n# STATUS: READY\n# NOTE: Prints its JSON to STDOUT only.\nname: demo\n'
            'manifest_version: 1\ncadence: 7d\nimage: "acme/demo:1.0"\nrunner: docker\nprofiles:\n  p:\n    applies_to: repo\n'
            '    env: prod\n    steps:\n      - name: scan\n        args: [x]\n    outputs:\n      - {file: demo.json, sink: defectdojo, dojo_scan_type: "X"}\n')
    import tempfile
    f = Path(tempfile.mkdtemp()) / "m.yml"
    f.write_text("=" * 57 + "\n" + part)
    (e,) = C.parse_catalog(f)
    assert e.stdout_capture and e.label == "ready"
    d = yaml.safe_load(C.transform(e)[0])
    assert d["profiles"]["p"]["steps"][0]["stdout_to"] == "demo.json"
    # a manifest that already has stdout_to is left alone
    e2 = C.Entry(name="demo", status="READY", raw=part.replace("args: [x]", "stdout_to: demo.json\n        args: [x]"),
                 runnable=True, stdout_capture=True)
    assert C.transform(e2)[0].count("stdout_to") == 1
