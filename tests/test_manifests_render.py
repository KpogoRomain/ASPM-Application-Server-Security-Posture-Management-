import json
from datetime import datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aspm.assets import build_assets, write_assets_json
from aspm.cli import app
from aspm.config import Secrets
from aspm.manifests import load_manifests
from aspm.models import Manifest
from aspm.render import RenderError, build_plan, targets_for
from conftest import TEST_CONFIG, PTYPES, ROOT, product

NOW = datetime(2026, 10, 25, 10, 0)


def test_real_manifests_all_valid():
    manifests, errors = load_manifests(ROOT / "tools-available")
    assert not errors
    assert set(manifests) == {"trivy", "nuclei", "zap", "wpscan", "gvm", "wazuh"}
    assert "--client-spider" in manifests["zap"].profiles["full"].steps[0].args


def test_unpinned_image_rejected():
    base = dict(name="t", image="x/y:latest",
                profiles={"p": {"applies_to": "repo", "env": "prod",
                                "steps": [{"name": "s", "args": ["a"]}]}})
    with pytest.raises(Exception, match="not pinned"):
        Manifest(**base)
    base["image"] = "x/y:PIN"
    with pytest.raises(Exception, match="not pinned"):
        Manifest(**base)
    base["image"] = "x/y:1.2.3"
    Manifest(**base)


def _asset(manifests, settings, tags, desc, name="app", crit="high"):
    return build_assets([product(1, name, tags, desc, crit)], PTYPES, manifests, settings)[0]


def test_trivy_image_plan(manifests, settings, tmp_path):
    a = _asset(manifests, settings, ["kind:app", "scan:trivy"],
               "---aspm---\nimages: [nginx:1.25-alpine, redis:7.2]\n---end---")
    m = manifests["trivy"]
    ts = targets_for(a, m.profiles["image"], None, "images")
    assert ts == ["nginx:1.25-alpine", "redis:7.2"]            # foreach -> one job per image
    plan = build_plan(a, m, "image", ts[0], Secrets(None), tmp_path, NOW)
    argv = plan.commands[0][1]
    assert argv[:3] == ["docker", "run", "--rm"] and "aquasec/trivy:0.76.1" in argv
    assert argv[argv.index("aquasec/trivy:0.76.1") + 1] == "image"
    assert argv[-1] == "nginx:1.25-alpine"
    assert any("engagement=trivy-prod" in o and "test_title='nginx:1.25-alpine'" in o
               and "scan_type='Trivy Scan'" in o for o in plan.outputs)
    assert any("project='app/nginx:1.25-alpine'" in o for o in plan.outputs)
    assert str(plan.out_dir).endswith("20261025/app/trivy/image/nginx_1.25-alpine")


def test_nuclei_prod_is_passive(manifests, settings, tmp_path):
    a = _asset(manifests, settings, ["kind:app", "scan:nuclei"],
               "---aspm---\nprod_url: https://a.example.com\n---end---")
    j = next(j for j in a.schedule if j.env == "prod")
    plan = build_plan(a, manifests["nuclei"], j.profile, "https://a.example.com",
                      Secrets(None), tmp_path, NOW)
    scan = plan.commands[-1][1]
    assert "-ni" in scan and "dos,fuzz,intrusive,bruteforce,oast" in scan
    assert scan[scan.index("-rl") + 1] == "5"
    assert plan.commands[0][0] == "prepare"                     # template update first
    assert any("engagement=nuclei-prod" in o for o in plan.outputs)


def test_wpscan_token_dropped_with_flag_and_masked_when_set(manifests, settings, tmp_path, monkeypatch):
    a = _asset(manifests, settings, ["kind:app", "type:wordpress", "scan:wpscan"],
               "---aspm---\npreprod_url: https://b-preprod.example.com\n---end---")
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    plan = build_plan(a, manifests["wpscan"], "standard", "https://b-preprod.example.com",
                      Secrets(None), tmp_path, NOW)
    argv = plan.commands[0][1]
    assert "--api-token" not in argv and any("WPSCAN_API_TOKEN" in w for w in plan.warnings)
    monkeypatch.setenv("WPSCAN_API_TOKEN", "supersecret")
    plan = build_plan(a, manifests["wpscan"], "standard", "https://b-preprod.example.com",
                      Secrets(None), tmp_path, NOW)
    argv = plan.commands[0][1]
    assert argv[argv.index("--api-token") + 1] == "***" and "supersecret" not in " ".join(argv)


def test_zap_optional_extra_dropped_and_client_spider(manifests, settings, tmp_path):
    a = _asset(manifests, settings, ["kind:app", "scan:zap"],
               "---aspm---\npreprod_url: https://z-preprod.example.com\n---end---")
    plan = build_plan(a, manifests["zap"], "full", "https://z-preprod.example.com",
                      Secrets(None), tmp_path, NOW)
    argv = plan.commands[0][1]
    assert "--client-spider" in argv and "-z" not in argv        # empty -z pair dropped
    assert "/zap/wrk" in " ".join(argv) and "-w" in argv


def test_trivy_repo_clone_url_masked(manifests, settings, tmp_path, monkeypatch):
    a = _asset(manifests, settings, ["kind:app", "scan:trivy"],
               "---aspm---\nrepo: https://github.com/acme/billing\n---end---")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_realtoken")
    plan = build_plan(a, manifests["trivy"], "repo", "https://github.com/acme/billing",
                      Secrets(None), tmp_path, NOW)
    text = " ".join(" ".join(c[1]) for c in plan.commands)
    assert "x-access-token:***@github.com/acme/billing" in text and "ghp_realtoken" not in text
    assert "aspm-src-app:/src" in text                          # shared clone volume


def test_invalid_target_refused(manifests, settings):
    a = _asset(manifests, settings, ["kind:app", "scan:trivy"],
               "---aspm---\nimages: [nginx:1.25]\n---end---")
    with pytest.raises(RenderError, match="not one of"):
        targets_for(a, manifests["trivy"].profiles["image"], "other:1", "images")


def test_gvm_and_wazuh_plans_are_descriptive(manifests, settings, tmp_path):
    srv = _asset(manifests, settings, ["kind:server", "scan:gvm"],
                 "---aspm---\nhosts: [203.0.113.10, 203.0.113.11]\nwazuh_agent: web-01\n---end---",
                 name="web-01")
    t = targets_for(srv, manifests["gvm"].profiles["full_and_fast"], None, "hosts")
    assert t == ["203.0.113.10,203.0.113.11"]                   # one GVM target for all hosts
    p = build_plan(srv, manifests["gvm"], "full_and_fast", t[0], Secrets(None), tmp_path, NOW)
    assert p.commands == [] and any("compose down" in n for n in p.notes)
    w = build_plan(srv, manifests["wazuh"], "pull", "web-01", Secrets(None), tmp_path, NOW)
    assert w.runner == "http_pull" and any("web-01" in n for n in w.notes)


def test_cli_end_to_end_dry_run(manifests, settings, tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "aspm.yml").write_text(
        (TEST_CONFIG).read_text())
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    from aspm.config import load_settings
    s = load_settings(cfg / "aspm.yml")
    assets = build_assets([
        product(1, "demo-webapp", ["kind:app", "scan:trivy"],
                "---aspm---\nimages:\n  - nginx:1.25-alpine\n---end---")], PTYPES, manifests, s)
    write_assets_json(s.assets_file, assets)
    r = CliRunner()
    base = ["--config", str(cfg / "aspm.yml")]
    out = r.invoke(app, base + ["schedule", "list"])
    assert out.exit_code == 0 and "demo-webapp" in out.output and "trivy" in out.output
    out = r.invoke(app, base + ["run", "demo-webapp", "--tool", "trivy", "--dry-run"])
    assert out.exit_code == 0, out.output
    assert "docker run --rm" in out.output and "nginx:1.25-alpine" in out.output
    out = r.invoke(app, base + ["run", "demo-webapp", "--tool", "zap", "--dry-run"])
    assert out.exit_code == 1
    out = r.invoke(app, base + ["tools", "validate"])
    assert out.exit_code == 0
    out = r.invoke(app, base + ["config", "show"])
    assert out.exit_code == 0 and json.loads(out.output)["dojo"]["token_env"] == "DOJO_TOKEN"


def test_invalid_manifest_cadence_is_reported_per_file(tmp_path):
    (tmp_path / "bad.yml").write_text(
        "name: bad\nimage: example/bad:1.0\ncadence: soon\nprofiles:\n  p:\n    applies_to: prod_url\n"
        "    env: prod\n    steps: [{name: s, args: [x]}]\n    outputs: [{file: o, sink: defectdojo, "
        "dojo_scan_type: X}]\n")
    ms, errors = load_manifests(tmp_path)
    assert "bad" not in ms and "invalid duration" in errors["bad.yml"]
