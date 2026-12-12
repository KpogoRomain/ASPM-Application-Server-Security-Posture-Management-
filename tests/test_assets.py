from aspm.assets import build_assets, parse_block
from conftest import PTYPES, product


def build(products, manifests, settings):
    return {a.name: a for a in build_assets(products, PTYPES, manifests, settings)}


def test_parse_block_indented_and_missing():
    desc = "Hello\n\n   ---aspm---\n   prod_url: https://a.example.com\n   images:\n     - nginx:1.25\n   ---end---\n"
    data, errs = parse_block(desc)
    assert not errs and data["prod_url"] == "https://a.example.com"
    assert parse_block("no block here") == ({}, [])
    assert parse_block(None) == ({}, [])


def test_parse_block_errors():
    assert parse_block("---aspm---\nfoo: [unclosed\n---end---")[1]
    assert parse_block("---aspm--- never closed")[1]
    assert parse_block("---aspm---\n- a\n- b\n---end---")[1]


def test_demo_assets_from_phase1(manifests, settings):
    a = build([
        product(1, "demo-webapp", ["kind:app", "scan:trivy"],
                "---aspm---\nimages:\n  - nginx:1.25-alpine\n---end---", "high", 7),
        product(2, "demo-server", ["kind:server"],
                "---aspm---\nhosts: [192.0.2.10]\nwazuh_agent: demo-server\n---end---",
                "medium", 8),
    ], manifests, settings)
    web, srv = a["demo-webapp"], a["demo-server"]
    assert not web.errors and web.criticality_weight == 4
    assert [(j.tool, j.profile, j.every) for j in web.schedule] == [("trivy", "image", "7d")]
    assert not srv.errors and srv.criticality_weight == 3
    assert [(j.tool, j.every) for j in srv.schedule] == [("wazuh", "1d")]   # wazuh via agent
    assert srv.targets["hosts"] == ["192.0.2.10"]


def test_full_app_schedule(manifests, settings):
    desc = """---aspm---
prod_url: https://billing.example.com
preprod_url: https://billing-preprod.example.com
repo: https://github.com/acme/billing
images: [ghcr.io/acme/billing:latest]
zap:
  exclude: ["/logout"]
cadence_override:
  zap: 7d
---end---"""
    a = build([product(1, "billing", ["kind:app", "scan:nuclei", "scan:zap", "scan:trivy"], desc)],
              manifests, settings)["billing"]
    assert not a.errors, a.errors
    got = {(j.tool, j.profile, j.env, j.every) for j in a.schedule}
    assert ("nuclei", "passive", "prod", "3d") in got            # prod = passive only
    assert ("nuclei", "standard", "preprod", "3d") in got
    assert ("zap", "full", "preprod", "7d") in got               # override applied
    assert ("trivy", "image", "prod", "7d") in got and ("trivy", "repo", "prod", "7d") in got
    assert a.tool_options["zap"] == {"exclude": ["/logout"]}
    assert not any(j.tool == "zap" and j.env == "prod" for j in a.schedule)


def test_scan_off_means_no_jobs_no_errors(manifests, settings):
    a = build([product(1, "x", ["kind:app", "scan:nuclei", "scan:off"],
                       "---aspm---\nprod_url: https://x.example.com\n---end---")],
              manifests, settings)["x"]
    assert a.schedule == [] and not a.errors


def test_missing_inputs_are_errors(manifests, settings):
    a = build([product(1, "bad", ["kind:app", "scan:zap", "scan:wpscan", "scan:gvm"], "")],
              manifests, settings)["bad"]
    assert len(a.errors) == 3 and a.schedule == []
    joined = " ".join(a.errors)
    assert "scan:zap" in joined and "scan:wpscan" in joined and "scan:gvm" in joined


def test_wpscan_requires_wordpress_tag_and_trivy_rejected_for_wordpress(manifests, settings):
    d = "---aspm---\npreprod_url: https://blog-preprod.example.com\n---end---"
    plain = build([product(1, "blog", ["kind:app", "scan:wpscan"], d)], manifests, settings)["blog"]
    assert plain.errors and "type:wordpress" in plain.errors[0]
    wp = build([product(1, "blog", ["kind:app", "type:wordpress", "scan:wpscan", "scan:trivy"], d)],
               manifests, settings)["blog"]
    assert [(j.tool) for j in wp.schedule] == ["wpscan"]
    assert any("scan:trivy" in e and "type:wordpress" in e for e in wp.errors)   # manifest forbidden_tags


def test_invalid_targets_rejected(manifests, settings):
    d = ("---aspm---\nprod_url: 'https://x.example.com; rm -rf /'\n"
         "images: ['bad image name']\nhosts: ['1.2.3.4 && id']\n---end---")
    a = build([product(1, "evil", ["kind:app", "scan:nuclei"], d)], manifests, settings)["evil"]
    assert len(a.errors) >= 3
    assert a.targets["prod_url"] is None and a.targets["images"] == [] and a.targets["hosts"] == []


def test_gvm_uses_linked_server_hosts(manifests, settings):
    products = [
        product(1, "shop", ["kind:app", "scan:gvm"],
                "---aspm---\nservers: [web-01]\n---end---", ptype=7),
        product(2, "web-01", ["kind:server"], "---aspm---\nhosts: [203.0.113.10]\n---end---", ptype=8),
    ]
    a = build(products, manifests, settings)
    assert a["shop"].targets["hosts"] == ["203.0.113.10"] and not a["shop"].errors
    assert a["shop"].schedule[0].every == "14d"


def test_bad_cadence_and_unknown_key(manifests, settings):
    d = "---aspm---\nprod_url: https://x.example.com\nfoo: bar\ncadence_override:\n  nuclei: weekly\n---end---"
    a = build([product(1, "c", ["kind:app", "scan:nuclei"], d)], manifests, settings)["c"]
    assert any("cadence_override.nuclei" in e for e in a.errors)
    assert any("unknown key" in w for w in a.warnings)


def test_missing_criticality_warns(manifests, settings):
    a = build([product(1, "n", ["kind:app"], "", crit=None)], manifests, settings)["n"]
    assert a.criticality_weight == 1 and any("criticality" in w for w in a.warnings)


# ---- a tool added purely by manifest: no code, no config entry needed -----------------
def _extra_tool(**kw):
    from aspm.models import Manifest
    base = dict(name="mytool", image="example/mytool:1.2.3",
                profiles={"scan": dict(applies_to="prod_url", env="prod",
                                       steps=[dict(name="run", args=["-u", "{{target}}"])],
                                       outputs=[dict(file="out.json", sink="defectdojo",
                                                     dojo_scan_type="Generic Findings Import")])})
    base.update(kw)
    return Manifest(**base)


def test_manifest_cadence_is_used_when_config_has_no_entry(manifests, settings):
    ms = dict(manifests, mytool=_extra_tool(cadence="2d"))
    d = "---aspm---\nprod_url: https://a.example.com\n---end---"
    a = build([product(1, "web", ["kind:app", "scan:mytool"], d)], ms, settings)["web"]
    assert [(j.tool, j.every) for j in a.schedule] == [("mytool", "2d")]
    # config cadence_defaults wins over the manifest; the per-asset override wins over both
    d2 = d.replace("---end---", "cadence_override: {mytool: 9d}\n---end---")
    a2 = build([product(1, "web", ["kind:app", "scan:mytool"], d2)], ms, settings)["web"]
    assert a2.schedule[0].every == "9d"


def test_manifest_without_cadence_falls_back_to_7d(manifests, settings):
    ms = dict(manifests, mytool=_extra_tool())
    d = "---aspm---\nprod_url: https://a.example.com\n---end---"
    a = build([product(1, "web", ["kind:app", "scan:mytool"], d)], ms, settings)["web"]
    assert a.schedule[0].every == "7d"


def test_forbidden_tags_block_a_tool(manifests, settings):
    ms = dict(manifests, mytool=_extra_tool(forbidden_tags=["type:legacy"]))
    d = "---aspm---\nprod_url: https://a.example.com\n---end---"
    a = build([product(1, "web", ["kind:app", "type:legacy", "scan:mytool"], d)], ms, settings)["web"]
    assert not a.schedule and any("type:legacy" in e for e in a.errors)
