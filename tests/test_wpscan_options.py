from datetime import datetime

import pytest

from aspm.assets import build_assets
from aspm.config import Secrets
from aspm.render import build_plan
from conftest import PTYPES, product

NOW = datetime(2026, 10, 28, 1, 0)
URL = "http://blog-preprod.example.com"


def wp(manifests, settings, opts=""):
    desc = f"---aspm---\npreprod_url: {URL}\n{opts}---end---"
    return build_assets([product(1, "blog", ["kind:app", "type:wordpress", "scan:wpscan"], desc)],
                        PTYPES, manifests, settings)[0]


def cmd(manifests, settings, tmp_path, opts=""):
    a = wp(manifests, settings, opts)
    plan = build_plan(a, manifests["wpscan"], "standard", URL, Secrets(None), tmp_path, NOW)
    return a, plan, plan.commands[0][1]


def after(argv, flag):
    return argv[argv.index(flag) + 1]


def test_defaults_use_timeouts_and_five_threads_and_no_throttle(manifests, settings, tmp_path):
    a, plan, argv = cmd(manifests, settings, tmp_path)
    assert not a.errors
    assert after(argv, "--request-timeout") == "30" and after(argv, "--connect-timeout") == "10"
    assert after(argv, "--max-threads") == "5"
    assert "--throttle" not in argv                    # a throttle would force a single thread
    assert plan.timeout_s == 30 * 60


def test_options_override_defaults(manifests, settings, tmp_path):
    a, plan, argv = cmd(manifests, settings, tmp_path,
                        "wpscan:\n  throttle_ms: 300\n  max_threads: 2\n  request_timeout: 90\n  timeout_minutes: 90\n")
    assert not a.errors
    assert after(argv, "--throttle") == "300" and after(argv, "--max-threads") == "2"
    assert after(argv, "--request-timeout") == "90"
    assert plan.timeout_s == 90 * 60 and any("90 min (asset override)" in n for n in plan.notes)


def test_zap_timeout_override_and_default_note(manifests, settings, tmp_path):
    desc = "---aspm---\npreprod_url: http://z-preprod.example.com\nzap:\n  timeout_minutes: 45\n---end---"
    a = build_assets([product(1, "z", ["kind:app", "scan:zap"], desc)], PTYPES, manifests, settings)[0]
    assert not a.errors
    plan = build_plan(a, manifests["zap"], "full", "http://z-preprod.example.com", Secrets(None), tmp_path, NOW)
    assert plan.timeout_s == 45 * 60
    a2 = build_assets([product(2, "z2", ["kind:app", "scan:zap"],
        "---aspm---\npreprod_url: http://z-preprod.example.com\n---end---")], PTYPES, manifests, settings)[0]
    plan2 = build_plan(a2, manifests["zap"], "full", "http://z-preprod.example.com", Secrets(None), tmp_path, NOW)
    assert plan2.timeout_s == 4 * 3600 and any("timeout 240 min;" in n for n in plan2.notes)


@pytest.mark.parametrize("opts,needle", [
    ("wpscan:\n  throttle_ms: 0\n", "wpscan.throttle_ms"),          # 0 would still force 1 thread
    ("wpscan:\n  max_threads: 99\n", "wpscan.max_threads"),
    ("wpscan:\n  request_timeout: 1\n", "wpscan.request_timeout"),
    ("wpscan:\n  timeout_minutes: 5000\n", "wpscan.timeout_minutes"),
    ("wpscan:\n  max_threads: many\n", "wpscan.max_threads"),
    ("wpscan:\n  throttle_ms: true\n", "wpscan.throttle_ms"),
    ("zap:\n  timeout_minutes: 0\n", "zap.timeout_minutes"),
])
def test_invalid_options_make_the_asset_invalid(manifests, settings, opts, needle):
    desc = f"---aspm---\npreprod_url: {URL}\n{opts}---end---"
    a = build_assets([product(1, "x", ["kind:app", "type:wordpress", "scan:wpscan", "scan:zap"], desc)],
                     PTYPES, manifests, settings)[0]
    assert any(needle in e for e in a.errors), a.errors


def test_unknown_wpscan_option_only_warns(manifests, settings):
    a = wp(manifests, settings, "wpscan:\n  speed: fast\n")
    assert not a.errors and any("wpscan.speed" in w for w in a.warnings)
