from datetime import datetime

import pytest

from aspm.assets import build_assets
from aspm.config import Secrets
from aspm.render import Resolver, build_plan, render_args
from conftest import PTYPES, product

NOW = datetime(2026, 10, 26, 2, 0)


def zap_asset(manifests, settings, zap_yaml=""):
    desc = f"---aspm---\npreprod_url: https://z-preprod.example.com\n{zap_yaml}---end---"
    return build_assets([product(1, "z", ["kind:app", "scan:zap"], desc)], PTYPES, manifests, settings)[0]


def zap_cmd(manifests, settings, tmp_path, zap_yaml=""):
    a = zap_asset(manifests, settings, zap_yaml)
    plan = build_plan(a, manifests["zap"], "full", "https://z-preprod.example.com", Secrets(None), tmp_path, NOW)
    return a, plan, plan.commands[0][1]


def after(argv, flag):
    return argv[argv.index(flag) + 1]


def test_defaults_are_10_minute_spider_and_180_minute_scan(manifests, settings, tmp_path):
    a, plan, argv = zap_cmd(manifests, settings, tmp_path)
    assert not a.errors
    assert after(argv, "-m") == "10" and after(argv, "-T") == "180" and "--client-spider" in argv
    assert "-z" not in argv                                         # nothing to pass: arg and flag dropped
    assert not plan.warnings or all("renders to nothing" in w or "dropped" in w for w in plan.warnings)


def test_per_asset_minutes_override(manifests, settings, tmp_path):
    a, _, argv = zap_cmd(manifests, settings, tmp_path, "zap:\n  spider_minutes: 3\n  scan_minutes: 15\n")
    assert not a.errors and after(argv, "-m") == "3" and after(argv, "-T") == "15"


def test_exclude_becomes_zap_global_exclude_config(manifests, settings, tmp_path):
    a, _, argv = zap_cmd(manifests, settings, tmp_path, 'zap:\n  exclude: ["/logout.*", "/admin/delete.*"]\n')
    assert not a.errors
    z = after(argv, "-z")
    assert "-config globalexcludeurl.url_list.url(0).regex=/logout.*" in z
    assert "-config globalexcludeurl.url_list.url(0).enabled=true" in z
    assert "-config globalexcludeurl.url_list.url(1).regex=/admin/delete.*" in z


def test_exclude_and_extra_are_combined_in_one_argument(manifests, settings, tmp_path):
    _, _, argv = zap_cmd(manifests, settings, tmp_path,
                         'zap:\n  exclude: ["/logout.*"]\n  extra: "-config scanner.threadPerHost=2"\n')
    z = after(argv, "-z")
    assert z.startswith("-config globalexcludeurl") and z.endswith("-config scanner.threadPerHost=2")


def test_extra_alone_has_no_leading_space(manifests, settings, tmp_path):
    _, _, argv = zap_cmd(manifests, settings, tmp_path, 'zap:\n  extra: "-config scanner.threadPerHost=2"\n')
    assert after(argv, "-z") == "-config scanner.threadPerHost=2"


@pytest.mark.parametrize("yaml_block,needle", [
    ("zap:\n  scan_minutes: 0\n", "zap.scan_minutes"),
    ("zap:\n  scan_minutes: 9999\n", "zap.scan_minutes"),
    ("zap:\n  spider_minutes: abc\n", "zap.spider_minutes"),
    ("zap:\n  scan_minutes: true\n", "zap.scan_minutes"),
    ('zap:\n  exclude: ["/a b"]\n', "zap.exclude"),
    ('zap:\n  exclude: ["/a;rm -rf /"]\n', "zap.exclude"),
    ('zap:\n  exclude: ["$(id)"]\n', "zap.exclude"),
    ('zap:\n  exclude: "/logout"\n', "zap.exclude"),
    ("zap:\n  extra: 5\n", "zap.extra"),
])
def test_invalid_zap_options_make_the_asset_invalid(manifests, settings, yaml_block, needle):
    a = zap_asset(manifests, settings, yaml_block)
    assert any(needle in e for e in a.errors), a.errors


def test_unknown_zap_option_only_warns(manifests, settings):
    a = zap_asset(manifests, settings, "zap:\n  speed: fast\n")
    assert not a.errors and any("zap.speed" in w for w in a.warnings)


# --------------------------------------------------- generic placeholder defaults
def test_placeholder_default_and_empty_drop(manifests, settings):
    a = zap_asset(manifests, settings)
    r = Resolver(a, "zap", "t", "/out", Secrets(None))
    w = []
    assert render_args(["--x", "{{opts.zap.nothing|7}}"], r, w) == ["--x", "7"]
    assert render_args(["--x", "{{opts.zap.nothing|}}"], r, w) == []        # empty -> flag dropped too
    assert render_args(["--x", "{{opts.zap.nothing}}"], r, w) == []         # no default -> dropped
    assert render_args(["--keep", "plain"], r, w) == ["--keep", "plain"]
