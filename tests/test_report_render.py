"""Phase 8 rendering: wording parity, both languages render, charts and layout pieces present."""
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from aspm import report_metrics as M
from aspm import report_render as R
from aspm.report_sample import sample_inputs

TDIR = Path(__file__).resolve().parent.parent / "templates" / "report"
AS_OF = date(2026, 10, 28)
NOW = datetime(2026, 10, 28, 9, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def report():
    return M.build_report(**sample_inputs(AS_OF, NOW), as_of=AS_OF, now=NOW,
                          period=M.make_period("quarter", AS_OF))


def test_wording_files_have_identical_keys():
    en = yaml.safe_load((TDIR / "strings.en.yml").read_text(encoding="utf-8"))
    fr = yaml.safe_load((TDIR / "strings.fr.yml").read_text(encoding="utf-8"))
    assert R.missing_keys(en, fr) == [] and R.missing_keys(fr, en) == []
    assert len(en["glossary"]) == len(fr["glossary"])
    assert len(en["months"]) == len(fr["months"]) == 12 == len(fr["months_short"])


def test_theme_and_css_resolve():
    theme = R.load_theme(TDIR)
    for name in ("c-primary", "c-red", "c-p1", "c-p5", "c-sev-critical", "c-sev-info"):
        assert theme[name].startswith("#")
    css = R.resolve_css((TDIR / "report.css").read_text(encoding="utf-8"), theme)
    assert "var(--" not in css
    with pytest.raises(R.ReportError, match="unknown colour"):
        R.resolve_css("a{color:var(--c-nope)}", theme)


def test_strings_helpers():
    en = R.load_strings(TDIR, "en")
    fr = R.load_strings(TDIR, "fr")
    assert en.pl("sent.priority", 1, ).startswith("1 high-priority issue ")
    assert en.pl("sent.priority", 0).startswith("0 high-priority issues")
    assert fr.pl("sent.priority", 0).startswith("0 problème prioritaire ")      # 0 is singular in French
    assert fr.pl("sent.priority", 2).startswith("2 problèmes")
    assert en.num(46.8) == "46.8" and fr.num(46.8) == "46,8" and en.num(50.0) == "50"
    assert fr.pct(46.8) == "46,8\u00a0%" and en.pct(None) == "n/a" and fr.pct(None) == "n/d"
    assert en.date(date(2026, 9, 30)) == "September 30, 2026"
    assert fr.date(date(2026, 9, 30)) == "30 septembre 2026"
    with pytest.raises(R.ReportError, match="missing wording key"):
        en.t("nope.nothing")


@pytest.mark.parametrize("lang,needle", [("en", "Security Posture Report"),
                                          ("fr", "Rapport de posture de sécurité")])
def test_html_renders_in_each_language(report, lang, needle):
    html = R.render_html(report, lang, TDIR)
    assert needle in html and f'lang="{lang}"' in html
    assert html.count('class="chart"') == 3                             # three charts
    assert 'class="logo"' in html
    assert "Q3 2026" in html or "T3 2026" in html
    assert html.count('<section class="page') == 7                       # 6 pages + appendix
    assert "{{" not in html and "{%" not in html and "None" not in html


def test_status_banner_and_numbers_match_metrics(report):
    html = R.render_html(report, "en", TDIR)
    st = report["status"]["status"]
    assert f'class="status {st}"' in html
    h = report["headline"]
    assert f'<div class="num">{h["open"]}</div>' in html
    assert f'<div class="num">{h["kev"]}</div>' in html


def test_no_data_report_still_renders():
    empty = dict(findings=[], assets_info={}, jobs=[], last_scan={}, failed_runs=[], dt=None,
                 wazuh=None, freshness={})
    rep = M.build_report(**empty, as_of=AS_OF, now=NOW, period=M.make_period("90d", AS_OF))
    for lang in R.LANGS:
        html = R.render_html(rep, lang, TDIR)
        assert 'class="status GREEN"' in html


def test_generate_html_files(report, tmp_path):
    paths = R.generate(report, ["en", "fr"], TDIR, tmp_path, html_only=True)
    assert [p.name for p in paths] == ["aspm-report-2026-Q3-en.html", "aspm-report-2026-Q3-fr.html"]
    assert all(p.exists() and p.stat().st_size > 10_000 for p in paths)
    with pytest.raises(R.ReportError, match="unknown language"):
        R.generate(report, ["de"], TDIR, tmp_path, html_only=True)


def test_generate_pdf_when_weasyprint_available(report, tmp_path):
    pytest.importorskip("weasyprint")
    paths = R.generate(report, ["en", "fr"], TDIR, tmp_path)
    for p in paths:
        assert p.suffix == ".pdf" and p.read_bytes()[:5] == b"%PDF-"


def test_basename():
    assert R.basename(M.make_period("quarter", AS_OF), AS_OF) == "aspm-report-2026-Q3"
    assert R.basename(M.make_period("90d", AS_OF), AS_OF) == "aspm-report-90d-2026-10-28"


def test_logo_is_found_and_embedded():
    uri = R.logo_uri(TDIR)
    assert uri is not None and uri.startswith("data:image/")
    assert R.logo_uri(TDIR / "does-not-exist") is None


def test_dt_top_components_table_is_rendered(report):
    for lang, head in (("en", "Components with the most known vulnerabilities"),
                       ("fr", "Composants ayant le plus de vulnérabilités connues")):
        html = R.render_html(report, lang, TDIR)
        assert head in html and "log4j-core 2.14.1" in html and "api-gateway 1.0" in html


def test_dt_top_table_absent_when_dt_has_no_ranking():
    data = sample_inputs(AS_OF, NOW)
    data["dt"] = {k: v for k, v in data["dt"].items() if k != "top"}
    rep = M.build_report(**data, as_of=AS_OF, now=NOW, period=M.make_period("quarter", AS_OF))
    assert "log4j-core" not in R.render_html(rep, "en", TDIR)
    data["dt"] = None
    rep = M.build_report(**data, as_of=AS_OF, now=NOW, period=M.make_period("quarter", AS_OF))
    assert "Dependency-Track is not connected." in R.render_html(rep, "en", TDIR)


def test_period_label_helper():
    en, fr = R.load_strings(TDIR, "en"), R.load_strings(TDIR, "fr")
    q, d = M.make_period("quarter", AS_OF), M.make_period("90d", AS_OF)
    assert (R.period_label(q, en), R.period_label(q, fr)) == ("Q3 2026", "T3 2026")
    assert (R.period_label(d, en), R.period_label(d, fr)) == ("Last 90 days", "90 derniers jours")


def test_month_label_and_filename():
    m = M.make_period("month", AS_OF)                                    # September 2026
    en, fr = R.load_strings(TDIR, "en"), R.load_strings(TDIR, "fr")
    assert (R.period_label(m, en), R.period_label(m, fr)) == ("September 2026", "septembre 2026")
    assert R.basename(m, AS_OF) == "aspm-report-2026-09"


@pytest.mark.parametrize("lang,label", [("en", "September 2026"), ("fr", "septembre 2026")])
def test_monthly_report_renders(lang, label):
    rep = M.build_report(**sample_inputs(AS_OF, NOW), as_of=AS_OF, now=NOW,
                         period=M.make_period("month", AS_OF))
    html = R.render_html(rep, lang, TDIR)
    assert label in html and html.count('class="chart"') == 3


def test_no_wazuh_placeholder_any_more(report):
    for lang in R.LANGS:
        assert "Wazuh" not in R.render_html(report, lang, TDIR)
