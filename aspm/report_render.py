"""Render the executive report (phase 8): Jinja2 HTML -> WeasyPrint PDF, charts with matplotlib.

All wording lives in templates/report/strings.<lang>.yml, all colours in theme.css, the logo in
logo.png|svg: changing them needs no code change. This module only formats numbers and dates,
picks the right words and draws the charts.
"""
from __future__ import annotations

import base64
import io
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from .report_metrics import BANDS, SEVERITIES, SLA_DAYS, Period

LANGS = ("en", "fr")
TEMPLATE = "report.html.j2"


class ReportError(RuntimeError):
    pass


# ------------------------------------------------------------------- theme
_VAR = re.compile(r"--([a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{3,8})\s*;")


def load_theme(tdir: Path) -> dict[str, str]:
    theme = dict(_VAR.findall((tdir / "theme.css").read_text(encoding="utf-8")))
    if not theme:
        raise ReportError(f"no colours found in {tdir / 'theme.css'}")
    return theme


def resolve_css(css: str, theme: dict[str, str]) -> str:
    def sub(m):
        name = m.group(1)
        if name not in theme:
            raise ReportError(f"report.css uses unknown colour var(--{name}); define it in theme.css")
        return theme[name]
    return re.sub(r"var\(--([a-z0-9-]+)\)", sub, css)


def logo_uri(tdir: Path) -> Optional[str]:
    for name, mime in (("logo.png", "image/png"), ("logo.svg", "image/svg+xml")):
        p = tdir / name
        if p.exists():
            return f"data:{mime};base64," + base64.b64encode(p.read_bytes()).decode()
    return None


# ----------------------------------------------------------------- wording
class Strings:
    def __init__(self, data: dict, lang: str):
        self.d, self.lang = data, lang

    def _get(self, key: str) -> Any:
        node: Any = self.d
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                raise ReportError(f"missing wording key {key!r} in strings.{self.lang}.yml")
            node = node[part]
        return node

    def t(self, key: str, **kw) -> str:
        v = self._get(key)
        return v.format(**kw) if kw and isinstance(v, str) else v

    def pl(self, key: str, n: int, **kw) -> str:
        one = (n == 1) if self.lang == "en" else (n in (0, 1))
        return self.t(f"{key}_{'one' if one else 'other'}", n=n, **kw)

    # -- formatting
    def num(self, v: Optional[float]) -> str:
        if v is None:
            return self.t("meta.na")
        s = str(int(v)) if float(v) == int(v) else f"{v:.1f}"
        return s.replace(".", self.t("meta.decimal"))

    def pct(self, v: Optional[float]) -> str:
        return self.t("meta.na") if v is None else self.t("meta.pct_fmt", v=self.num(v))

    def date(self, d: Optional[date]) -> str:
        if d is None:
            return self.t("meta.na")
        return self.t("meta.date_fmt", day=d.day, month=self.t("months")[d.month - 1], year=d.year)

    def month_short(self, year: int, month: int) -> str:
        return f"{self.t('months_short')[month - 1]} {str(year)[2:]}"

    def stamp(self, dt: Optional[datetime]) -> str:
        if dt is None:
            return self.t("method.fresh_unknown")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def load_strings(tdir: Path, lang: str) -> Strings:
    p = tdir / f"strings.{lang}.yml"
    if not p.exists():
        raise ReportError(f"no wording file {p}")
    return Strings(yaml.safe_load(p.read_text(encoding="utf-8")), lang)


def missing_keys(a: dict, b: dict, prefix: str = "") -> list[str]:
    """Keys present in a but not in b (used by the English/French parity test)."""
    out = []
    for k, v in a.items():
        if k not in b:
            out.append(prefix + k)
        elif isinstance(v, dict) and isinstance(b[k], dict):
            out += missing_keys(v, b[k], f"{prefix}{k}.")
    return out


# ------------------------------------------------------------------ charts
def _uri(fig) -> str:
    import matplotlib.pyplot as plt
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def _setup():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8,
                         "axes.edgecolor": "#9AA5B1", "axes.labelcolor": "#52606D",
                         "xtick.color": "#52606D", "ytick.color": "#52606D"})
    return plt


def _clean(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.set_axisbelow(True)


def chart_bands(r: dict, S: Strings, theme: dict) -> str:
    plt = _setup()
    fig, ax = plt.subplots(figsize=(6.6, 2.2))
    labels = [S.t(f"band.p{b}") for b in BANDS][::-1]
    vals = [r["bands"][b] for b in BANDS][::-1]
    cols = [theme[f"c-p{b}"] for b in BANDS][::-1]
    bars = ax.barh(labels, vals, color=cols, height=0.62)
    top = max(vals + [1])
    for b, v in zip(bars, vals):
        ax.text(v + top * 0.015, b.get_y() + b.get_height() / 2, str(v), va="center", fontsize=8)
    ax.set_xlim(0, top * 1.12)
    ax.set_xlabel(S.t("chart.count"))
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    ax.grid(axis="x", color="#E4E9EF", linewidth=0.6)
    _clean(ax)
    return _uri(fig)


def chart_trend(r: dict, S: Strings, theme: dict) -> str:
    plt = _setup()
    fig, ax = plt.subplots(figsize=(6.6, 2.5))
    rows = r["trend"]
    x = [S.month_short(w["year"], w["month"]) for w in rows]
    bottom = [0] * len(rows)
    for sev in SEVERITIES:
        vals = [w[sev] for w in rows]
        ax.bar(x, vals, bottom=bottom, color=theme[f"c-sev-{sev}"], label=S.t(f"sev.{sev}"), width=0.62)
        bottom = [a + b for a, b in zip(bottom, vals)]
    for i, tot in enumerate(bottom):
        ax.text(i, tot + max(bottom + [1]) * 0.02, str(tot), ha="center", fontsize=7.5)
    ax.set_ylim(0, max(bottom + [1]) * 1.15)
    ax.set_ylabel(S.t("chart.count"))
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    ax.grid(axis="y", color="#E4E9EF", linewidth=0.6)
    ax.legend(ncol=5, frameon=False, fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.12))
    _clean(ax)
    return _uri(fig)


def chart_flow(r: dict, S: Strings, theme: dict) -> str:
    plt = _setup()
    fig, ax = plt.subplots(figsize=(6.6, 2.2))
    rows = r["flow"]
    x = list(range(len(rows)))
    w = 0.36
    ax.bar([i - w / 2 for i in x], [q["opened"] for q in rows], w, color=theme["c-secondary"],
           label=S.t("rem.opened"))
    ax.bar([i + w / 2 for i in x], [q["closed"] for q in rows], w, color=theme["c-green"],
           label=S.t("rem.closed"))
    ax.set_xticks(x, [S.month_short(q["year"], q["month"]) for q in rows])
    ax.set_ylabel(S.t("chart.count"))
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    ax.grid(axis="y", color="#E4E9EF", linewidth=0.6)
    ax.legend(frameon=False, fontsize=7, ncol=2, loc="upper right")
    _clean(ax)
    return _uri(fig)


# ----------------------------------------------------------------- context
def _sla_cell(S: Strings, status: str, days_left: Optional[int]) -> tuple[str, str]:
    if status == "breached":
        return S.t("deadline.overdue", n=-days_left), "bad"
    if status == "within":
        return S.t("deadline.left", n=days_left), ""
    return S.t("deadline.none"), ""


def _crit(S: Strings, value: Optional[str]) -> str:
    key = str(value or "").strip().lower().replace(" ", "_")
    try:
        return S.t(f"crit.{key}")
    except ReportError:
        return str(value or "-")


def sentences(r: dict, S: Strings) -> list[str]:
    n12 = r["headline"]["open_p1p2"]
    d = r["approx"]["delta"]
    delta = (S.t("sent.delta_same") if d == 0 else
             S.t("sent.delta_up", n=d) if d > 0 else S.t("sent.delta_down", n=-d))
    kev = r["kev_open"]
    return [
        S.pl("sent.priority", n12) + " " + delta,
        S.t("sent.kev_none") if kev == 0 else S.pl("sent.kev", kev),
        S.t("sent.flow", closed=r["closed"], opened=r["opened"], pct=S.pct(r["sla"]["pct"])),
    ]


def period_label(p: Period, S: Strings) -> str:
    if p.kind == "quarter":
        return S.t("meta.period_quarter", q=p.quarter, y=p.year)
    if p.kind == "month":
        return S.t("meta.period_month", month=S.t("months")[p.month - 1], y=p.year)
    return S.t("meta.period_90d")


def build_context(r: dict, S: Strings, theme: dict, css: str, logo: Optional[str],
                  charts: dict) -> dict:
    h, p = r["headline"], r["period"]
    period_label_ = period_label(p, S)
    reasons = []
    for x in r["status"]["reasons"]:
        reasons.append(S.t("reason.coverage_low", n=S.num(x["n"])) if x["code"] == "coverage_low"
                       else S.pl(f"reason.{x['code']}", x["n"]))
    cards = [
        {"cls": "", "value": h["open"], "label": S.t("headline.open")},
        {"cls": "", "value": h["open_p1p2"], "label": S.t("headline.open_p1p2")},
        {"cls": "bad" if h["kev"] else "", "value": h["kev"], "label": S.t("headline.kev")},
        {"cls": "warn" if h["sla_pct"] < 100 else "", "value": S.pct(h["sla_pct"]),
         "label": S.t("headline.sla")},
        {"cls": "warn" if h["coverage_pct"] is not None and h["coverage_pct"] < 90 else "",
         "value": S.pct(h["coverage_pct"]), "label": S.t("headline.coverage")},
    ]

    def srow(x):
        text, cls = _sla_cell(S, x["sla_status"], x["days_left"])
        return text, cls

    kev_rows = []
    for x in r["kev_list"]:
        text, cls = srow(x)
        kev_rows.append({"title": x["title"], "asset": x["asset"], "age": S.t("tbl.days", n=x["age"]),
                         "sla_text": text, "sla_cls": cls})
    top_rows = []
    for x in r["top"]:
        text, cls = srow(x)
        top_rows.append({"title": x["title"], "kev": x["kev"], "asset": x["asset"], "band": x["band"],
                         "band_label": S.t(f"band.p{x['band']}"), "age": S.t("tbl.days", n=x["age"]),
                         "sla_text": text, "sla_cls": cls})

    sla, cs, mt = r["sla"], r["closed_sla"], r["mttr"]
    rem_cards = [
        {"cls": "warn" if sla["pct"] < 100 else "", "value": S.pct(sla["pct"]),
         "label": S.t("rem.sla_label"),
         "detail": S.t("rem.sla_detail", within=sla["within"], total=sla["total"])},
        {"cls": "", "value": S.pct(cs["pct"]), "label": S.t("rem.closed_sla_label"),
         "detail": S.t("rem.closed_sla_detail", within=cs["within"], total=cs["total"])},
        {"cls": "", "value": (S.t("tbl.days", n=S.num(mt["overall"])) if mt["overall"] is not None
                              else S.t("meta.na")),
         "label": S.t("rem.mttr_label"),
         "detail": S.t("rem.mttr_none") if mt["overall"] is None else ""},
    ]
    band_rows = [{"band": b, "label": S.t(f"band.p{b}"), "open": r["bands"][b],
                  "breaches": r["breaches"][b],
                  "sla": (S.num(SLA_DAYS[b]) if SLA_DAYS[b] else S.t("tbl.none")),
                  "fixed": mt["count"][b],
                  "mttr": S.num(mt["by_band"][b]) if mt["by_band"][b] is not None else "-"}
                 for b in BANDS]
    ageing_rows = [{"label": S.t("rem.ageing_row", n=n), "n": v} for n, v in r["ageing"].items()]

    asset_rows = [{"asset": a["asset"], "criticality": _crit(S, a["criticality"]), "open": a["open"],
                   "p1": a["p1"], "p2": a["p2"], "kev": a["kev"], "breaches": a["breaches"],
                   "last_scan": S.date(a["last_scan"]) if a["last_scan"] else S.t("tbl.never")}
                  for a in r["assets"]]

    cov = r["coverage"]
    notok = []
    for j in cov["rows"]:
        if j["state"] == "ok":
            continue
        last = j["last_success"]
        notok.append({"asset": j["asset"], "tool": j["tool"],
                      "every": S.t("tbl.every", n=S.num(j["every_days"])),
                      "last": S.date(last.date()) if last else S.t("tbl.never"),
                      "cls": "bad" if j["state"] == "never" else "warn",
                      "state": S.t(f"scan.{j['state']}")})
    failed = [{"asset": x["asset"], "tool": x["tool"], "n": x["n"],
               "last": S.date(x["last"]) if x.get("last") else S.t("meta.na")} for x in r["failed_runs"]]

    dt, dt_rows, dt_text = r["dt"], None, ""
    if dt is None:
        dt_text = S.t("cov.dt_none")
    elif "error" in dt:
        dt_text = S.t("cov.dt_error")
    else:
        dt_rows = [(S.t("cov.dt_projects"), dt.get("projects")),
                   (S.t("cov.dt_components"), dt.get("components")),
                   (S.t("cov.dt_vuln_components"), dt.get("vulnerable_components")),
                   (S.t("cov.dt_vulns"), dt.get("vulnerabilities"))]

    dt_top_rows = [{"component": f"{c['name']} {c['version']}".strip(), "project": c["project"],
                    "critical": c["critical"], "high": c["high"], "total": c["total"]}
                   for c in ((dt or {}).get("top") or [])]

    fr = r["freshness"] or {}
    fresh_rows = [(S.t("method.fresh_dojo"), S.stamp(fr.get("dojo"))),
                  (S.t("method.fresh_enrich"), S.stamp(fr.get("enrichment")))]
    for name, when in sorted((fr.get("feeds") or {}).items()):
        fresh_rows.append((S.t("method.fresh_feed", name=name.upper()), S.stamp(when)))

    ap = r["approx"]
    return {
        "lang": S.lang, "t": S.t, "theme": theme, "css": css, "logo": logo, "charts": charts,
        "period_label": period_label_,
        "period_range": S.t("meta.period_range", start=S.date(p.start), end=S.date(p.end)),
        "generated_text": S.t("meta.generated", date=S.date(r["generated"].date())),
        "status_key": r["status"]["status"], "status_label": S.t(f"status.{r['status']['status']}"),
        "status_desc": S.t(f"status_desc.{r['status']['status']}"), "reasons": reasons,
        "cards": cards, "sentences": sentences(r, S), "kev_rows": kev_rows,
        "trend_delta": S.t("risk.trend_delta", now=ap["crit_high_now"], prev=ap["crit_high_prev"]),
        "rem_cards": rem_cards, "band_rows": band_rows, "ageing_rows": ageing_rows,
        "asset_rows": asset_rows,
        "coverage_line": (S.t("cov.coverage_none") if cov["total"] == 0 else
                          S.t("cov.coverage_line", ok=cov["ok"], total=cov["total"],
                              pct=S.pct(cov["pct"]))),
        "sbom_line": (S.t("cov.sbom_line", ok=cov["sbom"]["ok"], total=cov["sbom"]["total"])
                      if cov["sbom"]["total"] else ""),
        "has_jobs": cov["total"] > 0, "notok_rows": notok, "failed_rows": failed,
        "dt_rows": dt_rows, "dt_text": dt_text, "dt_top_rows": dt_top_rows, "top_rows": top_rows,
        "glossary": S.t("glossary"), "fresh_rows": fresh_rows,
    }


# ------------------------------------------------------------------ render
def render_html(report: dict, lang: str, tdir: Path) -> str:
    tdir = Path(tdir)
    S = load_strings(tdir, lang)
    theme = load_theme(tdir)
    css = resolve_css((tdir / "report.css").read_text(encoding="utf-8"), theme)
    charts = {"bands": chart_bands(report, S, theme), "trend": chart_trend(report, S, theme),
              "flow": chart_flow(report, S, theme)}
    env = Environment(loader=FileSystemLoader(str(tdir)), autoescape=True, undefined=StrictUndefined)
    ctx = build_context(report, S, theme, css, logo_uri(tdir), charts)
    return env.get_template(TEMPLATE).render(**ctx)


def write_pdf(html: str, out: Path, base_url: Path) -> None:
    try:
        from weasyprint import HTML
    except Exception as e:           # ImportError, or OSError when pango is missing
        raise ReportError(
            "WeasyPrint is not usable here. Install it with: pip install weasyprint, and on Ubuntu "
            "apt install libpango-1.0-0 libpangoft2-1.0-0. Detail: " + str(e)) from e
    HTML(string=html, base_url=str(base_url)).write_pdf(str(out))


def basename(p: Period, as_of: date) -> str:
    if p.kind == "quarter":
        return f"aspm-report-{p.year}-Q{p.quarter}"
    if p.kind == "month":
        return f"aspm-report-{p.year}-{p.month:02d}"
    return f"aspm-report-90d-{as_of.isoformat()}"


def generate(report: dict, langs: list[str], tdir: Path, out_dir: Path,
             html_only: bool = False) -> list[Path]:
    """One file per language (same content). Returns the written paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for lang in langs:
        if lang not in LANGS:
            raise ReportError(f"unknown language {lang!r} (use en, fr or both)")
        html = render_html(report, lang, tdir)
        stem = f"{basename(report['period'], report['as_of'])}-{lang}"
        if html_only:
            path = out_dir / f"{stem}.html"
            path.write_text(html, encoding="utf-8")
        else:
            path = out_dir / f"{stem}.pdf"
            write_pdf(html, path, tdir)
        written.append(path)
    return written
