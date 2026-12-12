#!/usr/bin/env python3
"""ASPM tool catalogue helper (standard library only, so it runs on any host python3 or in a throw-away container).

The catalogue is ONE file, catalog/manifest.yml, with one block per DefectDojo-supported tool, separated by
"=====" lines and described by "# FILE / # TOOL / # STATUS / # COVERS / # NOTE" comment headers.
This script turns it into something a person can choose from and enable:

  menu                     numbered, grouped list of every tool you can enable (shipped + catalogue)
  select "3-6,tested,-zap" resolve a choice (numbers, ranges, names, groups) to tool names, one per line
  summary NAME...          one line per tool: status and what it still needs
  info NAME                everything the catalogue says about a tool (also for tools that cannot run as a scan)
  infolist                 the entries that are platforms/licensed/etc., with the reason
  split                    write tools-catalog/<name>.yml, one file per runnable tool (generated, do not edit)
  enable NAME...           copy tools into tools/ (the ACTIVE folder you edit); never overwrites your copy
  unpinned                 active manifests whose image still says :PIN
  pin NAME TAG             set the image tag of an active manifest
  check-scan-types         compare dojo_scan_type names of the active manifests with YOUR DefectDojo

Merges and replaces split_manifests.py and check_scan_types.py (same options for the parts that overlap).
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

SEP = "=" * 57
ROOT = Path(__file__).resolve().parent.parent

GROUPS = [("source", "SOURCE CODE, DEPENDENCIES, SECRETS, INFRASTRUCTURE-AS-CODE"),
          ("web", "WEB APPLICATIONS AND APIs"),
          ("images", "CONTAINER IMAGES AND SBOMs"),
          ("servers", "SERVERS AND NETWORK"),
          ("other", "OTHER")]
GROUP_OF = {"repo": "source", "prod_url": "web", "preprod_url": "web", "images": "images", "hosts": "servers"}
SHIPPED_DESC = {
    "trivy": "container image + repository vulnerabilities, secrets, SBOMs",
    "nuclei": "web CVE detection (passive on prod, standard on preprod)",
    "zap": "OWASP ZAP full DAST scan of pre-production",
    "wpscan": "WordPress scanner (free API token for vulnerability data)",
    "gvm": "Greenbone/OpenVAS network scan of servers",
    "wazuh": "pulls vulnerability findings from your existing Wazuh server",
}
STATUS_LABEL = {"READY": "ready", "READY-VERIFY": "ready", "NEEDS-STDOUT-CAPTURE": "ready", "NEEDS-SETUP": "setup"}
STATUS_HELP = [
    ("tested", "shipped with ASPM and verified end to end"),
    ("ready", "complete manifest with a pinned image: enable it and tag a product"),
    ("setup", "also needs credentials, a config file or similar: read its notes"),
]
GROUP_WORDS = {"source": "source", "web": "web", "images": "images", "servers": "servers"}
# secrets ASPM already asks for / passes itself: never asked twice
KNOWN_SECRETS = {"DOJO_TOKEN", "DT_TOKEN", "SMTP_USER", "SMTP_PASSWORD", "WPSCAN_API_TOKEN", "GITHUB_TOKEN",
                 "WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS", "GVM_USER", "GVM_PASS",
                 "TRIVY_USERNAME", "TRIVY_PASSWORD", "repo_clone_url"}


# ------------------------------------------------------------------ parsing
@dataclass
class Entry:
    name: str
    status: str
    title: str = ""
    covers: str = ""
    notes: list = field(default_factory=list)
    info: list = field(default_factory=list)       # comment lines of entries that cannot run (Why / How ...)
    raw: str = ""
    runnable: bool = False
    applies_to: str = ""
    image: str = ""
    shipped: bool = False
    stdout_capture: bool = False        # the tool prints its report to stdout: add stdout_to when enabling

    @property
    def group(self) -> str:
        return GROUP_OF.get(self.applies_to, "other")

    @property
    def label(self) -> str:
        return "tested" if self.shipped else STATUS_LABEL.get(self.status, self.status.lower())

    @property
    def pinned(self) -> bool:
        return bool(self.image) and ":PIN" not in self.image


def _first(rx: str, text: str, default: str = "") -> str:
    m = re.search(rx, text, re.M)
    return m.group(1).strip() if m else default


def parse_catalog(path: Path) -> list:
    text = Path(path).read_text(encoding="utf-8")
    out = []
    for part in re.split(r"^%s[ \t]*$" % re.escape(SEP), text, flags=re.M):
        m = re.search(r"^# FILE: (\S+?)\.yml", part, re.M)
        if not m:
            continue                                            # the header block
        e = Entry(name=m.group(1), status=_first(r"^# STATUS: (\S+)", part), raw=part.strip("\n") + "\n")
        e.title = _first(r"^# TOOL: (.*)$", part)
        e.covers = _first(r"^# COVERS: (.*)$", part)
        e.notes = [x.strip() for x in re.findall(r"^# NOTE: (.*)$", part, re.M)]
        e.stdout_capture = e.status == "NEEDS-STDOUT-CAPTURE" or any("stdout" in n.lower() for n in e.notes)
        if e.stdout_capture:                                # ASPM now saves a step's stdout itself (stdout_to): drop the stale note
            e.notes = [n for n in e.notes if "stdout" not in n.lower()]
        e.runnable = bool(re.search(r"^name:\s*\S+", part, re.M))
        if e.runnable:
            e.applies_to = _first(r"^\s+applies_to:\s*(\S+)", part)
            e.image = _raw_image(part)
        else:
            e.info = [re.sub(r"^#\s?", "", ln).rstrip() for ln in part.splitlines()
                      if ln.startswith("#") and not re.match(r"# (FILE|TOOL|STATUS|COVERS|NOTE):", ln)]
        out.append(e)
    return out


def _raw_image(text: str) -> str:
    m = re.search(r'^image:\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s#]+))', text, re.M)
    return (m.group(1) or m.group(2) or m.group(3) or "").strip() if m else ""


IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$")


def clean_image(ref: str) -> str:
    """Strip what people paste from a registry page: 'docker pull ', 'docker run ', quotes."""
    ref = re.sub(r"^\s*docker\s+(pull|run)\s+(--rm\s+)?", "", ref.strip()).strip().strip("\"'")
    return ref


def shipped_entries(shipped_dir: Path) -> list:
    out = []
    for f in sorted(Path(shipped_dir).glob("*.yml")):
        text = f.read_text(encoding="utf-8")
        e = Entry(name=f.stem, status="SHIPPED", shipped=True, runnable=True, raw=text,
                  title=SHIPPED_DESC.get(f.stem, "shipped tool"))
        e.applies_to = _first(r"^\s+applies_to:\s*(\S+)", text)
        e.image = _raw_image(text)
        out.append(e)
    return out


def menu_entries(catalog: Path, shipped_dir: Path) -> list:
    """Selectable tools in a stable order: group, tested first, then name. Adds .n (1-based)."""
    shipped = shipped_entries(shipped_dir)
    names = {e.name for e in shipped}
    cat = [e for e in (parse_catalog(catalog) if Path(catalog).exists() else [])
           if e.runnable and e.status != "ALREADY-SHIPPED" and e.name not in names]
    order = {g: i for i, (g, _) in enumerate(GROUPS)}
    allx = sorted(shipped + cat, key=lambda e: (order.get(e.group, 99), 0 if e.shipped else 1, e.name))
    for i, e in enumerate(allx, 1):
        e.n = i
    return allx


# ------------------------------------------------------------------ menu / select / info
def cmd_menu(a) -> int:
    ents = menu_entries(a.catalog, a.shipped_dir)
    width = max(80, min(shutil.get_terminal_size((100, 20)).columns, 120))
    print()
    print("  Status legend")
    for k, v in STATUS_HELP:
        print(f"    {k:<7} {v}")
    for gid, gtitle in GROUPS:
        rows = [e for e in ents if e.group == gid]
        if not rows:
            continue
        print(f"\n  {gtitle}  ({len(rows)})")
        print(f"  {'#':>3}  {'tool':<19}{'status':<8}what it does")
        print("  " + "-" * (width - 4))
        for e in rows:
            desc = e.title or e.covers
            room = width - 36
            if len(desc) > room:
                desc = desc[:room - 3].rstrip() + "..."
            print(f"  {e.n:>3}  {e.name:<19}{e.label:<8}{desc}")
    unpinned = sum(1 for e in ents if not e.shipped and not e.pinned)
    others = [e for e in parse_catalog(a.catalog) if not e.runnable and e.status != "ALREADY-SHIPPED"] \
        if Path(a.catalog).exists() else []
    print()
    if unpinned:
        print(f"  {unpinned} catalogue tools still carry ':PIN' instead of an image version: after setup, `aspm pin <tool> <version>`.")
    if others:
        print(f"  {len(others)} more entries are platforms, licensed products or need infrastructure, so they cannot run as scheduled")
        print("  scans here: type  i  to list them with the reason and how to get their findings into DefectDojo.")
    return 0


def _tokens(s: str) -> list:
    return [t for t in re.split(r"[,\s]+", s.strip()) if t]


def resolve_selection(text: str, ents: list) -> list:
    by_name = {e.name: e for e in ents}
    chosen: list = []

    def add(names):
        for n in names:
            if n not in chosen:
                chosen.append(n)

    def match(tok: str):
        t = tok.lower()
        if t == "all":
            return [e.name for e in ents]
        if t == "none":
            return []
        if t in ("tested", "ready", "setup"):
            return [e.name for e in ents if e.label == t]
        if t in GROUP_WORDS:
            return [e.name for e in ents if e.group == GROUP_WORDS[t]]
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", t)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            if lo > hi or lo < 1 or hi > len(ents):
                raise ValueError(f"number out of range: {tok} (1-{len(ents)})")
            return [e.name for e in ents if lo <= e.n <= hi]
        alias = tok if tok in by_name else tok.replace("_", "-")
        if alias in by_name:
            return [alias]
        close = difflib.get_close_matches(tok, list(by_name), n=3, cutoff=0.6)
        raise ValueError(f"unknown tool or group: {tok!r}" + (f" (did you mean: {', '.join(close)}?)" if close else ""))

    for tok in _tokens(text):
        if tok.startswith("-") and len(tok) > 1:
            rm = set(match(tok[1:]))
            chosen = [n for n in chosen if n not in rm]
        else:
            add(match(tok))
    return chosen


def cmd_select(a) -> int:
    ents = menu_entries(a.catalog, a.shipped_dir)
    try:
        names = resolve_selection(a.text or "tested", ents)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    print("\n".join(names))
    return 0


class _Names(dict):
    """name -> Entry, where '_' and '-' are interchangeable (cfn_nag finds cfn-nag)."""
    def _k(self, k):
        return k if dict.__contains__(self, k) else (k.replace("_", "-") if dict.__contains__(self, k.replace("_", "-")) else k)

    def get(self, k, default=None):
        return dict.get(self, self._k(k), default)


def _by_name(a) -> dict:
    d = _Names((e.name, e) for e in menu_entries(a.catalog, a.shipped_dir))
    if Path(a.catalog).exists():
        for e in parse_catalog(a.catalog):
            d.setdefault(e.name, e)
    return d


def cmd_summary(a) -> int:
    d = _by_name(a)
    for n in a.names:
        e = d.get(n)
        if not e:
            print(f"{n:<18}unknown")
            continue
        extra = ""
        if e.label == "setup" and e.notes:
            extra = e.notes[0]
        print(f"{n:<18}{e.label:<8}{(extra[:150] + '...') if len(extra) > 150 else extra}")
    return 0


def cmd_info(a) -> int:
    e = _by_name(a).get(a.name)
    if not e:
        print(f"unknown tool {a.name!r}", file=sys.stderr)
        return 2
    print(f"{e.name}: {e.title}")
    print(f"status : {e.label if e.runnable else e.status}")
    if e.covers:
        print(f"covers : {e.covers}")
    if e.shipped:
        print("shipped with ASPM and verified end to end; see docs/USER_GUIDE.md")
        return 0
    if e.stdout_capture:
        print("output : the tool prints its report; ASPM saves it automatically when you enable it")
    for n in e.notes:
        print(f"note   : {n}")
    for ln in e.info:
        print(f"  {ln}")
    if e.runnable:
        sec, opts = extract_requirements(e.raw)
        if e.image:
            print(f"image  : {e.image}" + ("" if e.pinned else "   <- replace :PIN by a version: aspm pin " + e.name + " <version>"))
        if sec:
            print("needs  : secrets " + ", ".join(sec) + " (setup asks for them)")
        if opts:
            print("needs  : per-asset options " + ", ".join(opts) + " (in the product's ---aspm--- block)")
    return 0


def cmd_infolist(a) -> int:
    for e in parse_catalog(a.catalog):
        if e.runnable or e.status == "ALREADY-SHIPPED":
            continue
        why = next((ln[5:] for ln in e.info if ln.startswith("Why:")), "") \
            or (e.notes[0] if e.notes else "") \
            or next((ln for ln in e.info if ln.strip() and not ln.startswith(("NOT A ONE-SHOT", "name:"))), "")
        print(f"{e.name:<24}{e.status:<22}{why[:110]}")
    print("\nDetails and what to do instead:  info <name>")
    return 0


# ------------------------------------------------------------------ split / enable
def cmd_split(a) -> int:
    ents = parse_catalog(a.catalog)
    out = Path(a.out)
    if out.exists():
        for f in out.glob("*.yml"):
            f.unlink()                                          # generated folder: always rebuilt
    out.mkdir(parents=True, exist_ok=True)
    want = set(a.status.split(",")) if a.status else None
    only = set(a.only.split(",")) if a.only else None
    written = skipped = 0
    for e in ents:
        if (e.status == "ALREADY-SHIPPED" or (want and e.status not in want) or (only and e.name not in only)
                or (not e.runnable and not a.all)):
            skipped += 1
            continue
        (out / f"{e.name}.yml").write_text(e.raw, encoding="utf-8")
        written += 1
    print(f"wrote {written} file(s) to {out}/ ; skipped {skipped}")
    return 0


def extract_requirements(text: str) -> tuple:
    live = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    sec = set(re.findall(r"\{\{\s*secret\.([A-Za-z0-9_]+)\s*\}\}", live))
    for m in re.finditer(r"^env:\s*\[(.*?)\]", live, re.M):
        sec |= {x.strip() for x in m.group(1).split(",") if x.strip()}
    sec -= {"repo_clone_url"}
    opts = sorted(set(re.findall(r"\{\{\s*opts\.([A-Za-z0-9_.]+)", live)))
    return sorted(sec), opts


def inject_stdout_to(e: Entry, text: str) -> tuple:
    """NEEDS-STDOUT-CAPTURE tools print their report. Add `stdout_to: <output file>` to the `scan` step."""
    files = re.findall(r"\{?\s*file:\s*([A-Za-z0-9._-]+)", "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")))
    steps = list(re.finditer(r"^(\s*)- name: scan\s*$", text, re.M))
    if len(files) != 1 or len(steps) != 1:
        return text, f"{e.name}: could not add stdout_to automatically (add `stdout_to: <output file>` to the scan step)"
    ind = steps[0].group(1) + "  "
    ins = f"{ind}stdout_to: {files[0]}        # this tool prints its report: ASPM saves its stdout as /out/{files[0]}\n"
    pos = steps[0].end() + 1
    return text[:pos] + ins + text[pos:], ""


def transform(e: Entry) -> tuple:
    text = e.raw
    warn = ""
    text = re.sub(r"^# FILE: .*$",
                  "# ASPM catalogue entry, enabled by setup.sh. THIS COPY IS YOURS TO EDIT (setup never overwrites it).",
                  text, count=1, flags=re.M)
    m, ref = _image_line(text)
    if m:
        trail = m.group(5)
        if ":PIN" not in ref:
            trail = re.sub(r"\s*#\s*PIN = replace with a real tag.*$", "", trail)
        text = text[:m.start()] + f'{m.group(1)}"{ref}"{trail}' + text[m.end():]
    if e.stdout_capture and "stdout_to:" not in text:
        text = re.sub(r"^# NOTE: .*stdout.*$", "# NOTE: this tool prints its report to stdout; ASPM saves it (stdout_to in the scan step).",
                      text, flags=re.M | re.I)
        text, warn = inject_stdout_to(e, text)
    if ":PIN" in ref:
        text = text.replace("# STATUS:", "# ACTION: image version not pinned yet: run `aspm pin " + e.name +
                            " <version>` (or edit image: below)\n# STATUS:", 1)
    return text, warn


def cmd_enable(a) -> int:
    d = _by_name(a)
    tools = Path(a.tools_dir)
    tools.mkdir(parents=True, exist_ok=True)
    rc = 0
    for n in a.names:
        e = d.get(n)
        n = e.name if e else n
        if not e or not e.runnable:
            print(f"ERROR {n} is not an installable scan tool (see `info {n}`)")
            rc = 2
            continue
        dst = tools / f"{n}.yml"
        if dst.exists():
            print(f"KEPT {n}")
            text = dst.read_text(encoding="utf-8")
        elif e.shipped:
            shutil.copyfile(Path(a.shipped_dir) / f"{n}.yml", dst)
            print(f"ENABLED {n}")
            text = dst.read_text(encoding="utf-8")
        else:
            text, warn = transform(e)
            dst.write_text(text, encoding="utf-8")
            print(f"ENABLED {n}")
            if warn:
                print(f"WARN {warn}")
        if not e.shipped:
            if e.notes:
                for note in e.notes[:3]:
                    print(f"NOTE {n} {note}")
            if _image_line(text)[1].endswith(":PIN"):
                print(f"UNPINNED {n}")
            sec, opts = extract_requirements(text)
            for s in sec:
                if s not in KNOWN_SECRETS:
                    print(f"SECRET {n} {s}")
            for o in opts:
                print(f"OPT {n} {o}")
    return rc


# ------------------------------------------------------------------ lint
def lint_entry(e: Entry) -> list:
    """Problems that would stop a manifest from loading or running. Returns a list of messages."""
    probs = []
    raw = e.image
    fixed = clean_image(raw)
    if raw != fixed:
        probs.append(f"image has extra text ({raw!r}); setup cleans it to {fixed!r}")
    if not IMAGE_RE.match(fixed):
        probs.append(f"image {fixed!r} is not a valid image reference")
    elif ":PIN" in fixed:
        probs.append("image still says :PIN (needs `aspm pin`)")
    elif "@sha256:" not in fixed and ":" not in fixed.rsplit("/", 1)[-1]:
        probs.append(f"image {fixed!r} has no tag or digest (would mean latest)")
    elif fixed.endswith(":latest"):
        probs.append("image uses :latest")
    cad = _first(r"^cadence:\s*(\S+)", e.raw)
    if not re.fullmatch(r"\d+[smhdw]", cad or ""):
        probs.append(f"cadence {cad!r} is not like 7d / 12h")
    nm = _first(r"^name:\s*(\S+)", e.raw)
    if nm != e.name:
        probs.append(f"name: {nm!r} does not match '# FILE: {e.name}.yml'")
    return probs


def cmd_lint(a) -> int:
    bad = 0
    for e in parse_catalog(a.catalog):
        if not e.runnable:
            continue
        for pr in lint_entry(e):
            if "setup cleans" in pr or ":PIN" in pr:
                level = "note "
            else:
                level, bad = "ERROR", bad + 1
            print(f"{level} {e.name}: {pr}")
    print("\ncatalogue lint: " + ("OK (only notes)" if not bad else f"{bad} problem(s)"))
    return 1 if bad else 0


# ------------------------------------------------------------------ pin
IMAGE_LINE = re.compile(r'^(image:[ \t]*)(?:"([^"]*)"|\'([^\']*)\'|([^\s#]+))([^\n]*)$', re.M)


def _image_line(text: str):
    """(match, cleaned image ref) of the manifest-level `image:` line, or (None, '')."""
    m = IMAGE_LINE.search(text)
    return (m, clean_image(m.group(2) or m.group(3) or m.group(4) or "")) if m else (None, "")


def cmd_unpinned(a) -> int:
    for f in sorted(Path(a.tools_dir).glob("*.yml")):
        m, ref = _image_line(f.read_text(encoding="utf-8"))
        if m and ref.endswith(":PIN"):
            print(f.stem)
    return 0


def cmd_pin(a) -> int:
    f = Path(a.tools_dir) / f"{a.name}.yml"
    if not f.exists():
        print(f"{f} not found: is {a.name} enabled?", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", a.tag) or a.tag.lower() in ("latest", "pin", "stable", "main", "master"):
        print("give a real, fixed version tag (not latest/stable/main), e.g. 8.21.2", file=sys.stderr)
        return 2
    text = f.read_text(encoding="utf-8")
    m, ref = _image_line(text)
    if not m:
        print("no image: line found", file=sys.stderr)
        return 2
    if "@sha256:" in ref:
        print("image already pinned by digest", file=sys.stderr)
        return 2
    last = ref.rsplit("/", 1)[-1]
    base = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    new = f"{base}:{a.tag}"
    line = f'{m.group(1)}"{new}"        # pinned: keep a fixed version, ideally one that is at least 2 weeks old'
    text = text[:m.start()] + line + text[m.end():]
    text = re.sub(r"^# ACTION: image version not pinned yet.*\n", "", text, flags=re.M)
    f.write_text(text, encoding="utf-8")
    print(f"IMAGE {new}")
    return 0


# ------------------------------------------------------------------ Dojo scan-type check
def dojo_scan_types(url: str, token: str, verify: bool) -> set:
    ctx = None if verify else ssl._create_unverified_context()
    hdr = {"Authorization": f"Token {token}", "Accept": "application/json"}

    def get(u, method="GET"):
        with urllib.request.urlopen(urllib.request.Request(u, headers=hdr, method=method), timeout=30, context=ctx) as r:
            return json.load(r)
    try:
        d = get(f"{url}/api/v2/import-scan/", "OPTIONS")
        ch = (d.get("actions", {}).get("POST", {}).get("scan_type", {}) or {}).get("choices")
        if ch:
            return {c["value"] for c in ch}
    except (urllib.error.URLError, ValueError, KeyError):
        pass
    names, nxt = set(), f"{url}/api/v2/test_types/?limit=500"
    while nxt:
        d = get(nxt)
        names |= {t["name"] for t in d["results"]}
        nxt = d.get("next")
    return names


def cmd_check(a) -> int:
    url, token = (a.url or os.environ.get("DOJO_URL", "")).rstrip("/"), a.token or os.environ.get("DOJO_TOKEN", "")
    if not url or not token:
        print("give --url and --token (or DOJO_URL / DOJO_TOKEN)", file=sys.stderr)
        return 2
    used: dict = {}
    for f in sorted(Path(a.tools_dir).glob("*.yml")):
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#"):
                continue
            for m in re.finditer(r'dojo_scan_type:\s*"([^"]+)"', line):
                used.setdefault(m.group(1), []).append(f.stem)
    try:
        known = dojo_scan_types(url, token, not a.insecure)
    except Exception as e:                                       # network, auth, TLS
        print(f"cannot read the scan types from {url}: {e}", file=sys.stderr)
        return 3
    bad = 0
    for name in sorted(used):
        if name in known:
            print(f"ok       {name}")
        else:
            bad += 1
            close = difflib.get_close_matches(name, sorted(known), n=3, cutoff=0.5)
            print(f"UNKNOWN  {name!r}  (used by {', '.join(sorted(set(used[name])))})"
                  + (f"  -> closest: {close}" if close else ""))
    print(f"\n{len(used) - bad} of {len(used)} scan type names match this DefectDojo ({len(known)} known).")
    return 1 if bad else 0


# ------------------------------------------------------------------ CLI
def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--catalog", default=str(ROOT / "catalog" / "manifest.yml"))
    p.add_argument("--shipped-dir", default=str(ROOT / "tools-available"))
    p.add_argument("--catalog-dir", default=str(ROOT / "tools-catalog"))
    p.add_argument("--tools-dir", default=str(ROOT / "tools"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("menu").set_defaults(f=cmd_menu)
    s = sub.add_parser("select"); s.add_argument("text", nargs="?", default=""); s.set_defaults(f=cmd_select)
    s = sub.add_parser("summary"); s.add_argument("names", nargs="+"); s.set_defaults(f=cmd_summary)
    s = sub.add_parser("info"); s.add_argument("name"); s.set_defaults(f=cmd_info)
    sub.add_parser("infolist").set_defaults(f=cmd_infolist)
    s = sub.add_parser("split"); s.add_argument("--out"); s.add_argument("--status"); s.add_argument("--only")
    s.add_argument("--all", action="store_true", help="also write the entries that cannot run (comment-only files)")
    s.set_defaults(f=cmd_split)
    s = sub.add_parser("enable"); s.add_argument("names", nargs="+"); s.set_defaults(f=cmd_enable)
    sub.add_parser("unpinned").set_defaults(f=cmd_unpinned)
    sub.add_parser("lint", help="check the catalogue file for mistakes").set_defaults(f=cmd_lint)
    s = sub.add_parser("pin"); s.add_argument("name"); s.add_argument("tag"); s.set_defaults(f=cmd_pin)
    s = sub.add_parser("check-scan-types"); s.add_argument("--url"); s.add_argument("--token")
    s.add_argument("--insecure", action="store_true"); s.set_defaults(f=cmd_check)
    a = p.parse_args(argv)
    if a.cmd == "split" and not a.out:
        a.out = a.catalog_dir
    # a catalogue entry that is not in the catalogue file is looked up in the generated folder as a fallback
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
