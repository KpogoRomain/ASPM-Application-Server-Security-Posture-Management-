#!/usr/bin/env python3
"""ASPM smoke checks: one line per item, "OK|FAIL|SKIP <item> <short reason>". No data and no secrets are printed.
Exit 0 when nothing FAILed, 1 otherwise. Stdlib only. Everything is read-only.

  aspm_smoke.py [--state-db FILE] [--api-url URL] [--tls HOST[:PORT]] [--ca-file FILE] [--connect HOST:PORT]
                [--min-cert-days N] [--db-check 'CMD'] [--selfcheck 'CMD']
--db-check / --selfcheck each take one quoted command string.
"""
import argparse, http.client, os, shlex, socket, sqlite3, ssl, subprocess, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

FAILS = 0


def say(status, item, note=""):
    global FAILS
    if status == "FAIL":
        FAILS += 1
    print(f"{status:<4} {item}" + (f" - {note}" if note else ""), flush=True)


def check_state_db(path):
    item = "orchestrator state.db"
    if not path or not os.path.exists(path):
        return say("SKIP" if not path else "FAIL", item, "not configured" if not path else "file not found")
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        try:
            r = con.execute("PRAGMA quick_check").fetchone()
        finally:
            con.close()
        say("OK" if r and r[0] == "ok" else "FAIL", item, "" if r and r[0] == "ok" else "integrity check failed")
    except sqlite3.Error as e:
        say("FAIL", item, type(e).__name__)


def check_api(url):
    item = "API health"
    if not url:
        return say("SKIP", item, "not configured")
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))     # a local probe never goes through a proxy
        with opener.open(url, timeout=8) as r:
            say("OK" if r.status == 200 else "FAIL", item, "" if r.status == 200 else f"HTTP {r.status}")
    except urllib.error.HTTPError as e:
        say("FAIL", item, f"HTTP {e.code}")
    except Exception as e:
        say("FAIL", item, type(e).__name__)


def check_tls(hostport, ca_file, connect, min_days):
    item = "proxy certificate"
    if not hostport:
        return say("SKIP", item, "not configured")
    host, _, port = hostport.partition(":")
    port = int(port or 443)
    ch, _, cp = (connect or "").partition(":")
    addr = (ch or host, int(cp) if cp else port)
    try:
        ctx = ssl.create_default_context(cafile=ca_file or None)
        with socket.create_connection(addr, timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            cert = t.getpeercert()
        left = (datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
                - datetime.now(timezone.utc)).days
        if left < min_days:
            say("FAIL", item, f"expires in {left} days (renew it: docs/ops/RUNBOOK.md, expired certificate)")
        else:
            say("OK", item, f"trusted, {left} days left")
    except ssl.SSLCertVerificationError as e:
        say("FAIL", item, "not trusted or name mismatch (" + (e.verify_message or "verify failed") + ")")
    except Exception as e:
        say("FAIL", item, type(e).__name__)


def check_spa(hostport, ca_file, connect):
    """The app owns the pages /assets and /assets/<name>; the proxy must answer them with the app (200 text/html), not a 404.
    Its built files are under /static/, which must NOT answer with the app when a file is missing."""
    item = "app pages (/assets/<name> serve the app)"
    if not hostport:
        return say("SKIP", item, "not configured")
    host, _, port = hostport.partition(":")
    ch, _, cp = (connect or "").partition(":")
    ctx = ssl.create_default_context(cafile=ca_file or None)

    class C(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection((ch or host, int(cp) if cp else int(port or 443)), timeout=8)
            self.sock = ctx.wrap_socket(sock, server_hostname=host)

    def get(path):
        c = C(host, int(port or 443), timeout=8)
        try:
            c.request("GET", path, headers={"Host": host, "Accept": "text/html"})
            r = c.getresponse(); r.read(2048)
            return r.status, r.getheader("Content-Type", "")
        finally:
            c.close()
    try:
        st, ct = get("/assets/smoke-check")
        if st != 200 or "text/html" not in ct:
            return say("FAIL", item, f"/assets/<name> answered HTTP {st} {ct.split(';')[0]}: the proxy treats /assets as files (see docs/ops/RUNBOOK.md)")
        st, ct = get("/static/smoke-check-missing.js")
        if st == 200 and "text/html" in ct:
            return say("FAIL", item, "a missing /static/ file answers with the app page instead of 404")
        say("OK", item)
    except Exception as e:
        say("FAIL", item, type(e).__name__)


def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def check_db(cmd):
    item = "identity database (structure, grants, audit protection)"
    if not cmd:
        return say("SKIP", item, "not configured")
    try:
        r = run(cmd)
        say("OK" if r.returncode == 0 else "FAIL", item, "" if r.returncode == 0 else f"check exited {r.returncode}; run: deploy/bin/aspm-web db-check")
    except Exception as e:
        say("FAIL", item, type(e).__name__)


def check_selfcheck(cmd):
    if not cmd:
        return say("SKIP", "integrations (WP4 selfcheck)", "not configured")
    try:
        r = run(cmd, timeout=600)
    except Exception as e:
        return say("FAIL", "integrations (WP4 selfcheck)", type(e).__name__)
    seen = 0
    for line in r.stdout.splitlines():
        if not line.startswith("["):
            continue
        st, _, rest = line[1:].partition("]")
        st = st.strip()
        name = rest.strip().split(" - ")[0]           # the selfcheck's own detail text is not repeated here
        mapped = {"OK": "OK", "SKIPPED": "SKIP"}.get(st, "FAIL")
        say(mapped, "selfcheck: " + name, "" if mapped != "FAIL" else f"{st}; run the selfcheck for details")
        seen += 1
    if r.returncode not in (0, 1, 2) or seen == 0:
        say("FAIL", "integrations (WP4 selfcheck)", "no usable result (exit %s)" % r.returncode)
    elif r.returncode and not any(l.startswith("[M") or l.startswith("[E") for l in r.stdout.splitlines()):
        say("FAIL", "integrations (WP4 selfcheck)", f"exit {r.returncode}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--state-db"); ap.add_argument("--api-url"); ap.add_argument("--tls")
    ap.add_argument("--ca-file"); ap.add_argument("--connect"); ap.add_argument("--min-cert-days", type=int, default=14)
    ap.add_argument("--db-check", help="command to run, as ONE quoted string")
    ap.add_argument("--selfcheck", help="command to run, as ONE quoted string")
    a = ap.parse_args(argv)
    print("ASPM smoke check (read-only; no data and no secrets are printed)")
    check_state_db(a.state_db)
    check_db(shlex.split(a.db_check) if a.db_check else None)
    check_api(a.api_url)
    check_tls(a.tls, a.ca_file, a.connect, a.min_cert_days)
    check_spa(a.tls, a.ca_file, a.connect)
    check_selfcheck(shlex.split(a.selfcheck) if a.selfcheck else None)
    print(f"\n{'ALL CHECKS PASSED' if not FAILS else str(FAILS) + ' FAILED'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
