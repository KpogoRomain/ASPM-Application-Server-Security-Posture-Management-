#!/usr/bin/env python3
"""
ASPM phase 6c - GVM probe. READ-ONLY (lists things, creates nothing, scans nothing).

Run it while the Greenbone containers are up. It shows whether ASPM can talk to gvmd and whether the
feed is loaded, and whether the names used by tools/gvm.yml exist on your version.

  export GVM_USER=admin                     # the GVM admin user
  read -rs GVM_PASS; export GVM_PASS        # typed silently; never paste it anywhere
  python3 diagnostics/gvm_probe.py [--socket /tmp/gvm/gvmd/gvmd.sock]
Needs:  pip install python-gvm   (inside the project's venv)
"""
import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aspm.gvm_client import DEFAULT_SOCKET, GvmClient, GvmError          # noqa: E402

WANTED = {"scan configs": "Full and fast", "port lists": "All IANA assigned TCP", "scanners": "OpenVAS Default"}


def main(argv=None, client_factory=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default=os.environ.get("GVM_SOCKET", DEFAULT_SOCKET))
    ap.add_argument("--min-nvts", type=int, default=50000)
    a = ap.parse_args(argv)
    user, pw = os.environ.get("GVM_USER", ""), os.environ.get("GVM_PASS", "")
    if not (user and pw):
        print("Set GVM_USER and GVM_PASS first (see the header of this script).")
        return 2
    sock = Path(a.socket)
    if client_factory is None and not sock.exists():
        print(f"[FAIL] socket {sock} does not exist. Are the Greenbone containers up, and does the override "
              f"mount the socket folder? (see deploy/greenbone/README.md)")
        return 1
    client = (client_factory or (lambda: GvmClient(a.socket, user, pw)))()
    try:
        with client as c:
            print(f"[OK] connected to gvmd, GMP/gvmd version {c.version() or '?'}")
            names = c.list_names()
            for kind, wanted in WANTED.items():
                have = names[kind]
                mark = "OK  " if any(n.lower() == wanted.lower() for n in have) else "MISSING"
                print(f"[{mark}] {kind}: wanted {wanted!r}; available: {', '.join(have) or 'none'}")
            try:
                _, nvts = c.scan_config(WANTED["scan configs"])
                ready = nvts >= a.min_nvts
                print(f"[{'OK  ' if ready else 'WAIT'}] 'Full and fast' contains {nvts} NVTs "
                      f"({'feed loaded' if ready else f'feed still loading: need at least {a.min_nvts}'})")
            except GvmError as e:
                print(f"[FAIL] {e}")
                return 1
    except GvmError as e:
        print(f"[FAIL] {e}")
        if "PermissionError" in str(e):
            print("       The socket exists but this user may not open it. Run: ls -l " + a.socket)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
