"""Thin wrapper around python-gvm: the ONLY module that imports the library (lazily).

Verified against python-gvm 27.x: Gmp(connection=UnixSocketConnection(path=...),
transform=EtreeCheckCommandTransform()) gives GMPv224+ methods; responses are lxml elements.
Everything returned here is a plain Python value, so the scan logic can be tested with fakes.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

XML_REPORT_FORMAT_ID = "a994b278-1f62-11e1-96ac-406186ea4fc5"      # GVM's built-in "XML" report format
DEFAULT_SOCKET = "/tmp/gvm/gvmd/gvmd.sock"


class GvmError(Exception):
    pass


# ------------------------------------------------------------ response parsing
def named_items(resp, tag: str) -> list[tuple[str, str]]:
    """[(id, name)] of the direct children <tag id=".."><name>..</name></tag>."""
    return [(e.get("id"), (e.findtext("name") or "").strip()) for e in resp.findall(tag)]


def find_id(resp, tag: str, name: str, what: str) -> str:
    for i, n in named_items(resp, tag):
        if n.lower() == name.lower():
            return i
    have = ", ".join(n for _, n in named_items(resp, tag)) or "none"
    raise GvmError(f"{what} {name!r} not found in GVM (available: {have})")


def config_nvt_count(resp, name: str) -> tuple[str, int]:
    """(config id, number of NVTs in it). 0 while the vulnerability feed is still being loaded."""
    for e in resp.findall("config"):
        if (e.findtext("name") or "").strip().lower() == name.lower():
            node = e.find("nvt_count")
            txt = (node.text or "").strip() if node is not None else ""
            return e.get("id"), int(float(txt)) if txt else 0
    have = ", ".join(n for _, n in named_items(resp, "config")) or "none"
    raise GvmError(f"scan config {name!r} not found in GVM (available: {have})")


def parse_task(resp) -> tuple[str, int, Optional[str]]:
    """(status, progress, report id) from a get_tasks response."""
    task = resp.find("task")
    if task is None:
        raise GvmError("task not found in GVM")
    status = (task.findtext("status") or "").strip()
    try:
        progress = int(float((task.findtext("progress") or "0").strip() or 0))
    except ValueError:
        progress = 0
    rep = task.find("current_report/report")
    if rep is None:
        rep = task.find("last_report/report")
    return status, progress, (rep.get("id") if rep is not None else None)


class GvmClient:
    """Context manager. `gmp_factory` (tests) returns an object with __enter__/__exit__ + GMP methods."""

    def __init__(self, socket_path: str, username: str, password: str, timeout: int = 120,
                 gmp_factory: Optional[Callable[[], Any]] = None):
        self.socket_path, self.username, self.password = socket_path, username, password
        self.timeout, self._factory = timeout, gmp_factory
        self._cm = None
        self.gmp = None

    def __enter__(self) -> "GvmClient":
        try:
            if self._factory is not None:
                cm = self._factory()
            else:
                from gvm.connections import UnixSocketConnection
                from gvm.protocols.gmp import Gmp
                from gvm.transforms import EtreeCheckCommandTransform
                cm = Gmp(connection=UnixSocketConnection(path=self.socket_path, timeout=self.timeout),
                         transform=EtreeCheckCommandTransform())
            self._cm = cm
            self.gmp = cm.__enter__()
            self.gmp.authenticate(self.username, self.password)
        except ImportError as e:
            raise GvmError("python-gvm is not installed in this environment (pip install python-gvm)") from e
        except Exception as e:
            self._close()
            raise GvmError(f"cannot talk to gvmd at {self.socket_path}: {type(e).__name__}: {str(e)[:200]}") from e
        return self

    def _close(self) -> None:
        cm, self._cm = self._cm, None
        if cm is not None:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass

    def __exit__(self, *exc) -> bool:
        self._close()
        return False

    def _call(self, name: str, *a, **k):
        try:
            return getattr(self.gmp, name)(*a, **k)
        except GvmError:
            raise
        except Exception as e:
            raise GvmError(f"GMP {name} failed: {type(e).__name__}: {str(e)[:300]}") from e

    # ---- discovery ---------------------------------------------------------
    def version(self) -> str:
        return (self._call("get_version").findtext("version") or "").strip()

    def scan_config(self, name: str) -> tuple[str, int]:
        return config_nvt_count(self._call("get_scan_configs"), name)

    def port_list_id(self, name: str) -> str:
        return find_id(self._call("get_port_lists"), "port_list", name, "port list")

    def scanner_id(self, name: str) -> str:
        return find_id(self._call("get_scanners"), "scanner", name, "scanner")

    def list_names(self) -> dict[str, list[str]]:
        return {"scan configs": [n for _, n in named_items(self._call("get_scan_configs"), "config")],
                "port lists": [n for _, n in named_items(self._call("get_port_lists"), "port_list")],
                "scanners": [n for _, n in named_items(self._call("get_scanners"), "scanner")]}

    # ---- scanning ----------------------------------------------------------
    def create_target(self, name: str, hosts: list[str], port_list_id: str, alive_test: str) -> str:
        return self._call("create_target", name, hosts=hosts, port_list_id=port_list_id,
                          alive_test=alive_test).get("id")

    def create_task(self, name: str, config_id: str, target_id: str, scanner_id: str) -> str:
        return self._call("create_task", name, config_id, target_id, scanner_id).get("id")

    def start_task(self, task_id: str) -> Optional[str]:
        return (self._call("start_task", task_id).findtext("report_id") or "").strip() or None

    def task_state(self, task_id: str) -> tuple[str, int, Optional[str]]:
        return parse_task(self._call("get_task", task_id))

    def stop_task(self, task_id: str) -> None:
        self._call("stop_task", task_id)

    def report_xml(self, report_id: str) -> str:
        """The report as one XML document whose root is the outer <report> element (the layout of a report
        downloaded from the web UI, which is what DefectDojo's OpenVAS parser expects)."""
        resp = self._call("get_report", report_id, report_format_id=XML_REPORT_FORMAT_ID,
                          ignore_pagination=True, details=True)
        rep = resp.find("report") if resp.tag != "report" else resp
        if rep is None:
            raise GvmError("GVM returned no report")
        from lxml import etree
        return etree.tostring(rep, encoding="unicode")

    def delete_task(self, task_id: str) -> None:
        self._call("delete_task", task_id, ultimate=True)

    def delete_target(self, target_id: str) -> None:
        self._call("delete_target", target_id, ultimate=True)
