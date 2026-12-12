"""GVM/OpenVAS scan runner (manifest `runner: gmp`), decision D15: the Greenbone stack runs ON DEMAND on the
main VM: compose up -> wait until the vulnerability feed is loaded -> scan -> download the XML report ->
delete the task/target -> compose down (never `down -v`: the feed data volumes must survive).

Credentials: GVM_USER, GVM_PASS (environment, secrets/credentials.yml or secrets/aspm.env).
Config (config/aspm.yml):  gvm: {compose_dir, socket_path, manage_stack, ready_timeout, min_nvts, poll_seconds}
"""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from .config import parse_duration
from .gvm_client import DEFAULT_SOCKET, GvmClient, GvmError
from .models import Asset, Manifest, Settings
from .runner_docker import StepTimeout


class GreenboneStack:
    """docker compose lifecycle of the Greenbone Community Containers."""

    def __init__(self, runner, compose_dir: str):
        self.runner, self.dir = runner, Path(compose_dir)

    def _files(self) -> list[str]:
        out = ["-f", str(self.dir / "docker-compose.yml")]
        override = self.dir / "docker-compose.override.yml"
        return out + (["-f", str(override)] if override.exists() else [])

    def up(self) -> None:
        rc, text = self.runner.compose(self._files() + ["up", "-d"], cwd=str(self.dir))
        if rc != 0:
            raise GvmError(f"docker compose up failed ({rc}): {text[-400:]}")

    def down(self) -> None:
        self.runner.compose(self._files() + ["down"], cwd=str(self.dir))      # no -v on purpose


def summarize(xml_text: str) -> str:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return "GVM report could not be parsed for a summary"
    threats = Counter((r.findtext("threat") or "?").strip() for r in root.iter("result"))
    total = sum(threats.values())
    if total == 0:
        return ("WARNING: the GVM report has 0 results (a fully filtered host can legitimately show none; "
                "otherwise check that the feed is complete)")
    return f"GVM report: {total} result(s): " + ", ".join(f"{k}={v}" for k, v in sorted(threats.items()))


def run_gmp_scan(*, manifest: Manifest, profile_name: str, asset: Asset, settings: Settings, secrets,
                 runner, out_dir: Path, log, timeout_s: int = 0,
                 client_factory: Optional[Callable[..., GvmClient]] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> list[str]:
    cfg = settings.gvm or {}
    gmp = (manifest.profiles[profile_name].model_extra or {}).get("gmp") or {}
    hosts = list(asset.targets.get("hosts") or [])
    if not hosts:
        raise GvmError("the asset has no hosts (add `hosts: [..]` to its ---aspm--- block)")
    manage = cfg.get("manage_stack", True)
    if manage and not cfg.get("compose_dir"):
        raise GvmError("gvm.compose_dir is not set in config/aspm.yml (folder with the Greenbone docker-compose.yml)")
    user, password = secrets.get("GVM_USER"), secrets.get("GVM_PASS")
    if not (user and password):
        raise GvmError("GVM_USER / GVM_PASS not set (environment, secrets/credentials.yml or secrets/aspm.env)")

    socket = cfg.get("socket_path") or DEFAULT_SOCKET
    poll = float(cfg.get("poll_seconds", 30))
    min_nvts = int(cfg.get("min_nvts", 50000))
    ready_s = parse_duration(str(cfg.get("ready_timeout", "60m")))
    deadline = clock() + (timeout_s or 6 * 3600)
    factory = client_factory or (lambda: GvmClient(socket, user, password))
    stack = GreenboneStack(runner, cfg["compose_dir"]) if manage else None

    def say(msg: str) -> None:
        log.write(f"# gvm: {msg}\n".encode())

    client = target_id = task_id = None
    try:
        if stack:
            say("starting the Greenbone containers (docker compose up -d)")
            stack.up()
        client, ids = _wait_until_ready(factory, gmp, min_nvts, ready_s, poll, sleep, clock, say)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        name = f"aspm-{asset.name}-{stamp}"
        target_id = client.create_target(name, hosts, ids["port_list"], gmp.get("alive_test", "Consider Alive"))
        task_id = client.create_task(name, ids["config"], target_id, ids["scanner"])
        report_id = client.start_task(task_id)
        say(f"scan started: task {task_id}, hosts {hosts}")
        last = None
        while True:
            status, progress, rid = client.task_state(task_id)
            report_id = rid or report_id
            if (status, progress) != last:
                say(f"status {status}, {progress}%")
                last = (status, progress)
            if status == "Done":
                break
            if status in ("Stopped", "Interrupted", "Stop Requested"):
                raise GvmError(f"the GVM scan ended as {status!r}")
            if clock() > deadline:
                try:
                    client.stop_task(task_id)
                except GvmError:
                    pass
                raise StepTimeout("the GVM scan exceeded its time limit and was stopped")
            sleep(poll)
        if not report_id:
            raise GvmError("GVM finished the scan but returned no report id")
        xml = client.report_xml(report_id)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "gvm.xml").write_text(xml)
        return [summarize(xml)]
    finally:
        if client is not None:
            for fn, ident in ((client.delete_task, task_id), (client.delete_target, target_id)):
                if ident:
                    try:
                        fn(ident)
                    except Exception as e:
                        say(f"cleanup: could not delete {ident}: {e}")
            client.__exit__(None, None, None)
        if stack:
            say("stopping the Greenbone containers (docker compose down)")
            try:
                stack.down()
            except Exception as e:
                say(f"compose down failed: {e}")


def _wait_until_ready(factory, gmp: dict, min_nvts: int, ready_s: float, poll: float, sleep, clock, say):
    """Connect to gvmd and wait until the feed is loaded. The scan config exists before its NVTs are loaded;
    scanning too early would 'succeed' with no results, hence the NVT count check."""
    cfg_name = gmp.get("scan_config", "Full and fast")
    pl_name = gmp.get("port_list", "All IANA assigned TCP")
    sc_name = gmp.get("scanner", "OpenVAS Default")
    end = clock() + ready_s
    reason = "not started"
    while True:
        client = factory()
        try:
            client.__enter__()
            cfg_id, nvts = client.scan_config(cfg_name)
            if nvts < min_nvts:
                raise GvmError(f"feed still loading: scan config {cfg_name!r} has {nvts} of at least {min_nvts} NVTs")
            ids = {"config": cfg_id, "port_list": client.port_list_id(pl_name), "scanner": client.scanner_id(sc_name)}
            say(f"gvmd is ready ({nvts} NVTs)")
            return client, ids
        except GvmError as e:
            reason = str(e)
            client.__exit__(None, None, None)
            say(f"waiting: {reason}")
        if clock() > end:
            raise GvmError(f"gvmd was not ready within the limit: {reason}")
        sleep(poll)
