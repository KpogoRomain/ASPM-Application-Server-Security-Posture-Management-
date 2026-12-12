"""Test doubles: fake Docker runner and fake Dojo client."""
from pathlib import Path

from aspm.runner_docker import StepTimeout


class FakeRunner:
    """Pretends to run docker: writes the files the command would produce."""

    def __init__(self, exit_code=0, timeout=False, skip_outputs=(), fail_times=0, empty_readonly=(),
                 contents=None):
        self.contents = contents or {}
        self.exit_code, self.timeout, self.skip = exit_code, timeout, set(skip_outputs)
        self.empty_readonly = set(empty_readonly)
        self.fail_times = fail_times
        self.calls, self.envs, self.removed = [], [], []
        self.compose_calls = []

    def run_step(self, argv, name, log, timeout_s, env=None, stdout_to=None):
        self.calls.append(argv)
        self.stdout_targets = getattr(self, "stdout_targets", []) + ([stdout_to] if stdout_to else [])
        if stdout_to:
            Path(stdout_to).write_text(self.contents.get(Path(stdout_to).name, '{"fake": true}'))
        self.envs.append(env or {})
        if self.timeout:
            raise StepTimeout("fake timeout")
        if self.fail_times > 0:
            self.fail_times -= 1
            return 2
        out = next((a.rsplit(":", 1)[0] for a in argv if a.endswith(":/out")
                    or a.endswith(":/zap/wrk")), None)
        for i, a in enumerate(argv):
            if a == "--output" or a == "-o":
                fn = Path(argv[i + 1]).name
                if out and fn in self.empty_readonly:
                    (Path(out) / fn).open("w").close()   # empty file left by the tool
                elif out and fn not in self.skip:
                    (Path(out) / fn).write_text(self.contents.get(fn, '{"fake": true}'))
        log.write(b"fake tool output\n")
        return self.exit_code

    def remove_volume(self, name):
        self.removed.append(name)

    def compose(self, args, cwd, timeout=0):
        self.compose_calls.append((args[-2:] if args[-2:] == ['up', '-d'] else args[-1:], cwd))
        return 0, ''

    def image_digest(self, image):
        return "sha256:fake"


class FakeDojo:
    def __init__(self, reimport_status=201, import_status=201):
        self.posts = []
        self.statuses = {"/api/v2/reimport-scan/": reimport_status,
                         "/api/v2/import-scan/": import_status}

    def post_file(self, path, data, file_path):
        self.posts.append((path, dict(data), Path(file_path).read_text()))
        st = self.statuses[path]
        return st, ({"test": 42} if st in (200, 201) else {"message": "nope"})

    def active_findings(self, test_id):
        return 3


# ---------------------------------------------------------------- enrichment
import gzip as _gzip
import json as _json


class FakeResponse:
    def __init__(self, content=b"", status=200):
        self.content, self.status = content, status

    def raise_for_status(self):
        if self.status >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status}")

    def iter_content(self, n):
        yield self.content

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeSession:
    """Serves canned feed bytes by URL; raises like requests on 'down' URLs."""

    def __init__(self, routes, down=()):
        self.routes, self.down = routes, set(down)

    def get(self, url, stream=False, timeout=0):
        if url in self.down:
            import requests
            raise requests.ConnectionError("network down")
        return FakeResponse(self.routes[url])


def epss_gz(rows):
    text = "#model_version:v2025.03.14,score_date:2026-10-25T00:00:00Z\ncve,epss,percentile\n"
    text += "".join(f"{c},{e},{p}\n" for c, e, p in rows)
    return _gzip.compress(text.encode())


def kev_json(items):
    return _json.dumps({"vulnerabilities": [
        {"cveID": c, "dateAdded": d, "knownRansomwareCampaignUse": r} for c, d, r in items]}).encode()


class FakeEnrichDojo:
    def __init__(self, findings, engagements=(), tests=()):
        self.findings = {f["id"]: f for f in findings}
        self.engagements, self.tests = list(engagements), list(tests)
        self.patches = []

    def paged(self, path, **params):
        if path == "/api/v2/engagements/":
            yield from self.engagements
        elif path == "/api/v2/tests/":
            yield from self.tests
        elif path == "/api/v2/findings/":
            yield from [dict(f) for f in self.findings.values()]

    def patch_finding(self, fid, body):
        self.patches.append((fid, body))
        self.findings[fid].update(body)
        return self.findings[fid]


# ----------------------------------------------------------------- scheduler
class FakeNotifier:
    def __init__(self):
        self.sent = []

    def send(self, key, subject, body, force=False):
        self.sent.append((key, subject))
        return "logged"

    def keys(self, prefix=""):
        return [k for k, _ in self.sent if k.startswith(prefix)]


class FakeServices:
    """Stands in for aspm.scheduler.Services (no Dojo, Docker, SMTP, network)."""

    def __init__(self, settings, assets, dojo=None, runner=None):
        from aspm.config import Secrets
        self.settings, self._assets = settings, assets
        self.runner = runner or FakeRunner()
        self._dojo = dojo or FakeDojo()
        self.secrets, self.notifier = Secrets(None), FakeNotifier()
        self.sync_calls = self.enrich_calls = self.purge_calls = 0
        self.sync_error, self.disk = None, 10.0

    def dojo(self):
        return self._dojo

    def dtrack(self):
        return None

    def enricher(self, conn, dojo):
        return None

    def sync_assets(self, conn):
        from aspm.assets import write_assets_json
        self.sync_calls += 1
        if self.sync_error:
            raise self.sync_error
        write_assets_json(self.settings.assets_file, self._assets)
        return self._assets

    def run_enrichment(self, conn, assets):
        self.enrich_calls += 1
        return "ok"

    def purge(self, now=None):
        self.purge_calls += 1
        return {}

    def disk_percent(self):
        return self.disk


# ------------------------------------------------------------------------ GVM
GVM_REPORT = ('<report id="R1"><report id="R1"><results>'
              '<result id="a"><threat>High</threat></result><result id="b"><threat>Log</threat></result>'
              '<result id="c"><threat>High</threat></result></results></report></report>')


class Clock:
    """Fake time: sleep() advances it, so polling loops finish instantly."""
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += max(s, 1)


class GvmWorld:
    def __init__(self, nvts=(60000,), states=(("Running", 10, None), ("Done", 100, "R1")),
                 enter_errors=0, xml=GVM_REPORT):
        self.nvts, self.states, self.enter_errors, self.xml = list(nvts), list(states), enter_errors, xml
        self.calls, self.target_args, self.task_args = [], None, None

    def client(self, *a, **k):
        return FakeGvmClient(self)


class FakeGvmClient:
    def __init__(self, w):
        self.w = w

    def __enter__(self):
        from aspm.gvm_client import GvmError
        if self.w.enter_errors > 0:
            self.w.enter_errors -= 1
            raise GvmError("cannot talk to gvmd: socket missing")
        self.w.calls.append("enter")
        return self

    def __exit__(self, *a):
        self.w.calls.append("exit")
        return False

    def scan_config(self, name):
        n = self.w.nvts.pop(0) if len(self.w.nvts) > 1 else self.w.nvts[0]
        return "cfg-1", n

    def port_list_id(self, name):
        self.w.port_list_name = name
        return "pl-1"

    def scanner_id(self, name):
        return "sc-1"

    def create_target(self, name, hosts, port_list_id, alive_test):
        self.w.target_args = (hosts, port_list_id, alive_test)
        self.w.calls.append("create_target")
        return "T1"

    def create_task(self, name, config_id, target_id, scanner_id):
        self.w.task_args = (config_id, target_id, scanner_id)
        return "K1"

    def start_task(self, task_id):
        return "R0"

    def task_state(self, task_id):
        st = self.w.states.pop(0) if len(self.w.states) > 1 else self.w.states[0]
        return st

    def stop_task(self, task_id):
        self.w.calls.append("stop_task")

    def report_xml(self, report_id):
        self.w.calls.append(f"report:{report_id}")
        return self.w.xml

    def delete_task(self, task_id):
        self.w.calls.append("delete_task")

    def delete_target(self, target_id):
        self.w.calls.append("delete_target")
