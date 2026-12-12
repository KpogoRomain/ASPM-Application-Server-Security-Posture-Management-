"""Events produced by the REAL orchestrator pipeline (execute_job with the orchestrator's own fakes), read back
through this package's SSE conversion, must validate against contracts/events.schema.json.
Skipped when the orchestrator's tests/ folder is not next to backend/ (it is in the project root layout)."""
import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

from .conftest import find_contract_file


def _root():
    for p in Path(__file__).resolve().parents:
        if (p / "tests" / "fakes.py").exists() and (p / "tests" / "conftest.py").exists():
            return p
    return None


ROOT = _root()
if ROOT is None or find_contract_file("events.schema.json") is None:
    pytest.skip("orchestrator tests/ or contracts not found", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tests"))            # fakes.py imports its siblings by plain name


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


orch_conftest = _load("_orch_conftest_for_wp5", ROOT / "tests" / "conftest.py")
fakes = _load("_orch_fakes_for_wp5", ROOT / "tests" / "fakes.py")
settings, manifests = orch_conftest.settings, orch_conftest.manifests          # re-registered as fixtures here

from jsonschema import Draft202012Validator                                      # noqa: E402

from aspm.assets import build_assets                                             # noqa: E402
from aspm.config import Secrets                                                  # noqa: E402
from aspm.dtrack import DTrackError                                              # noqa: E402
from aspm.pipeline import execute_job                                            # noqa: E402
from aspm.scan_requests import create_request, set_queued                        # noqa: E402
from aspm.state import connect, list_events, scan_key                            # noqa: E402

from aspm_api.scans.events import to_wire                                        # noqa: E402
from aspm_api.scans.redaction import Redactor                                    # noqa: E402

VALIDATOR = Draft202012Validator(json.loads(find_contract_file("events.schema.json").read_text()),
                                 format_checker=Draft202012Validator.FORMAT_CHECKER)
NOW = datetime(2026, 10, 25, 10, 0)


@pytest.fixture
def env(settings, manifests, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    a = build_assets([orch_conftest.product(1, "app", ["kind:app", "scan:trivy", "scan:nuclei"],
        "---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n---end---")],
        orch_conftest.PTYPES, manifests, s)
    return dict(settings=s, conn=connect(s.state_db), secrets=Secrets(None), assets=a, manifests=manifests)


class FakeDT:
    def __init__(self, fail=False):
        self.fail = fail

    def upload_bom(self, *a):
        if self.fail:
            raise DTrackError("dt down")


class Enricher:
    def run_for_test(self, test_id, weight):
        from aspm.enrich import EnrichStats
        return EnrichStats(examined=1, changed=1)


def run(env, **kw):
    base = dict(settings=env["settings"], conn=env["conn"], secrets=env["secrets"], asset=env["assets"][0],
                manifest=env["manifests"]["trivy"], profile_name="image", target="nginx:1.25-alpine", now=NOW)
    base.update(kw)
    return execute_job(**base)


def wire_stream(conn, key):
    out = [to_wire(key, e, Redactor()) for e in list_events(conn, key)]
    assert out and None not in out, f"no events for {key}"
    for ev in out:
        errors = list(VALIDATOR.iter_errors(ev))
        assert not errors, f"{ev['event_type']}: {errors[0].message} in {ev}"
    assert [e["sequence"] for e in out] == list(range(1, len(out) + 1))          # gapless, in order
    return out


def test_successful_run(env):
    res = run(env, runner=fakes.FakeRunner(), dojo=fakes.FakeDojo(), dtrack=FakeDT(), enricher=Enricher())
    ev = wire_stream(env["conn"], scan_key(res.run_id, None))
    assert ev[-1]["event_type"] == "scan.completed" and isinstance(ev[-1]["data"]["dojo_test_id"], (str, type(None)))
    assert {"scan.stage_changed"} <= {e["event_type"] for e in ev}


@pytest.mark.parametrize("runner_kw,dojo_kw,sbom_fails", [
    ({"exit_code": 1}, {}, False), ({"timeout": True}, {}, False), ({}, {"reimport_status": 500}, False),
    ({}, {}, True)], ids=["step_failed", "timeout", "import_failed", "sbom_failed"])
def test_failed_runs(env, runner_kw, dojo_kw, sbom_fails):
    extra = {"dtrack": FakeDT(fail=True)} if sbom_fails else {}
    res = run(env, runner=fakes.FakeRunner(**runner_kw), dojo=fakes.FakeDojo(**dojo_kw), **extra)
    ev = wire_stream(env["conn"], scan_key(res.run_id, None))
    assert ev[-1]["event_type"] == "scan.failed" and ev[-1]["data"]["error_code"] in (
        "STEP_FAILED", "TIMEOUT", "IMPORT_FAILED", "UPSTREAM")
    assert len(ev[-1]["data"]["error"]) <= 500


def test_request_that_waited_then_ran(env):
    conn = env["conn"]
    r = create_request(conn, env["assets"], env["manifests"], asset="app", tool="nuclei", profile="passive",
                       target=None, requested_by="u1")
    set_queued(conn, r["id"], "global concurrency limit reached (2/2 jobs running)")
    res = run(env, manifest=env["manifests"]["nuclei"], profile_name="passive", target="https://a.example.com",
              runner=fakes.FakeRunner(), dojo=fakes.FakeDojo(), trigger="api", request_id=r["id"])
    ev = wire_stream(conn, f"req-{r['id']}")
    assert [e["event_type"] for e in ev][:2] == ["scan.requested", "scan.queued"] and res.status == "success"
    assert ev[0]["data"]["environment"] == "production"
