import sys

import pytest

from aspm.assets import build_assets
from aspm.config import Secrets
from aspm.gvm_client import (GvmClient, GvmError, config_nvt_count, find_id, named_items, parse_task)
from aspm.pipeline import execute_job
from aspm.runner_docker import StepTimeout
from aspm.runner_gmp import run_gmp_scan, summarize
from conftest import PTYPES, product
from fakes import Clock, FakeDojo, FakeRunner, GVM_REPORT, GvmWorld
from test_pipeline import env, job  # noqa: F401  (shared fixtures/helpers)


class Log:
    def __init__(self):
        self.buf = b""

    def write(self, b):
        self.buf += b

    @property
    def text(self):
        return self.buf.decode()


@pytest.fixture
def gvm_env(monkeypatch):
    monkeypatch.setenv("GVM_USER", "admin")
    monkeypatch.setenv("GVM_PASS", "pw")


def server(manifests, settings, hosts="[203.0.113.10]"):
    return build_assets([product(1, "web-server", ["kind:server", "scan:gvm"],
        f"---aspm---\nhosts: {hosts}\n---end---", ptype=8)], PTYPES, manifests, settings)[0]


def run(manifests, settings, tmp_path, world, runner=None, gvm=None, hosts="[203.0.113.10]", timeout_s=0, **kw):
    cfg = {"compose_dir": str(tmp_path / "gb"), "poll_seconds": 5, "ready_timeout": "10m"}
    cfg.update(gvm or {})
    s = settings.model_copy(update={"gvm": cfg})
    runner = runner or FakeRunner()
    clock, log = Clock(), Log()
    notes = run_gmp_scan(manifest=manifests["gvm"], profile_name="full_and_fast",
                         asset=server(manifests, settings, hosts), settings=s, secrets=Secrets(None),
                         runner=runner, out_dir=tmp_path / "out", log=log, timeout_s=timeout_s,
                         client_factory=world.client, sleep=clock.sleep, clock=clock.now, **kw)
    return notes, runner, log


# ------------------------------------------------------------------------ flow
def test_full_scan_flow(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld()
    notes, runner, log = run(manifests, settings, tmp_path, w)
    assert w.target_args == (["203.0.113.10"], "pl-1", "Consider Alive")
    assert w.task_args == ("cfg-1", "T1", "sc-1")
    assert w.port_list_name == "All IANA assigned TCP"
    assert (tmp_path / "out" / "gvm.xml").read_text() == GVM_REPORT
    assert notes == ["GVM report: 3 result(s): High=2, Log=1"]
    assert "report:R1" in w.calls and w.calls.index("report:R1") < w.calls.index("delete_task")   # report before cleanup
    assert "delete_task" in w.calls and "delete_target" in w.calls
    assert [c[0] for c in runner.compose_calls] == [["up", "-d"], ["down"]]                       # never `down -v`
    assert "status Running, 10%" in log.text and "status Done, 100%" in log.text


def test_waits_until_the_feed_is_loaded(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld(nvts=(0, 20000, 60000))
    _, _, log = run(manifests, settings, tmp_path, w)
    assert log.text.count("feed still loading") == 2 and "gvmd is ready (60000 NVTs)" in log.text
    assert w.calls.count("create_target") == 1


def test_waits_for_the_socket_to_appear(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld(enter_errors=3)
    _, _, log = run(manifests, settings, tmp_path, w)
    assert log.text.count("waiting: cannot talk to gvmd") == 3 and "create_target" in w.calls


def test_never_ready_fails_but_still_stops_the_stack(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld(nvts=(100,))
    runner = FakeRunner()
    with pytest.raises(GvmError, match="not ready within the limit: feed still loading"):
        run(manifests, settings, tmp_path, w, runner=runner)
    assert "create_target" not in w.calls and [c[0] for c in runner.compose_calls] == [["up", "-d"], ["down"]]


def test_interrupted_scan_fails_and_cleans_up(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld(states=(("Running", 5, None), ("Interrupted", 5, None)))
    runner = FakeRunner()
    with pytest.raises(GvmError, match="ended as 'Interrupted'"):
        run(manifests, settings, tmp_path, w, runner=runner)
    assert "delete_task" in w.calls and "delete_target" in w.calls and runner.compose_calls[-1][0] == ["down"]
    assert not (tmp_path / "out" / "gvm.xml").exists()


def test_time_limit_stops_the_task_and_cleans_up(manifests, settings, tmp_path, gvm_env):
    w = GvmWorld(states=(("Running", 3, None),))
    runner = FakeRunner()
    with pytest.raises(StepTimeout, match="time limit"):
        run(manifests, settings, tmp_path, w, runner=runner, timeout_s=60)
    assert "stop_task" in w.calls and "delete_task" in w.calls and runner.compose_calls[-1][0] == ["down"]


def test_missing_credentials_fail_before_anything_is_started(manifests, settings, tmp_path, monkeypatch):
    monkeypatch.delenv("GVM_USER", raising=False); monkeypatch.delenv("GVM_PASS", raising=False)
    runner = FakeRunner()
    with pytest.raises(GvmError, match="GVM_USER / GVM_PASS not set"):
        run(manifests, settings, tmp_path, GvmWorld(), runner=runner)
    assert runner.compose_calls == []


def test_configuration_errors(manifests, settings, tmp_path, gvm_env):
    with pytest.raises(GvmError, match="no hosts"):
        run(manifests, settings, tmp_path, GvmWorld(), hosts="[]")
    s = settings.model_copy(update={"gvm": {}})
    with pytest.raises(GvmError, match="compose_dir is not set"):
        run_gmp_scan(manifest=manifests["gvm"], profile_name="full_and_fast", asset=server(manifests, settings),
                     settings=s, secrets=Secrets(None), runner=FakeRunner(), out_dir=tmp_path, log=Log())


def test_unmanaged_stack_makes_no_compose_calls(manifests, settings, tmp_path, gvm_env):
    runner = FakeRunner()
    run(manifests, settings, tmp_path, GvmWorld(), runner=runner, gvm={"manage_stack": False, "compose_dir": None})
    assert runner.compose_calls == []


def test_compose_up_failure_is_reported(manifests, settings, tmp_path, gvm_env):
    class Bad(FakeRunner):
        def compose(self, args, cwd, timeout=0):
            return (1, "no such file: docker-compose.yml") if args[-2:] == ["up", "-d"] else (0, "")
    with pytest.raises(GvmError, match="compose up failed"):
        run(manifests, settings, tmp_path, GvmWorld(), runner=Bad())


def test_summaries():
    assert summarize(GVM_REPORT) == "GVM report: 3 result(s): High=2, Log=1"
    assert summarize("<report><results/></report>").startswith("WARNING: the GVM report has 0 results")
    assert "could not be parsed" in summarize("<not xml")


# ------------------------------------------------------------- response parsing
lxml = pytest.importorskip("lxml.etree")


def el(xml):
    return lxml.fromstring(xml)


CONFIGS = el('<get_configs_response><config id="c1"><name>Full and fast</name><nvt_count>106541<growing>1</growing></nvt_count></config>'
             '<config id="c2"><name>Discovery</name><nvt_count>0</nvt_count></config></get_configs_response>')


def test_parse_helpers():
    assert named_items(CONFIGS, "config") == [("c1", "Full and fast"), ("c2", "Discovery")]
    assert find_id(CONFIGS, "config", "FULL AND FAST", "scan config") == "c1"
    with pytest.raises(GvmError, match="'Nope' not found.*Full and fast, Discovery"):
        find_id(CONFIGS, "config", "Nope", "scan config")
    assert config_nvt_count(CONFIGS, "full and fast") == ("c1", 106541)
    assert config_nvt_count(CONFIGS, "Discovery") == ("c2", 0)
    with pytest.raises(GvmError, match="not found"):
        config_nvt_count(CONFIGS, "x")


def test_parse_task_prefers_current_then_last_report():
    t = '<get_tasks_response><task id="t"><status>Running</status><progress>42</progress>{}</task></get_tasks_response>'
    assert parse_task(el(t.format('<current_report><report id="CUR"/></current_report>'))) == ("Running", 42, "CUR")
    assert parse_task(el(t.format('<last_report><report id="LAST"/></last_report>'))) == ("Running", 42, "LAST")
    assert parse_task(el(t.format("").replace("<progress>42</progress>", "<progress>-1</progress>")))[1:] == (-1, None)
    with pytest.raises(GvmError):
        parse_task(el("<get_tasks_response/>"))


class FakeGmp:
    def __init__(self, replies=None, fail=None):
        self.replies, self.fail, self.calls = replies or {}, fail, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def authenticate(self, u, p):
        self.calls.append(("authenticate", u))

    def __getattr__(self, name):
        def call(*a, **k):
            self.calls.append((name, a, k))
            if self.fail == name:
                raise RuntimeError("boom")
            return self.replies[name]
        return call


def gvm_client(gmp):
    return GvmClient("/x.sock", "admin", "pw", gmp_factory=lambda: gmp)


def test_wrapper_talks_to_gmp_and_returns_plain_values():
    gmp = FakeGmp({"get_version": el("<r><version>22.7</version></r>"),
                   "get_scan_configs": CONFIGS,
                   "create_target": el('<create_target_response id="TG"/>'),
                   "create_task": el('<create_task_response id="TK"/>'),
                   "start_task": el("<start_task_response><report_id>RP</report_id></start_task_response>"),
                   "get_report": el('<get_reports_response><report id="RP"><report id="RP"><results/></report></report></get_reports_response>')})
    with gvm_client(gmp) as c:
        assert c.version() == "22.7" and c.scan_config("Full and fast") == ("c1", 106541)
        assert c.create_target("n", ["1.2.3.4"], "pl", "Consider Alive") == "TG"
        assert c.create_task("n", "c", "TG", "sc") == "TK" and c.start_task("TK") == "RP"
        xml = c.report_xml("RP")
    assert xml.startswith("<report ") and xml.count("<report ") == 2          # outer <report> is the root
    assert ("authenticate", "admin") in gmp.calls
    tgt = next(x for x in gmp.calls if x[0] == "create_target")
    assert tgt[2] == {"hosts": ["1.2.3.4"], "port_list_id": "pl", "alive_test": "Consider Alive"}
    rep = next(x for x in gmp.calls if x[0] == "get_report")
    assert rep[2]["report_format_id"] == "a994b278-1f62-11e1-96ac-406186ea4fc5" and rep[2]["ignore_pagination"] is True


def test_wrapper_wraps_library_errors_and_missing_library(monkeypatch):
    with gvm_client(FakeGmp(fail="get_version")) as c:
        with pytest.raises(GvmError, match="GMP get_version failed: RuntimeError: boom"):
            c.version()
    monkeypatch.setitem(sys.modules, "gvm.connections", None)           # simulate: python-gvm not installed
    with pytest.raises(GvmError, match="pip install python-gvm"):
        GvmClient("/x.sock", "u", "p").__enter__()


def test_connection_failure_is_a_clear_error():
    class Down:
        def __enter__(self):
            raise FileNotFoundError("/x.sock")
    with pytest.raises(GvmError, match="cannot talk to gvmd at /x.sock: FileNotFoundError"):
        GvmClient("/x.sock", "u", "p", gmp_factory=lambda: Down()).__enter__()


# --------------------------------------------------------------------- pipeline
def gvm_job(env, manifests, dojo, monkeypatch, stub):
    monkeypatch.setattr("aspm.pipeline.run_gmp_scan", stub)
    env["asset"] = server(manifests, env["settings"])
    return execute_job(**job(env, manifests, "gvm", "full_and_fast", "203.0.113.10", runner=FakeRunner(), dojo=dojo))


def test_pipeline_imports_the_gvm_report_into_gvm_prod(env, manifests, monkeypatch):
    def stub(**kw):
        (kw["out_dir"] / "gvm.xml").write_text(GVM_REPORT)
        return ["GVM report: 3 result(s)"]
    dojo = FakeDojo()
    res = gvm_job(env, manifests, dojo, monkeypatch, stub)
    assert res.status == "success", res.error
    path, data, text = dojo.posts[0]
    assert data["scan_type"] == "OpenVAS Parser" and data["engagement_name"] == "gvm-prod"
    assert data["test_title"] == "web-server" and text == GVM_REPORT


def test_pipeline_maps_errors_to_failed_and_timeout(env, manifests, monkeypatch):
    def bad(**kw):
        raise GvmError("gvmd was not ready")
    res = gvm_job(env, manifests, FakeDojo(), monkeypatch, bad)
    assert res.status == "failed" and "not ready" in res.error

    def slow(**kw):
        raise StepTimeout("exceeded")
    res = gvm_job(env, manifests, FakeDojo(), monkeypatch, slow)
    assert res.status == "timeout"
