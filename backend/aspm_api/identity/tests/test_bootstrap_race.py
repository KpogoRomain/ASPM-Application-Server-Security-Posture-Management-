"""First-administrator creation is atomic whatever the token switch says (coordinator ruling, step B)."""
import threading

import pytest
from sqlalchemy import select

from aspm_api.errors import ApiError
from aspm_api.identity import bootstrap
from aspm_api.identity import db as dbmod
from aspm_api.identity.models import SystemFlag, User

PW = "correct horse battery staple"


def run_two(n=2, **kw):
    barrier = threading.Barrier(n)
    results, lock = [], threading.Lock()

    def worker(i):
        with dbmod.get_sessionmaker()() as db:
            barrier.wait(timeout=10)
            try:
                out = bootstrap.bootstrap_admin(db, username=f"admin{i}", password=PW, display_name=None,
                                                setup_token=kw.get("token"), source_ip=f"203.0.113.{i + 1}")
                res = ("ok", out.state)
            except ApiError as e:
                res = ("err", e.code)
            except Exception as e:                      # noqa: BLE001 - anything else is a failure of the guard
                res = ("boom", repr(e))
        with lock:
            results.append(res)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    return results


@pytest.mark.parametrize("settings_overrides", [{"bootstrap_require_token": False}])
@pytest.mark.parametrize("n", [2, 4])
def test_two_simultaneous_requests_create_exactly_one_administrator(db, settings, settings_overrides, n):
    results = run_two(n)
    assert sorted(r[0] for r in results) == ["err"] * (n - 1) + ["ok"], results
    assert {r[1] for r in results if r[0] == "err"} == {"NOT_FOUND"}              # the loser sees a closed route
    db.expire_all()
    assert len(db.scalars(select(User)).all()) == 1
    assert db.get(SystemFlag, "bootstrap_done") is not None
    assert bootstrap.admin_exists(db)


def test_with_the_token_required_only_one_wins_and_the_token_is_consumed(db, settings):
    token = bootstrap.prepare_setup_token(db).read_text().strip()
    results = run_two(2, token=token)
    assert sorted(r[0] for r in results) == ["err", "ok"], results
    assert not bootstrap.token_path().exists()
    db.expire_all()
    assert len(db.scalars(select(User)).all()) == 1


@pytest.mark.parametrize("settings_overrides", [{"bootstrap_require_token": False}])
def test_a_failed_creation_leaves_no_flag_behind(db, settings, settings_overrides):
    with pytest.raises(ApiError) as e:
        bootstrap.bootstrap_admin(db, username="Bad Name!", password=PW, display_name=None, setup_token=None)
    assert e.value.code == "VALIDATION_ERROR"
    db.expire_all()
    assert db.get(SystemFlag, "bootstrap_done") is None and not bootstrap.admin_exists(db)
    out = bootstrap.bootstrap_admin(db, username="good", password=PW, display_name=None, setup_token=None)
    assert out.state == "mfa_enrollment_required"


@pytest.mark.parametrize("settings_overrides", [{"bootstrap_require_token": False}])
def test_a_duplicate_username_rolls_everything_back(db, settings, settings_overrides, kit):
    kit.role("viewer")
    kit.user("taken", role="viewer")
    with pytest.raises(ApiError) as e:
        bootstrap.bootstrap_admin(db, username="taken", password=PW, display_name=None, setup_token=None)
    assert e.value.code == "CONFLICT"
    db.expire_all()
    assert db.get(SystemFlag, "bootstrap_done") is None and not bootstrap.admin_exists(db)
