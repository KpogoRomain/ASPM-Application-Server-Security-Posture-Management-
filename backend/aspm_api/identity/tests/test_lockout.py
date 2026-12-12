import pytest

from aspm_api.identity import auth_service, lockout
from aspm_api.errors import ApiError

BAD = "definitely the wrong password"


def fail_login(db, username="alice", ip="198.51.100.1"):
    with pytest.raises(ApiError) as e:
        auth_service.login(db, username=username, password=BAD, source_ip=ip)
    return e.value


def test_account_locks_after_threshold_for_lockout_minutes(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        assert fail_login(db).code == "UNAUTHENTICATED"
    e = fail_login(db)
    assert e.code == "RATE_LIMITED" and e.headers["Retry-After"] == "900"       # 15 minutes
    fake_clock.advance(899)
    assert fail_login(db).headers["Retry-After"] == "1"
    fake_clock.advance(2)
    assert fail_login(db).code == "UNAUTHENTICATED"                            # the lock ended: one more try ...
    assert fail_login(db).headers["Retry-After"] == "900"                      # ... and it locks again, in full


@pytest.mark.parametrize("settings_overrides", [{"lockout_threshold": 3, "lockout_minutes": 2}])
def test_threshold_and_minutes_are_settings(kit, db, fake_clock, settings_overrides):
    kit.user()
    for _ in range(3):
        fail_login(db)
    assert fail_login(db).headers["Retry-After"] == "120"
    fake_clock.advance(121)
    assert fail_login(db).code == "UNAUTHENTICATED"


@pytest.mark.parametrize("settings_overrides", [{"lockout_minutes": 120}])
def test_a_long_lock_is_not_cut_short_by_the_failure_window(kit, db, fake_clock, settings_overrides):
    kit.user()
    for _ in range(5):
        fail_login(db)
    fake_clock.advance(90 * 60)                                    # longer than the 1 h default window
    assert fail_login(db).headers["Retry-After"] == "1800"


def test_correct_password_is_refused_while_locked_and_attempts_during_lock_are_not_counted(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        fail_login(db)
    for _ in range(50):                                   # hammering must not extend the lock
        assert fail_login(db).code == "RATE_LIMITED"
    with pytest.raises(ApiError) as e:
        auth_service.login(db, username="alice", password="correct horse battery staple", source_ip="198.51.100.1")
    assert e.value.code == "RATE_LIMITED"
    fake_clock.advance(901)
    assert auth_service.login(db, username="alice", password="correct horse battery staple", source_ip="198.51.100.1")


def test_unknown_usernames_lock_too_so_nothing_leaks(kit, db):
    for _ in range(5):
        fail_login(db, username="ghost")
    assert fail_login(db, username="ghost").code == "RATE_LIMITED"


def test_username_case_and_spacing_do_not_dodge_the_lock(kit, db):
    kit.user()
    for name in ("alice", "ALICE", " Alice ", "alice", "aLiCe"):
        fail_login(db, username=name, ip=f"198.51.100.{len(name)}")
    assert fail_login(db, username="ALICE", ip="198.51.100.99").code == "RATE_LIMITED"


def test_source_address_lock_covers_many_accounts(kit, db, settings_overrides):
    for i in range(20):
        fail_login(db, username=f"user{i}", ip="203.0.113.77")
    assert fail_login(db, username="someone-new", ip="203.0.113.77").code == "RATE_LIMITED"
    assert fail_login(db, username="someone-new", ip="203.0.113.78").code == "UNAUTHENTICATED"   # other address fine


def test_old_failures_age_out(kit, db, fake_clock):
    kit.user()
    for _ in range(4):
        fail_login(db)
    fake_clock.advance(61 * 60)                            # outside the 1 hour window
    for _ in range(4):
        fail_login(db)                                     # still below the threshold
    assert fail_login(db).code == "UNAUTHENTICATED"


def test_completed_login_resets_the_streak(kit, db, fake_clock):
    u = kit.user()
    kit.full_login(u)
    for _ in range(3):
        fail_login(db)
    kit.full_login(u)                                      # finishes MFA: streak cleared
    for _ in range(4):
        fail_login(db)
    assert fail_login(db).code == "UNAUTHENTICATED"        # only the 5th failure of a fresh streak


def test_purge(kit, db, fake_clock):
    kit.user()
    fail_login(db)
    fake_clock.advance(40 * 86400)
    assert lockout.purge_attempts(db, 30) == 1
