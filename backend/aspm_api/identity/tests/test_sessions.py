from datetime import timedelta

from aspm_api.identity import sessions
from aspm_api.identity.constants import SessionState as S


def test_create_resolve_and_only_hash_is_stored(kit, db, fake_clock):
    u = kit.user()
    iss = sessions.create_session(db, u, S.AUTHENTICATED, source_ip="1.2.3.4", user_agent="ua")
    assert iss.token not in (iss.row.token_hash, iss.row.csrf_hash) and len(iss.row.token_hash) == 64
    assert sessions.resolve_session(db, iss.token).id == iss.row.id
    assert sessions.resolve_session(db, "wrong") is None and sessions.resolve_session(db, None) is None
    assert sessions.resolve_session(db, "x" * 300) is None


def test_idle_timeout_30_minutes(kit, db, fake_clock):
    iss = sessions.create_session(db, kit.user(), S.AUTHENTICATED)
    fake_clock.advance(29 * 60)
    assert sessions.resolve_session(db, iss.token)             # activity renews the idle window
    fake_clock.advance(29 * 60)
    assert sessions.resolve_session(db, iss.token)
    fake_clock.advance(31 * 60)
    assert sessions.resolve_session(db, iss.token) is None


def test_absolute_timeout_12_hours(kit, db, fake_clock):
    iss = sessions.create_session(db, kit.user(), S.AUTHENTICATED)
    for _ in range(24):                                         # active every 29 minutes: 11.6 hours
        fake_clock.advance(29 * 60)
        assert sessions.resolve_session(db, iss.token)
    fake_clock.advance(29 * 60)                                 # idle limit not hit, 12 h limit is
    assert sessions.resolve_session(db, iss.token) is None


def test_preauth_session_is_short_lived(kit, db, fake_clock):
    iss = sessions.create_session(db, kit.user(), S.MFA_REQUIRED)
    assert iss.row.absolute_expires_at - iss.row.created_at == timedelta(minutes=10)
    fake_clock.advance(11 * 60)
    assert sessions.resolve_session(db, iss.token) is None


def test_revoke_one_and_all(kit, db):
    u = kit.user()
    a, b = (sessions.create_session(db, u, S.AUTHENTICATED) for _ in range(2))
    assert sessions.revoke_session(db, a.row.id, "test") and not sessions.revoke_session(db, a.row.id, "again")
    assert sessions.resolve_session(db, a.token) is None and sessions.resolve_session(db, b.token)
    assert sessions.revoke_user_sessions(db, u.id, "all") == 1
    assert sessions.resolve_session(db, b.token) is None


def test_disabled_user_loses_sessions(kit, db):
    u = kit.user()
    iss = sessions.create_session(db, u, S.AUTHENTICATED)
    u.is_active = False
    db.commit()
    assert sessions.resolve_session(db, iss.token) is None


def test_promotion_rotates_cookie_values(kit, db):
    iss = sessions.create_session(db, kit.user(), S.MFA_REQUIRED)
    new = sessions.set_state(db, iss.row, S.AUTHENTICATED)
    assert new and new.token != iss.token and new.csrf != iss.csrf
    assert sessions.resolve_session(db, iss.token) is None            # fixation: old value is dead
    assert sessions.resolve_session(db, new.token).state == "authenticated"
    assert sessions.set_state(db, new.row, S.PASSWORD_CHANGE_REQUIRED) is None


def test_csrf_double_submit(kit, db):
    iss = sessions.create_session(db, kit.user(), S.AUTHENTICATED)
    assert sessions.csrf_valid(iss.row, iss.csrf, iss.csrf)
    assert not sessions.csrf_valid(iss.row, iss.csrf, "other") and not sessions.csrf_valid(iss.row, None, iss.csrf)
    assert not sessions.csrf_valid(iss.row, "attacker", "attacker")    # equal but not the session's token
    assert not sessions.csrf_valid(iss.row, iss.csrf, None)
