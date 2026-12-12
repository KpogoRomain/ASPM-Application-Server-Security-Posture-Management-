import json

import pyotp
import pytest
from sqlalchemy import select

from aspm_api.identity import auth_service as svc
from aspm_api.identity import sessions, totp
from aspm_api.identity.models import AuditEvent, MfaSecret, RecoveryCode, User
from aspm_api.errors import ApiError

PW = "correct horse battery staple"
NEW_PW = "a completely different passphrase"


def err(fn, *a, **kw) -> ApiError:
    with pytest.raises(ApiError) as e:
        fn(*a, **kw)
    return e.value


def test_wrong_password_and_unknown_user_look_identical(kit, db):
    kit.user()
    a = err(svc.login, db, username="alice", password="nope nope nope nope")
    b = err(svc.login, db, username="nobody", password="nope nope nope nope")
    assert (a.code, a.message, a.details) == (b.code, b.message, b.details) and a.code == "UNAUTHENTICATED"


def test_disabled_user_cannot_log_in_and_gets_the_generic_error(kit, db):
    u = kit.user()
    u.is_active = False
    db.commit()
    e = err(svc.login, db, username="alice", password=PW)
    assert e.message == "Invalid username or password."


def test_first_login_requires_enrolment_then_authenticates_with_recovery_codes(kit, db, fake_clock):
    u = kit.user()
    out = svc.login(db, username="ALICE ", password=PW, source_ip="203.0.113.5", user_agent="pytest")
    assert out.state == "mfa_enrollment_required" and out.issued.row.state == "mfa_enrollment_required"
    row = kit.session_row(out)
    start = svc.enroll_start(db, row)
    assert start.secret_b32 in start.otpauth_uri and start.qr_svg.lstrip().startswith("<svg")
    stored = db.get(MfaSecret, u.id)
    assert stored.confirmed_at is None and start.secret_b32 not in stored.secret_enc      # encrypted at rest
    assert totp.decrypt_secret(stored.secret_enc) == start.secret_b32

    e = err(svc.enroll_confirm, db, row, code="000000")
    assert e.code == "UNAUTHENTICATED" and db.get(MfaSecret, u.id).confirmed_at is None

    done = svc.enroll_confirm(db, row, code=kit.code(start.secret_b32))
    assert done.state == "authenticated" and len(done.recovery_codes) == 10
    assert done.issued.token != out.issued.token                                      # rotated on promotion
    hashes = {r.code_hash for r in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == u.id))}
    assert len(hashes) == 10 and not any(c.replace("-", "") in h for c in done.recovery_codes for h in hashes)
    assert db.get(User, u.id).last_login_at == fake_clock.now()


def test_the_secret_is_never_returned_again(kit, db):
    u = kit.user()
    done, secret, _ = kit.enroll(u)
    assert all(secret not in str(v) for v in vars(done).values())
    row = kit.session_row(done)
    e = err(svc.enroll_start, db, row)                      # already enrolled: refused, nothing leaks
    assert e.code == "CONFLICT" and secret not in json.dumps(e.details) + e.message


def test_restarting_enrolment_replaces_the_pending_secret(kit, db):
    u = kit.user()
    row = kit.session_row(svc.login(db, username="alice", password=PW))
    s1, s2 = svc.enroll_start(db, row), svc.enroll_start(db, row)
    assert s1.secret_b32 != s2.secret_b32
    assert err(svc.enroll_confirm, db, row, code=kit.code(s1.secret_b32)).code == "UNAUTHENTICATED"
    assert svc.enroll_confirm(db, row, code=kit.code(s2.secret_b32)).state == "authenticated"


def test_confirm_without_start_is_refused(kit, db):
    kit.user()
    row = kit.session_row(svc.login(db, username="alice", password=PW))
    assert err(svc.enroll_confirm, db, row, code="123456").code == "VALIDATION_ERROR"


def test_second_login_needs_totp_and_replay_is_rejected(kit, db, fake_clock):
    u = kit.user()
    _, secret, _ = kit.enroll(u)
    fake_clock.advance(31)
    out = svc.login(db, username="alice", password=PW)
    assert out.state == "mfa_required"
    row = kit.session_row(out)
    assert err(svc.verify_mfa, db, row, code="000000").code == "UNAUTHENTICATED"
    code = kit.code(secret)
    ok = svc.verify_mfa(db, row, code=code)
    assert ok.state == "authenticated" and ok.issued.token != out.issued.token
    # the same code, a new login: replay
    out2 = svc.login(db, username="alice", password=PW)
    assert err(svc.verify_mfa, db, kit.session_row(out2), code=code).code == "UNAUTHENTICATED"
    fake_clock.advance(30)
    assert svc.verify_mfa(db, kit.session_row(out2), code=kit.code(secret)).state == "authenticated"


def test_verify_input_rules(kit, db):
    u = kit.user()
    kit.enroll(u)
    row = kit.session_row(svc.login(db, username="alice", password=PW))
    assert err(svc.verify_mfa, db, row).code == "VALIDATION_ERROR"
    assert err(svc.verify_mfa, db, row, code="123456", recovery_code="AAAAA-BBBBB").code == "VALIDATION_ERROR"


def test_recovery_code_works_once(kit, db, fake_clock):
    u = kit.user()
    _, _, codes = kit.enroll(u)
    fake_clock.advance(31)
    row = kit.session_row(svc.login(db, username="alice", password=PW))
    res = svc.verify_mfa(db, row, recovery_code=codes[0].lower())
    assert res.state == "authenticated" and res.recovery_codes_remaining == 9
    row2 = kit.session_row(svc.login(db, username="alice", password=PW))
    assert err(svc.verify_mfa, db, row2, recovery_code=codes[0]).code == "UNAUTHENTICATED"      # replayed
    assert svc.verify_mfa(db, row2, recovery_code=codes[1]).recovery_codes_remaining == 8
    assert err(svc.verify_mfa, db, kit.session_row(svc.login(db, username="alice", password=PW)),
               recovery_code="not-a-code").code == "UNAUTHENTICATED"


def test_mfa_steps_refuse_the_wrong_state(kit, db):
    u = kit.user()
    iss = kit.full_login(u)
    row = db.get(type(iss.row), iss.row.id)
    assert row.state == "authenticated"
    assert err(svc.verify_mfa, db, row, code="123456").code == "FORBIDDEN"
    pre = kit.session_row(svc.login(db, username="alice", password=PW))
    assert pre.state == "mfa_required"
    assert err(svc.change_password, db, pre, current_password=PW, new_password=NEW_PW).code == "FORBIDDEN"
    assert err(svc.enroll_start, db, pre).code == "FORBIDDEN"


def test_mfa_failures_lock_the_account_even_if_the_password_is_right(kit, db, fake_clock):
    u = kit.user()
    kit.enroll(u)
    fake_clock.advance(31)
    row = kit.session_row(svc.login(db, username="alice", password=PW))
    for _ in range(5):
        assert err(svc.verify_mfa, db, row, code="000000").code == "UNAUTHENTICATED"
    assert err(svc.verify_mfa, db, row, code="000000").code == "RATE_LIMITED"
    assert err(svc.login, db, username="alice", password=PW).code == "RATE_LIMITED"     # no counter reset by re-login


def test_forced_password_change_comes_after_mfa(kit, db, fake_clock):
    u = kit.user(must_change_password=True)
    done, secret, _ = kit.enroll(u)                          # enrol first (no password change without MFA)
    assert done.state == "password_change_required"
    row = kit.session_row(done)
    assert row.state == "password_change_required"
    assert err(svc.change_password, db, row, current_password="wrong wrong wrong!", new_password=NEW_PW).code == "VALIDATION_ERROR"
    assert err(svc.change_password, db, row, current_password=PW, new_password="short").code == "VALIDATION_ERROR"
    assert err(svc.change_password, db, row, current_password=PW, new_password=PW).code == "VALIDATION_ERROR"
    other = kit.full_login(kit.user("bob"))                  # unrelated user's session must survive
    res = svc.change_password(db, row, current_password=PW, new_password=NEW_PW)
    assert res.state == "authenticated" and res.issued is not None      # rotated on reaching authenticated
    assert sessions.resolve_session(db, other.token)
    fake_clock.advance(31)
    assert err(svc.login, db, username="alice", password=PW).code == "UNAUTHENTICATED"
    out = svc.login(db, username="alice", password=NEW_PW)
    assert out.state == "mfa_required"                       # no longer forced to change


def test_password_change_revokes_the_users_other_sessions(kit, db, fake_clock):
    u = kit.user()
    first = kit.full_login(u)
    second = kit.full_login(u)
    assert sessions.resolve_session(db, first.token) and sessions.resolve_session(db, second.token)
    res = svc.change_password(db, second.row, current_password=PW, new_password=NEW_PW)
    assert sessions.resolve_session(db, first.token) is None
    assert res.state == "authenticated" and sessions.resolve_session(db, res.issued.token)
    assert sessions.resolve_session(db, second.token) is None          # old cookie value replaced


@pytest.mark.parametrize("settings_overrides", [{"mfa_required": False}])
def test_mfa_not_required_setting(kit, db, settings_overrides):
    kit.user()
    out = svc.login(db, username="alice", password=PW)
    assert out.state == "authenticated"
    start = svc.enroll_start(db, kit.session_row(out))        # voluntary enrolment is still possible
    assert svc.enroll_confirm(db, kit.session_row(out), code=kit.code(start.secret_b32)).state == "authenticated"


def test_logout_revokes_the_session(kit, db):
    iss = kit.full_login(kit.user())
    svc.logout(db, iss.row)
    assert sessions.resolve_session(db, iss.token) is None


def test_no_secret_reaches_the_audit_trail(kit, db, fake_clock):
    u = kit.user(must_change_password=True)
    done, secret, codes = kit.enroll(u)
    svc.change_password(db, kit.session_row(done), current_password=PW, new_password=NEW_PW)
    fake_clock.advance(31)
    out = svc.login(db, username="alice", password=NEW_PW)
    svc.verify_mfa(db, kit.session_row(out), recovery_code=codes[0])
    for _ in range(2):
        err(svc.login, db, username="alice", password="a wrong password here")
    blob = json.dumps([[r.action, r.resource_id, r.metadata_, r.actor_username, r.user_agent]
                       for r in db.scalars(select(AuditEvent))], default=str)
    forbidden = [PW, NEW_PW, "a wrong password here", secret, out.issued.token, out.issued.csrf]
    forbidden += [c.replace("-", "") for c in codes] + codes
    for needle in forbidden:
        assert needle not in blob, "secret material found in audit data"
    actions = {r.action for r in db.scalars(select(AuditEvent))}
    assert {"auth.login", "auth.mfa.enroll", "auth.mfa.verify", "auth.password.change"} <= actions
