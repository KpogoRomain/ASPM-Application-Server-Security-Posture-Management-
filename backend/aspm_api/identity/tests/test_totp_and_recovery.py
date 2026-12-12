import pyotp
import pytest

from aspm_api.identity import recovery, totp
from aspm_api.identity.settings import SettingsError


def test_secret_roundtrip_and_encryption(settings):
    s = totp.new_secret_b32()
    enc = totp.encrypt_secret(s)
    assert s not in enc and totp.decrypt_secret(enc) == s


def test_wrong_key_cannot_decrypt(settings, make_settings):
    from aspm_api.identity.settings import set_settings
    enc = totp.encrypt_secret(totp.new_secret_b32())
    set_settings(make_settings("sqlite://"))          # a different key
    with pytest.raises(totp.SecretDecryptError):
        totp.decrypt_secret(enc)


def test_key_rotation_keeps_old_secrets_readable(settings, make_settings):
    from cryptography.fernet import Fernet
    from aspm_api.identity.settings import set_settings
    old = settings.totp_keys[0]
    enc = totp.encrypt_secret(totp.new_secret_b32())
    set_settings(make_settings("sqlite://", totp_keys=(Fernet.generate_key().decode(), old)))
    assert totp.decrypt_secret(enc)


def test_invalid_settings_are_refused(make_settings):
    with pytest.raises(SettingsError):
        make_settings("sqlite://", secret_key="short")
    with pytest.raises(SettingsError):
        make_settings("sqlite://", totp_keys=("not-a-fernet-key",))
    assert "kkkk" not in repr(make_settings("sqlite://"))     # secrets are not in repr


def test_match_window_and_replay(settings, fake_clock):
    secret = totp.new_secret_b32()
    t = pyotp.TOTP(secret)
    code = t.at(fake_clock.now())
    step = totp.match_step(secret, code, None)
    assert step == totp.current_step()
    assert totp.match_step(secret, code, step) is None                    # replay
    assert totp.match_step(secret, t.at(fake_clock.now().timestamp() - 30), None) is not None   # previous step
    assert totp.match_step(secret, t.at(fake_clock.now().timestamp() - 90), None) is None       # too old
    assert totp.match_step(secret, "12345", None) is None and totp.match_step(secret, "abcdef", None) is None
    assert totp.match_step(secret, code[:3] + " " + code[3:], None) == step                      # spaces tolerated


def test_uri_and_qr(settings):
    uri = totp.otpauth_uri("ABCDEFGHIJKLMNOP", "alice")
    assert uri.startswith("otpauth://totp/ASPM%3Aalice?secret=ABCDEFGHIJKLMNOP") and "issuer=ASPM" in uri
    assert totp.qr_svg(uri).lstrip().startswith("<svg")


def test_recovery_codes(settings):
    c = recovery.generate_code()
    assert recovery.looks_valid(c) and len(c) == 11 and c[5] == "-"
    assert recovery.hash_code(c) == recovery.hash_code(c.lower().replace("-", " "))
    assert recovery.hash_code(c) != recovery.hash_code(recovery.generate_code())
    assert c.replace("-", "") not in recovery.hash_code(c)
    assert not recovery.looks_valid("nope")
