from aspm_api.identity import passwords


def test_hash_is_argon2id_and_verifies(settings):
    h = passwords.hash_password("a long enough password")
    assert h.startswith("$argon2id$")
    assert passwords.verify_password(h, "a long enough password")
    assert not passwords.verify_password(h, "a long enough passwordX")
    assert not passwords.verify_password("not-a-hash", "x")


def test_salted_and_rehash_detection(settings):
    a, b = passwords.hash_password("same password here"), passwords.hash_password("same password here")
    assert a != b
    assert not passwords.needs_rehash(a)
    assert passwords.needs_rehash("$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$c29tZWhhc2g")


def test_policy(settings):
    assert passwords.policy_problems("correct horse battery staple", "alice") == []
    assert any("at least" in p for p in passwords.policy_problems("short", "alice"))
    assert any("username" in p for p in passwords.policy_problems("alicealicealice", "alicealicealice"))
    assert any("guess" in p for p in passwords.policy_problems("aaaaaaaaaaaaaaaa", "bob"))
    assert any("at most" in p for p in passwords.policy_problems("x" * 129, "bob"))
    for p in passwords.policy_problems("hunter2", "bob"):
        assert "hunter2" not in p                    # reasons never echo the password


def test_dummy_verify_does_not_raise(settings):
    passwords.dummy_verify("whatever")
