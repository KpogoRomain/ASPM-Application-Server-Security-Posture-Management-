import pytest
from sqlalchemy import select

from aspm_api.identity import record_scan_link
from aspm_api.identity.models import ScanRequestLink
from aspm_api.identity.scan_links import get_scan_link_user


def test_import_path_is_the_one_wp5_uses():
    from aspm_api.identity import record_scan_link as f
    from aspm_api.identity.scan_links import record_scan_link as g
    assert f is g


def test_records_a_link(kit, db):
    u = kit.user()
    record_scan_link("req-17", u.id, "req-abc123")
    db.expire_all()
    row = db.scalar(select(ScanRequestLink).where(ScanRequestLink.scan_id == "req-17"))
    assert (row.user_id, row.api_request_id) == (u.id, "req-abc123")
    assert get_scan_link_user("req-17") == u.id and get_scan_link_user("req-404") is None


def test_request_id_is_optional(kit, db):
    record_scan_link("req-1", kit.user().id, None)
    assert get_scan_link_user("req-1")


def test_same_link_twice_is_a_no_op(kit, db):
    u = kit.user()
    record_scan_link("req-2", u.id, "a")
    record_scan_link("req-2", u.id, "b")
    db.expire_all()
    assert len(db.scalars(select(ScanRequestLink)).all()) == 1


def test_a_link_is_never_rewritten_to_another_user(kit, db):
    a, b = kit.user("alice"), kit.user("bob")
    record_scan_link("req-3", a.id, None)
    with pytest.raises(ValueError, match="another user"):
        record_scan_link("req-3", b.id, None)
    assert get_scan_link_user("req-3") == a.id


@pytest.mark.parametrize("bad", ["", " ", "a b", "req/1", "x" * 65, "req-1;drop"])
def test_malformed_scan_ids_are_refused(kit, bad):
    with pytest.raises(ValueError):
        record_scan_link(bad, kit.user().id, None)


def test_unknown_user_is_refused(kit):
    with pytest.raises(ValueError, match="unknown user"):
        record_scan_link("req-9", "00000000-0000-0000-0000-000000000000", None)
