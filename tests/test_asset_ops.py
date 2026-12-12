"""aspm.asset_ops against a fake DefectDojo: create / edit / scan changes / pause / tags. Needs only PyYAML."""
from types import SimpleNamespace as NS

from aspm import asset_admin as A
from aspm import asset_ops as O
from aspm.validators import parse_block
from test_asset_admin import DEFAULTS, MANIFESTS, Script          # same stand-in manifests and scripted terminal


class FakeDojo:
    TYPES = {7: "Applications", 8: "Infrastructure"}

    def __init__(self, products=()):
        self.prods, self.created, self.updated = [dict(p) for p in products], [], []

    def products(self):
        return [dict(p) for p in self.prods]

    def product_type_names(self):
        return dict(self.TYPES)

    def product_type_id(self, name):
        return {v: k for k, v in self.TYPES.items()}[name]

    def product_by_name(self, name):
        return next((dict(p) for p in self.prods if p["name"] == name), None)

    def create_product(self, payload):
        p = dict(payload, id=100 + len(self.prods))
        self.prods.append(p); self.created.append(p)
        return p

    def update_product(self, pid, body):
        for p in self.prods:
            if p["id"] == pid:
                p.update(body)
        self.updated.append((pid, body))


def validate(products, ptypes):
    """Stand-in for build_assets: same scan-applicability rules, same shape of result."""
    out = []
    for p in products:
        data, errs = parse_block(p.get("description"))
        tags = {str(t).lower() for t in p.get("tags") or []}
        targets = {k: data.get(k) for k in ("prod_url", "preprod_url", "repo")}
        targets["images"] = data.get("images") or []
        targets["hosts"] = data.get("hosts") or []
        targets["servers"] = data.get("servers") or []
        errors, sched = list(errs), []
        if "scan:off" not in tags:
            opts = {o.tool: o for o in A.scan_options(MANIFESTS, targets, tags, DEFAULTS, (data.get("cadence_override") or {}))}
            for tool in A.scan_tools(tags):
                o = opts.get(tool)
                if o is None:
                    continue
                if not o.applicable:
                    errors.append(f"scan:{tool} is set but nothing can be scanned ({o.why})")
                else:
                    sched.append(NS(tool=tool, env="prod", target=o.why.replace("scans ", ""), every=o.every))
        out.append(NS(name=p["name"], errors=errors, warnings=[], schedule=sched, targets=targets, tool_options={}))
    return out


def env_for(client, answers=()):
    io = Script(answers)
    box = {}
    e = O.Env(manifests=MANIFESTS, cadence_defaults=DEFAULTS, client=client, io=io, validate=validate,
              refresh=lambda: validate(client.products(), client.product_type_names()))
    return e, io


def said(io):
    return "\n".join(t for k, t in io.log if k == "say")


WEB = dict(id=1, name="shop", tags=["kind:app", "scan:nuclei", "scan:zap", "team:x"], prod_type=7, business_criticality="high",
           description="Shop.\n\n---aspm---\nprod_url: https://shop.example.com\npreprod_url: https://pre.example.com\n---end---")


# ---------------------------------------------------------------- add
def test_add_non_interactive_creates_the_product_exactly_as_the_scheduler_expects():
    c = FakeDojo()
    e, io = env_for(c)
    spec = A.AssetSpec(kind="app", name="billing", criticality="high", prod_url="https://b.example.com", scans=["nuclei"],
                       extra_tags=["team:finance"])
    assert O.do_add(e, spec, interactive=False) == 0
    (p,) = c.created
    assert p["prod_type"] == 7 and p["business_criticality"] == "high" and p["tags"] == ["kind:app", "scan:nuclei", "team:finance"]
    assert parse_block(p["description"])[0] == {"prod_url": "https://b.example.com"}
    assert "nuclei" in said(io) and "aspm run billing --tool nuclei --dry-run" in said(io)


def test_add_server_uses_the_infrastructure_type():
    c = FakeDojo()
    e, _ = env_for(c)
    assert O.do_add(e, A.AssetSpec(kind="server", name="web-01", hosts=["10.0.0.5"], scans=["gvm"]), interactive=False) == 0
    assert c.created[0]["prod_type"] == 8 and "kind:server" in c.created[0]["tags"]


def test_add_refuses_duplicates_and_invalid_values_without_touching_dojo():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_add(e, A.AssetSpec(kind="app", name="shop"), interactive=False) == 2
    assert O.do_add(e, A.AssetSpec(kind="app", name="x", prod_url="nope"), interactive=False) == 2
    assert not c.created and "already exists" in said(io)


def test_add_refuses_a_scan_that_cannot_run_unless_forced():
    c = FakeDojo()
    e, io = env_for(c)
    spec = lambda: A.AssetSpec(kind="app", name="x", prod_url="https://x.example.com", scans=["zap"])      # zap needs preprod_url
    assert O.do_add(e, spec(), interactive=False) == 2 and not c.created and "nothing can be scanned" in said(io)
    assert O.do_add(e, spec(), interactive=False, force=True) == 0 and c.created


def test_add_dry_run_creates_nothing_and_shows_the_schedule():
    c = FakeDojo()
    e, io = env_for(c)
    assert O.do_add(e, A.AssetSpec(kind="app", name="x", prod_url="https://x.example.com", scans=["nuclei"]), False, dry_run=True) == 0
    assert not c.created and "Dry run" in said(io) and "ASPM will run" in said(io)


def test_add_interactive_wizard_then_cancel_creates_nothing():
    c = FakeDojo()
    e, io = env_for(c, ["app", "shop2", "low", None, "https://s.example.com", "", "", "", False, "none", "", False])
    assert O.do_add(e, A.AssetSpec(), interactive=True) == 1 and not c.created and "Cancelled" in said(io)


def test_add_interactive_offers_existing_servers():
    c = FakeDojo([dict(id=2, name="web-01", tags=["kind:server"], prod_type=8, description="", business_criticality="high")])
    e, io = env_for(c, ["app", "api", "medium", None, "https://a.example.com", "", "", "", False, "web-01", "none", "", True])
    assert O.do_add(e, A.AssetSpec(), interactive=True) == 0
    assert "Existing servers: web-01" in said(io) and parse_block(c.created[0]["description"])[0]["servers"] == ["web-01"]


# ---------------------------------------------------------------- edit
def test_edit_changes_fields_keeps_text_and_validates():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_edit(e, "shop", add_images=["ghcr.io/acme/shop:1.0"], criticality="very high", description=None) == 0
    p = c.product_by_name("shop")
    assert p["business_criticality"] == "very high" and p["description"].startswith("Shop.")
    assert parse_block(p["description"])[0]["images"] == ["ghcr.io/acme/shop:1.0"]
    assert p["tags"] == WEB["tags"]                                         # tags untouched by an edit


def test_edit_that_would_break_scans_is_refused_unless_forced():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_edit(e, "shop", preprod_url="") == 2                         # zap (scan:zap) needs preprod_url
    assert "nothing can be scanned" in said(io) and not c.updated
    assert O.do_edit(e, "shop", preprod_url="", force=True) == 0 and c.updated


def test_edit_invalid_input_unknown_asset_and_no_change():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_edit(e, "shop", prod_url="not-a-url") == 2
    assert O.do_edit(e, "ghost", prod_url="https://x.example.com") == 1
    assert O.do_edit(e, "shop") == 0 and "Nothing to change" in said(io) and not c.updated


def test_edit_refuses_to_overwrite_a_broken_block():
    broken = dict(WEB, description="x\n---aspm---\nprod_url: [unclosed\n---end---")
    c = FakeDojo([broken])
    e, io = env_for(c)
    assert O.do_edit(e, "shop", prod_url="https://x.example.com") == 2 and not c.updated


# ---------------------------------------------------------------- scans
def test_scan_remove_stops_only_that_scan():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_scan_change(e, "shop", remove=["zap"]) == 0
    assert c.product_by_name("shop")["tags"] == ["kind:app", "scan:nuclei", "team:x"]
    assert "will not start again" in said(io) and "Findings already in DefectDojo are kept" in said(io)


def test_scan_remove_all_and_missing_scan_note():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_scan_change(e, "shop", remove=["trivy"]) == 0 and "scan:trivy was not set" in said(io) and not c.updated
    assert O.do_scan_change(e, "shop", remove_all=True) == 0
    assert c.product_by_name("shop")["tags"] == ["kind:app", "team:x"]


def test_scan_add_checks_the_tool_is_enabled_and_applicable():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_scan_change(e, "shop", add=["ghost"]) == 2 and "not an enabled tool" in said(io)
    assert O.do_scan_change(e, "shop", add=["trivy"]) == 2                     # no repo/images: refused
    assert O.do_edit(e, "shop", repo="https://github.com/acme/shop") == 0
    assert O.do_scan_change(e, "shop", add=["trivy"]) == 0
    assert "scan:trivy" in c.product_by_name("shop")["tags"]


def test_pause_and_resume_use_scan_off():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_pause(e, "shop", True) == 0 and "scan:off" in c.product_by_name("shop")["tags"]
    assert O.do_pause(e, "shop", True) == 0 and "Already paused" in said(io)
    assert O.do_pause(e, "shop", False) == 0 and "scan:off" not in c.product_by_name("shop")["tags"]
    assert "scan:zap" in c.product_by_name("shop")["tags"]                    # resuming restores exactly what was set


def test_scans_table_and_interactive_toggle():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_scans(e, "shop") == 0
    t = said(io)
    assert "[x] nuclei" in t and "[x] zap" in t and "[ ] trivy" in t and "cannot run now" in t
    # toggle option 2 (nuclei: gvm=1, nuclei=2) off, finish, confirm
    e2, io2 = env_for(c, ["2", "", True])
    assert O.do_scans(e2, "shop", interactive=True) == 0
    assert "scan:nuclei" not in c.product_by_name("shop")["tags"] and "scan:zap" in c.product_by_name("shop")["tags"]


def test_scans_interactive_can_be_cancelled_and_rejects_bad_numbers():
    c = FakeDojo([WEB])
    e, io = env_for(c, ["99", "2", "", False])
    assert O.do_scans(e, "shop", interactive=True) == 1 and not c.updated and "choose numbers" in said(io)


# ---------------------------------------------------------------- free tags
def test_free_tags_add_remove_and_protect_managed_tags():
    c = FakeDojo([WEB])
    e, io = env_for(c)
    assert O.do_tags(e, "shop", add=["team:payments"], remove=["team:x"]) == 0
    assert c.product_by_name("shop")["tags"] == ["kind:app", "scan:nuclei", "scan:zap", "team:payments"]
    assert O.do_tags(e, "shop", add=["scan:trivy"]) == 2 and O.do_tags(e, "shop", remove=["kind:app"]) == 2
    assert O.do_tags(e, "shop", add=["Bad Tag"]) == 2
