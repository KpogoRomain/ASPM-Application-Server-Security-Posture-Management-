"""Asset management logic (aspm.asset_admin): wizard, block rendering, scan applicability, edits. Needs only PyYAML."""
from types import SimpleNamespace as NS

from aspm import asset_admin as A
from aspm.validators import parse_block


def prof(applies_to, requires=()):
    return NS(applies_to=applies_to, requires_tags=list(requires))


MANIFESTS = {      # mirrors the shipped tools' rules
    "nuclei": NS(profiles={"prod": prof("prod_url"), "preprod": prof("preprod_url")}, forbidden_tags=[], cadence="3d"),
    "zap": NS(profiles={"full": prof("preprod_url")}, forbidden_tags=[], cadence="14d"),
    "trivy": NS(profiles={"image": prof("images"), "repo": prof("repo")}, forbidden_tags=["type:wordpress"], cadence="7d"),
    "wpscan": NS(profiles={"standard": prof("preprod_url", ["type:wordpress"])}, forbidden_tags=[], cadence="7d"),
    "gvm": NS(profiles={"net": prof("hosts")}, forbidden_tags=[], cadence="14d"),
    "wazuh": NS(profiles={"pull": prof("wazuh_agents")}, forbidden_tags=[], cadence="1d"),
}
DEFAULTS = {"zap": "14d"}


class Script(A.IO):
    """Scripted terminal: answers are consumed in order; every prompt and message is recorded."""
    def __init__(self, answers):
        self.answers, self.log = list(answers), []

    def say(self, text=""):
        self.log.append(("say", text))

    def ask(self, question, default=""):
        self.log.append(("ask", question))
        assert self.answers, f"unexpected extra question: {question}"
        a = self.answers.pop(0)
        return default if a is None else a

    def yesno(self, question, default=True):
        self.log.append(("yesno", question))
        assert self.answers, f"unexpected extra question: {question}"
        a = self.answers.pop(0)
        return default if a is None else bool(a)

    def asked(self):
        return [q for k, q in self.log if k in ("ask", "yesno")]


# ---------------------------------------------------------------- validation
def test_field_errors_catch_what_the_scheduler_would_reject():
    s = A.AssetSpec(kind="app", name="Bad Name", criticality="huge", prod_url="ftp://x", repo="github.com/x",
                    images=["bad image"], hosts=["a b"], extra_tags=["Scan:zap", "scan:zap", "ok:tag"])
    e = " | ".join(A.field_errors(s))
    for frag in ("name must be", "criticality must be", "prod_url", "repo", "image", "host", "tag"):
        assert frag in e
    assert A.field_errors(A.AssetSpec(kind="app", name="billing", prod_url="https://b.example.com"), ["other"]) == []
    assert "already exists" in " ".join(A.field_errors(A.AssetSpec(kind="app", name="billing"), ["billing"]))


def test_unknown_tool_and_unknown_server_are_rejected():
    s = A.AssetSpec(kind="app", name="x", servers=["nope"], scans=["ghost"])
    e = " ".join(A.field_errors(s, server_names=["web-01"], tool_names={"nuclei"}))
    assert "nope" in e and "ghost" in e


# ---------------------------------------------------------------- tags and the description block
def test_tags_are_kind_wordpress_scans_and_extras_deduplicated_and_lowercase():
    s = A.AssetSpec(kind="app", name="x", wordpress=True, scans=["nuclei", "wpscan", "nuclei"], extra_tags=["Team:Pay", "team:pay"])
    assert A.tags_for(s) == ["kind:app", "type:wordpress", "scan:nuclei", "scan:wpscan", "team:pay"]


def test_block_roundtrips_through_the_schedulers_own_parser():
    s = A.AssetSpec(kind="app", name="x", prod_url="https://a.example.com", preprod_url="https://b.example.com",
                    repo="https://github.com/acme/app", repo_ref="release", images=["ghcr.io/acme/app:1.2.3"],
                    servers=["web-01"], cadence={"zap": "7d"}, tool_options={"zap": {"exclude": ["/logout"]}})
    desc = A.compose_description("Billing portal.", A.block_data(s))
    data, errors = parse_block(desc)
    assert not errors and data == A.block_data(s)
    assert data["repo_ref"] == "release" and data["zap"] == {"exclude": ["/logout"]}
    text, data2, errs2 = A.split_description(desc)
    assert text == "Billing portal." and data2 == data and not errs2


def test_default_branch_is_not_written_and_empty_block_is_valid():
    assert "repo_ref" not in A.block_data(A.AssetSpec(kind="app", name="x", repo="https://github.com/a/b", repo_ref="main"))
    assert parse_block(A.compose_description("", {})) == ({}, [])


def test_text_outside_the_block_survives_an_edit():
    desc = "Owned by finance.\n\n---aspm---\nprod_url: https://a.example.com\n---end---\n\nCall Bob."
    text, data, _ = A.split_description(desc)
    assert "Owned by finance." in text and "Call Bob." in text
    new, errs = A.apply_edits(data, preprod_url="https://b.example.com")
    out = A.compose_description(text, new)
    assert "Owned by finance." in out and "Call Bob." in out and parse_block(out)[0] == new and not errs


def test_unterminated_block_is_reported_not_dropped():
    _, _, errors = A.split_description("hello\n---aspm---\nprod_url: https://a.example.com")
    assert errors


# ---------------------------------------------------------------- which scans apply
def opts(targets, tags=()):
    return {o.tool: o for o in A.scan_options(MANIFESTS, targets, set(tags), DEFAULTS)}


def test_scan_applicability_follows_the_targets():
    o = opts({"prod_url": "https://a.example.com"})
    assert o["nuclei"].applicable and not o["zap"].applicable and "preprod_url" in o["zap"].why
    assert not o["trivy"].applicable and not o["gvm"].applicable
    assert "wazuh" not in o                                        # automatic, not a tag
    o = opts({"preprod_url": "https://b.example.com", "repo": "https://github.com/a/b", "images": ["x:1"]})
    assert o["zap"].applicable and o["trivy"].applicable and o["zap"].every == "14d" and o["nuclei"].every == "3d"


def test_wordpress_rules_match_the_manifests():
    t = {"preprod_url": "https://b.example.com", "repo": "https://github.com/a/b"}
    assert not opts(t)["wpscan"].applicable and "type:wordpress" in opts(t)["wpscan"].why
    o = opts(t, {"type:wordpress"})
    assert o["wpscan"].applicable and not o["trivy"].applicable and "type:wordpress" in o["trivy"].why


def test_gvm_applies_through_linked_servers_too():
    assert opts({"servers": ["web-01"]})["gvm"].applicable
    assert opts({"hosts": ["10.0.0.5"]})["gvm"].applicable and not opts({})["gvm"].applicable


# ---------------------------------------------------------------- scan tag changes
def test_remove_and_add_scan_tags():
    tags, notes = A.change_scan_tags(["kind:app", "scan:nuclei", "scan:zap", "team:x"], remove=["zap", "ghost"])
    assert tags == ["kind:app", "scan:nuclei", "team:x"] and notes == ["scan:ghost was not set"]
    tags, notes = A.change_scan_tags(tags, add=["zap", "nuclei"])
    assert "scan:zap" in tags and notes == ["scan:nuclei was already set"]
    tags, _ = A.change_scan_tags(["kind:app", "scan:nuclei", "scan:zap", "scan:off"], remove_all=True)
    assert tags == ["kind:app", "scan:off"]                        # the pause switch is not a scan


def test_pause_and_resume():
    assert A.set_paused(["kind:app", "scan:zap"], True) == ["kind:app", "scan:zap", "scan:off"]
    assert A.set_paused(["kind:app", "scan:zap", "scan:off"], False) == ["kind:app", "scan:zap"]
    assert A.set_paused(["scan:off"], True) == ["scan:off"]        # no duplicates


# ---------------------------------------------------------------- edits
def test_edits_set_clear_add_remove():
    d = {"prod_url": "https://a.example.com", "images": ["a:1", "b:2"], "hosts": ["10.0.0.1"]}
    new, errs = A.apply_edits(d, prod_url="", preprod_url="https://p.example.com", add_images=["c:3", "a:1"], remove_images=["b:2"],
                              add_hosts=["10.0.0.2"], remove_hosts=["10.0.0.1"], cadence={"zap": "7d"})
    assert not errs
    assert new == {"preprod_url": "https://p.example.com", "images": ["a:1", "c:3"], "hosts": ["10.0.0.2"],
                   "cadence_override": {"zap": "7d"}}
    assert d["images"] == ["a:1", "b:2"]                           # the input is not modified
    new2, _ = A.apply_edits(new, remove_images=["a:1", "c:3"], cadence={"zap": None})
    assert "images" not in new2 and "cadence_override" not in new2


def test_edits_reject_invalid_values_and_unknown_servers():
    _, errs = A.apply_edits({}, prod_url="nope", add_images=["bad image"], add_hosts=["a b"], cadence={"zap": "soon"},
                            add_servers=["ghost"], server_names=["web-01"], repo="x", wazuh_agent="bad agent!")
    assert len(errs) == 7


# ---------------------------------------------------------------- the wizard
def wizard(answers, spec=None, servers=(), existing=()):
    io = Script(answers)
    out = A.run_wizard(io, spec or A.AssetSpec(), MANIFESTS, DEFAULTS, list(existing), list(servers))
    return out, io


def test_wizard_creates_a_complete_application():
    out, io = wizard([
        "1",                                 # app
        "billing-portal",                    # name
        "high",                              # criticality
        "Finance portal",                    # description
        "https://billing.example.com",       # prod url
        "https://billing-pre.example.com",   # preprod url
        "https://github.com/acme/billing",   # repo
        "release",                           # ref
        "ghcr.io/acme/billing:1.4.2",        # images
        False,                               # wordpress?
        "web-01",                            # servers
        "",                                  # scans: all that apply
        "team:finance",                      # extra tags
        True,                                # confirm
    ], servers=["web-01", "db-01"])
    assert out and out.kind == "app" and out.criticality == "high" and out.repo_ref == "release"
    assert out.servers == ["web-01"] and out.images == ["ghcr.io/acme/billing:1.4.2"]
    assert sorted(out.scans) == ["gvm", "nuclei", "trivy", "zap"]   # gvm via the linked server
    assert A.tags_for(out)[0] == "kind:app" and "team:finance" in A.tags_for(out)
    assert not A.field_errors(out, [], ["web-01", "db-01"], set(MANIFESTS))


def test_wizard_lets_the_person_choose_scans_by_number():
    out, io = wizard(["app", "shop", "medium", None, "https://shop.example.com", "https://shop-pre.example.com", "", "", False,
                      "2,5", "", True])
    listing = [t for k, t in io.log if k == "say" and t.strip().startswith(("1 ", "2 ", "5 "))]
    assert "gvm" in listing[0] and " no " in listing[0]            # numbers follow the alphabetical list; 'no' = not applicable
    assert "nuclei" in listing[1] and "zap" in listing[2]
    assert out.scans == ["nuclei", "zap"]
    # choosing a scan that does not apply is refused and asked again
    out2, io2 = wizard(["app", "shop", "medium", None, "https://shop.example.com", "", "", "", False, "1", "2", "", True])
    assert out2.scans == ["nuclei"] and any("choose numbers" in t for k, t in io2.log if k == "say")


def test_wizard_with_scan_none_creates_an_asset_without_scan_tags():
    out, _ = wizard(["app", "shop", "low", None, "https://shop.example.com", "", "", "", False, "none", "", True])
    assert out.scans == [] and A.tags_for(out) == ["kind:app"]


def test_wizard_server_flow_asks_hosts_and_wazuh_agent():
    out, io = wizard(["server", "web-01", "very high", "Front web server", "10.0.0.5, web01.corp.example", "web-01-agent", "", "", True])
    assert out.kind == "server" and out.hosts == ["10.0.0.5", "web01.corp.example"] and out.wazuh_agent == "web-01-agent"
    assert out.scans == ["gvm"]
    q = " ".join(io.asked())
    assert "IP addresses" in q and "Wazuh" in q and "Production URL" not in q


def test_wizard_reprompts_on_invalid_input_and_taken_names():
    out, io = wizard(["app", "Bad Name", "web-01", "shop", "enormous", "high", None, "not-a-url", "https://ok.example.com",
                      "", "", "", False, "none", "", True], existing=["web-01"])
    assert out.name == "shop" and out.criticality == "high" and out.prod_url == "https://ok.example.com"
    said = " ".join(t for k, t in io.log if k == "say")
    assert "already exists" in said and "not a valid http(s) URL" in said and "pick one of the listed values" in said


def test_wizard_can_be_cancelled_at_the_end():
    out, _ = wizard(["app", "shop", "medium", None, "https://shop.example.com", "", "", "", False, "", "", False])
    assert out is None


def test_wizard_skips_questions_already_answered_by_flags():
    spec = A.AssetSpec(kind="app", name="shop", criticality="high", description="d", prod_url="https://shop.example.com",
                       preprod_url="https://pre.example.com", repo="https://github.com/a/b", repo_ref="main",
                       images=["a:1"], scans=["nuclei"], extra_tags=["team:x"])
    out, io = wizard([None, False, True], spec=spec)    # criticality (accept) + "WordPress?" (no) + confirmation
    assert out and out.scans == ["nuclei"]
    assert not any("Production URL" in q or "Which scans" in q for q in io.asked())


def test_wizard_hides_wordpress_and_wazuh_questions_when_those_tools_are_not_enabled():
    m = {k: v for k, v in MANIFESTS.items() if k not in ("wpscan", "wazuh")}
    io = Script(["app", "shop", "low", None, "https://s.example.com", "", "", "", "none", "", True])
    A.run_wizard(io, A.AssetSpec(), m, DEFAULTS, [], [])
    assert not any("WordPress" in q for q in io.asked())
