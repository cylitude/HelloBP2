"""
`bpctl migrate extract` (the zone read in code) and `bpctl migrate check` (the
plan held to coverage and safety rules).

Offline: Cloudflare is a fake that serves a small zone from a dict. The checker
is exercised the way an agent meets it — a plan that drops something, widens
access or names no source is refused with a line saying what to fix.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl import check, extract  # noqa: E402
from bpctl.cloudflare import CloudflareError  # noqa: E402

ZID, ACCT = "z" * 32, "a" * 32
RULE_BLOCK = {"id": "r-block-1", "description": "Shop SH-W01 block bad paths", "action": "block",
              "expression": '(http.request.uri.path contains "/wp-admin")'}
RULE_SKIP = {"id": "r-skip-2", "description": "Partner allow", "action": "skip",
             "expression": "(ip.src eq 198.51.100.7)"}
CACHE_RULE = {"id": "r-cache-3", "description": "static long cache", "action": "set_cache_settings",
              "expression": '(http.host eq "static.example.com")'}


class FakeCF:
    """Answers GETs like Cloudflare from `routes`: path → result, or an exception."""

    def __init__(self):
        self.calls = []
        self.routes = {
            "/zones": [{"id": ZID, "name": "example.com", "status": "active", "plan": {"name": "Pro Website"},
                        "account": {"id": ACCT}, "name_servers": ["a.ns"]}],
            f"/zones/{ZID}/dns_records": "PAGED",
            f"/zones/{ZID}/settings/ssl": {"id": "ssl", "value": "full"},
            f"/zones/{ZID}/settings": [{"id": "always_use_https", "value": "on"},
                                       {"id": "min_tls_version", "value": "1.2"}],
            f"/zones/{ZID}/pagerules": CloudflareError("Page Rules endpoint does not support account owned tokens",
                                                       status=400, code=1011),
            f"/zones/{ZID}/firewall/rules": CloudflareError("this API is deprecated", status=400),
            f"/zones/{ZID}/firewall/access_rules/rules": [
                {"id": "ar1", "mode": "block", "configuration": {"target": "ip", "value": "203.0.113.9"}}],
            f"/zones/{ZID}/firewall/ua_rules": [],
            f"/zones/{ZID}/firewall/lockdowns": [],
            f"/zones/{ZID}/rulesets": [],
            f"/zones/{ZID}/rulesets/phases/http_request_firewall_custom/entrypoint": {"rules": [RULE_BLOCK, RULE_SKIP]},
            f"/zones/{ZID}/rulesets/phases/http_request_cache_settings/entrypoint": {"rules": [CACHE_RULE]},
            f"/zones/{ZID}/waiting_rooms": [{"id": "wr1", "name": "launch", "host": "shop.example.com"}],
            f"/zones/{ZID}/logpush/jobs": [{"id": 7, "name": "http",
                                            "destination_conf": "s3://bucket/p?access-key-id=AK&secret-access-key=SK"}],
            f"/zones/{ZID}/email/routing": {"enabled": True},
            f"/zones/{ZID}/email/routing/rules": [{"tag": "er1", "name": "forward"}],
            f"/accounts/{ACCT}/rules/lists": [{"id": "l1", "name": "partners", "kind": "ip"}],
            f"/accounts/{ACCT}/rules/lists/l1/items": [{"ip": "198.51.100.0/24"}],
        }

    def call(self, method, path, *, params=None, body=None):
        assert method == "GET", "the extract must only read"
        self.calls.append((path, dict(params or {})))
        route = self.routes.get(path, CloudflareError("not found", status=404))
        if isinstance(route, Exception):
            raise route
        if route == "PAGED":
            page = int((params or {}).get("page", 1))
            rows = [{"id": "d1", "type": "A", "name": "shop.example.com", "content": "192.0.2.1", "proxied": True},
                    {"id": "d2", "type": "A", "name": "mail.example.com", "content": "192.0.2.2", "proxied": False}] \
                if page == 1 else [{"id": "d3", "type": "CNAME", "name": "static.example.com",
                                    "content": "origin.example.net", "proxied": True}]
            return type("R", (), {"body": {"result": rows, "result_info": {"page": page, "total_pages": 2}}})()
        return type("R", (), {"body": {"result": route}})()


@pytest.fixture
def extracted(tmp_path):
    root = tmp_path / "example.com"
    cf = FakeCF()
    summary = extract.Extractor(cf, root).run("example.com")
    return root, cf, summary


def test_extract_reads_every_section_and_sorts_the_failures(extracted):
    root, cf, summary = extracted
    inv = json.loads((root / "inventory.json").read_text())
    assert inv["extracted_by"] == "bpctl migrate extract"
    assert inv["zone"]["id"] == ZID and inv["zone"]["plan"] == "Pro Website"
    assert inv["ssl_mode"] == "full" and inv["zone_settings"]["by_id"]["min_tls_version"] == "1.2"
    dns = json.loads((root / inv["dns_records"]).read_text())["result"]
    assert [r["id"] for r in dns] == ["d1", "d2", "d3"], "both pages of DNS records"
    # Every ruleset phase was asked for, at its entrypoint.
    asked = {p for p, _ in cf.calls}
    for phase in extract.PHASES:
        assert f"/zones/{ZID}/rulesets/phases/{phase}/entrypoint" in asked
    # A 1011 on page rules is an error with the fix; a retired API and a 404 are notes.
    assert any("page_rules" in e and "user-owned token" in e for e in summary["errors"])
    assert any("firewall_rules" in n and "retired" in n for n in inv["notes"])
    assert any("http_ratelimit: no rules" == n for n in inv["notes"])
    # Account lists keep their items.
    lists = json.loads((root / inv["account_lists"]).read_text())["result"]
    assert lists[0]["items"] == [{"ip": "198.51.100.0/24"}]


def test_extract_never_writes_logpush_credentials(extracted):
    root, _, _ = extracted
    everything = "".join(p.read_text() for p in root.rglob("*.json"))
    assert "secret-access-key" not in everything and "access-key-id" not in everything
    jobs = json.loads((root / "raw" / "logpush_jobs.json").read_text())["result"]
    assert jobs[0]["destination_conf"] == "s3://bucket/p"


def test_coverage_lists_what_the_report_must_cite(extracted):
    root, _, _ = extracted
    units = {(u["kind"], u["ref"]) for u in json.loads((root / "coverage.json").read_text())["units"]}
    for expected in [("rule", "r-block-1"), ("rule", "r-skip-2"), ("rule", "r-cache-3"),
                     ("IP access rule", "ar1"), ("waiting room", "wr1"), ("Logpush job", "7"),
                     ("host", "shop.example.com"), ("host", "static.example.com"),
                     ("product", "email_routing"), ("not read", "page_rules")]:
        assert expected in units, expected
    assert ("host", "mail.example.com") not in units, "DNS-only records are not CDN hosts"


# ── the checker ──────────────────────────────────────────────────────────────

def _plan(root, steps, items, **report):
    (root / "plan").mkdir(exist_ok=True)
    (root / "plan" / "steps.json").write_text(json.dumps(
        {"format": "hellobp-plan/1", "zone": "example.com", "cloudflare": {"zone_id": ZID}, "steps": steps}))
    (root / "plan" / "report.json").write_text(json.dumps(
        {"format": "hellobp-report/1", "zone": "example.com", "items": items, **report}))


POLICY = {"id": "001", "what": "policy", "stage": "policies", "service": "cdn", "action": "CreateServiceTemplate",
          "body": {"Title": "p"}}
COMPLETE = [
    {"feature": "Hosts", "status": "migrated", "steps": ["001"], "hosts": ["shop.example.com", "static.example.com"],
     "cloudflare_refs": ["shop.example.com", "static.example.com"]},
    {"feature": "Always Use HTTPS", "status": "migrated", "steps": ["001"], "cloudflare_refs": ["always_use_https"]},
    {"feature": "Minimum TLS 1.2", "status": "migrated", "steps": ["001"], "cloudflare_refs": ["min_tls_version"]},
    {"feature": "Block /wp-admin", "status": "migrated", "steps": ["001"], "cloudflare_refs": ["SH-W01"]},
    {"feature": "Partner skip", "status": "not_migrated", "reason": "needs_person", "cloudflare_refs": ["r-skip-2"],
     "why": "BytePlus can't skip individual managed rules"},
    {"feature": "Static cache", "status": "migrated", "steps": ["001"],
     "cloudflare_refs": ["http_request_cache_settings r-cache-3"]},
    {"feature": "IP block 203.0.113.9", "status": "migrated", "steps": ["001"], "cloudflare_refs": ["203.0.113.9"]},
    {"feature": "Waiting Room", "status": "not_migrated", "reason": "cloudflare_only", "cloudflare_refs": ["waiting_rooms"]},
    {"feature": "Logpush", "status": "not_migrated", "reason": "needs_person", "cloudflare_refs": ["logpush 7"]},
    {"feature": "Page Rules", "status": "not_migrated", "reason": "not_read", "cloudflare_refs": ["Page Rules API"]},
]


def test_a_complete_plan_passes(extracted):
    root, _, _ = extracted
    _plan(root, [POLICY], COMPLETE, stays_on_cloudflare=["DNS", "Email Routing (2 rules)"])
    result = check.check(root)
    assert result["ok"], result["errors"]
    assert result["coverage"]["missing"] == 0


def test_a_setting_changed_from_the_default_must_be_reported(extracted):
    root, _, _ = extracted
    items = [i for i in COMPLETE if i["feature"] != "Minimum TLS 1.2"]
    _plan(root, [POLICY], items, stays_on_cloudflare=["DNS", "Email Routing (2 rules)"])
    result = check.check(root)
    assert not result["ok"]
    assert any("min_tls_version = 1.2" in e for e in result["errors"]), result["errors"]


def test_settings_at_their_default_need_no_item(tmp_path):
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "settings.json").write_text(json.dumps([
        {"id": "min_tls_version", "value": "1.0"}, {"id": "brotli", "value": "on"},
        {"id": "polish", "value": "lossless"}, {"id": "security_header",
                                                 "value": {"strict_transport_security": {"enabled": False}}}]))
    (tmp_path / "inventory.json").write_text(json.dumps({"zone_settings": {"file": "raw/settings.json"}}))
    units = {(u["kind"], u["ref"]) for u in check.coverage_units(tmp_path)}
    assert units == {("setting", "polish")}, units


def test_an_agent_written_inventory_is_read_too(tmp_path):
    """Older or agent-written inventories: sections as {"file": path}, account
    rulesets as {phase: {"rulesets": {id: path}}}, and other section names."""
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "acct.json").write_text(json.dumps({"rules": [{"id": "a1", "description": "block /.env",
                                                          "action": "block"}]}))
    (raw / "argo.json").write_text(json.dumps({"smart_routing": {"value": "on"}}))
    (raw / "api.json").write_text(json.dumps({"operations_total": 42}))
    (raw / "regional.json").write_text(json.dumps([{"hostname": "api.example.com", "region_key": "eu"}]))
    (raw / "mtls.json").write_text(json.dumps({"zone": {"enabled": False},
                                               "hostnames": [{"hostname": "api.example.com", "enabled": True}]}))
    (tmp_path / "inventory.json").write_text(json.dumps({
        "account_rulesets": {"http_request_firewall_custom": {"entrypoint": "raw/x.json",
                                                              "rulesets": {"r1": "raw/acct.json"}}},
        "argo": "raw/argo.json", "api_shield": "raw/api.json", "regional_services": "raw/regional.json",
        "origin_tls_client_auth": "raw/mtls.json"}))
    units = {(u["kind"], u["ref"]) for u in check.coverage_units(tmp_path)}
    for expected in [("rule", "a1"), ("product", "argo"), ("product", "api_shield"),
                     ("Regional Services hostname", "regional_services:api.example.com"), ("product", "origin_tls_client_auth")]:
        assert expected in units, (expected, units)


def test_a_dropped_rule_is_named_with_the_ref_to_cite(extracted):
    root, _, _ = extracted
    items = [i for i in COMPLETE if i["feature"] != "Block /wp-admin"]
    _plan(root, [POLICY], items, stays_on_cloudflare=["Email Routing"])
    result = check.check(root)
    assert not result["ok"]
    assert any("SH-W01" in e and "'r-block-1'" in e for e in result["errors"]), result["errors"]


def test_items_need_a_source_a_valid_status_and_real_steps(extracted):
    root, _, _ = extracted
    bad = [{"feature": "x", "status": "migrated", "cloudflare_refs": ["always_use_https"]},
           {"feature": "v", "status": "migrated", "cloudflare_refs": ["min_tls_version"],
            "byteplus": "nothing to set — BytePlus has no such check"},
           {"feature": "y", "status": "done", "steps": ["001"]},
           {"feature": "z", "status": "approximate", "steps": ["999"], "cloudflare_refs": ["min_tls_version"]},
           {"feature": "w", "status": "not_migrated", "cloudflare_refs": ["waiting_rooms"]}]
    _plan(root, [POLICY], COMPLETE + bad, stays_on_cloudflare=["Email Routing"])
    errors = "\n".join(check.check(root)["errors"])
    assert "(x): migrated but names no steps" in errors and "(v)" not in errors
    assert "(y): status 'done'" in errors and "(y): no cloudflare_refs" in errors
    assert "(z): step '999' is not in steps.json" in errors
    assert "(w): not_migrated needs a reason" in errors


def test_a_waf_allow_rule_needs_a_cloudflare_skip_behind_it(extracted):
    root, _, _ = extracted
    allow = {"id": "050", "what": "allow", "stage": "waf", "service": "waf", "action": "CreateAclRule",
             "region": "byteplus-global", "body": {"AclType": "Allow", "Name": "a"}}
    widened = COMPLETE + [{"feature": "allow", "status": "migrated", "steps": ["050"],
                           "cloudflare_refs": ["always_use_https"]}]
    _plan(root, [POLICY, allow], widened, stays_on_cloudflare=["Email Routing"])
    assert any("step 050: a WAF allow rule" in e for e in check.check(root)["errors"])

    grounded = COMPLETE + [{"feature": "Partner skip", "status": "approximate", "steps": ["050"],
                            "cloudflare_refs": ["Partner allow"]}]
    _plan(root, [POLICY, allow], grounded, stays_on_cloudflare=["Email Routing"])
    assert check.check(root)["ok"], check.check(root)["errors"]


def test_unsafe_payloads_are_refused(extracted):
    root, _, _ = extracted
    bot = {"id": "060", "what": "bot", "stage": "waf", "service": "waf", "action": "UpdateWafServiceControl",
           "body": {"Host": "shop.example.com", "SystemBotEnable": 1}}
    acl = {"id": "061", "what": "ip", "stage": "policies", "service": "cdn", "action": "UpdateServiceTemplate",
           "body": {"IpAccessRule": {"Switch": True, "FilterType": "blacklist", "Filters": ["203.0.113.9"]}}}
    redirect = {"id": "062", "what": "r", "stage": "policies", "service": "cdn", "action": "UpdateServiceTemplate",
                "body": {"HttpForcedRedirect": {"Switch": True}}}
    _plan(root, [POLICY, bot, acl, redirect], COMPLETE, stays_on_cloudflare=["Email Routing"])
    result = check.check(root)
    errors = "\n".join(result["errors"])
    assert "step 060: turns on BytePlus bot classification" in errors
    assert "step 061: IpAccessRule uses FilterType/Filters" in errors
    assert any("step 062: HttpForcedRedirect" in w for w in result["warnings"])


def test_apply_refuses_to_preview_a_plan_that_fails_the_check(extracted, capsys):
    from bpctl.cli import main
    root, _, _ = extracted
    _plan(root, [POLICY], COMPLETE[:2])
    code = main(["migrate", "apply", str(root)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and not out["ok"] and "nothing was previewed or sent" in out["error"]
    assert any("not in the report" in e for e in out["errors"])
    assert not (root / "preview").exists()


def test_a_plan_without_an_inventory_is_only_warned(tmp_path):
    root = tmp_path / "teardown"
    root.mkdir()
    _plan(root, [POLICY], [])
    result = check.check(root)
    assert result["ok"] and any("no inventory.json" in w for w in result["warnings"])


def test_connector_extract_files_cannot_be_edited(tmp_path, monkeypatch):
    from bpctl import mcp
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))
    server = mcp.Server(work_dir=str(tmp_path / "work"))
    root = tmp_path / "work" / "migration" / "example.com"
    root.mkdir(parents=True)
    (root / "inventory.json").write_text(json.dumps({"extracted_by": "bpctl migrate extract"}))

    def save(path):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "migration_save", "arguments": {"zone": "example.com", "path": path, "content": {}}}})
        return json.loads(reply["result"]["content"][0]["text"])

    for path in ("inventory.json", "coverage.json", "raw/dns_records.json"):
        out = save(path)
        assert not out["ok"] and "migration_extract" in out["error"], path
    assert save("plan/report.json")["ok"]


# ── a plan from an earlier run is never reused ───────────────────────────────

def _complete(root):
    _plan(root, [POLICY], COMPLETE, stays_on_cloudflare=["DNS", "Email Routing (2 rules)"])


def test_extracting_again_moves_the_old_plan_aside(extracted):
    root, _, _ = extracted
    _complete(root)
    (root / "report.md").write_text("old report")
    changed = FakeCF()
    changed.routes[f"/zones/{ZID}/firewall/ua_rules"] = [{"id": "ua9", "mode": "block",
                                                         "configuration": {"value": "BadBot"}}]
    summary = extract.Extractor(changed, root).run("example.com")
    assert summary["plan_kept"] is False
    archived = root / summary["archived"]
    assert summary["archived"].startswith("archive/")
    assert (archived / "plan" / "report.json").is_file() and not (archived / "report.md").exists()
    assert (archived / "report-ARCHIVED.md").read_text().startswith("> **ARCHIVED — NOT VALID.")
    assert (archived / "inventory.json").is_file()
    assert not (root / "plan").exists() and not (root / "report.md").exists()
    assert (root / "inventory.json").is_file() and (root / "coverage.json").is_file()
    # The new extract with no plan is not a pass.
    assert not check.check(root)["ok"]


def test_reports_archived_by_an_older_helloBP_are_stamped_on_the_next_extract(extracted):
    root, _, _ = extracted
    old = root / "archive" / "20200101-000000"
    old.mkdir(parents=True)
    (old / "report.md").write_text("an old report, never stamped")
    extract.Extractor(FakeCF(), root).run("example.com")
    assert not (old / "report.md").exists()
    assert (old / "report-ARCHIVED.md").read_text().startswith("> **ARCHIVED — NOT VALID.")


def test_a_first_extract_archives_nothing(extracted):
    _, _, summary = extracted
    assert summary["archived"] is None


def test_extract_refuses_a_folder_with_a_live_run(extracted):
    root, _, _ = extracted
    _complete(root)
    (root / "run").mkdir()
    (root / "run" / "state.json").write_text("{}")
    with pytest.raises(extract.ExtractError, match="applied live"):
        extract.Extractor(FakeCF(), root).run("example.com")
    assert (root / "plan" / "report.json").is_file(), "the live run's plan must stay where it is"


def test_a_plan_from_an_older_hellobp_is_refused(extracted):
    root, _, _ = extracted
    _complete(root)
    inv = json.loads((root / "inventory.json").read_text())
    inv["hellobp_version"] = "2.2.0+0000000000"
    (root / "inventory.json").write_text(json.dumps(inv))
    result = check.check(root)
    assert not result["ok"] and any("different HelloBP" in e and "extract again" in e for e in result["errors"])
    del inv["hellobp_version"]
    (root / "inventory.json").write_text(json.dumps(inv))
    assert any("an older version" in e for e in check.check(root)["errors"])


def test_a_plan_older_than_the_extract_is_refused(extracted):
    import os
    root, _, _ = extracted
    _complete(root)
    assert check.check(root)["ok"]
    past = (root / "inventory.json").stat().st_mtime - 3600
    os.utime(root / "plan" / "steps.json", (past, past))
    result = check.check(root)
    assert not result["ok"] and any("plan/steps.json predates this extract" in e for e in result["errors"])


def test_hand_written_inventories_are_not_stamp_checked(tmp_path):
    root = tmp_path / "example.com"
    root.mkdir()
    (root / "inventory.json").write_text(json.dumps({"zone": {"name": "example.com"}}))
    assert check.stale_plan(root) == []


# ── the draft: every item starts as todo, the agent decides each one ─────────

def test_draft_lists_every_unit_as_todo_and_check_refuses_it(extracted):
    from bpctl import draft
    root, _, _ = extracted
    out = draft.draft(root)
    report = json.loads((root / "plan" / "report.json").read_text())
    units = {u["ref"] for u in check.coverage_units(root)}
    by_ref = {i["ref"]: i for i in report["items"]}
    assert units <= set(by_ref) and out["todo"] + out["decided"] == len(report["items"])
    # The fixed-rule part is written and decided; the rules stay todo.
    assert by_ref["shop.example.com"]["status"] == "migrated" and by_ref["always_use_https"]["status"] == "migrated"
    assert by_ref[CACHE_RULE["id"]]["status"] == "todo"
    assert "Cache / BrowserCache" in by_ref[CACHE_RULE["id"]]["playbook"], "todo rules point at the playbook"
    ids = [s["id"] for s in json.loads((root / "plan" / "steps.json").read_text())["steps"]]
    assert {"c01", "enc", "p-shop", "d-shop", "h-shop"} <= set(ids)
    result = check.check(root)
    assert not result["ok"] and "still todo" in result["errors"][0]
    with pytest.raises(draft.DraftError, match="already exists"):
        draft.draft(root)


def test_update_fills_items_by_ref_until_none_are_todo(extracted):
    from bpctl import draft
    root, _, _ = extracted
    draft.draft(root)
    refs = [i["ref"] for i in json.loads((root / "plan" / "report.json").read_text())["items"]
            if i["status"] == "todo"]
    out = draft.update_items(root, [{"ref": refs[0], "status": "not_migrated", "reason": "needs_person",
                                     "why": "BytePlus has no verified header-missing condition"}, {"ref": "no-such-ref", "status": "migrated"},
                                    {"ref": refs[1], "colour": "red"}])
    assert out["updated"] == 1 and out["unknown_refs"] == ["no-such-ref"] and out["refused"]
    assert out["todo_left"] == len(refs) - 1
    out = draft.update_items(root, [{"ref": r, "status": "not_migrated", "reason": "cloudflare_only", "why": "x"}
                                    for r in refs[1:]], stays_on_cloudflare=["DNS"])
    assert out["ok"] and out["todo_left"] == 0
    assert check.check(root)["ok"], check.check(root)["errors"]


def test_draft_needs_an_extract(tmp_path):
    from bpctl import draft
    with pytest.raises(draft.DraftError, match="extract the zone first"):
        draft.draft(tmp_path)


def test_connector_hides_and_refuses_the_archive(tmp_path, monkeypatch):
    from bpctl import mcp
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))
    server = mcp.Server(work_dir=str(tmp_path / "work"))
    root = tmp_path / "work" / "migration" / "example.com"
    (root / "archive" / "20260101-000000").mkdir(parents=True)
    (root / "archive" / "20260101-000000" / "report-ARCHIVED.md").write_text("old")
    (root / "inventory.json").write_text("{}")

    def call(arguments):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "migration_read", "arguments": {"zone": "example.com", **arguments}}})
        return json.loads(reply["result"]["content"][0]["text"])

    listing = call({})
    assert listing["files"] == ["inventory.json"] and "must not be read" in listing["archive"]
    out = call({"path": "archive/20260101-000000/report-ARCHIVED.md"})
    assert not out["ok"] and "superseded" in out["error"]


def test_report_names_the_extract_it_came_from(extracted):
    from bpctl import report
    root, _, _ = extracted
    _complete(root)
    report.render(root)
    md = (root / "report.md").read_text()
    assert "Cloudflare read 20" in md and "HelloBP " in md


def test_an_unchanged_zone_keeps_its_plan(extracted):
    root, _, _ = extracted
    _complete(root)
    (root / "report.md").write_text("assessment report")
    summary = extract.Extractor(FakeCF(), root).run("example.com")
    assert summary["plan_kept"] is True and summary["archived"]
    assert (root / "plan" / "report.json").is_file() and not (root / "report.md").exists()
    assert check.check(root)["ok"], check.check(root)["errors"]


def test_a_plan_from_another_hellobp_is_not_kept_even_if_the_zone_is_unchanged(extracted):
    root, _, _ = extracted
    _complete(root)
    inv = json.loads((root / "inventory.json").read_text())
    inv["hellobp_version"] = "2.2.0+0000000000"
    (root / "inventory.json").write_text(json.dumps(inv))
    summary = extract.Extractor(FakeCF(), root).run("example.com")
    assert summary["plan_kept"] is False and not (root / "plan").exists()


def test_read_time_stamps_alone_do_not_discard_a_plan(extracted):
    root, _, _ = extracted
    _complete(root)
    stamped = FakeCF()
    stamped.routes[f"/zones/{ZID}/waiting_rooms"] = [{"id": "wr1", "name": "launch", "host": "shop.example.com",
                                                      "uploaded_on": "2999-01-01T00:00:00.123Z"}]
    first = FakeCF()
    first.routes[f"/zones/{ZID}/waiting_rooms"] = [{"id": "wr1", "name": "launch", "host": "shop.example.com",
                                                    "uploaded_on": "2998-01-01T00:00:00.456Z"}]
    root2 = root.parent / "again"
    extract.Extractor(first, root2).run("example.com")
    _complete(root2)
    inv = json.loads((root2 / "inventory.json").read_text())
    inv["extracted_at"] = "2997-01-01T00:00:00Z"
    (root2 / "inventory.json").write_text(json.dumps(inv, indent=1) + "\n")
    assert extract.Extractor(stamped, root2).run("example.com")["plan_kept"] is True


# ── holding back what the playbook says carries across ───────────────────────

HOST_UNITS = [{"ref": "shop.example.com", "kind": "host"}]


def _held(ref, why, reason="needs_person", **extra):
    return {"ref": ref, "feature": ref, "status": "not_migrated", "reason": reason, "why": why,
            "cloudflare_refs": [ref], **extra}


def test_a_host_is_not_held_for_its_origin_to_be_verified():
    problems = check.deferral_problems([_held("shop.example.com", "documentation IP; supply the real origin")],
                                       HOST_UNITS)
    assert problems and "never invent one" in problems[0]
    for why in ("client certificates from Cloudflare's managed CA (mTLS)", "a Pages project behind it",
                "placeholder with nothing attached; the user chose to skip it"):
        assert check.deferral_problems([_held("shop.example.com", why)], HOST_UNITS) == [], why


def test_a_rule_scoped_to_a_host_is_not_a_host_hold():
    rule = _held("r-rate-1", "ASN is not a BytePlus counting key", hosts=["shop.example.com"])
    assert check.deferral_problems([rule], HOST_UNITS) == []


def test_direct_settings_migrate_unless_a_certificate_or_flag_blocks_them():
    assert "direct BytePlus field" in check.deferral_problems([_held("http3", "verify after onboarding")], [])[0]
    assert check.deferral_problems([_held("http3", "needs the BytePlus feature flag Quic")], []) == []
    caa = _held("certificates", "CAA allows only another CA, so none can be issued")
    tls = _held("min_tls_version", "binds only together with a certificate")
    assert check.deferral_problems([caa, tls], []) == []
    assert check.deferral_problems([tls], []), "without a recorded blocker, 'needs a certificate' is not enough"


def test_deferring_most_of_the_plan_is_refused():
    items = [_held(f"r{n}", "decide later") for n in range(6)] + \
            [{"ref": f"m{n}", "status": "migrated", "steps": ["001"], "cloudflare_refs": [f"m{n}"]} for n in range(6)]
    problems = check.deferral_problems(items, [])
    assert any("6 of 12 items are needs_person" in p for p in problems)
    assert any("4 of 10" in p for p in check.deferral_problems(items[2:], []))   # over a third
    assert check.deferral_problems(items[4:], []) == []                         # 2 of 8 is fine


def test_rules_that_always_map_are_not_no_equivalent_and_most_rules_are_not_held():
    units = [{"ref": f"r{n}", "kind": "rule", "action": "redirect" if n == 0 else "block"} for n in range(10)]
    redirect = _held("r0", "no exact field", reason="no_equivalent")
    assert any("always have a BytePlus home" in p for p in check.deferral_problems([redirect], units))
    blocks = [_held(f"r{n}", "no JA4 condition", reason="no_equivalent") for n in range(1, 7)]
    moved = [{"ref": f"r{n}", "status": "migrated", "steps": ["1"], "cloudflare_refs": [f"r{n}"]}
             for n in range(7, 10)]
    assert any("rules are held back" in p for p in check.deferral_problems(blocks + moved, units))
    assert check.deferral_problems(blocks[:4] + moved, units) == []


def test_a_reason_belongs_only_to_not_migrated_items():
    item = {"ref": "api.example.com", "feature": "api", "status": "approximate", "reason": "needs_person",
            "cloudflare_refs": ["api.example.com"], "steps": ["1"]}
    assert any("only for not_migrated" in p for p in check.deferral_problems([item], HOST_UNITS))


def test_a_host_may_be_held_for_access_control_bytePlus_cannot_enforce():
    why = "its /v1/private block needs x-api-key, which BytePlus can't enforce; creating it would leave it unprotected"
    assert check.deferral_problems([_held("shop.example.com", why)], HOST_UNITS) == []


RULE_UNITS = [{"kind": "rule", "ref": "R1", "section": "http_request_firewall_custom", "action": "block"}]


def _held_rule(why):
    return {"ref": "R1", "feature": "a WAF rule", "status": "not_migrated", "reason": "needs_person",
            "cloudflare_refs": ["R1"], "why": why}


def test_a_held_rule_must_name_what_byteplus_cannot_do():
    for why in ("Confirm matching parity on all hosts before provisioning.",
                "Not built in this assessment; the customer decides.",
                "WAF onboarding is billed; validate the preset first."):
        assert any("what BytePlus can't do" in p for p in check.deferral_problems([_held_rule(why)], RULE_UNITS)), why
    for why in ("BytePlus WAF has no verified 'header is missing' condition",
                "BytePlus can't count by ASN; it would count every visitor together",
                "BytePlus custom error pages redirect to a URL; Cloudflare served the HTML inline"):
        assert check.deferral_problems([_held_rule(why)], RULE_UNITS) == [], why


def test_a_rules_engine_item_is_approximate_until_edge_tested(extracted):
    root, _, _ = extracted
    rule = {"id": "060", "what": "cookie no-cache", "stage": "rules", "service": "cdn",
            "action": "CreateRuleEngineTemplate", "body": {"Title": "r"}}
    items = [dict(i) for i in COMPLETE]
    next(i for i in items if i["feature"] == "Static cache")["steps"] = ["060"]
    _plan(root, [POLICY, rule], items, stays_on_cloudflare=["Email Routing"])
    assert any("carried by a Rules Engine rule" in e for e in check.check(root)["errors"])
    next(i for i in items if i["feature"] == "Static cache").update(status="approximate",
                                                                    differs="rule order not edge-tested")
    _plan(root, [POLICY, rule], items, stays_on_cloudflare=["Email Routing"])
    assert check.check(root)["ok"], check.check(root)["errors"]


def test_no_equivalent_that_names_an_alternative_is_approximate():
    held = {"ref": "R1", "feature": "managed rules", "status": "not_migrated", "reason": "no_equivalent",
            "cloudflare_refs": ["R1"], "why": "The loose preset is an alternative, not an equivalent protection set"}
    assert any("names a BytePlus alternative" in p for p in check.deferral_problems([held], RULE_UNITS))
    held["why"] = "BytePlus WAF has no JA4 condition"
    assert check.deferral_problems([held], RULE_UNITS) == []


def test_a_held_host_must_not_be_created_by_any_step():
    units = [{"kind": "host", "ref": "api.example.com"}]
    items = [{"ref": "api.example.com", "status": "not_migrated", "reason": "needs_person",
              "cloudflare_refs": ["api.example.com"]}]
    steps = [{"id": "d-api", "action": "AddTemplateDomain", "body": {"Domain": "api.example.com"}}]
    assert any("migration_hold_hosts" in p for p in check.held_host_problems(items, units, steps))
    assert check.held_host_problems(items, units, []) == []


def test_a_partly_applied_plan_can_be_finished_after_an_upgrade(extracted):
    root, _, _ = extracted
    _complete(root)
    inv = json.loads((root / "inventory.json").read_text())
    inv["hellobp_version"] = "2.2.0+0000000000"
    (root / "inventory.json").write_text(json.dumps(inv))
    (root / "run").mkdir()
    (root / "run" / "state.json").write_text(json.dumps({"steps": {"x": {"status": "done"}}}))
    result = check.check(root)
    assert result["ok"], result["errors"]
    assert any("partly applied live" in w for w in result["warnings"])


def test_every_redirect_needs_its_query_string_setting():
    bare = {"id": "p1", "service": "cdn", "action": "CreateServiceTemplate", "body": {"RedirectionRewrite": {
        "RedirectionRule": [{"RedirectionAction": {"SourcePath": "/old", "TargetPath": "/new"}}]}}}
    assert check.redirect_problems([bare]) and "TargetQueryComponents" in check.redirect_problems([bare])[0]
    bare["body"]["RedirectionRewrite"]["RedirectionRule"][0]["RedirectionAction"]["TargetQueryComponents"] = {
        "Action": "exclude", "Value": "*"}
    assert check.redirect_problems([bare]) == []


# ── User-Agent blocks are exact and case-sensitive on both sides ────────────

def _ua_step(sid, entries, ignore_case):
    rule = {"Switch": True, "RuleType": "deny", "UserAgent": entries}
    if ignore_case is not None:
        rule["IgnoreCase"] = ignore_case
    return {"id": sid, "service": "cdn", "action": "CreateServiceTemplate", "body": {"UaAccessRule": rule}}


def test_a_user_agent_list_must_say_whether_case_matters():
    from bpctl.check import _step_problems
    errors, _ = _step_problems(_ua_step("p1", ["Bot/1"], None))
    assert any("no IgnoreCase" in e for e in errors)
    assert not _step_problems(_ua_step("p1", ["Bot/1"], False))[0]


def test_a_cloudflare_user_agent_block_is_migrated_only_when_carried_exactly():
    from bpctl.check import ua_problems
    blocks = {"ua1": "Bot/1", "ua2": "Odd*Bot"}
    item = lambda ref, status: {"cloudflare_refs": [ref], "status": status}
    # case-insensitive is broader than Cloudflare
    e = ua_problems({"ua1": "Bot/1"}, [item("ua1", "approximate")], [_ua_step("p1", ["Bot/1"], True)])
    assert len(e) == 1 and "IgnoreCase false" in e[0]
    # exact: must be reported as migrated
    e = ua_problems({"ua1": "Bot/1"}, [item("ua1", "approximate")], [_ua_step("p1", ["Bot/1"], False)])
    assert len(e) == 1 and "report it as migrated" in e[0]
    assert ua_problems({"ua1": "Bot/1"}, [item("ua1", "migrated")], [_ua_step("p1", ["Bot/1"], False)]) == []
    # a '*' Cloudflare took literally is a wildcard on BytePlus
    e = ua_problems({"ua2": "Odd*Bot"}, [item("ua2", "migrated")], [_ua_step("p1", ["Odd*Bot"], False)])
    assert len(e) == 1 and "approximate" in e[0]
    assert ua_problems(blocks, [item("ua2", "approximate")], [_ua_step("p1", ["Odd*Bot"], False)]) == []


def test_deleting_a_waf_allow_rule_is_not_widening_access():
    from bpctl.check import _is_allow_step
    assert _is_allow_step({"service": "waf", "action": "CreateAclRule", "body": {"AclType": "Allow"}})
    assert not _is_allow_step({"service": "waf", "action": "DeleteAclRule", "body": {"AclType": "Allow", "ID": 1}})
