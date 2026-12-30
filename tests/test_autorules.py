"""Features the draft decides by a fixed rule, so every model gets the same plan (autorules.py)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "hellobp2" / "scripts"))

from bpctl import autorules, check, scaffold  # noqa: E402

ZONE = "example.com"
SETTINGS = {"ssl": "full", "min_tls_version": "1.2", "tls_1_3": "on", "always_use_https": "on"}


def _rule(rid, expr, target, code=301, keep_query=False, **kw):
    fv = {"status_code": code, "preserve_query_string": keep_query, "target_url": target}
    return {"id": rid, "action": "redirect", "expression": expr, "description": rid,
            "action_parameters": {"from_value": fv}, **kw}


def _zone(tmp_path, phases=None, extra=None):
    root = tmp_path / ZONE
    (root / "raw").mkdir(parents=True)
    records = [{"name": h, "type": "A", "content": "203.0.113.10", "proxied": True}
               for h in ("example.com", "www.example.com", "old.example.com")]
    (root / "raw" / "dns_records.json").write_text(json.dumps(records))
    inv = {"zone": {"name": ZONE, "id": "z1"}, "dns_records": "raw/dns_records.json", "ssl_mode": "full",
           "byteplus": {"cdn_domains": [], "feature_flags": {}},
           "rulesets_by_phase": {p: {"rules": r} for p, r in (phases or {}).items()}, **(extra or {})}
    return root, inv


@pytest.mark.parametrize("expr, scope", [
    ('(http.host eq "old.example.com")', {"hosts": {"old.example.com"}, "path": None}),
    ('http.host eq "a.example.com" and http.request.uri.path eq "/x"',
     {"hosts": {"a.example.com"}, "path": ("exact", "/x")}),
    ('(http.host in {"a.example.com" "b.example.com"} and starts_with(http.request.uri.path, "/blog/"))',
     {"hosts": {"a.example.com", "b.example.com"}, "path": ("prefix", "/blog/")}),
    ('http.request.uri.path wildcard "/old/*"', {"hosts": None, "path": ("wild", "/old/*")}),
    ("true", {"hosts": None, "path": None}),
])
def test_host_and_path_scopes_are_read(expr, scope):
    assert autorules.parse_scope(expr) == scope


@pytest.mark.parametrize("expr", [
    'http.host eq "a.example.com" or http.host eq "b.example.com"',
    'http.host eq "a.example.com" and ip.geoip.country eq "DE"',
    'not http.host eq "a.example.com"',
    'http.request.uri.path matches "^/x"',
    'http.host eq "a.example.com" and http.request.uri.path eq "/a" and http.request.uri.path eq "/b"',
])
def test_anything_else_is_left_to_the_agent(expr):
    assert autorules.parse_scope(expr) is None


def test_redirects_go_to_the_policy_or_the_rules_engine():
    exact = autorules.map_redirect(_rule("r1", 'http.host eq "www.example.com" and http.request.uri.path eq "/old"',
                                         {"value": "https://www.example.com/new"}, 308, True))
    assert exact["where"] == "policy" and not exact["differs"]
    a = exact["field"]["RedirectionAction"]
    assert (a["RedirectCode"], a["SourcePath"], a["TargetPath"]) == ("308", "/old", "/new"), "code kept, never 301"
    assert a["TargetQueryComponents"] == {"Action": "include", "Value": "*"}

    whole = autorules.map_redirect(_rule("r2", '(http.host eq "example.com")',
                                         {"expression": 'concat("https://www.example.com", http.request.uri.path)'}))
    params = {p["Name"]: p["Values"][0] for p in
              whole["subrule"]["IfBlock"]["Actions"][0]["Groups"][0]["GroupParameters"][0]["Parameters"]}
    assert whole["where"] == "rules_engine"
    assert params == {"source_path": "^(.*)$", "target_path": "$1", "status_code": "301", "protocol": "https",
                      "target_host": "www.example.com", "target_query_action": "exclude_all"}

    wild = autorules.map_redirect(_rule("r3", 'http.request.uri.path wildcard "/old/*.html"',
                                        {"value": "https://www.example.com/"}))
    params = {p["Name"]: p["Values"][0] for p in
              wild["subrule"]["IfBlock"]["Actions"][0]["Groups"][0]["GroupParameters"][0]["Parameters"]}
    assert params["source_path"] == r"^/old/.*\.html$" and "ignores case" in wild["differs"]

    assert autorules.map_redirect(_rule("r4", 'http.host eq "example.com"', {
        "expression": 'concat("https://www.example.com", lower(http.request.uri.path))'})) is None
    assert autorules.map_redirect(_rule("r5", 'http.host eq "example.com"', {"value": "https://x.example/"},
                                        enabled=False)) is None


def test_the_draft_builds_them_and_keeps_https_on(tmp_path):
    root, inv = _zone(tmp_path, {"http_request_dynamic_redirect": [
        _rule("exact1", 'http.host eq "www.example.com" and http.request.uri.path eq "/old"',
              {"value": "https://www.example.com/new"}),
        _rule("apex1", '(http.host eq "example.com")',
              {"expression": 'concat("https://www.example.com", http.request.uri.path)'}, keep_query=True),
        _rule("geo1", 'http.host eq "old.example.com" and ip.geoip.country eq "DE"',
              {"value": "https://www.example.com/de"}),
    ], "http_response_headers_transform": [
        {"id": "hdr1", "action": "rewrite", "expression": "true", "action_parameters": {"headers": {
            "X-Frame-Options": {"operation": "set", "value": "DENY"}, "Server": {"operation": "remove"}}}},
        {"id": "hdr2", "action": "rewrite", "expression": "true", "action_parameters": {"headers": {
            "Vary": {"operation": "add", "value": "Accept"}}}},
    ]})
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    d = out["decisions"]
    assert d["exact1"]["status"] == "migrated" and d["exact1"]["steps"] == ["p-www"]
    www = out["payloads"]["payloads/p-www.json"]
    assert www["RedirectionRewrite"]["RedirectionRule"][0]["RedirectionAction"]["SourcePath"] == "/old"
    assert d["apex1"]["status"] == "approximate" and d["apex1"]["steps"] == ["r-apex", "r-apex-bind", "r-apex-lock"]
    assert "geo1" not in d and "hdr2" not in d, "a condition or an add needs judgment"
    assert d["hdr1"]["status"] == "migrated"
    inst = www["ResponseHeader"][0]["ResponseHeaderAction"]["ResponseHeaderInstances"]
    assert {"Action": "delete", "Key": "Server"} in inst
    steps = {s["id"]: s for s in out["steps"]}
    bind, https = steps["r-apex-bind"]["body"], steps["h-apex"]["body"]
    assert bind["RuleTemplateIds"] == ["{{r-apex.Result.TemplateId}}"]
    assert {k: bind[k] for k in https} == https, "the binding repeats the HTTPS fields"
    assert steps["r-apex-bind"]["after"] == ["h-apex"]
    rule = json.loads(out["payloads"]["payloads/r-apex.json"]["Rule"])
    assert len(rule["IfBlock"]["SubRules"]) == 1
    assert check.binding_problems(out["steps"]) == []


def test_cloudflare_only_products_are_decided_and_stay_decided(tmp_path):
    root, inv = _zone(tmp_path)
    units = [{"ref": "wr1", "kind": "waiting room", "section": "waiting_rooms", "summary": "", "aliases": []},
             {"ref": "polish", "kind": "setting", "summary": "", "aliases": []},
             {"ref": "regional_services:www.example.com", "kind": "Regional Services hostname",
              "section": "regional_hostnames", "summary": "", "aliases": []}]
    d = scaffold.build(root, inv, ZONE, SETTINGS, units)["decisions"]
    assert d["wr1"]["status"] == "not_migrated" and d["wr1"]["reason"] == "cloudflare_only"
    assert d["polish"]["reason"] == "no_equivalent"
    assert d["regional_services:www.example.com"]["status"] == "not_migrated"
    changed = [{"ref": "wr1", "feature": "Waiting Room", "status": "approximate", "steps": ["x"]}]
    problems = check.cloudflare_only_problems(changed, units)
    assert problems and '"status": "not_migrated"' in problems[0]


def test_a_redirect_held_back_is_refused():
    units = [{"ref": "rd1", "kind": "rule", "action": "redirect", "section": "http_request_dynamic_redirect",
              "summary": "", "aliases": []}]
    items = [{"ref": "rd1", "feature": "apex to www", "status": "not_migrated", "reason": "needs_person",
              "cloudflare_refs": ["rd1"], "why": "BytePlus's policy redirect matches an exact path only"}]
    assert any("migration_add_to_rules_engine" in p for p in check.deferral_problems(items, units))
    items[0]["reason"] = "out_of_scope"
    assert not any("always have a BytePlus home" in p for p in check.deferral_problems(items, units))


def test_a_binding_that_drops_https_or_a_second_binding_is_refused():
    https = {"id": "h-www", "action": "UpdateTemplateDomain",
             "body": {"Domains": ["www.example.com"], "HTTPSSwitch": "on", "CertId": "c", "CipherTemplateId": "e"}}
    bare = {"id": "b1", "action": "UpdateTemplateDomain",
            "body": {"Domains": ["www.example.com"], "RuleTemplateIds": ["t1"], "HTTPSSwitch": "off"}}
    second = {"id": "b2", "action": "UpdateTemplateDomain", "body": dict(https["body"], RuleTemplateIds=["t2"])}
    problems = check.binding_problems([https, bare, second])
    assert any("turn HTTPS off" in p for p in problems) and any("2 steps bind" in p for p in problems)


def test_the_rules_engine_tool_adds_to_one_template_per_host(tmp_path):
    root, inv = _zone(tmp_path)
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    plan = root / "plan"
    (plan / "payloads").mkdir(parents=True)
    for rel, body in out["payloads"].items():
        (plan / rel).write_text(json.dumps(body))
    (plan / "steps.json").write_text(json.dumps({"zone": ZONE, "steps": out["steps"]}))
    rule = autorules.subrule("no cache for /cart", "cache_time", [("cache_policy", "no_cache")])
    first = scaffold.add_to_rules_engine(root, ["www.example.com"], [rule])
    again = scaffold.add_to_rules_engine(root, ["www.example.com"], [rule, rule])
    assert first["steps"] == again["steps"] == ["r-www", "r-www-bind", "r-www-lock"]
    steps = json.loads((plan / "steps.json").read_text())["steps"]
    assert [s["id"] for s in steps].count("r-www") == 1
    body = json.loads((plan / "payloads" / "r-www.json").read_text())
    assert len(json.loads(body["Rule"])["IfBlock"]["SubRules"]) == 3
    with pytest.raises(scaffold.ScaffoldError, match="at most 10"):
        scaffold.add_to_rules_engine(root, ["www.example.com"], [rule] * 8)
    with pytest.raises(scaffold.ScaffoldError, match="at least one action"):
        scaffold.add_to_rules_engine(root, ["www.example.com"], [{"Desc": "x"}])


def test_a_host_a_rule_opens_only_to_client_certificates_is_held(tmp_path):
    root, inv = _zone(tmp_path, {"http_request_firewall_custom": [
        {"id": "m1", "action": "block",
         "expression": '(http.host eq "old.example.com" and not cf.tls_client_auth.cert_verified)'}]})
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    assert "old.example.com" not in [h["host"] for h in out["hosts"]]
    assert out["decisions"]["old.example.com"]["reason"] == "needs_person"
    assert "mTLS" in out["decisions"]["old.example.com"]["why"]
