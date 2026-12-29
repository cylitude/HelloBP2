"""The fixed-rule part of a plan, written by migration_draft (scaffold.py)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "hellobp2" / "scripts"))

from bpctl import scaffold  # noqa: E402

ZONE = "example.com"
SETTINGS = {"ssl": "full", "min_tls_version": "1.2", "tls_1_3": "on", "http2": "on", "http3": "on",
            "websockets": "on", "ipv6": "on", "brotli": "on", "always_use_https": "on",
            "cache_level": "aggressive", "edge_cache_ttl": 7200, "proxy_read_timeout": "125",
            "security_header": {"strict_transport_security": {"enabled": True, "max_age": 600,
                                                              "include_subdomains": False, "nosniff": True}}}


def _zone(tmp_path, records, extra=None):
    root = tmp_path / ZONE
    (root / "raw").mkdir(parents=True)
    (root / "raw" / "dns_records.json").write_text(json.dumps(records))
    inv = {"zone": {"name": ZONE, "id": "z1"}, "dns_records": "raw/dns_records.json", "ssl_mode": "full",
           "byteplus": {"cdn_domains": [], "feature_flags": {}}, **(extra or {})}
    return root, inv


def _rec(name, type_, content, proxied=True, **kw):
    return {"name": name, "type": type_, "content": content, "proxied": proxied, **kw}


def test_every_proxied_host_gets_its_own_policy_and_the_zone_settings(tmp_path):
    root, inv = _zone(tmp_path, [_rec("shop.example.com", "A", "203.0.113.10"),
                                 _rec("m.example.com", "CNAME", "shop.example.com"),
                                 _rec("img.example.com", "CNAME", "bucket.s3.example.net"),
                                 _rec("mail.example.com", "A", "203.0.113.20", proxied=False)])
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    assert [h["host"] for h in out["hosts"]] == ["img.example.com", "m.example.com", "shop.example.com"]
    m = out["payloads"]["payloads/p-m.json"]
    line = m["Origin"][0]["OriginAction"]["OriginLines"][0]
    assert (line["Address"], line["InstanceType"]) == ("203.0.113.10", "ip"), "follows the in-zone CNAME"
    img = out["payloads"]["payloads/p-img.json"]["Origin"][0]["OriginAction"]["OriginLines"][0]
    assert img["InstanceType"] == "domain"
    assert m["OriginProtocol"] == "https" and m["IPv6"] == {"Switch": True}
    assert m["Websocket"] == {"Switch": True, "Timeout": 125}
    assert m["Timeout"]["TimeoutRules"][0]["TimeoutAction"]["HttpTimeout"] == 125
    assert m["Compression"]["CompressionRules"][0]["CompressionAction"]["CompressionType"] == ["gzip", "br"]
    assert m["Cache"][0]["CacheAction"] == {"Action": "cache", "DefaultPolicy": "origin_first", "Ttl": 7200}
    assert m["ResponseHeader"][0]["ResponseHeaderAction"]["ResponseHeaderInstances"][0]["Key"] == "X-Content-Type-Options"
    assert "OriginHost" not in m
    enc = out["payloads"]["payloads/enc.json"]["HTTPS"]
    assert enc["TlsVersion"] == ["tlsv1.2", "tlsv1.3"] and enc["HTTP2"] is False, "WebSocket turns HTTP/2 off"
    assert enc["ForcedRedirect"]["EnableForcedRedirect"] and enc["Hsts"]["Ttl"] == 600
    assert out["certificates"] == ["*.example.com"] and out["waf"] is False
    ids = [s["id"] for s in out["steps"]]
    assert ids.index("c01-txt") < ids.index("enc") < ids.index("p-m") < ids.index("c01-wait") < ids.index("h-m")
    assert out["decisions"]["min_tls_version"]["status"] == "migrated"
    assert any(i["ref"] == "http2" and i["status"] == "approximate" for i in out["extra_items"])


def test_pages_workers_mtls_and_byteplus_hosts_are_held(tmp_path):
    root, inv = _zone(tmp_path, [_rec("blog.example.com", "CNAME", "site.pages.dev"),
                                 _rec("edge.example.com", "AAAA", "100::"),
                                 _rec("go.example.com", "A", "192.0.2.1"),
                                 _rec("partners.example.com", "A", "203.0.113.5"),
                                 _rec("old.example.com", "A", "203.0.113.6")],
                      {"hostname_associations": {"hostnames": ["partners.example.com"]},
                       "byteplus": {"cdn_domains": [{"Domain": "old.example.com"}], "feature_flags": {}}})
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    assert [h["host"] for h in out["hosts"]] == ["go.example.com"], "a 192.0.2.1 placeholder is carried 1:1"
    d = out["decisions"]
    assert d["blog.example.com"]["reason"] == "out_of_scope" and d["edge.example.com"]["reason"] == "out_of_scope"
    assert d["partners.example.com"]["reason"] == "needs_person" and "mTLS" in d["partners.example.com"]["why"]
    assert d["old.example.com"]["reason"] == "already_there"
    assert "placeholder" in d["go.example.com"]["notes"]


def test_caa_that_excludes_lets_encrypt_holds_the_tls_settings(tmp_path):
    root, inv = _zone(tmp_path, [_rec("www.example.com", "A", "203.0.113.10"),
                                 _rec(ZONE, "CAA", '0 issue "digicert.com"', proxied=False)])
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    assert out["certificates"] == [] and out["blocked"] == ["www.example.com"]
    assert "enc" not in [s["id"] for s in out["steps"]] and "h-www" not in [s["id"] for s in out["steps"]]
    tls = out["decisions"]["min_tls_version"]
    assert tls["status"] == "not_migrated" and "CAA" in tls["why"]
    assert out["decisions"]["www.example.com"]["status"] == "migrated", "the host still moves, on HTTP"
    allowed, _ = scaffold.caa_allows("*.example.com", True, {ZONE: [("issue", "letsencrypt.org")]}, ZONE)
    assert allowed


def test_security_rules_put_the_hosts_in_waf(tmp_path):
    root, inv = _zone(tmp_path, [_rec("www.example.com", "A", "203.0.113.10")])
    out = scaffold.build(root, inv, ZONE, SETTINGS, [{"section": "http_request_firewall_custom"}])
    waf = next(s for s in out["steps"] if s["id"] == "waf-on")
    assert waf["body"]["Domains"] == ["www.example.com"] and waf["region"] == "byteplus-global"


def _drafted(tmp_path):
    root, inv = _zone(tmp_path, [_rec("www.example.com", "A", "203.0.113.10")])
    out = scaffold.build(root, inv, ZONE, SETTINGS, [])
    (root / "plan" / "payloads").mkdir(parents=True)
    for rel, body in out["payloads"].items():
        (root / "plan" / rel).write_text(json.dumps(body))
    (root / "plan" / "steps.json").write_text(json.dumps({"steps": out["steps"]}))
    return root


def test_add_to_policy_puts_host_rules_first_and_joins_lists(tmp_path):
    root = _drafted(tmp_path)
    rule = {"CacheAction": {"Action": "cache", "DefaultPolicy": "force_cache", "Ttl": 60}}
    out = scaffold.add_to_policy(root, ["www.example.com"], {
        "Cache": [rule],
        "ResponseHeader": [{"ResponseHeaderAction": {"ResponseHeaderInstances": [
            {"Action": "delete", "Key": "X-Powered-By"}]}}],
        "IpAccessRule": {"Switch": True, "RuleType": "deny", "Ip": ["198.51.100.1"]}})
    assert out["ok"] and out["steps"] == ["p-www"]
    scaffold.add_to_policy(root, ["www.example.com"],
                           {"IpAccessRule": {"Switch": True, "RuleType": "deny", "Ip": ["198.51.100.2"]}})
    body = json.loads((root / "plan" / "payloads" / "p-www.json").read_text())
    assert body["Cache"][0] == rule and body["Cache"][1]["CacheAction"]["DefaultPolicy"] == "origin_first"
    keys = [h["Key"] for h in body["ResponseHeader"][0]["ResponseHeaderAction"]["ResponseHeaderInstances"]]
    assert keys == ["X-Content-Type-Options", "X-Powered-By"] and len(body["ResponseHeader"]) == 1
    assert body["IpAccessRule"]["Ip"] == ["198.51.100.1", "198.51.100.2"]
    with pytest.raises(scaffold.ScaffoldError, match="RuleType"):
        scaffold.add_to_policy(root, ["www.example.com"],
                               {"IpAccessRule": {"Switch": True, "RuleType": "allow", "Ip": ["10.0.0.1"]}})
    missing = scaffold.add_to_policy(root, ["nope.example.com"], {"IPv6": {"Switch": False}})
    assert not missing["ok"] and "www.example.com" in missing["error"]


def test_add_steps_appends_a_batch_and_replaces_only_when_asked(tmp_path):
    plan = tmp_path / "plan"
    plan.mkdir()
    (plan / "steps.json").write_text(json.dumps({"steps": [{"id": "001", "service": "cdn", "action": "X"}]}))
    out = scaffold.add_steps(tmp_path, [{"id": "w1", "service": "waf", "action": "AddIpGroup", "body": {}},
                                        {"id": "w2", "service": "waf", "action": "CreateCustomBotConfig",
                                         "body": {"ValueString": "{{w1.Result.IpGroupId}}"}}])
    assert out["ok"] and out["added"] == ["w1", "w2"] and out["steps_in_plan"] == 3
    again = scaffold.add_steps(tmp_path, [{"id": "w1", "service": "waf", "action": "AddIpGroup"}])
    assert not again["ok"] and again["refused"][0]["id"] == "w1"
    fixed = scaffold.add_steps(tmp_path, [{"id": "w1", "service": "waf", "action": "AddIpGroup", "body": {"Name": "g"}}],
                               replace=True)
    ids = [s["id"] for s in json.loads((plan / "steps.json").read_text())["steps"]]
    assert fixed["replaced"] == ["w1"] and ids == ["001", "w1", "w2"]
    assert not scaffold.add_steps(tmp_path, [{"id": "x"}])["ok"], "a step needs service and action"


def test_hold_hosts_takes_a_host_out_of_every_step(tmp_path):
    plan = tmp_path / "plan"
    (plan / "payloads").mkdir(parents=True)
    (plan / "payloads" / "p-api.json").write_text("{}")
    steps = [
        {"id": "p-api", "service": "cdn", "action": "CreateServiceTemplate", "hosts": ["api.example.com"],
         "body_file": "payloads/p-api.json"},
        {"id": "p-api-lock", "service": "cdn", "action": "LockTemplate", "body": {"TemplateId": "{{p-api.Result.TemplateId}}"}},
        {"id": "d-api", "service": "cdn", "action": "AddTemplateDomain", "body": {"Domain": "api.example.com"}},
        {"id": "d-www", "service": "cdn", "action": "AddTemplateDomain", "body": {"Domain": "www.example.com"}},
        {"id": "waf-on", "service": "waf", "action": "CreateVolcWafServicesByBytePlusCDN",
         "body": {"Domains": ["www.example.com", "api.example.com"]}},
        {"id": "w-allow", "service": "waf", "action": "CreateAclRule", "body": {"HostList": ["api.example.com"]}},
    ]
    (plan / "steps.json").write_text(json.dumps({"steps": steps}))
    items = [{"ref": "api.example.com", "feature": "api", "status": "migrated", "steps": ["p-api", "d-api"],
              "cloudflare_refs": ["api.example.com"]},
             {"ref": "RW1", "feature": "rewrite on api", "status": "migrated", "steps": ["p-api"],
              "hosts": ["api.example.com"], "cloudflare_refs": ["RW1"]},
             {"ref": "W1", "feature": "waf on all", "status": "approximate", "steps": ["waf-on"],
              "hosts": ["www.example.com", "api.example.com"], "cloudflare_refs": ["W1"]}]
    (plan / "report.json").write_text(json.dumps({"items": items}))
    out = scaffold.hold_hosts(tmp_path, ["api.example.com"], "the user keeps the API on Cloudflare")
    assert sorted(out["steps_removed"]) == ["d-api", "p-api", "p-api-lock", "w-allow"]
    kept = json.loads((plan / "steps.json").read_text())["steps"]
    assert [s["id"] for s in kept] == ["d-www", "waf-on"] and kept[1]["body"]["Domains"] == ["www.example.com"]
    assert not (plan / "payloads" / "p-api.json").exists()
    by = {i["ref"]: i for i in json.loads((plan / "report.json").read_text())["items"]}
    assert by["api.example.com"]["status"] == "not_migrated" and by["api.example.com"]["reason"] == "out_of_scope"
    assert by["RW1"]["status"] == "not_migrated" and by["W1"]["status"] == "approximate"
    assert by["W1"]["hosts"] == ["www.example.com"]
    with pytest.raises(scaffold.ScaffoldError):
        scaffold.hold_hosts(tmp_path, ["www.example.com"], "")


def test_holding_a_host_recounts_the_step_labels(tmp_path):
    plan = tmp_path / "plan"
    plan.mkdir(parents=True)
    steps = [{"id": "d-www", "service": "cdn", "action": "AddTemplateDomain", "body": {"Domain": "www.example.com"}},
             {"id": "d-api", "service": "cdn", "action": "AddTemplateDomain", "body": {"Domain": "api.example.com"}},
             {"id": "waf-on", "what": "Put the 2 CDN domains behind WAF (billed)", "service": "waf",
              "action": "CreateVolcWafServicesByBytePlusCDN", "body": {"Domains": ["www.example.com", "api.example.com"]}}]
    (plan / "steps.json").write_text(json.dumps({"steps": steps}))
    (plan / "report.json").write_text(json.dumps({"items": []}))
    scaffold.hold_hosts(tmp_path, ["api.example.com"], "kept on Cloudflare")
    kept = {s["id"]: s for s in json.loads((plan / "steps.json").read_text())["steps"]}
    assert kept["waf-on"]["what"] == "Put the 1 CDN domain behind WAF (billed)"
