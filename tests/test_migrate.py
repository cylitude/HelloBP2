"""
`bpctl migrate` — the plan executor and the report renderer.

Offline: the BytePlus and Cloudflare clients are fakes that record what they
were asked to send. Every safety property is checked by asserting on what the
fake received, not assumed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl import migrate, report  # noqa: E402
from bpctl.cli import main  # noqa: E402
from bpctl.client import BytePlusError, Response  # noqa: E402


class FakeBP:
    """Answers like BytePlus. ``stored`` lets a test make a readback differ."""

    def __init__(self, live=True, stored=None, fail=None):
        self.live, self.sent, self.stored, self.fail = live, [], stored or {}, fail or {}
        self.n = 0

    def call(self, service, action, payload=None, *, query=None, method=None):
        from bpctl.client import is_write_action
        from bpctl.services import resolve
        write = is_write_action(action, resolve(service))
        if write and not self.live:
            return Response(ok=True, action=action, service=service, status=None, body={"dry_run": True}, dry_run=True)
        self.sent.append((action, json.loads(json.dumps(payload or {}))))
        if action in self.fail:
            raise BytePlusError("boom", code=self.fail[action])
        if action.startswith("Create"):
            self.n += 1
            return Response(ok=True, action=action, service=service, status=200,
                            body={"Result": {"TemplateId": f"tpl-{self.n}", "Id": 100 + self.n}})
        if action.startswith("Describe") or action.startswith("List"):
            return Response(ok=True, action=action, service=service, status=200,
                            body={"Result": self.stored.get(action, {})})
        return Response(ok=True, action=action, service=service, status=200, body={"Result": {}})


def write_plan(root: Path, steps, report_items=None, hosts=None):
    (root / "plan").mkdir(parents=True, exist_ok=True)
    (root / "plan" / "steps.json").write_text(json.dumps({"format": migrate.PLAN_FORMAT, "zone": "example.com",
                                                          "cloudflare": {"zone_id": "z1"}, "steps": steps}))
    (root / "plan" / "report.json").write_text(json.dumps({
        "format": report.REPORT_FORMAT, "zone": "example.com", "source": "Cloudflare example.com",
        "target": "BytePlus test", "hosts": hosts or [], "items": report_items or []}))


POLICY = {"id": "001", "what": "create policy", "service": "cdn", "action": "CreateServiceTemplate",
          "body": {"Title": "p1", "Message": "m"}}
LOCK = {"id": "002", "what": "lock", "service": "cdn", "action": "LockTemplate",
        "body": {"TemplateId": "{{001.Result.TemplateId}}"}}


def test_placeholders_keep_types_and_fill_strings():
    look = {"a.x": 7, "a.y": "s"}.__getitem__
    assert migrate.substitute({"ValueString": "{{a.x}}"}, look) == {"ValueString": str(look("a.x"))}
    assert migrate.substitute({"n": "{{a.x}}", "t": "id-{{a.y}}", "l": ["{{a.x}}"]}, look) == \
        {"n": 7, "t": "id-s", "l": [7]}


def test_readback_containment_ignores_order_defaults_and_json_strings():
    sent = {"Ip": ["1.1.1.1", "2.2.2.2"], "Rule": json.dumps({"a": 1, "b": [1, 2]}), "Empty": []}
    got = {"Ip": ["2.2.2.2", "1.1.1.1"], "Rule": json.dumps({"b": [2, 1], "a": 1, "extra": True}), "New": 1}
    assert migrate.mismatches(sent, got) == []
    assert migrate.mismatches({"Ip": ["3.3.3.3"]}, got)


def test_plan_rejects_forward_references_and_write_readbacks(tmp_path):
    write_plan(tmp_path, [LOCK, POLICY])
    with pytest.raises(migrate.PlanError, match="no earlier step"):
        migrate.load_plan(tmp_path)
    bad = dict(POLICY, readback={"service": "cdn", "action": "UpdateServiceTemplate"})
    write_plan(tmp_path, [bad])
    with pytest.raises(migrate.PlanError, match="must be reads"):
        migrate.load_plan(tmp_path)


def test_body_file_must_stay_inside_the_folder(tmp_path):
    write_plan(tmp_path, [dict(POLICY, body_file="../../etc/passwd", body=None)])
    with pytest.raises(migrate.PlanError, match="outside"):
        migrate.load_plan(tmp_path)


def test_preview_sends_nothing(tmp_path):
    write_plan(tmp_path, [POLICY, LOCK])
    bp = FakeBP(live=False)
    result = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=False, log=lambda _: None).run()
    assert bp.sent == []
    assert result["counts"] == {"previewed": 2}


def test_live_run_resolves_ids_reads_back_and_resumes(tmp_path):
    step = dict(POLICY, readback={"service": "cdn", "action": "DescribeTemplate",
                                  "body": {"TemplateId": "{{001.Result.TemplateId}}"}})
    write_plan(tmp_path, [step, LOCK])
    bp = FakeBP(stored={"DescribeTemplate": {"Title": "p1", "Message": "m", "Extra": 1}})
    plan = migrate.load_plan(tmp_path)
    result = migrate.Runner(tmp_path, plan, bp_client=bp, live=True, log=lambda _: None, sleep=lambda _: None).run()
    assert result["ok"] and result["counts"] == {"done": 2}
    assert ("LockTemplate", {"TemplateId": "tpl-1"}) in bp.sent
    # A second run resumes: nothing is sent again.
    bp2 = FakeBP()
    migrate.Runner(tmp_path, plan, bp_client=bp2, live=True, log=lambda _: None, sleep=lambda _: None).run()
    assert bp2.sent == []


def test_mismatch_is_repaired_then_passes(tmp_path):
    stored = {"ListCustomBotConfig": {"Data": [{"Id": 101, "Path": "/wrong"}]}}
    bp = FakeBP(stored=stored)
    original = bp.call

    def call(service, action, payload=None, **kw):
        if action == "UpdateCustomBotConfig":
            stored["ListCustomBotConfig"]["Data"][0]["Path"] = payload["Path"]
        return original(service, action, payload, **kw)

    bp.call = call
    step = {"id": "010", "what": "bot rule", "service": "waf", "action": "CreateCustomBotConfig",
            "body": {"Host": "a.example.com", "Path": "/login"},
            "readback": {"service": "waf", "action": "ListCustomBotConfig", "body": {"Host": "a.example.com"},
                         "select": {"path": "Data", "match": {"Id": "{{010.Result.Id}}"}}, "ignore": ["Host"]},
            "repair": {"service": "waf", "action": "UpdateCustomBotConfig", "extra": {"Id": "{{010.Result.Id}}"}}}
    write_plan(tmp_path, [step])
    result = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True,
                            log=lambda _: None, sleep=lambda _: None).run()
    assert result["ok"] and result["repaired"] == ["010"]
    assert ("UpdateCustomBotConfig", {"Host": "a.example.com", "Path": "/login", "Id": 101}) in bp.sent


def test_failure_skips_dependents_but_not_others(tmp_path):
    other = {"id": "003", "what": "other", "service": "cdn", "action": "CreateServiceTemplate", "body": {"Title": "q"}}
    write_plan(tmp_path, [POLICY, LOCK, other])
    bp = FakeBP(fail={"CreateServiceTemplate": "InvalidParameter"})
    result = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True,
                            log=lambda _: None, sleep=lambda _: None).run()
    by_id = {p["id"]: p["status"] for p in result["problems"]}
    assert by_id == {"001": "failed", "002": "skipped", "003": "failed"}
    # Writes are never retried after a failure.
    assert [a for a, _ in bp.sent].count("CreateServiceTemplate") == 2


def test_wait_polls_until_done(tmp_path):
    answers = iter([{"content": [{"order_status": 200}]}, {"content": [{"order_status": 300}]}])
    bp = FakeBP()
    bp.call = lambda *a, **k: Response(ok=True, action="CertificateGetInstance", service="certificate",
                                       status=200, body={"Result": next(answers)})
    step = {"id": "020", "kind": "wait", "what": "certificate issued",
            "poll": {"service": "certificate", "action": "CertificateGetInstance"},
            "until": {"path": "Result.content.0.order_status", "equals": 300}, "interval_s": 1}
    write_plan(tmp_path, [step])
    result = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True,
                            log=lambda _: None, sleep=lambda _: None).run()
    assert result["ok"]


def test_cli_live_refuses_an_unpreviewed_plan_and_destructive_steps(tmp_path, capsys):
    write_plan(tmp_path, [POLICY])
    assert main(["migrate", "apply", str(tmp_path), "--live"]) == 1
    assert "not been previewed" in capsys.readouterr().out
    write_plan(tmp_path, [{"id": "001", "service": "cdn", "action": "DeleteTemplate", "body": {"TemplateId": "t"}}])
    assert main(["migrate", "apply", str(tmp_path)]) == 1
    assert "--allow-destructive" in capsys.readouterr().out


def test_report_moves_failed_items_out_of_migrated(tmp_path):
    items = [{"feature": "Always Use HTTPS", "hosts": ["all"], "status": "migrated", "steps": ["001"],
              "cloudflare_refs": ["always_use_https"]},
             {"feature": "Waiting Room", "status": "not_migrated", "reason": "cloudflare_only", "why": "no product",
              "cloudflare_refs": ["waiting_rooms"]}]
    write_plan(tmp_path, [POLICY], report_items=items, hosts=[{"host": "a.example.com", "steps": ["001"]}])
    # Before a run: an assessment.
    out = report.render(tmp_path)
    assert out["counts"] == {"migrated": 1, "approximate": 0, "not_migrated": 1, "already_there": 0} and not out["live"]
    assert "Will migrate" in (tmp_path / "report.md").read_text()
    # After a live run where the step failed.
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "state.json").write_text(json.dumps(
        {"live": True, "steps": {"001": {"id": "001", "status": "failed", "error": "InvalidParameter"}}}))
    out = report.render(tmp_path)
    assert out["counts"]["migrated"] == 0 and out["counts"]["not_migrated"] == 2
    page = (tmp_path / "report.html").read_text()
    assert "Failed on BytePlus" in page and "InvalidParameter" in page and "<script" in page
    assert "http://" not in page and "https://" not in page  # self-contained


def test_preview_never_sends_a_read_that_needs_an_earlier_write(tmp_path):
    order = {"id": "001", "service": "certificate", "action": "CertificateAddFreeInstance", "body": {"plan": "x"}}
    dcv = {"id": "002", "service": "certificate", "action": "CertificateGetDcvParam",
           "query": {"instance_id": "{{001.Result}}"}}
    write_plan(tmp_path, [order, dcv])
    bp = FakeBP(live=False)
    result = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=False, log=lambda _: None).run()
    assert bp.sent == [] and result["ok"]


def test_verify_reads_back_the_live_run_and_reports_drift(tmp_path):
    step = dict(POLICY, readback={"service": "cdn", "action": "DescribeTemplate",
                                  "body": {"TemplateId": "{{001.Result.TemplateId}}"}})
    write_plan(tmp_path, [step])
    stored = {"DescribeTemplate": {"Title": "p1", "Message": "m"}}
    plan = migrate.load_plan(tmp_path)
    migrate.Runner(tmp_path, plan, bp_client=FakeBP(stored=stored), live=True,
                   log=lambda _: None, sleep=lambda _: None).run()
    stored["DescribeTemplate"]["Title"] = "changed in the console"
    bp = FakeBP(live=False, stored=stored)
    runner = migrate.Runner(tmp_path, plan, bp_client=bp, live=False, log=lambda _: None)
    runner.live_results(tmp_path / "run")
    out = migrate.verify(runner)
    assert not out["ok"] and out["drift"][0]["id"] == "001"
    assert [a for a, _ in bp.sent] == ["DescribeTemplate"]  # reads only
    assert json.loads((tmp_path / "run" / "state.json").read_text())["steps"]["001"]["status"] == "done"


def test_empty_plan_previews_and_reports(tmp_path):
    write_plan(tmp_path, [])
    plan = migrate.load_plan(tmp_path)
    out = migrate.Runner(tmp_path, plan, bp_client=FakeBP(live=False), live=False, log=lambda _: None).run()
    assert out["ok"] and out["counts"].get("previewed", 0) == 0


def test_no_report_from_a_plan_that_fails_the_check(tmp_path):
    write_plan(tmp_path, [], report_items=[
        {"feature": "traced", "status": "migrated", "byteplus": "nothing to set — default",
         "cloudflare_refs": ["min_tls_version"]},
        {"feature": "untraced", "status": "not_migrated", "reason": "needs_person"}])
    (tmp_path / "report.md").write_text("an old report")
    with pytest.raises(report.ReportError, match="cloudflare_refs"):
        report.render(tmp_path)
    assert not (tmp_path / "report.md").exists(), "an old report must not stay in place of a valid one"


def test_a_live_run_is_still_reported_with_the_checks_errors_on_top(tmp_path):
    write_plan(tmp_path, [], report_items=[
        {"feature": "traced", "status": "migrated", "byteplus": "nothing to set — default",
         "cloudflare_refs": ["min_tls_version"]},
        {"feature": "untraced", "status": "not_migrated", "reason": "needs_person"}])
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "state.json").write_text(json.dumps({"live": True, "steps": {}}))
    out = report.render(tmp_path)
    assert out["untraced_items"] == ["untraced"] and "cloudflare_refs" in out["warning"]
    assert "no longer passes the check" in (tmp_path / "report.md").read_text()


def test_report_counts_already_there_on_its_own(tmp_path):
    write_plan(tmp_path, [])
    (tmp_path / "plan" / "report.json").write_text(json.dumps({
        "format": "hellobp-report/1", "zone": "example.com", "items": [
            {"feature": "CDN domain www", "status": "not_migrated", "reason": "already_there", "why": "online"},
            {"feature": "Waiting Room", "status": "not_migrated", "reason": "cloudflare_only"}]}))
    m = report.merge(*report.load(tmp_path))
    assert m["counts"]["not_migrated"] == 1 and m["counts"]["already_there"] == 1
    html = report.to_html(m)
    assert "Already on BytePlus (1)" in html and "Not migrated (1)" in html
    assert "| 0 | 0 | 1 | 1 |" in report.to_markdown(m)


def test_report_shows_where_each_item_came_from(tmp_path):
    write_plan(tmp_path, [])
    (tmp_path / "plan" / "report.json").write_text(json.dumps({
        "format": "hellobp-report/1", "zone": "example.com", "items": [
            {"feature": "Old host redirect", "status": "not_migrated", "reason": "needs_person",
             "cloudflare_refs": ["shop redirect <1>", "min_tls_version"]}]}))
    html = report.to_html(report.merge(*report.load(tmp_path)))
    assert 'class="refs">shop redirect &lt;1&gt;, min_tls_version<' in html


# ── 2.5.5: self-healing runner, failure fixes, preflight ────────────────────

class FlakyBP(FakeBP):
    """FakeBP that fails an action a set number of times first: {action: (code, times)}."""

    def __init__(self, flaky=None, **kw):
        super().__init__(**kw)
        self.flaky = dict(flaky or {})

    def call(self, service, action, payload=None, *, query=None, method=None):
        code, times, *msg = self.flaky.get(action, (None, 0))
        if times:
            self.flaky[action] = (code, times - 1, *msg)
            self.sent.append((action, json.loads(json.dumps(payload or {}))))
            raise BytePlusError(msg[0] if msg else f"{code}: try later", code=code)
        return super().call(service, action, payload, query=query, method=method)


def _run(tmp_path, steps, bp, *, retry_failed=False, notify=None):
    write_plan(tmp_path, steps)
    return migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True, log=lambda _: None,
                          sleep=lambda _: None, notify=notify).run(retry_failed=retry_failed)


def test_single_ip_stored_as_clientip_reads_back_as_a_match():
    sent = {"IpAddType": 3, "IpList": ["198.51.100.10/32"], "Url": "/*"}
    got = {"IpAddType": 1, "ClientIp": "198.51.100.10/32", "IpList": None, "Url": "/*"}
    assert migrate.mismatches(sent, migrate.stored_form(sent, got)) == []
    # a different address, or a real "all IPs" rule, still differs
    assert migrate.mismatches(sent, migrate.stored_form(sent, dict(got, ClientIp="198.51.100.11/32")))
    assert migrate.mismatches(sent, migrate.stored_form(sent, {"IpAddType": 1, "IpList": None, "Url": "/*"}))
    # a bare address and its /32 or /128 are the same network
    assert migrate.mismatches({"IpList": ["192.0.2.1/32", "2001:db8::1/128"]},
                              {"IpList": ["2001:db8::1", "192.0.2.1"]}) == []


def test_a_made_but_differing_step_is_rechecked_never_sent_again(tmp_path):
    rule = {"id": "w1", "what": "allow one IP", "service": "waf", "action": "CreateAclRule", "region": "r",
            "body": {"Name": "x", "IpAddType": 3, "IpList": ["198.51.100.10"]},
            "readback": {"service": "waf", "action": "ListAclRule", "region": "r", "body": {},
                         "select": {"path": "Rules", "match": {"ID": "{{w1.Result.Id}}"}}}}
    stored = {"ListAclRule": {"Rules": [{"ID": 101, "Name": "x", "IpAddType": 9, "IpList": None}]}}
    bp = FakeBP(stored=stored)
    first = _run(tmp_path, [rule], bp)
    assert first["problems"][0]["kind"] == "made_but_differs"
    stored["ListAclRule"]["Rules"][0].update(IpAddType=1, ClientIp="198.51.100.10")
    again = _run(tmp_path, [rule], bp, retry_failed=True)
    assert again["ok"] and [a for a, _ in bp.sent].count("CreateAclRule") == 1


def test_verify_clears_a_made_but_differing_step_once_it_matches(tmp_path):
    rule = {"id": "w1", "service": "waf", "action": "CreateAclRule", "body": {"IpAddType": 3, "IpList": ["192.0.2.9"]},
            "readback": {"service": "waf", "action": "ListAclRule", "body": {},
                         "select": {"path": "Rules", "match": {"ID": "{{w1.Result.Id}}"}}}}
    stored = {"ListAclRule": {"Rules": [{"ID": 101, "IpAddType": 9}]}}
    _run(tmp_path, [rule], FakeBP(stored=stored))
    stored["ListAclRule"]["Rules"][0].update(IpAddType=1, ClientIp="192.0.2.9/32")
    runner = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=FakeBP(live=False, stored=stored),
                            live=False, log=lambda _: None)
    runner.live_results(tmp_path / "run")
    out = migrate.verify(runner)
    assert out["ok"] and out["cleared"] == ["w1"]
    assert json.loads((tmp_path / "run" / "state.json").read_text())["steps"]["w1"]["status"] == "done"


def test_a_read_of_something_just_created_waits_for_it_to_appear(tmp_path):
    order = {"id": "c1", "service": "certificate", "action": "CreateThing", "body": {}}
    dcv = {"id": "c1-dcv", "service": "certificate", "action": "CertificateGetDcvParam",
           "query": {"instance_id": "{{c1.Result.Id}}"}}
    bp = FlakyBP(flaky={"CertificateGetDcvParam": ("3001", 2, "未找到指定的证书")})
    out = _run(tmp_path, [order, dcv], bp)
    assert out["ok"], out
    assert [a for a, _ in bp.sent].count("CertificateGetDcvParam") == 3
    # a read about nothing fresh still fails fast on "not found"
    bp2 = FlakyBP(flaky={"DescribeThing": ("NotFound", 1, "resource not found")})
    out2 = _run(tmp_path / "b", [{"id": "r", "service": "cdn", "action": "DescribeThing", "body": {}}], bp2)
    assert not out2["ok"]


def test_only_writes_safe_to_repeat_are_retried_after_a_temporary_error(tmp_path):
    lock = {"id": "l", "service": "cdn", "action": "LockTemplate", "body": {"TemplateId": "t"}}
    bp = FlakyBP(flaky={"LockTemplate": ("InternalError", 1)})
    assert _run(tmp_path, [lock], bp)["ok"]
    create = {"id": "c", "service": "cdn", "action": "CreateServiceTemplate", "body": {}}
    bp2 = FlakyBP(flaky={"CreateServiceTemplate": ("InternalError", 1)})
    out = _run(tmp_path / "b", [create], bp2)
    assert not out["ok"] and [a for a, _ in bp2.sent].count("CreateServiceTemplate") == 1
    assert out["problems"][0]["kind"] == "temporary"


def test_waf_onboarding_waits_for_its_domains_to_finish_deploying(tmp_path):
    states = iter([[{"Domain": "a.example.com", "ConfigStatus": "Deploying"}],
                   [{"Domain": "a.example.com", "ConfigStatus": "FullDeployed", "Status": "online"}]])
    bp = FakeBP()
    real = bp.call

    def call(service, action, payload=None, **kw):
        if action == "ListCdnDomains":
            data = next(states)
            return Response(ok=True, action=action, service=service, status=200,
                            body={"Result": {"Data": data, "Total": len(data)}})
        return real(service, action, payload, **kw)
    bp.call = call
    onboard = {"id": "waf-on", "service": "waf", "action": "CreateVolcWafServicesByBytePlusCDN", "region": "r",
               "body": {"Domains": ["a.example.com"]}}
    write_plan(tmp_path, [onboard])
    logs = []
    out = migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True, log=logs.append,
                         sleep=lambda _: None).run()
    assert out["ok"] and any("finish deploying" in line for line in logs)


def test_a_wait_is_skipped_when_a_step_it_relies_on_failed(tmp_path):
    order = {"id": "c1", "service": "certificate", "action": "CreateThing", "body": {}}
    publish = {"id": "c1-txt", "service": "cdn", "action": "UpdateThing", "body": {"Id": "{{c1.Result.Id}}"}}
    wait = {"id": "c1-wait", "kind": "wait", "poll": {"service": "certificate", "action": "CertificateGetInstance",
                                                      "query": {"instance_id": "{{c1.Result.Id}}"}},
            "until": {"path": "Result.ok", "equals": True}}
    bp = FakeBP(fail={"UpdateThing": "InvalidParameter.Value"})
    out = _run(tmp_path, [order, publish, wait], bp)
    assert "CertificateGetInstance" not in [a for a, _ in bp.sent]
    kinds = {p["id"]: p["kind"] for p in out["problems"]}
    assert kinds == {"c1-txt": "plan_bug", "c1-wait": "blocked"}
    # "after" names a dependency explicitly, too
    assert "x" in migrate.references({"id": "y", "after": ["x"]})


def test_every_failure_kind_comes_with_a_fix():
    cases = {
        "temporary": {"status": "failed", "error": "InternalError: Internal service error.", "code": "InternalError"},
        "needs_you": {"status": "failed", "error": "cloudflare: POST /zones/z/dns_records failed — Authentication error (code 10000)"},
        "plan_bug": {"status": "failed", "error": "InvalidParameter.RedirectionRewrite.X.Empty: bad"},
        "blocked": {"status": "failed", "error": "Auth Invalid: Invalid Parameter. unauthorized access or resource not defined"},
        "made_but_differs": {"status": "failed", "readback": "mismatch", "error": "stored differently"},
    }
    for kind, record in cases.items():
        out = migrate.classify(record, {"kind": "cloudflare", "path": "/zones/z/dns_records"} if kind == "needs_you" else {})
        assert out["kind"] == kind and out["fix"], (kind, out)
    assert "DNS → Edit" in migrate.classify(cases["needs_you"], {"kind": "cloudflare", "path": "/zones/z/dns_records"})["fix"]


def test_preflight_names_what_would_stop_the_run(tmp_path):
    class CF:
        def call(self, method, path, body=None):
            return Response(ok=True, action=path, service="cloudflare", status=200,
                            body={"result": {"permissions": ["#dns_records:read", "#zone:read"]}})
    steps = [{"id": "txt", "kind": "cloudflare", "method": "POST", "path": "/zones/{{zone_id}}/dns_records", "body": {}},
             {"id": "d1", "service": "cdn", "action": "AddTemplateDomain", "body": {"Domain": "old.example.com"}},
             {"id": "p1", "service": "cdn", "action": "CreateServiceTemplate",
              "body": {"OriginRewrite": {"Switch": True}, "HTTPS": {"HTTP2": True}}},
             {"id": "w1", "service": "waf", "action": "CreateAclRule", "body": {}}]
    write_plan(tmp_path, steps)
    stored = {"ListCdnDomains": {"Data": [{"Domain": "old.example.com"}], "Total": 1},
              "DescribeCdnWhitelist": {"Whitelist": [{"Name": "OriginRewrite", "Value": False},
                                                     {"Name": "HTTPS.HTTP2", "Value": True},
                                                     {"Name": "HTTPS.TlsVersion", "Value": False},
                                                     {"Name": "Cache", "Value": True}]}}
    out = migrate.preflight(migrate.load_plan(tmp_path), bp=FakeBP(live=False, stored=stored), cf=CF(), root=tmp_path)
    found = {p["id"]: p["kind"] for p in out["problems"]}
    assert found == {"txt": "needs_you", "d1": "needs_you", "p1": "needs_you", "w1": "plan_bug"}, out
    assert all(p["fix"] for p in out["problems"])


def test_a_live_run_notifies_on_first_failure_and_at_the_end(tmp_path):
    seen = []
    bp = FakeBP(fail={"UpdateA": "InvalidParameter.X", "UpdateB": "InvalidParameter.Y"})
    _run(tmp_path, [{"id": "a", "service": "cdn", "action": "UpdateA", "body": {}},
                    {"id": "b", "service": "cdn", "action": "UpdateB", "body": {}}], bp,
         notify=lambda title, msg: seen.append(msg))
    assert len(seen) == 2 and "step a failed" in seen[0] and "run finished" in seen[1]


def test_a_resumed_preview_says_what_the_next_run_will_actually_send(tmp_path):
    steps = [dict(POLICY), dict(LOCK),
             {"id": "003", "service": "cdn", "action": "UpdateThing", "body": {"Id": "{{002.Result.Id}}"}},
             {"id": "004", "service": "cdn", "action": "UpdateOther", "body": {}},
             {"id": "005", "service": "waf", "action": "CreateAclRule", "body": {},
              "readback": {"service": "waf", "action": "ListAclRule", "body": {}}}]
    write_plan(tmp_path, steps)
    plan = migrate.load_plan(tmp_path)
    assert migrate.resume_scope(plan, None) is None, "no live run yet: nothing to say"
    state = {"live": True, "steps": {"001": {"status": "done"}, "002": {"status": "failed", "error": "x"},
                                      "003": {"status": "skipped"},
                                      "005": {"status": "failed", "readback": "mismatch"}}}
    out = migrate.resume_scope(plan, state)
    r = out["with_retry_failed"]
    assert r["kept_done"] == 1 and r["will_retry"] == ["002", "003"] and r["will_run"] == ["004"]
    assert r["will_recheck"] == ["005"] and "waf:CreateAclRule" not in r["writes_by_action"]
    assert out["without"]["held_back"] == ["002", "003", "005"] and out["without"]["will_run"] == ["004"]
    assert "1 of 5 steps are already done" in out["summary"] and "only read again" in out["summary"]
    every = {"live": True, "steps": {str(s["id"]): {"status": "done"} for s in steps}}
    assert "would send nothing" in migrate.resume_scope(plan, every)["summary"]


def test_after_a_run_the_report_says_configured_not_live(tmp_path):
    write_plan(tmp_path, [POLICY], report_items=[{"ref": "a", "feature": "f", "status": "migrated", "steps": ["001"]}],
               hosts=[{"host": "www.example.com", "steps": ["001"]}])
    migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=FakeBP(), live=True,
                   log=lambda _: None, sleep=lambda _: None).run()
    out = report.render(tmp_path)
    md = Path(out["markdown"]).read_text()
    assert "Traffic hasn't moved" in md and "| configured" in md and "live run" not in md
    assert "hosts configured on BytePlus" in Path(out["html"]).read_text()


# ── 2.5.7: how long each part takes, said before and during the run ─────────

CERT_STEPS = [
    {"id": "c1", "stage": "certificates", "service": "certificate", "action": "CreateThing", "body": {}},
    {"id": "p1", "stage": "policies", "service": "cdn", "action": "CreateServiceTemplate", "body": {}},
    {"id": "c1-wait", "stage": "certificates", "kind": "wait",
     "poll": {"service": "certificate", "action": "CertificateGetInstance", "query": {"id": "{{c1.Result.Id}}"}},
     "until": {"path": "Result.ok", "equals": True}, "interval_s": 1},
    {"id": "waf-on", "stage": "waf", "service": "waf", "action": "CreateVolcWafServicesByBytePlusCDN",
     "region": "r", "body": {"Domains": []}},
    {"id": "w1", "stage": "waf", "service": "waf", "action": "CreateAclRule", "region": "r", "body": {}, "pace_s": 2},
]


def test_the_timeline_follows_the_run_and_names_the_slow_parts(tmp_path):
    write_plan(tmp_path, CERT_STEPS)
    t = migrate.timeline(migrate.load_plan(tmp_path))
    assert [p["phase"] for p in t["parts"]] == [
        "Certificates: ordered, validation records added", "CDN setup", "Certificates: waiting to be issued",
        "WAF onboarding", "WAF rules"]
    assert t["parts"][2]["usually"] == "12–25 min" and t["parts"][3]["slow_because"]
    assert "isn't stuck" in t["say"] and "Certificates: waiting to be issued" in t["say"]
    # a resume leaves out what's done
    state = {"live": True, "steps": {s["id"]: {"status": "done"} for s in CERT_STEPS[:3]}}
    assert [p["phase"] for p in migrate.timeline(migrate.load_plan(tmp_path), state)["parts"]] == [
        "WAF onboarding", "WAF rules"]


def test_a_live_run_announces_each_part_and_alerts_before_a_slow_one(tmp_path):
    answers = iter([{"ok": False}, {"ok": True}])
    bp = FakeBP()
    real = bp.call

    def call(service, action, payload=None, **kw):
        if action == "CertificateGetInstance":
            return Response(ok=True, action=action, service=service, status=200, body={"Result": next(answers)})
        return real(service, action, payload, **kw)
    bp.call = call
    write_plan(tmp_path, CERT_STEPS[:3])
    logs, alerts = [], []
    migrate.Runner(tmp_path, migrate.load_plan(tmp_path), bp_client=bp, live=True, log=logs.append,
                   sleep=lambda _: None, notify=lambda t, m: alerts.append(m)).run()
    parts = [l for l in logs if l.startswith("── ")]
    assert len(parts) == 3 and "part 3 of 3" in parts[2] and "usually 12–25 min" in parts[2]
    assert any("waiting to be issued started" in a and "isn't stuck" in a for a in alerts)
    assert any("usually 12–25 min" in l and "so far" in l for l in logs), "each poll says how long it usually takes"
    assert "stage" not in json.loads((tmp_path / "run" / "state.json").read_text()), "cleared at the end"


def test_an_assessment_report_says_how_long_the_run_will_take(tmp_path):
    write_plan(tmp_path, CERT_STEPS, report_items=[])
    out = report.render(tmp_path)
    md = Path(out["markdown"]).read_text()
    assert "## How long the migration will take" in md and "Certificates: waiting to be issued" in md
    assert "How long the migration will take" in Path(out["html"]).read_text()


def test_cli_status_answers_how_is_it_going_like_the_connector(tmp_path, capsys):
    import time as _t
    write_plan(tmp_path, [POLICY, LOCK])
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "state.json").write_text(json.dumps({
        "live": True, "steps": {"001": {"id": "001", "status": "done"}},
        "stage": {"phase": "WAF onboarding", "index": 2, "of": 3, "usually": "2–15 min",
                  "slow_because": ["x"], "started": int(_t.time()) - 300}}))
    assert main(["migrate", "status", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["running"] and out["stage"]["elapsed_min"] == 5
    assert out["digest"][0] == "Done: 1 of 2 steps" and "WAF onboarding (part 2 of 3), 5 min in" in out["digest"][1]


def test_a_teardown_timeline_says_removing_and_waits_once_for_parallel_stops(tmp_path):
    hosts = ["a.example.com", "b.example.com", "c.example.com"]
    steps = [{"id": f"stop-{h}", "stage": "domains", "service": "cdn", "action": "StopCdnDomain", "body": {"Domain": h}}
             for h in hosts]
    steps += [{"id": f"off-{h}", "stage": "domains", "kind": "wait",
               "poll": {"service": "cdn", "action": "DescribeCdnConfig", "body": {"Domain": h}},
               "until": {"path": "Result.DomainConfig.Status", "equals": "offline"},
               "interval_s": 15, "timeout_s": 900} for h in hosts]
    write_plan(tmp_path, steps)
    t = migrate.timeline(migrate.load_plan(tmp_path))
    assert [p["phase"] for p in t["parts"]] == ["Removing CDN domains, policies and templates",
                                                "CDN domains: waiting for BytePlus to finish"]
    assert t["parts"][1]["hi"] == 900, "three parallel waits count once, not three times"


def test_deleting_a_template_retries_while_byteplus_still_shows_it_bound(tmp_path):
    bp = FlakyBP({"DeleteTemplate": ("InvalidParameter.Template.Bound", 2,
                                     "InvalidParameter.Template.Bound: The template is bound to the domain name")})
    out = _run(tmp_path, [{"id": "t1", "service": "cdn", "action": "DeleteTemplate", "body": {"TemplateId": "tpl-x"}}], bp)
    assert out["counts"] == {"done": 1}
    assert [a for a, _ in bp.sent].count("DeleteTemplate") == 3


def test_the_report_lists_the_dns_records_the_migration_added(tmp_path):
    dcv = {"id": "c1-dcv", "service": "certificate", "action": "CertificateGetDcvParam", "body": {}}
    txt = {"id": "c1-txt", "after": ["c1-dcv"], "kind": "cloudflare", "method": "POST", "path": "/zones/z1/dns_records",
           "body": {"type": "TXT", "name": "{{c1-dcv.Result.name}}", "content": "x"}}
    write_plan(tmp_path, [dcv, txt], report_items=[])
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "state.json").write_text(json.dumps({"live": True, "steps": {"c1-txt": {"status": "done"}}}))
    (tmp_path / "run" / "c1-txt.json").write_text(json.dumps({"response": {"result": {"name": "_acme-challenge.example.com"}}}))
    assert report.dns_added(migrate.load_plan(tmp_path), json.loads((tmp_path / "run" / "state.json").read_text()),
                            tmp_path) == [{"type": "TXT", "name": "_acme-challenge.example.com", "step": "c1-txt"}]
    # a record the run never made isn't listed
    assert report.dns_added(migrate.load_plan(tmp_path), {"live": True, "steps": {}}, tmp_path) == []
