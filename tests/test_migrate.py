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
