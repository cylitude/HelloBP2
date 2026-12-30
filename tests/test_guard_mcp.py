"""
The write policy (guard.py), the action catalogs, GTM, and the MCP server.

Every test here runs offline: the network edge of both clients is replaced, and
each test asserts on whether it was reached. "Nothing was sent" is checked, not
assumed.
"""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl import guard, mcp  # noqa: E402
from bpctl.cli import catalog_rows, load_catalog  # noqa: E402
from bpctl.client import BytePlusError, Client, is_write_action  # noqa: E402
from bpctl.cloudflare import CFResponse, CloudflareClient, CloudflareError  # noqa: E402
from bpctl.config import load_cloudflare_credentials, load_credentials  # noqa: E402
from bpctl.services import SERVICES, resolve  # noqa: E402

SECRET = "SK-super-secret-value-1234567890"
CF_TOKEN = "cf-token-abcdefghijklmnop"
OK_BODY = json.dumps({"ResponseMetadata": {"RequestId": "req-1"}, "Result": {}}).encode()


@pytest.fixture
def env(tmp_path, monkeypatch):
    """An isolated account file, audit log and environment; network calls are recorded, not made."""
    for var in ("HELLOBP_READ_ONLY", "BPCTL_LIVE", "BYTEPLUS_ACCESS_KEY", "BYTEPLUS_SECRET_KEY",
                "BYTEPLUS_ACCESSKEY", "BYTEPLUS_SECRETKEY", "CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setenv("HELLOBP_AUDIT_LOG", str(audit))
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))

    account = tmp_path / "acct.json"
    account.write_text(json.dumps({"access_key": "AKLTtestaccesskey0001", "secret_key": SECRET,
                                   "region": "singapore", "cloudflare": {"api_token": CF_TOKEN}}))
    sent = {"bp": [], "cf": []}

    def fake_send(self, signed):
        sent["bp"].append(signed)
        return 200, {}, OK_BODY

    def fake_execute(self, method, path, url, body, summary):
        sent["cf"].append((method, path, body))
        return CFResponse(ok=True, method=method, path=path, status=200,
                          body={"success": True, "result": {}}, request=summary)

    monkeypatch.setattr(Client, "_send", fake_send)
    monkeypatch.setattr(CloudflareClient, "_execute", fake_execute)

    class Env:
        pass

    e = Env()
    e.account, e.audit, e.sent, e.tmp = account, audit, sent, tmp_path
    e.set_account = lambda **extra: account.write_text(json.dumps({
        "access_key": "AKLTtestaccesskey0001", "secret_key": SECRET, "region": "singapore",
        "cloudflare": {"api_token": CF_TOKEN}, **extra}))
    e.audit_lines = lambda: [json.loads(l) for l in audit.read_text().splitlines()] if audit.exists() else []
    return e


# ── guard: read-only kill switch ─────────────────────────────────────────────

def test_env_read_only_refuses_live_writes_before_anything_is_sent(env, monkeypatch):
    monkeypatch.setenv("HELLOBP_READ_ONLY", "1")
    client = Client(load_credentials(config_path=str(env.account)), live=True)
    with pytest.raises(BytePlusError) as info:
        client.call("cdn", "AddCdnDomain", {"Domain": "x.example.com"})
    assert info.value.code == "WriteBlocked"
    assert env.sent["bp"] == []
    assert env.audit_lines() == []  # a refused write never happened, so it is not audited


def test_read_only_does_not_block_reads(env, monkeypatch):
    monkeypatch.setenv("HELLOBP_READ_ONLY", "1")
    Client(load_credentials(config_path=str(env.account)), live=True).call("cdn", "ListCdnDomains")
    assert len(env.sent["bp"]) == 1


@pytest.mark.parametrize("value,blocked", [(True, True), ("true", True), ("ture", True),
                                           ("yes", True), (False, False), ("false", False), ("0", False)])
def test_account_read_only_flag_fails_closed(env, value, blocked):
    env.set_account(read_only=value)
    client = Client(load_credentials(config_path=str(env.account)), live=True)
    if blocked:
        with pytest.raises(BytePlusError, match="read-only"):
            client.call("dns", "CreateRecord", {"ZID": 1})
        assert env.sent["bp"] == []
    else:
        client.call("dns", "CreateRecord", {"ZID": 1})
        assert len(env.sent["bp"]) == 1


def test_account_read_only_also_locks_cloudflare(env):
    env.set_account(read_only=True)
    client = CloudflareClient(load_cloudflare_credentials(config_path=str(env.account)), live=True)
    with pytest.raises(CloudflareError) as info:
        client.call("POST", "/zones/z/dns_records", body={"type": "TXT"})
    assert info.value.code == "WriteBlocked"
    assert env.sent["cf"] == []
    client.call("GET", "/zones")  # reads still work
    assert len(env.sent["cf"]) == 1


# ── guard: audit ─────────────────────────────────────────────────────────────

def test_live_writes_are_audited_with_secrets_redacted(env):
    client = Client(load_credentials(config_path=str(env.account)), live=True)
    client.call("cdn", "AddCertificate", {"Certificate": "-----BEGIN CERT-----",
                                          "PrivateKey": "-----BEGIN PRIVATE KEY-----abc"})
    client.call("cdn", "AddEnv", {"Key": "DB_URL", "Value": "postgres://user:pw@host"})
    lines = env.audit_lines()
    assert [l["action"] for l in lines] == ["AddCertificate", "AddEnv"]
    raw = env.audit.read_text()
    assert "BEGIN PRIVATE KEY" not in raw and "postgres://" not in raw and SECRET not in raw
    assert lines[0]["payload"]["PrivateKey"] == "[redacted]"
    assert lines[0]["payload"]["Certificate"] == "-----BEGIN CERT-----"
    assert lines[1]["payload"]["Value"] == "[redacted]"
    assert all(l["ok"] and l["surface"] == "cli" and len(l["payload_sha256"]) == 64 for l in lines)
    assert lines[0]["account"].startswith("sha256:")
    assert (env.audit.stat().st_mode & 0o777) == 0o600


def test_failed_live_writes_are_audited_too(env, monkeypatch):
    def failing_send(self, signed):
        return 400, {}, json.dumps({"ResponseMetadata": {"RequestId": "r9", "Error": {
            "Code": "InvalidParameter", "Message": "bad"}}}).encode()
    monkeypatch.setattr(Client, "_send", failing_send)
    with pytest.raises(BytePlusError):
        Client(load_credentials(config_path=str(env.account)), live=True).call("waf", "CreateAclRule", {})
    (line,) = env.audit_lines()
    assert line["ok"] is False and line["code"] == "InvalidParameter" and line["request_id"] == "r9"


def test_reads_and_dry_runs_are_not_audited(env):
    creds = load_credentials(config_path=str(env.account))
    Client(creds, live=True).call("cdn", "ListCdnDomains")
    Client(creds, live=False).call("cdn", "AddCdnDomain", {"Domain": "x"})
    assert env.audit_lines() == []


@pytest.mark.parametrize("action", ["DeleteCdnDomain", "StopCdnDomain", "DisableRealtimeLogDeliveryTask",
                                    "UntagResources", "RestoreUserZoneBackup", "FunctionUnBindDomains",
                                    "BatchDeleteCustomLine", "DeleteMultiKeys", "StopRouting"])
def test_destructive_actions(action):
    assert guard.is_destructive(action)


@pytest.mark.parametrize("action", ["AddCdnDomain", "UpdateCdnConfig", "StartRouting", "CreateZone",
                                    "SubmitRefreshTask", "FunctionBindDomains", "RetrieveZone"])
def test_non_destructive_writes(action):
    assert not guard.is_destructive(action)


# ── catalogs and GTM ─────────────────────────────────────────────────────────

def test_every_service_has_a_catalog_and_every_entry_classifies():
    counts = {}
    for key in SERVICES:
        data = load_catalog(key)
        assert data, f"no catalog for {key}"
        rows = catalog_rows(resolve(key))
        assert len(rows) == data["count"]
        assert {r["kind"] for r in rows} <= {"read", "write", "destructive"}
        counts[key] = len(rows)
    assert counts == {"cdn": 160, "waf": 49, "dns": 30, "gtm": 23, "certificate": 5}


def test_no_catalogued_read_verb_is_executed_as_a_write_or_vice_versa():
    read_verbs = ("Describe", "List", "Query", "Get", "Check", "Read")
    for key in SERVICES:
        spec = resolve(key)
        for row in catalog_rows(spec):
            verb_name = row["name"][len(spec.action_prefix):] if spec.action_prefix else row["name"]
            looks_read = verb_name.startswith(read_verbs)
            assert looks_read == (row["kind"] == "read"), f"{key}:{row['name']} classified {row['kind']}"


def test_gtm_reads_its_odd_verb_as_a_read_and_signs_for_its_own_scope(env):
    gtm = SERVICES["gtm"]
    assert not is_write_action("ReadProbeTaskDetail", gtm)
    assert is_write_action("ReadProbeTaskDetail", SERVICES["cdn"])  # not a global widening
    Client(load_credentials(config_path=str(env.account))).call("gtm", "ListGtms", {"PageSize": 1})
    (signed,) = env.sent["bp"]
    assert signed.url.startswith("https://gtm.byteplusapi.com/")
    assert "Version=2023-01-01" in signed.url
    assert "/ap-southeast-1/gtm/request" in signed.headers["Authorization"]


def test_doc_urls_point_at_pages_that_still_exist():
    """The two that BytePlus retired in its docs restructure must not come back."""
    for spec in SERVICES.values():
        assert "reference-api-overview" not in spec.doc
        assert not spec.doc.endswith("/certificate-center/")


# ── MCP server ───────────────────────────────────────────────────────────────

def _server(env, **flags):
    return mcp.Server(config_path=str(env.account), **flags)


def _call(server, tool, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}})
    assert reply["id"] == 7 and "result" in reply, reply
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]


def test_initialize_negotiates_the_protocol_version(env):
    server = _server(env)
    ok = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18", "capabilities": {}}})
    assert ok["result"]["protocolVersion"] == "2025-06-18"
    assert ok["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert "explicit yes" in ok["result"]["instructions"]
    newer = server.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize",
                           "params": {"protocolVersion": "2099-01-01"}})
    assert newer["result"]["protocolVersion"] == mcp.SUPPORTED_PROTOCOLS[0]


def test_protocol_plumbing(env):
    server = _server(env)
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle({"jsonrpc": "2.0", "id": 3, "method": "ping"})["result"] == {}
    assert server.handle({"jsonrpc": "2.0", "id": 4, "method": "nope"})["error"]["code"] == -32601
    bad = server.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope"}})
    assert bad["error"]["code"] == -32602
    tools = server.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/list"})["result"]["tools"]
    assert {t["name"] for t in tools} == {"hellobp_status", "byteplus_catalog", "byteplus_call",
                                          "cloudflare_call", "cloudflare_profiles", "hellobp_reference",
                                          "migration_extract", "migration_draft", "migration_update",
                                          "migration_add_to_policy", "migration_add_to_rules_engine", "migration_add_steps", "migration_hold_hosts",
                                          "migration_check", "migration_save", "migration_read", "migration_preview",
                                          "migration_apply", "migration_status", "migration_verify", "migration_report"}
    # No tool lets the agent pick the account or arm writes.
    for tool in tools:
        props = set(tool["inputSchema"]["properties"])
        assert not props & {"config", "config_path", "live", "allow_live", "access_key", "secret_key"}


def test_serve_speaks_only_json_rpc_on_stdout(env):
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = io.BytesIO(("\n".join(json.dumps(l) for l in lines) + "\nnot json\n").encode())
    stdout = io.StringIO()
    assert mcp.serve(config_path=str(env.account), stdin=stdin, stdout=stdout) == 0
    replies = [json.loads(l) for l in stdout.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [1, 2, None]
    assert replies[2]["error"]["code"] == -32700


def test_reads_run_live_even_when_writes_are_off(env):
    payload, _ = _call(_server(env), "byteplus_call", service="cdn", action="ListCdnDomains")
    assert payload["ok"] and payload["dry_run"] is False
    assert len(env.sent["bp"]) == 1


def test_preview_only_is_the_default_and_never_offers_a_token(env, monkeypatch):
    monkeypatch.setenv("BPCTL_LIVE", "1")  # an ambient CLI switch must not arm the server
    server = _server(env)
    payload, result = _call(server, "byteplus_call", service="cdn", action="AddCdnDomain",
                            body={"Domain": "x.example.com"})
    assert payload["writes_enabled"] is False and "confirm_token" not in payload
    assert "--live" not in json.dumps(payload)
    assert result["isError"] is False
    assert env.sent["bp"] == [] and env.audit_lines() == []
    assert _call(server, "hellobp_status")[0]["policy"] == "preview-only"


def test_confirmed_write_runs_exactly_once(env):
    server = _server(env, allow_live=True)
    args = dict(service="dns", action="CreateRecord", body={"ZID": 9, "Host": "www", "Type": "A"})
    preview, _ = _call(server, "byteplus_call", **args)
    token = preview["confirm_token"]
    assert env.sent["bp"] == []  # the preview sent nothing

    done, _ = _call(server, "byteplus_call", confirm_token=token, **args)
    assert done["ok"] and done["dry_run"] is False
    assert len(env.sent["bp"]) == 1
    (line,) = env.audit_lines()
    assert line["surface"] == "mcp" and line["action"] == "CreateRecord"

    again, result = _call(server, "byteplus_call", confirm_token=token, **args)
    assert again["ok"] is False and "already been used" in again["error"] and result["isError"]
    assert len(env.sent["bp"]) == 1


def test_a_token_only_confirms_the_request_it_previewed(env):
    server = _server(env, allow_live=True)
    preview, _ = _call(server, "byteplus_call", service="dns", action="CreateRecord", body={"ZID": 9})
    swapped, _ = _call(server, "byteplus_call", service="dns", action="CreateRecord",
                       body={"ZID": 10}, confirm_token=preview["confirm_token"])
    assert swapped["ok"] is False and "does not match" in swapped["error"]
    other, _ = _call(server, "byteplus_call", service="dns", action="UpdateRecord",
                     body={"ZID": 9}, confirm_token=preview["confirm_token"])
    assert other["ok"] is False
    forged, _ = _call(server, "byteplus_call", service="dns", action="CreateRecord",
                      body={"ZID": 9}, confirm_token=f"{int(time.time()) + 60}.{server.confirmations.key_id}.{'0' * 32}")
    assert forged["ok"] is False
    assert env.sent["bp"] == []


def test_tokens_expire(env):
    server = _server(env, allow_live=True)
    server.confirmations.ttl = -1
    preview, _ = _call(server, "byteplus_call", service="cdn", action="SubmitRefreshTask", body={"Type": "file"})
    expired, _ = _call(server, "byteplus_call", service="cdn", action="SubmitRefreshTask",
                       body={"Type": "file"}, confirm_token=preview["confirm_token"])
    assert "expired" in expired["error"]
    assert env.sent["bp"] == []


def test_a_yes_survives_a_server_restart_but_still_works_once(env):
    """Clients such as `claude -p --resume` start a new server for every turn."""
    args = dict(service="cdn", action="SubmitRefreshTask", body={"Type": "file"})
    preview, _ = _call(_server(env, allow_live=True), "byteplus_call", **args)
    done, _ = _call(_server(env, allow_live=True), "byteplus_call", confirm_token=preview["confirm_token"], **args)
    assert done["ok"] and len(env.sent["bp"]) == 1
    replay, _ = _call(_server(env, allow_live=True), "byteplus_call", confirm_token=preview["confirm_token"], **args)
    assert "already been used" in replay["error"] and len(env.sent["bp"]) == 1
    state = env.tmp / "state"
    assert all((f.stat().st_mode & 0o777) == 0o600 for f in state.iterdir())


def test_a_token_from_another_connector_is_named_as_such(env, monkeypatch):
    preview, _ = _call(_server(env, allow_live=True), "byteplus_call", service="cdn",
                       action="SubmitRefreshTask", body={"Type": "file"})
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(env.tmp / "other-machine"))
    foreign, _ = _call(_server(env, allow_live=True), "byteplus_call", service="cdn",
                       action="SubmitRefreshTask", body={"Type": "file"}, confirm_token=preview["confirm_token"])
    assert "different HelloBP connector" in foreign["error"]
    assert env.sent["bp"] == []


def test_destructive_actions_need_their_own_opt_in(env):
    live = _server(env, allow_live=True)
    refused, _ = _call(live, "byteplus_call", service="cdn", action="DeleteCdnDomain", body={"Domain": "x"})
    assert refused["refused"] == "destructive" and "confirm_token" not in refused

    full = _server(env, allow_live=True, allow_destructive=True)
    preview, _ = _call(full, "byteplus_call", service="cdn", action="DeleteCdnDomain", body={"Domain": "x"})
    assert preview["destructive"] is True and preview["confirm_token"]
    _call(full, "byteplus_call", service="cdn", action="DeleteCdnDomain", body={"Domain": "x"},
          confirm_token=preview["confirm_token"])
    assert len(env.sent["bp"]) == 1

    # --allow-destructive alone arms nothing.
    assert _server(env, allow_destructive=True).policy() == "preview-only"


def test_read_only_beats_every_launch_flag(env, monkeypatch):
    server = _server(env, allow_live=True, allow_destructive=True)
    monkeypatch.setenv("HELLOBP_READ_ONLY", "1")
    refused, _ = _call(server, "byteplus_call", service="cdn", action="AddCdnDomain", body={})
    assert refused["refused"] == "read-only" and "confirm_token" not in refused
    monkeypatch.delenv("HELLOBP_READ_ONLY")
    env.set_account(read_only=True)  # picked up without a restart
    refused, _ = _call(server, "cloudflare_call", method="POST", path="/zones/z/dns_records", body={})
    assert refused["refused"] == "read-only"
    assert env.sent["bp"] == [] and env.sent["cf"] == []


def test_cloudflare_follows_the_same_two_steps(env):
    server = _server(env, allow_live=True, allow_destructive=True)
    listing, _ = _call(server, "cloudflare_call", method="GET", path="/zones")
    assert listing["ok"] and len(env.sent["cf"]) == 1
    args = dict(method="DELETE", path="/zones/z/dns_records/r1")
    preview, _ = _call(server, "cloudflare_call", **args)
    assert preview["destructive"] is True and len(env.sent["cf"]) == 1
    _call(server, "cloudflare_call", confirm_token=preview["confirm_token"], **args)
    assert env.sent["cf"][-1][0] == "DELETE"
    assert env.audit_lines()[-1]["service"] == "cloudflare"


def test_status_never_reveals_a_credential(env):
    payload, result = _call(_server(env), "hellobp_status")
    text = json.dumps(result)
    assert SECRET not in text and CF_TOKEN not in text and "AKLTtestaccesskey0001" not in text
    assert payload["byteplus"]["configured"] and payload["cloudflare"]["configured"]


def test_long_references_come_in_parts_that_add_up(env):
    server = _server(env)
    path = mcp.reference_topics()["migrate-mapping"]
    whole, n, pieces = path.read_text(encoding="utf-8"), 1, []
    while True:
        out, raw = _call(server, "hellobp_reference", topic="migrate-mapping", part=n)
        assert out["ok"] and len(out["text"]) <= mcp.REFERENCE_PART_CHARS
        assert len(raw["content"][0]["text"]) < 30000  # well under what clients cut
        pieces.append(out["text"])
        if "next_part" not in out:
            break
        n = out["next_part"]
    assert n > 1 and "".join(pieces) == whole
    short, _ = _call(server, "hellobp_reference", topic="migrate-cutover")
    assert short["parts"] == 1 and "next_part" not in short
    bad, _ = _call(server, "hellobp_reference", topic="migrate-cutover", part=9)
    assert not bad["ok"]


def test_reference_serves_every_playbook_file(env):
    topics = mcp.reference_topics()
    playbooks = Path(mcp.__file__).resolve().parents[3] / "hellobp2-migrate" / "references"
    for path in playbooks.glob("*.md"):
        assert topics.get(f"migrate-{path.stem}") == path


def test_catalog_and_reference_tools(env):
    server = _server(env)
    services, _ = _call(server, "byteplus_catalog")
    assert {s["service"] for s in services["services"]} == set(SERVICES)
    kv, _ = _call(server, "byteplus_catalog", service="cdn", grep="KeyValue")
    assert {r["name"] for r in kv["actions"]} >= {"CreateKeyValue", "GetKeyValue"}
    topics, _ = _call(server, "hellobp_reference")
    assert {"skill", "gotchas", "migrate", "migrate-mapping"} <= set(topics["topics"])
    gotchas, _ = _call(server, "hellobp_reference", topic="gotchas")
    assert len(gotchas["text"]) > 500


# ── pagination ───────────────────────────────────────────────────────────────

def test_each_service_pages_with_its_own_field():
    assert {k: s.page_param for k, s in SERVICES.items()} == {
        "cdn": "PageNum", "waf": "Page", "dns": "PageNumber", "gtm": "PageNumber", "certificate": "PageNum"}


def test_list_all_stops_when_the_api_ignores_the_page_field(monkeypatch):
    from bpctl.client import Response, list_all
    seen = []

    def stuck(self, service, action, payload=None, **kw):
        seen.append(dict(payload))
        return Response(ok=True, action=action, service=service, status=200,
                        body={"Result": {"Total": 5, "Zones": [{"ZID": 1}, {"ZID": 2}]}})
    monkeypatch.setattr(Client, "call", stuck)
    out = list_all(Client(load_credentials()), "dns", "ListZones", page_size=2)
    assert seen[0]["PageNumber"] == 1 and "PageNum" not in seen[0]
    assert out["count"] == 2 and out["complete"] is False and "ignores" in out["warning"]
    assert len(seen) == 2  # stopped at the first repeat, not after 200 pages


def test_output_never_shows_a_private_key():
    # CertificateGetInstance returns the key it generated; bpctl output must not.
    from bpctl import guard
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
    resp = {"Result": {"content": [{"ssl": {"certificate": {"private_key": pem, "csr": "keep-me", "encrypt_key": ""}}}],
                       "log": ["note " + pem]}}
    out = guard.strip_private_keys(resp)
    raw = json.dumps(out)
    assert "MIIEow" not in raw and "PRIVATE KEY-----" not in raw
    assert out["Result"]["content"][0]["ssl"]["certificate"]["csr"] == "keep-me"
    assert out["Result"]["content"][0]["ssl"]["certificate"]["encrypt_key"] == ""
    assert resp["Result"]["content"][0]["ssl"]["certificate"]["private_key"] == pem  # input untouched


def test_mcp_results_never_carry_a_private_key(tmp_path):
    # Both the text and structuredContent end up in the client's transcript.
    server = mcp.Server(work_dir=str(tmp_path / "work"))
    server.protocol = "2025-06-18"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
    result = server._result({"ok": True, "response": {"Result": {"private_key": pem, "csr": "keep-me"}}})
    raw = json.dumps(result)
    assert "MIIEow" not in raw and "PRIVATE KEY-----" not in raw
    assert result["structuredContent"]["response"]["Result"]["csr"] == "keep-me"


# ── MCP migrations ───────────────────────────────────────────────────────────

ZONE = "example.com"
PLAN_STEPS = [
    {"id": "001", "what": "create policy", "service": "cdn", "action": "CreateServiceTemplate",
     "body": {"Title": "p1", "Message": "m"}},
    {"id": "002", "what": "lock", "service": "cdn", "action": "LockTemplate",
     "body": {"TemplateId": "tpl-fixed"}},  # the fake BytePlus returns no ids
]


def _mig_server(env, monkeypatch, *, real=False, **flags):
    """A server whose migration folder is under tmp. Unless `real`, the bpctl
    child processes run in-process, so the network fakes see every call."""
    server = mcp.Server(config_path=str(env.account), work_dir=str(env.tmp / "work"), **flags)
    if real:
        return server
    from contextlib import redirect_stdout
    from bpctl.cli import main

    def run_cli(argv):
        out = io.StringIO()
        with redirect_stdout(out):
            main(argv[2:])
        return json.loads(out.getvalue())

    def spawn_cli(argv, run_dir, grant=None):
        # As a separate process would be: not the connector, holding only
        # the grant the connector handed it.
        from bpctl import guard
        run_dir.mkdir(parents=True, exist_ok=True)
        out = io.StringIO()
        monkeypatch.setattr(guard, "_connector_process", False)
        if grant:
            monkeypatch.setenv(guard.GRANT_ENV, grant)
        try:
            with redirect_stdout(out):
                main(argv[2:])
        finally:
            guard._connector_process = True     # back in the connector
        (run_dir / "apply-result.json").write_text(out.getvalue())
        return 999999  # finished: the result file is what status goes by

    monkeypatch.setattr(server, "_run_cli", run_cli)
    monkeypatch.setattr(server, "_spawn_cli", spawn_cli)
    return server


def _save_plan(server, steps=PLAN_STEPS):
    out, _ = _call(server, "migration_save", zone=ZONE, path="plan/steps.json",
                   content={"format": "hellobp-plan/1", "zone": ZONE, "cloudflare": {"zone_id": "z1"},
                            "steps": steps})
    assert out["ok"], out
    out, _ = _call(server, "migration_save", zone=ZONE, path="plan/report.json",
                   content={"format": "hellobp-report/1", "zone": ZONE, "source": "Cloudflare",
                            "target": "BytePlus", "hosts": [], "items": []})
    assert out["ok"], out


def _bp_actions(env):
    actions = []
    for signed in env.sent["bp"]:
        url = signed.url if hasattr(signed, "url") else str(signed)
        actions += [a for a in ("CreateServiceTemplate", "LockTemplate") if f"Action={a}" in url]
    return actions


READ_PREFIXES = ("Describe", "List", "Get", "Query", "Check")


def _bp_writes(env):
    """The BytePlus writes sent. A preview may read (its preflight does), never write."""
    return [a for a in _bp_actions(env) if not a.startswith(READ_PREFIXES)]


def test_migration_save_keeps_to_its_folder_and_off_the_runner_files(env, monkeypatch):
    server = _mig_server(env, monkeypatch)
    for path in ("run/state.json", "preview/state.json", "report.html", "report.md"):
        out, _ = _call(server, "migration_save", zone=ZONE, path=path, content={})
        assert not out["ok"] and "can't be written" in out["error"]
    for path in ("../escape.json", "/etc/x", "plan/../../x"):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "migration_save",
                                          "arguments": {"zone": ZONE, "path": path, "content": {}}}})
        assert reply["error"]["code"] == -32602
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "migration_save",
                                      "arguments": {"zone": "../x", "path": "a.json", "content": {}}}})
    assert reply["error"]["code"] == -32602
    out, _ = _call(server, "migration_save", zone=ZONE, path="raw/zone.json", content={"a": 1})
    assert out["ok"] and (env.tmp / "work" / "migration" / ZONE / "raw" / "zone.json").exists()
    listed, _ = _call(server, "migration_read", zone=ZONE)
    assert listed["files"] == ["raw/zone.json"]
    back, _ = _call(server, "migration_read", zone=ZONE, path="raw/zone.json")
    assert back["json"] == {"a": 1}
    assert env.sent["bp"] == [] and env.sent["cf"] == []


def test_migration_preview_only_connector_never_offers_a_token(env, monkeypatch):
    server = _mig_server(env, monkeypatch)
    _save_plan(server)
    out, _ = _call(server, "migration_preview", zone=ZONE)
    assert out["ok"] and out["writes_enabled"] is False and "confirm_token" not in out
    refused, _ = _call(server, "migration_apply", zone=ZONE, confirm_token="1.x.y")
    assert refused["refused"] == "preview-only"
    assert _bp_writes(env) == []


def test_migration_runs_once_on_one_yes_and_only_the_previewed_plan(env, monkeypatch):
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    preview, _ = _call(server, "migration_preview", zone=ZONE)
    assert preview["ok"] and preview["confirm_token"], preview
    assert preview["plan"]["writes"] == 2
    assert _bp_writes(env) == [], "a preview must write nothing"

    started, _ = _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    assert started["ok"] and started["started"], started
    assert "How is it going?" in started["ask_any_time"] and "at any time" in started["note"]
    assert _bp_writes(env) == ["CreateServiceTemplate", "LockTemplate"]

    status, _ = _call(server, "migration_status", zone=ZONE)
    assert status["running"] is False and status["counts"] == {"done": 2} and status["finished_ok"]
    again, _ = _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    assert not again["ok"] and "already been used" in again["error"]

    report, _ = _call(server, "migration_report", zone=ZONE)
    assert report["ok"] and "markdown_text" in report

    sent_before = list(env.sent["bp"])
    verified, _ = _call(server, "migration_verify", zone=ZONE)
    assert verified["zone"] == ZONE and "drift" in verified, verified
    assert all(a.startswith(("Describe", "List", "Get", "Query", "Check"))
               for a in _bp_actions(env)[len(sent_before):]), "verify must only read"


def test_migration_verify_needs_a_live_run(env, monkeypatch):
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    out, _ = _call(server, "migration_verify", zone=ZONE)
    assert not out["ok"] and "not been run live" in out["error"]


def test_migration_token_dies_when_the_plan_changes(env, monkeypatch):
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    preview, _ = _call(server, "migration_preview", zone=ZONE)
    _save_plan(server, PLAN_STEPS[:1])
    out, _ = _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    assert not out["ok"] and "plan changed" in out["error"]
    assert _bp_writes(env) == []


def test_migration_destructive_plan_needs_the_owner_flag(env, monkeypatch):
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server, [{"id": "001", "what": "delete", "service": "cdn", "action": "DeleteCdnDomain",
                         "body": {"Domain": "a.example.com"}}])
    out, _ = _call(server, "migration_preview", zone=ZONE)
    assert out["refused"] == "destructive"
    out, _ = _call(server, "migration_apply", zone=ZONE, confirm_token="1.x.y")
    assert out["refused"] == "destructive"
    assert env.sent["bp"] == []


def test_migration_read_only_beats_allow_live(env, monkeypatch):
    env.set_account(read_only=True)
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    out, _ = _call(server, "migration_preview", zone=ZONE)
    assert out["writes_enabled"] is False and "confirm_token" not in out
    out, _ = _call(server, "migration_apply", zone=ZONE, confirm_token="1.x.y")
    assert out["refused"] == "read-only"


def test_migration_real_child_process_end_to_end(env, monkeypatch):
    """The real path: preview and the detached live run are separate bpctl
    processes. An empty plan sends nothing, so it is safe to run for real."""
    server = _mig_server(env, monkeypatch, real=True, allow_live=True)
    _save_plan(server, [])
    monkeypatch.setenv("BPCTL_LIVE", "1")  # must not leak into the preview
    preview, _ = _call(server, "migration_preview", zone=ZONE)
    assert preview["ok"] and preview["confirm_token"], preview
    assert preview.get("live") is False
    started, _ = _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    assert started["ok"], started
    for _ in range(100):
        status, _ = _call(server, "migration_status", zone=ZONE)
        if not status.get("running") and status.get("live_run", True) is not None:
            break
        time.sleep(0.2)
    assert status["running"] is False and status.get("finished_ok") is True, status


# ── connector-only lock: "live_writes": "connector" ──────────────────────────

def test_connector_only_account_refuses_cli_writes_to_both_clouds(env):
    """An agent with a shell next to the connector runs bpctl itself: for a
    locked account that changes nothing, on BytePlus or on Cloudflare."""
    env.set_account(live_writes="connector")
    bp = Client(load_credentials(config_path=str(env.account)), live=True)
    with pytest.raises(BytePlusError) as info:
        bp.call("cdn", "AddCdnDomain", {"Domain": "x.example.com"})
    assert info.value.code == "WriteBlocked" and "connector" in str(info.value)
    cf = CloudflareClient(load_cloudflare_credentials(config_path=str(env.account)), live=True)
    with pytest.raises(CloudflareError, match="connector"):
        cf.call("POST", "/zones/z/dns_records", body={"type": "TXT"})
    assert env.sent == {"bp": [], "cf": []} and env.audit_lines() == []
    bp.call("cdn", "ListCdnDomains")          # reads are untouched
    assert len(env.sent["bp"]) == 1


def test_connector_only_account_still_writes_through_the_connector(env):
    env.set_account(live_writes="connector")
    server = _server(env, allow_live=True)
    status, _ = _call(server, "hellobp_status")
    assert status["cli_locked_to_connector"] is True
    args = dict(service="dns", action="CreateRecord", body={"ZID": 9, "Host": "www", "Type": "A"})
    preview, _ = _call(server, "byteplus_call", **args)
    done, _ = _call(server, "byteplus_call", confirm_token=preview["confirm_token"], **args)
    assert done["ok"] and len(env.sent["bp"]) == 1


def test_connector_only_cloudflare_profile_is_locked_without_an_account_file(env):
    """`bpctl cf --cf-profile acme ... --live` needs no account file, so the
    lock lives on the saved profile too."""
    from bpctl import cftokens
    cftokens.put("acme", CF_TOKEN)
    cftokens.update("acme", connector_only=True)
    creds = load_cloudflare_credentials(profile="acme")
    assert creds.connector_only
    with pytest.raises(CloudflareError, match="connector"):
        CloudflareClient(creds, live=True).call("POST", "/zones/z/dns_records", body={"type": "TXT"})
    assert env.sent["cf"] == []


def test_connector_grant_is_single_use_and_bound_to_the_plan(env):
    from bpctl import guard
    scope = {"folder": "/w/migration/example.com", "plan_sha256": "abc"}
    assert guard.redeem_grant("", scope) is False
    assert guard.redeem_grant(guard.issue_grant(scope), {**scope, "plan_sha256": "other"}) is False
    assert guard.redeem_grant(guard.issue_grant(scope, ttl=-1), scope) is False
    assert not guard.in_connector_process()
    token = guard.issue_grant(scope)
    assert guard.redeem_grant(token, scope) is True and guard.in_connector_process()
    assert guard.redeem_grant(token, scope) is False          # used up


def test_connector_only_migration_runs_with_the_grant_and_not_without(env, monkeypatch):
    env.set_account(live_writes="connector")
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    preview, _ = _call(server, "migration_preview", zone=ZONE)
    started, _ = _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    assert started["ok"], started
    assert _bp_actions(env) == ["CreateServiceTemplate", "LockTemplate"]
    assert {line["surface"] for line in env.audit_lines()} == {"mcp"}   # the connector's run

    # The same plan run by hand, as an agent's shell would: refused.
    from contextlib import redirect_stdout
    from bpctl import guard
    from bpctl.cli import main
    monkeypatch.setattr(guard, "_connector_process", False)
    _save_plan(server, [{"id": "001", "what": "x", "service": "cdn", "action": "CreateServiceTemplate",
                         "body": {"Title": "by-hand"}}])
    root = str(env.tmp / "work" / "migration" / ZONE)
    with redirect_stdout(io.StringIO()):
        main(["migrate", "apply", root, "--config", str(env.account)])
    before = len(env.sent["bp"])
    out = io.StringIO()
    with redirect_stdout(out):
        main(["migrate", "apply", root, "--live", "--config", str(env.account)])
    assert len(env.sent["bp"]) == before, "a locked account must not take writes from a shell"
    assert "connector" in out.getvalue()


def test_a_connector_running_old_code_refuses_until_restarted(tmp_path, monkeypatch):
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))
    server = mcp.Server(work_dir=str(tmp_path / "work"))
    monkeypatch.setattr(mcp, "code_stamp", lambda: "updated-on-disk")

    def call(name, **arguments):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}})
        return json.loads(reply["result"]["content"][0]["text"])

    out = call("migration_read", zone="example.com")
    assert not out["ok"] and "restart the HelloBP connector" in out["error"]
    status = call("hellobp_status")
    assert not status["ok"] and "restart" in status["error"] and status["hellobp_version"]


def test_every_listed_tool_can_be_called(env, tmp_path):
    """A tool in tools/list that the dispatcher doesn't know answers "unknown tool"."""
    server = mcp.Server(config_path=str(env.account), work_dir=str(tmp_path / "work"))
    tools = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    for tool in tools:
        reply = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                               "params": {"name": tool["name"], "arguments": {}}})
        text = json.dumps(reply)
        assert "nknown tool" not in text, f"{tool['name']} is listed but not dispatched"


def test_migration_status_can_wait_and_gives_a_digest(env, monkeypatch):
    server = _mig_server(env, monkeypatch, allow_live=True)
    _save_plan(server)
    preview, _ = _call(server, "migration_preview", zone=ZONE)
    _call(server, "migration_apply", zone=ZONE, confirm_token=preview["confirm_token"])
    import time as _t
    started = _t.time()
    status, _ = _call(server, "migration_status", zone=ZONE, wait_s=30)
    assert _t.time() - started < 5, "a finished run must not wait"
    assert status["digest"][0].startswith("Done: 2 of 2") and status["digest"][-1] == "Next: migration_report"


def test_setup_prints_ready_made_prompts_that_stay_on_the_connector():
    from bpctl.cli import connector_prompts
    prompts = connector_prompts("hellobp2-x")
    assert {p["title"] for p in prompts} >= {"Assess a zone (changes nothing)", "Migrate a zone",
                                             "Resume after a failure", "How is it going?"}
    assert all("hellobp2-x connector" in p["prompt"] and "<zone>" in p["prompt"]
               for p in prompts if p["title"] != "Check the connector")


def test_the_guide_shows_exactly_the_prompts_setup_prints():
    from bpctl.cli import prompts_markdown
    guide = (Path(__file__).resolve().parent.parent / "MIGRATION-GUIDE.md").read_text(encoding="utf-8")
    block = guide.split("<!-- prompts:start", 1)[1].split("\n", 1)[1].split("<!-- prompts:end -->", 1)[0]
    assert block.strip() == prompts_markdown().strip(), "regenerate the prompts block in MIGRATION-GUIDE.md"


def test_the_digest_names_the_part_and_how_long_it_usually_takes():
    summary = {"running": True, "steps": 10, "counts": {"done": 4}, "latest": ["   5/10 c1-wait  waiting"],
               "stage": {"phase": "Certificates: waiting to be issued", "index": 3, "of": 5,
                         "usually": "12–25 min", "slow_because": ["x"], "elapsed_min": 6}}
    now = mcp._digest(summary)[1]
    assert "part 3 of 5" in now and "6 min in" in now and "usually 12–25 min" in now and "not stuck" in now
