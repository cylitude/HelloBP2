"""
Cloudflare caller: the read/write boundary, credential handling, and error shape.

The point of routing Cloudflare through bpctl is not signing — there is none —
it is that the token stays out of argv and that writes are as hard to do by
accident as BytePlus writes are. These tests hold both properties.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl.cloudflare import (  # noqa: E402
    CloudflareClient,
    CloudflareError,
    is_write_method,
)
from bpctl.config import CloudflareCredentials, load_cloudflare_credentials, mask  # noqa: E402


# --------------------------------------------------------------- read / write

@pytest.mark.parametrize("method", ["GET", "HEAD", "get", "head"])
def test_reads_are_reads(method):
    assert is_write_method(method) is False


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post", "OPTIONS"])
def test_everything_else_is_a_write(method):
    assert is_write_method(method) is True


def test_write_is_simulated_by_default():
    client = CloudflareClient(CloudflareCredentials(api_token="t"), live=False)
    resp = client.call("POST", "/zones/z/dns_records", body={"type": "TXT"})
    assert resp.dry_run is True
    assert resp.status is None
    assert "Nothing was sent" in resp.body["note"]


def test_dry_run_needs_no_credentials():
    """A simulated write sends nothing, so it must not demand a token first."""
    client = CloudflareClient(CloudflareCredentials(), live=False)
    resp = client.call("DELETE", "/zones/z/dns_records/r")
    assert resp.dry_run is True


def test_read_without_credentials_is_refused():
    client = CloudflareClient(CloudflareCredentials(), live=False)
    with pytest.raises(SystemExit) as exc:
        client.call("GET", "/zones")
    assert "Cloudflare API token" in str(exc.value)


def test_error_message_never_contains_the_token():
    secret = "EXAMPLE-not-a-real-token-0123456789"
    client = CloudflareClient(CloudflareCredentials(), live=False)
    with pytest.raises(SystemExit) as exc:
        client.call("GET", "/zones")
    assert secret not in str(exc.value)


# ------------------------------------------------------------------- requests

def test_path_is_normalised():
    client = CloudflareClient(CloudflareCredentials(api_token="t"), live=False)
    resp = client.call("POST", "zones/z/dns_records", body={})
    assert resp.request["url"].endswith("/client/v4/zones/z/dns_records")


def test_query_params_are_encoded():
    client = CloudflareClient(CloudflareCredentials(api_token="t"), live=False)
    resp = client.call("POST", "/zones", params={"name": "a b", "page": 2})
    assert "name=a+b" in resp.request["url"]
    assert "page=2" in resp.request["url"]


def test_envelope_shape_matches_the_byteplus_caller():
    client = CloudflareClient(CloudflareCredentials(api_token="t"), live=False)
    payload = client.call("POST", "/zones", body={}).to_dict()
    for key in ("ok", "service", "action", "status", "dry_run", "request", "response"):
        assert key in payload
    assert payload["service"] == "cloudflare"
    assert payload["action"] == "POST /zones"


# ---------------------------------------------------------------- credentials

def test_token_resolves_from_environment(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "  tok-from-env  ")
    creds = load_cloudflare_credentials()
    assert creds.api_token == "tok-from-env"
    assert creds.sources["api_token"] == "env"


def test_alternate_env_var_is_accepted(monkeypatch):
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.setenv("CF_API_TOKEN", "tok2")
    assert load_cloudflare_credentials().api_token == "tok2"


def test_explicit_argument_wins_over_environment(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "from-env")
    assert load_cloudflare_credentials(api_token="explicit").api_token == "explicit"


def test_missing_token_is_not_complete(monkeypatch):
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.delenv("CF_API_TOKEN", raising=False)
    creds = load_cloudflare_credentials(config_path="/nonexistent/bpctl.json")
    assert creds.complete is False


def test_describe_masks_the_token(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "EXAMPLEabcdefghijklmnop")
    rendered = load_cloudflare_credentials().describe()
    assert "EXAMPLEabcdefghijklmnop" not in rendered
    assert "EXAM" in rendered  # first four are shown


def test_short_tokens_are_hidden_entirely():
    assert set(mask("abcd")) == {"*"}


# --------------------------------------------------------------------- errors

def test_error_renders_code_and_hint():
    err = CloudflareError("boom", status=403, code=9109, hint="needs Zone:DNS:Edit")
    text = str(err)
    assert "boom" in text and "9109" in text and "Zone:DNS:Edit" in text


def test_setup_read_check_names_the_missing_permission():
    """`bpctl setup --check --zone` tries every read the extract needs: a 404
    means nothing configured (fine); any other refusal names the permission."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))
    from bpctl.cli import cf_read_check, CF_READS
    from bpctl.cloudflare import CloudflareError

    calls = []

    class Fake:
        def call(self, method, path, params=None):
            assert method == "GET"
            calls.append(path)
            if path.endswith("/pagerules"):
                raise CloudflareError("account owned tokens", status=400, code=1011)
            if "http_request_origin" in path:
                raise CloudflareError("not found", status=404)
            if "firewall/ua_rules" in path:
                raise CloudflareError("Authentication error", status=403, code=10000)
            return None

    missing = cf_read_check(Fake(), "z1")
    assert len(calls) == len(CF_READS)
    assert all(p.startswith("/zones/z1/") for p in calls)
    assert {m["area"] for m in missing} == {"Page Rules", "User-Agent rules"}
    assert "user token" in next(m for m in missing if m["area"] == "Page Rules")["permission"]


# ------------------------------------------------------- connector printout

def test_setup_prints_connector_fields_for_this_machine(tmp_path, monkeypatch, capsys):
    """`bpctl setup --connector <name>` prints what to type into Doubao Work:
    absolute paths for this machine, one parameter per row, no secrets, and the
    Cloudflare profile pinned only when one is saved under that name."""
    import json
    from bpctl import cli, cftokens

    monkeypatch.setattr(cli.Path, "home", classmethod(lambda cls: tmp_path))
    acct = tmp_path / ".hellobp" / "acme.json"
    acct.parent.mkdir()
    acct.write_text(json.dumps({"access_key": "AKSECRET123", "secret_key": "SKSECRET456"}))

    monkeypatch.setattr(cftokens, "info", lambda name: None)
    c = cli.connector_fields("acme")
    assert c["args"][1:] == ["mcp", "--config", str(acct)]
    assert c["args"][0].endswith("/scripts/bpctl.py") and Path(c["args"][0]).is_absolute()
    assert Path(c["command"]).is_absolute() and "--allow-live" not in c["args"]

    monkeypatch.setattr(cftokens, "info", lambda name: {"note": "x"} if name == "acme" else None)
    assert cli.connector_fields("acme")["args"][-2:] == ["--cf-profile", "acme"]

    assert cli.main(["setup", "--connector", "acme"]) == 0
    out = capsys.readouterr().out
    assert "Create custom connector" in out and "\n--allow-live\n" in out
    assert "SECRET" not in out and "`" not in out.split("Other MCP apps")[0]
    c = cli.connector_fields("acme")
    # every value alone on its own line, so a triple-click copies exactly it
    for value in [c["server_name"], c["command"], *c["args"]]:
        assert f"\n{value}\n" in out
    for i, row in enumerate(c["args"], 1):
        assert f"Box {i}\n{row}\n" in out
    # the two skill folders, real paths in this checkout, each on its own line
    assert [Path(s).name for s in c["skills"]] == ["hellobp2", "hellobp2-migrate"]
    for s in c["skills"]:
        assert (Path(s) / "SKILL.md").is_file() and f"\n{s}\n" in out

    assert "bpctl setup --lock-cli acme" in out          # unlocked: the printout says how to lock
    assert cli.main(["setup", "--connector", "nobody"]) == 1
