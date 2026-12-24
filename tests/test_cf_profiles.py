"""
Named Cloudflare tokens (cftokens.py): one saved token per customer, chosen by
name. The owner adds and removes them at a terminal; an agent can only choose
among the names that already exist.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl import cftokens, cli, mcp  # noqa: E402
from bpctl.cloudflare import CFResponse, CloudflareClient, CloudflareError  # noqa: E402
from bpctl.config import load_cloudflare_credentials  # noqa: E402

ACME = "acmeTOKEN_0123456789abcdef"
GLOBEX = "globexTOKEN_0123456789abcdef"
ZONES = {ACME: ["acme.com", "acme.io"], GLOBEX: ["globex.com"]}


@pytest.fixture
def cf(tmp_path, monkeypatch):
    for var in ("CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "HELLOBP_READ_ONLY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HELLOBP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr("bpctl.config.CF_CONFIG_PATH", tmp_path / "no-cf-config")
    monkeypatch.chdir(tmp_path)
    used = []

    def fake_execute(self, method, path, url, body, summary):
        used.append((self.credentials.api_token, method, path))
        result = [{"name": z} for z in ZONES.get(self.credentials.api_token, [])] if path == "/zones" else {}
        return CFResponse(ok=True, method=method, path=path, status=200, request=summary,
                          body={"success": True, "result": result, "result_info": {"total_pages": 1}})

    monkeypatch.setattr(CloudflareClient, "_execute", fake_execute)
    cftokens.put("acme", ACME, note="Acme Corp")
    cftokens.put("globex", GLOBEX, read_only=True)
    return used


def test_index_never_holds_a_token_and_files_are_private(cf):
    state = cftokens.state_dir()
    index = (state / cftokens.INDEX_NAME).read_text()
    assert ACME not in index and GLOBEX not in index
    assert cftokens.load_index()["default"] == "acme"          # first one saved
    for f in state.iterdir():
        assert f.stat().st_mode & 0o777 == 0o600


def test_profile_is_chosen_by_name_argument_or_env(cf, monkeypatch):
    assert load_cloudflare_credentials(profile="globex").api_token == GLOBEX
    monkeypatch.setenv("HELLOBP_CF_PROFILE", "globex")
    assert load_cloudflare_credentials().api_token == GLOBEX
    # an explicit token still wins over everything
    assert load_cloudflare_credentials(api_token="explicitTOKEN_000000000000").api_token.startswith("explicit")


def test_unknown_profile_is_an_error_not_a_silent_fallback(cf):
    creds = load_cloudflare_credentials(profile="initech")
    assert creds.api_token == "" and "acme, globex" in creds.problem
    with pytest.raises(SystemExit):
        creds.require()


def test_default_profile_is_used_when_none_is_named(cf):
    # Once profiles are saved they are the whole list: see the account-file,
    # environment and ~/.cloudflare/config tests at the end of this file.
    assert load_cloudflare_credentials().api_token == ACME


def test_read_only_profile_refuses_live_writes(cf):
    creds = load_cloudflare_credentials(profile="globex")
    assert creds.read_only
    with pytest.raises(CloudflareError) as info:
        CloudflareClient(creds, live=True).call("POST", "/zones/z/dns_records", body={"type": "A"})
    assert info.value.code == "WriteBlocked"
    assert cf == []


def test_account_read_only_also_locks_a_chosen_profile(cf, tmp_path):
    account = tmp_path / "acct.json"
    account.write_text(json.dumps({"read_only": True}))
    assert load_cloudflare_credentials(config_path=str(account), profile="acme").read_only


@pytest.mark.parametrize("action", ["add", "remove", "default", "lock", "unlock"])
def test_changing_profiles_needs_a_person_at_a_terminal(cf, monkeypatch, capsys, action):
    monkeypatch.setattr(cftokens, "open_tty", lambda: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO("newTOKEN_0123456789abcdef\n"))
    before = (cftokens.state_dir() / cftokens.INDEX_NAME).read_text()
    assert cli.main(["cf-token", action, "acme"]) != 0
    assert "terminal" in capsys.readouterr().out
    assert (cftokens.state_dir() / cftokens.INDEX_NAME).read_text() == before
    assert cftokens.get_token("acme") == ACME


class _Tty(io.StringIO):
    """A terminal: what the person types (`typed`) is read; prompts go to the buffer."""

    def __init__(self, typed=""):
        super().__init__()
        self._typed = io.StringIO(typed)

    def readline(self, *a):
        return self._typed.readline(*a)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_owner_can_add_check_and_remove(cf, monkeypatch):
    ZONES["initechTOKEN_0123456789abcdef"] = ["initech.com"]
    tty = _Tty()
    monkeypatch.setattr(cftokens, "open_tty", lambda: tty)
    monkeypatch.setattr(sys, "stdin", io.StringIO("initechTOKEN_0123456789abcdef\n"))
    assert cli.main(["cf-token", "add", "initech", "--note", "Initech"]) == 0
    assert "1 zone(s): initech.com" in tty.getvalue()
    assert cftokens.get_token("initech") == "initechTOKEN_0123456789abcdef"
    monkeypatch.setattr(cftokens, "open_tty", lambda: _Tty("wrong-name\n"))
    assert cli.main(["cf-token", "remove", "initech"]) != 0          # must type the exact name
    assert "initech" in cftokens.names()
    monkeypatch.setattr(cftokens, "open_tty", lambda: _Tty("initech\n"))
    assert cli.main(["cf-token", "remove", "initech"]) == 0
    assert "initech" not in cftokens.names()


def test_a_rejected_token_is_not_saved(cf, monkeypatch):
    def reject(self, *a, **k):
        raise CloudflareError("Invalid API Token", status=401, code=1000)
    monkeypatch.setattr(CloudflareClient, "call", reject)
    monkeypatch.setattr(cftokens, "open_tty", lambda: _Tty())
    monkeypatch.setattr(sys, "stdin", io.StringIO("badTOKEN_0123456789abcdefgh\n"))
    assert cli.main(["cf-token", "add", "bad"]) != 0
    assert "bad" not in cftokens.names()


def test_keychain_store_keeps_the_token_out_of_argv(cf, monkeypatch):
    calls = []

    class Done:
        def __init__(self, out=""):
            self.returncode, self.stdout, self.stderr = 0, out, ""

    def fake_run(argv, input=None, **kw):
        calls.append((argv, input))
        return Done(ACME if "find-generic-password" in argv else "")

    monkeypatch.setattr(cftokens.subprocess, "run", fake_run)
    cftokens.put("kc", ACME, store="keychain")
    assert all(ACME not in " ".join(argv) for argv, _ in calls)
    assert any(input and ACME in input for _, input in calls)          # via stdin instead
    assert ACME not in (cftokens.state_dir() / cftokens.INDEX_NAME).read_text()


# ── MCP ──────────────────────────────────────────────────────────────────────

def _call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"])


def test_agent_picks_a_profile_by_name_and_the_token_never_shows(cf):
    server = mcp.Server(allow_live=True)
    found = _call(server, "cloudflare_profiles", zone="globex.com")
    assert found["matches"] == ["globex"]
    assert ACME not in json.dumps(found) and GLOBEX not in json.dumps(found)
    _call(server, "cloudflare_call", method="GET", path="/zones", profile="globex")
    assert cf[-1][0] == GLOBEX


def test_a_yes_for_one_profile_does_not_run_on_another(cf):
    server = mcp.Server(allow_live=True)
    args = dict(method="POST", path="/zones/z/dns_records", body={"type": "TXT"})
    preview = _call(server, "cloudflare_call", profile="acme", **args)
    assert preview["cloudflare_profile"] == "acme"
    other = _call(server, "cloudflare_call", profile="globex", confirm_token=preview["confirm_token"], **args)
    assert other["ok"] is False
    assert [c for c in cf if c[1] == "POST"] == []


def test_a_pinned_connector_ignores_other_names(cf):
    server = mcp.Server(allow_live=True, cf_profile="acme")
    refused = _call(server, "cloudflare_call", method="GET", path="/zones", profile="globex")
    assert "pinned" in refused["error"] and cf == []
    assert [p["name"] for p in _call(server, "cloudflare_profiles")["profiles"]] == ["acme"]
    _call(server, "cloudflare_call", method="GET", path="/zones")
    assert cf[-1][0] == ACME


def test_unknown_profile_through_mcp_sends_nothing(cf):
    out = _call(mcp.Server(), "cloudflare_call", method="GET", path="/zones", profile="initech")
    assert out["ok"] is False and "acme, globex" in out["error"] and cf == []


def test_token_files_are_not_offered_as_byteplus_accounts(tmp_path, monkeypatch):
    from bpctl import config
    for name in ("acme.json", "cloudflare-profiles.json", "cloudflare-tokens.json", ".hidden.json"):
        (tmp_path / name).write_text("{}")
    monkeypatch.setattr(config, "PROFILE_DIR", tmp_path)
    assert [p.name for p in config.account_files()] == ["acme.json"]


@pytest.mark.parametrize("argv, expected", [
    (["--config", "a.json", "whoami"], ["whoami", "--config", "a.json"]),
    (["--config=a.json", "--json", "call", "cdn", "X"], ["call", "cdn", "X", "--config=a.json", "--json"]),
    (["call", "cdn", "X", "--config", "a.json"], ["call", "cdn", "X", "--config", "a.json"]),
    (["--version"], ["--version"]),
])
def test_shared_options_work_before_the_subcommand(argv, expected):
    assert cli._options_after_command(argv) == expected



# ── the real terminal, not a stand-in ────────────────────────────────────────
# The tests above replace open_tty(). These run it for real: once in a child
# that owns a pseudo-terminal, as a person at a terminal does, and once in a
# child with no controlling terminal, as an agent's shell or an MCP server is.

SCRIPTS = str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts")
CHILD = (
    "import sys; sys.path.insert(0, %r)\n"
    "from bpctl import cftokens\n"
    "t = cftokens.open_tty()\n"
    "if t is None:\n"
    "    print('NO-TTY', flush=True)\n"
    "else:\n"
    "    t.write('prompt> '); t.flush()\n"
    "    print('GOT:' + t.readline().strip(), flush=True)\n"
) % SCRIPTS


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_open_tty_works_on_a_real_terminal():
    import os
    import pty
    import time

    pid, master = pty.fork()
    if pid == 0:                                    # child: owns the pty as its controlling terminal
        os.execvp(sys.executable, [sys.executable, "-c", CHILD])
    out = b""
    deadline = time.time() + 10
    while b"prompt> " not in out and time.time() < deadline:
        out += os.read(master, 1024)
    os.write(master, b"owner-typed\n")
    while b"GOT:" not in out and b"NO-TTY" not in out and time.time() < deadline:
        try:
            out += os.read(master, 1024)
        except OSError:
            break
    os.waitpid(pid, 0)
    assert b"NO-TTY" not in out, out
    assert b"GOT:owner-typed" in out, out


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_open_tty_refuses_without_a_controlling_terminal():
    import subprocess
    r = subprocess.run([sys.executable, "-c", CHILD], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, start_new_session=True, timeout=20)
    assert r.stdout.strip() == "NO-TTY", r


# ── saved profiles are the only tokens in play ───────────────────────────────

def test_a_stray_env_token_never_beats_the_saved_profiles(cf, monkeypatch):
    monkeypatch.setenv("CF_API_TOKEN", "leftover-edit-everything-token")
    creds = load_cloudflare_credentials()
    assert creds.api_token == ACME                       # the default profile
    assert creds.ignored == ["env"]


def test_a_stray_cloudflare_config_file_is_ignored_too(cf, tmp_path, monkeypatch):
    stray = tmp_path / "cf-config"
    stray.write_text(json.dumps({"api_token": "leftover-file-token"}))
    monkeypatch.setattr("bpctl.config.CF_CONFIG_PATH", stray)
    creds = load_cloudflare_credentials()
    assert creds.api_token == ACME and creds.ignored == [str(stray)]


def test_no_default_profile_means_choose_one_not_fall_back_to_env(cf, monkeypatch):
    index = cftokens.load_index()
    index["default"] = None
    cftokens.save_index(index)
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "leftover")
    creds = load_cloudflare_credentials()
    assert not creds.api_token and "--cf-profile" in creds.problem


def test_env_token_still_works_when_nothing_is_saved(tmp_path, monkeypatch):
    monkeypatch.setattr("bpctl.config.CF_CONFIG_PATH", tmp_path / "none")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "only-token")
    assert load_cloudflare_credentials().api_token == "only-token"


def test_a_token_in_an_account_file_is_ignored_once_profiles_are_saved(cf, tmp_path):
    acct = tmp_path / "acct.json"
    acct.write_text(json.dumps({"access_key": "a", "secret_key": "b", "cloudflare": {"api_token": "file-token"}}))
    creds = load_cloudflare_credentials(config_path=str(acct))
    assert creds.api_token == ACME and creds.ignored == [str(acct)]


# ── --all / --out ─────────────────────────────────────────────────────────────

def test_cf_all_follows_pages_and_out_saves_only_inside_the_folder(cf, tmp_path, monkeypatch, capsys):
    pages = {"1": [{"name": "a"}, {"name": "b"}], "2": [{"name": "c"}]}

    def fake_execute(self, method, path, url, body, summary):
        from urllib.parse import parse_qs, urlsplit
        page = parse_qs(urlsplit(url).query).get("page", ["1"])[0]
        return CFResponse(ok=True, method=method, path=path, status=200, request=summary,
                          body={"success": True, "result": pages[page], "result_info": {"total_pages": 2}})

    monkeypatch.setattr(CloudflareClient, "_execute", fake_execute)
    assert cli.main(["cf", "get", "/zones/z/dns_records", "--all", "--out", "raw/dns.json"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["items"] == 3 and receipt["pages"] == 2
    assert [r["name"] for r in json.loads((tmp_path / "raw" / "dns.json").read_text())] == ["a", "b", "c"]
    assert cli.main(["cf", "get", "/zones", "--out", "../escape.json"]) == 1
    assert "inside the current folder" in json.loads(capsys.readouterr().out)["error"]
    assert not (tmp_path.parent / "escape.json").exists()
