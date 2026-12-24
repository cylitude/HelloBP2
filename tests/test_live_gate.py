"""The Claude Code hook: every real change asks the user, nothing else does."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "live_gate.py"


def decide(command, raw=None):
    payload = raw if raw is not None else json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": command}})
    out = subprocess.run([sys.executable, str(HOOK)], input=payload,
                         capture_output=True, text=True, timeout=10)
    assert out.returncode == 0, out.stderr
    if not out.stdout.strip():
        return None
    return json.loads(out.stdout)["hookSpecificOutput"]


@pytest.mark.parametrize("command", [
    "bpctl call cdn SubmitRefreshTask -p Type=file -p Urls=https://a.example/x --live",
    "bpctl --live call cdn AddCdnDomain --body '{}'",
    "python3 /Users/x/.claude/plugins/cache/h/skills/hellobp2/scripts/bpctl.py call dns CreateRecord --live",
    "bpctl cf POST /zones/abc/dns_records --body '{}' --live",
    "cd /tmp && bpctl call waf CreateAclRule --body-file rule.json --live",
    "HELLOBP_READ_ONLY=0 bpctl call cdn ListCdnDomains",
    "bpctl mcp --allow-live",
])
def test_real_changes_and_guard_changes_ask(command):
    decision = decide(command)
    assert decision["hookEventName"] == "PreToolUse"
    assert decision["permissionDecision"] == "ask"
    assert decision["permissionDecisionReason"].startswith("HelloBP:")


@pytest.mark.parametrize("command", [
    "bpctl call cdn ListCdnDomains --config /Users/x/.hellobp/personal.json",
    "bpctl call cdn AddCdnDomain --body '{}'",           # preview only
    "bpctl whoami",
    "bpctl cf-token which example.com",
    "echo --live",                                       # not bpctl
    "bpctl call cdn X --lively",                         # not the flag
    "ls /opt/bpctl-old",                                 # a path, not the tool
])
def test_everything_else_is_left_to_claude_code(command):
    assert decide(command) is None


def test_a_mere_mention_still_asks():
    # The hook reads text, not intent. A spare prompt is the safe side of that trade.
    assert decide("git commit -m 'document bpctl --live'")["permissionDecision"] == "ask"


def test_the_hook_never_allows_or_denies():
    source = HOOK.read_text()
    assert '"allow"' not in source and '"deny"' not in source


def test_unreadable_input_still_asks():
    assert decide(None, raw="not json at all: bpctl x --live")["permissionDecision"] == "ask"
    assert decide(None, raw="") is None


def test_the_plugin_wires_the_hook_to_every_shell_command():
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]
    (entry,) = hooks["PreToolUse"]
    assert entry["matcher"] == "Bash"
    (hook,) = entry["hooks"]
    assert "${CLAUDE_PLUGIN_ROOT}/hooks/live_gate.py" in hook["command"]


def test_plugin_version_matches_bpctl():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    cli = (ROOT / "skills" / "hellobp2" / "scripts" / "bpctl" / "cli.py").read_text()
    assert f'VERSION = "{plugin["version"]}"' in cli
