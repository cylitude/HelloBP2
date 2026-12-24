#!/usr/bin/env python3
"""Claude Code PreToolUse hook: a real change always asks the user first.

The skills pre-approve `bpctl` so reads and previews run without a prompt. That
pre-approval also covers `bpctl ... --live`, which changes a real BytePlus or
Cloudflare account. This hook takes those commands back out: whenever a Bash
command runs bpctl with `--live`, or tries to change HelloBP's own safety
settings, Claude Code shows its permission prompt and waits for the user.

It only ever asks. It never approves anything and never blocks a command
outright, so it cannot widen what an agent may do. If it cannot read its input,
it falls back to looking at the raw text, so a malformed event still asks.
"""

import json
import re
import sys

BPCTL = re.compile(r"(?<![\w.-])bpctl(?:\.py)?(?![\w-])")
LIVE = re.compile(r"(?<![\w-])--live(?![\w-])")
# Changing these turns a guard off, so the user decides.
GUARD_SETTINGS = re.compile(
    r"HELLOBP_(?:READ_ONLY|STATE_DIR|CF_STORE)\s*=|--allow-(?:live|destructive)"
)


def command_of(raw: str) -> str:
    try:
        event = json.loads(raw)
    except ValueError:
        return raw
    if not isinstance(event, dict):
        return raw
    tool_input = event.get("tool_input")
    if isinstance(tool_input, dict) and isinstance(tool_input.get("command"), str):
        return tool_input["command"]
    return raw


def reason_for(command: str):
    if not BPCTL.search(command):
        return None
    if LIVE.search(command):
        return ("HelloBP: this command uses --live, so it changes a real "
                "BytePlus or Cloudflare account. Check the preview before you approve.")
    if GUARD_SETTINGS.search(command):
        return ("HelloBP: this command touches HelloBP's safety settings "
                "(read-only lock, state folder or write flags).")
    return None


def main() -> int:
    command = command_of(sys.stdin.read())
    reason = reason_for(command)
    if reason:
        json.dump({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        }, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
