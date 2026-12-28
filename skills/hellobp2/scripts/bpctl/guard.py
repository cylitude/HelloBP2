"""
guard.py — the write policy shared by every surface (CLI and MCP server).

The CLI's `--live` flag and the MCP server's launch flags decide whether a
write *may* go out. This module decides whether it *can*, and records it when
it does. It sits below both surfaces, inside the clients, so neither can route
around it.

Three controls, all owned by whoever configures the machine — never by the
agent's tool arguments:

* **Read-only kill switch.** ``HELLOBP_READ_ONLY=1`` in the environment, or
  ``"read_only": true`` in an account file, refuses every live write for that
  process or that account, whatever flags are passed. Use it for an account
  you only ever want to inspect, and for test runs.
* **Connector-only lock.** ``"live_writes": "connector"`` in an account file
  refuses every live write for that account *except* from the HelloBP MCP
  connector's own process (and the migration run it starts, which carries a
  single-use grant bound to the approved plan). An agent with a shell next to
  the connector — Doubao Work's, say — then cannot change anything by running
  ``bpctl ... --live`` itself: only the connector's preview-and-yes path can.
  This guards against an agent that ignores its instructions, not against one
  that sets out to defeat it: every process of the same user can read the
  same files.
* **Destructive classification.** Deletes, stops, disables, unbinds and
  restores are named here so a surface can require a separate opt-in for them.
  The MCP server does; the CLI shows it in its dry-run output.
* **Audit log.** Every live write, successful or not, is appended to
  ``~/.hellobp/audit.jsonl`` (override with ``HELLOBP_AUDIT_LOG``). Secret
  fields are redacted before they are written; the full payload's SHA-256 is
  kept so an entry can still be matched to the request that produced it.

Stdlib only.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

AUDIT_ENV = "HELLOBP_AUDIT_LOG"
READ_ONLY_ENV = "HELLOBP_READ_ONLY"
GRANT_ENV = "HELLOBP_CONNECTOR_GRANT"
CONNECTOR_ONLY_VALUE = "connector"      # "live_writes": "connector" in an account file
GRANT_TTL_S = 120

# True in the MCP connector's process, and in a migration run that redeemed
# the connector's grant. Nothing else sets it.
_connector_process = False
DEFAULT_AUDIT_PATH = Path.home() / ".hellobp" / "audit.jsonl"

_TRUTHY = ("1", "true", "yes", "on")

# Action names that remove, stop, or roll back something that exists. Matched
# against the action name, after any product prefix. `Delete` anywhere catches
# BatchDeleteCustomLine and DeleteMultiKeys; `Un[Bb]ind` catches
# FunctionUnBindDomains, whose verb hides behind the product noun.
_DESTRUCTIVE = re.compile(r"Delete|^Stop|^Disable|^Untag|^Restore|Un[Bb]ind")

# Payload keys whose values must never reach the audit log.
_SECRET_KEY = re.compile(
    r"(?i)(private.?key|secret|password|passwd|passphrase|token|credential|authorization|signature)"
)
# Edge Function environment variables and Edge KV values are free-form user
# data and routinely hold secrets; their `Value` field is redacted too.
_SECRET_VALUE_ACTIONS = re.compile(r"Env|KeyValue")


class WriteBlocked(RuntimeError):
    """A live write was refused by policy. Nothing was sent."""

    def __init__(self, message: str, *, hint: str | None = None):
        super().__init__(message)
        self.hint = hint


def truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in _TRUTHY


def env_read_only() -> bool:
    return truthy(os.environ.get(READ_ONLY_ENV))


def is_destructive(action: str) -> bool:
    return bool(_DESTRUCTIVE.search(action or ""))


def is_destructive_method(method: str) -> bool:
    return (method or "").upper() == "DELETE"


def mark_connector_process() -> None:
    """Called by the MCP server at start-up, and by a migration run that
    redeemed a grant. Lets this process write to a connector-only account."""
    global _connector_process
    _connector_process = True


def in_connector_process() -> bool:
    return _connector_process


def _grants_dir() -> Path:
    override = os.environ.get("HELLOBP_STATE_DIR", "").strip()
    base = Path(override).expanduser() if override else Path.home() / ".hellobp"
    return base / "grants"


def issue_grant(scope: dict, *, ttl: int = GRANT_TTL_S) -> str:
    """A single-use grant for one child process of the connector, bound to
    `scope` (the migration folder and the approved plan's digest). Only its
    hash is written down; the value travels in the child's environment."""
    token = secrets.token_hex(24)
    folder = _grants_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (hashlib.sha256(token.encode()).hexdigest() + ".json")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"scope": scope, "expires": time.time() + ttl}, fh)
    return token


def redeem_grant(token: str, scope: dict) -> bool:
    """Consume a grant. True, and this process may write to a connector-only
    account, only if it exists, has not expired and matches `scope`."""
    if not token:
        return False
    path = _grants_dir() / (hashlib.sha256(token.encode()).hexdigest() + ".json")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        path.unlink()
    except (OSError, ValueError):
        return False
    if record.get("expires", 0) < time.time() or record.get("scope") != scope:
        return False
    mark_connector_process()
    return True


def enforce_live_write(credentials, *, what: str) -> None:
    """Raise ``WriteBlocked`` if this process or account may not write."""
    if env_read_only():
        raise WriteBlocked(
            f"{what} refused: {READ_ONLY_ENV} is set, so this process is read-only. "
            "Nothing was sent.",
            hint=f"Unset {READ_ONLY_ENV} to allow writes. Only the person who set it should.",
        )
    if getattr(credentials, "read_only", False):
        source = getattr(credentials, "read_only_source", None) or "the account file"
        raise WriteBlocked(
            f"{what} refused: the account is marked read-only in {source}. Nothing was sent.",
            hint='Remove "read_only": true from that file to allow writes. Only its owner should.',
        )
    if getattr(credentials, "connector_only", False) and not _connector_process:
        source = getattr(credentials, "connector_only_source", None) or "the account file"
        raise WriteBlocked(
            f"{what} refused: this account only accepts changes made through the HelloBP "
            f"connector ({source} sets \"live_writes\": \"connector\"). Nothing was sent.",
            hint="Use the connector's tools (byteplus_call, cloudflare_call, migration_apply), which "
                 "preview first and need the user's yes. Do not run bpctl in a shell to get around "
                 "this; only the account's owner can change that file.",
        )


# ── Audit ────────────────────────────────────────────────────────────────────

def redact(value, *, action: str = ""):
    """A deep copy of ``value`` with secret fields replaced by a marker."""
    secret_values = bool(_SECRET_VALUE_ACTIONS.search(action or ""))

    def walk(node):
        if isinstance(node, dict):
            out = {}
            for key, item in node.items():
                if _SECRET_KEY.search(str(key)) or (secret_values and str(key) == "Value"):
                    out[key] = "[redacted]"
                else:
                    out[key] = walk(item)
            return out
        if isinstance(node, list):
            return [walk(item) for item in node]
        return node

    return walk(value)


# Private keys come back in API *responses* (CertificateGetInstance returns the
# key it generated). Output must never show one: an agent's stdout is its
# transcript. Keys named like a private key, and any string holding a PEM
# private-key block, are replaced wherever they appear.
_PRIVATE_KEY_NAME = re.compile(r"(?i)^(private.?key|encrypt.?key|privkey)$")
_PEM_PRIVATE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
PRIVATE_KEY_MARKER = "[private key removed by bpctl]"


def strip_private_keys(value):
    """A deep copy of ``value`` with every private key removed. For output."""
    if isinstance(value, dict):
        return {k: (PRIVATE_KEY_MARKER if _PRIVATE_KEY_NAME.match(str(k)) and v else strip_private_keys(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [strip_private_keys(v) for v in value]
    if isinstance(value, str) and "PRIVATE KEY" in value:
        return _PEM_PRIVATE.sub(PRIVATE_KEY_MARKER, value)
    return value


def payload_digest(payload) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def audit_path() -> Path:
    override = os.environ.get(AUDIT_ENV, "").strip()
    return Path(override).expanduser() if override else DEFAULT_AUDIT_PATH


def audit(entry: dict) -> None:
    """
    Append one live-write record. Never raises: an audit failure must not turn
    a write that already happened into an error the caller retries.
    """
    record = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
    record.update(entry)
    path = audit_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except OSError:
        pass


def account_label(credentials) -> str:
    """Identify an account in the audit log without recording its key."""
    key = getattr(credentials, "access_key", "") or getattr(credentials, "api_token", "")
    if not key:
        return "(none)"
    return "sha256:" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
