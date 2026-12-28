"""
cftokens.py — named Cloudflare tokens, so switching customer is a name, not a file edit.

    bpctl cf-token add acme          # paste the token at a hidden prompt
    bpctl cf-token list --check      # which zones each token can see
    bpctl cf --cf-profile acme get /zones

Token values live in the macOS login Keychain (service ``hellobp-cloudflare``,
one item per name). Where there is no Keychain they go to
``~/.hellobp/cloudflare-tokens.json`` with mode 600. A separate index,
``~/.hellobp/cloudflare-profiles.json``, records names, notes, read-only flags
and the default — never a token value.

Adding, removing, re-flagging or changing the default needs a person at a real
terminal (a readable ``/dev/tty``). An agent's shell has none, and no MCP tool
touches these files: agents may *choose* among the names the owner registered,
never create, delete or unlock one.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

KEYCHAIN_SERVICE = "hellobp-cloudflare"
INDEX_NAME = "cloudflare-profiles.json"
FILE_STORE_NAME = "cloudflare-tokens.json"
PROFILE_ENV = "HELLOBP_CF_PROFILE"
STORE_ENV = "HELLOBP_CF_STORE"          # "file" forces the file store (tests, Linux)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{20,256}$")


class ProfileError(ValueError):
    pass


def state_dir() -> Path:
    override = os.environ.get("HELLOBP_STATE_DIR", "").strip()
    return Path(override).expanduser() if override else Path.home() / ".hellobp"


def _index_path() -> Path:
    return state_dir() / INDEX_NAME


def default_store() -> str:
    if os.environ.get(STORE_ENV, "").strip().lower() == "file":
        return "file"
    return "keychain" if sys.platform == "darwin" and shutil.which("security") else "file"


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise ProfileError(f"{name!r} is not a valid profile name: use letters, digits, '.', '_' or '-'")
    return name


# ── index (no secrets) ───────────────────────────────────────────────────────

def load_index() -> dict:
    try:
        data = json.loads(_index_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    default = data.get("default") if data.get("default") in profiles else None
    return {"default": default, "profiles": profiles}


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, path)


def save_index(index: dict) -> None:
    _write_private(_index_path(), json.dumps(index, indent=2, sort_keys=True) + "\n")


def names() -> list:
    return sorted(load_index()["profiles"])


def info(name: str) -> dict | None:
    return load_index()["profiles"].get(name)


# ── token storage ────────────────────────────────────────────────────────────

def _file_store() -> Path:
    return state_dir() / FILE_STORE_NAME


def _file_tokens() -> dict:
    try:
        data = json.loads(_file_store().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _keychain_get(name: str) -> str | None:
    try:
        out = subprocess.run(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", name, "-w"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


def _keychain_put(name: str, token: str) -> None:
    # `security -i` reads its command from stdin, so the token never appears in
    # a process's argv where `ps` could show it.
    command = f'add-generic-password -U -s {KEYCHAIN_SERVICE} -a {name} -w "{token}"\n'
    out = subprocess.run(["security", "-i"], input=command, capture_output=True, text=True, timeout=15)
    if out.returncode != 0 or _keychain_get(name) != token:
        raise ProfileError("could not save the token to the macOS Keychain (is the login keychain unlocked?)")


def _keychain_delete(name: str) -> None:
    subprocess.run(["security", "delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", name],
                   capture_output=True, timeout=15)


def get_token(name: str) -> str | None:
    meta = info(name)
    if meta is None:
        return None
    if meta.get("store") == "keychain":
        return _keychain_get(name)
    return (_file_tokens().get(name) or "").strip() or None


def put(name: str, token: str, *, read_only: bool = False, note: str = "", store: str | None = None) -> dict:
    name = check_name(name)
    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise ProfileError("that does not look like a Cloudflare API token (20+ letters, digits, '_', '-', '.')")
    store = store or default_store()
    if store == "keychain":
        _keychain_put(name, token)
    else:
        tokens = _file_tokens()
        tokens[name] = token
        _write_private(_file_store(), json.dumps(tokens, indent=2, sort_keys=True) + "\n")
    index = load_index()
    old = index["profiles"].get(name, {})
    if old.get("store") and old.get("store") != store:
        _drop_value(name, old["store"])
    index["profiles"][name] = {
        "store": store,
        "read_only": bool(read_only),
        "note": note or old.get("note", ""),
        "added": old.get("added") or time.strftime("%Y-%m-%d"),
        "updated": time.strftime("%Y-%m-%d"),
    }
    if index["default"] is None:
        index["default"] = name
    save_index(index)
    return index["profiles"][name]


def _drop_value(name: str, store: str) -> None:
    if store == "keychain":
        _keychain_delete(name)
    else:
        tokens = _file_tokens()
        if tokens.pop(name, None) is not None:
            _write_private(_file_store(), json.dumps(tokens, indent=2, sort_keys=True) + "\n")


def remove(name: str) -> None:
    index = load_index()
    meta = index["profiles"].pop(name, None)
    if meta is None:
        raise ProfileError(f"no Cloudflare profile named {name!r}")
    _drop_value(name, meta.get("store", "file"))
    if index["default"] == name:
        index["default"] = sorted(index["profiles"])[0] if index["profiles"] else None
    save_index(index)


def update(name: str, *, default: bool | None = None, read_only: bool | None = None,
           connector_only: bool | None = None) -> None:
    index = load_index()
    if name not in index["profiles"]:
        raise ProfileError(f"no Cloudflare profile named {name!r}")
    if default:
        index["default"] = name
    if read_only is not None:
        index["profiles"][name]["read_only"] = bool(read_only)
    if connector_only is not None:
        index["profiles"][name]["connector_only"] = bool(connector_only)
    save_index(index)


# ── the owner-at-a-terminal check ────────────────────────────────────────────

def open_tty():
    """The controlling terminal, or None. Agents' shells and MCP servers have none.

    A terminal can't be opened with plain open(..., "r+"): that asks for a
    seekable file and fails on every tty. Read and write through separate
    unbuffered handles instead.
    """
    import io
    try:
        fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
    except OSError:
        return None
    try:
        pair = io.BufferedRWPair(io.FileIO(fd, "r", closefd=True), io.FileIO(os.dup(fd), "w", closefd=True))
        return io.TextIOWrapper(pair, encoding="utf-8", line_buffering=True)
    except OSError:
        os.close(fd)
        return None


def require_owner(what: str):
    tty = open_tty()
    if tty is None:
        raise ProfileError(
            f"{what} must be run by you in a terminal window, not by an agent. "
            "Open Terminal and run the same command there."
        )
    return tty
