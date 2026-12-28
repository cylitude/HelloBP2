"""
config.py — credential and mode resolution.

Design rules, in priority order:

1. **Secrets never appear in output.** Every rendering path here masks. An
   agent driving bpctl will happily echo whatever it is given, so the tool must
   make leaking hard rather than trusting the caller.
2. **Environment variables come first.** Agents run in ephemeral shells; a file
   on disk is the fallback, not the interface.
3. **Writes are opt-in.** Dry-run is the default in every code path. Live mode
   requires an explicit flag or environment variable, never a config-file
   setting that someone forgot they turned on.

Resolution order (first hit wins, per field):

    explicit argument  →  BYTEPLUS_* env var  →  ~/.byteplus/config  →  ./bpctl.json

``~/.byteplus/config`` is the path the official BytePlus SDK already reads, so
an environment set up for the SDK works here with no extra steps.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .services import DEFAULT_REGION

SDK_CONFIG_PATH = Path.home() / ".byteplus" / "config"
CF_CONFIG_PATH = Path.home() / ".cloudflare" / "config"
LOCAL_CONFIG_NAME = "bpctl.json"
# Where per-account credential files live; see CREDENTIALS.md.
PROFILE_DIR = Path.home() / ".hellobp"
# bpctl's own files in that folder, which are not BytePlus accounts.
_NOT_ACCOUNTS = {"cloudflare-profiles.json", "cloudflare-tokens.json"}


def account_files() -> list:
    """BytePlus account files under PROFILE_DIR, by path, sorted."""
    if not PROFILE_DIR.is_dir():
        return []
    return sorted(p for p in PROFILE_DIR.glob("*.json")
                  if p.name not in _NOT_ACCOUNTS and not p.name.startswith("."))

# The official SDK reads BYTEPLUS_ACCESSKEY / BYTEPLUS_SECRETKEY. The
# underscored spellings are what people actually type. Accept both.
_ACCESS_KEY_VARS = ("BYTEPLUS_ACCESS_KEY", "BYTEPLUS_ACCESSKEY")
_SECRET_KEY_VARS = ("BYTEPLUS_SECRET_KEY", "BYTEPLUS_SECRETKEY")
_TOKEN_VARS = ("BYTEPLUS_SESSION_TOKEN", "BYTEPLUS_SECURITY_TOKEN")
# Cloudflare uses a plain bearer token, so there is no signing to get wrong —
# but the token still must never reach argv, a shell history, or a transcript.
# Resolving it from a file is the whole point of routing CF through bpctl.
_CF_TOKEN_VARS = ("CLOUDFLARE_API_TOKEN", "CF_API_TOKEN")


def _first_env(names: tuple) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value and value.strip():
            return value.strip()
    return None


def _flag(value) -> bool:
    """
    The read-only flag fails closed: once the key is present, anything other
    than a clear "no" counts as yes. A typo such as "ture" must not leave an
    account writable that its owner meant to lock.
    """
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("0", "false", "no", "off", "")


def _load_json(path: Path) -> dict:
    try:
        if path.is_file():
            with path.open(encoding="utf-8") as handle:
                data = json.load(handle)
                return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        # A malformed or unreadable config file must not take the tool down;
        # the caller gets a clear "credentials missing" error instead.
        pass
    return {}


def mask(secret: str | None) -> str:
    """Render a secret safely. Short values are hidden entirely, never hinted at."""
    if not secret:
        return "(not set)"
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"


@dataclass
class Credentials:
    access_key: str = ""
    secret_key: str = ""
    region: str = DEFAULT_REGION
    session_token: str | None = None
    # Set by "read_only": true in the account file. Enforced by guard.py on
    # every live write, whatever flags the caller passes.
    read_only: bool = False
    read_only_source: str | None = None
    # Set by "live_writes": "connector": live writes only from the MCP connector.
    connector_only: bool = False
    connector_only_source: str | None = None
    # Where each value came from, for `bpctl whoami`. Diagnosing "wrong
    # account" is otherwise guesswork when several sources are in play.
    sources: dict = None

    def __post_init__(self):
        if self.sources is None:
            self.sources = {}

    @property
    def complete(self) -> bool:
        return bool(self.access_key and self.secret_key)

    def require(self) -> None:
        if self.complete:
            return
        missing = []
        if not self.access_key:
            missing.append("access key")
        if not self.secret_key:
            missing.append("secret key")
        # Lead with the per-account file: it is the shape that survives having
        # more than one customer's keys on a machine, and an env export leaks
        # into every process started from that shell.
        profiles = account_files()
        if profiles:
            available = "\n".join(f"    --config {p}" for p in profiles)
            found = f"Account files already on this machine:\n{available}\n\n"
        else:
            found = (
                f"Create one per account under {PROFILE_DIR}/ as\n"
                '    {"access_key": "...", "secret_key": "...", "region": "singapore"}\n'
                "\n"
            )
        raise SystemExit(
            f"bpctl: missing BytePlus {' and '.join(missing)}.\n"
            "\n"
            "Name the account you mean:\n"
            "    bpctl <command> --config <account file>\n"
            "\n"
            f"{found}"
            f"Alternatives: $BYTEPLUS_ACCESS_KEY / $BYTEPLUS_SECRET_KEY, or "
            f"{SDK_CONFIG_PATH} as {{\"ak\": \"...\", \"sk\": \"...\"}} — both apply to "
            "every command, so with several accounts configured they are the "
            "ones that write to the wrong customer. See CREDENTIALS.md."
        )

    def describe(self) -> str:
        lines = [
            f"  access key : {mask(self.access_key)}   [{self.sources.get('access_key', '-')}]",
            f"  secret key : {mask(self.secret_key)}   [{self.sources.get('secret_key', '-')}]",
            f"  region     : {self.region}   [{self.sources.get('region', 'default')}]",
        ]
        if self.read_only:
            lines.append(f"  read-only  : yes   [{self.read_only_source}]")
        if self.session_token:
            lines.append(
                f"  sts token  : {mask(self.session_token)}   "
                f"[{self.sources.get('session_token', '-')}]"
            )
        return "\n".join(lines)


def load_credentials(
    *,
    access_key: str | None = None,
    secret_key: str | None = None,
    region: str | None = None,
    config_path: str | None = None,
) -> Credentials:
    """
    Resolve credentials from arguments, environment, and config files.

    Values are resolved per-field, so an access key from the environment can be
    paired with a region from a config file. Whitespace is stripped from every
    credential field — a trailing newline from a copy-paste is otherwise an
    unexplainable 401.
    """
    creds = Credentials()

    explicit = {
        "access_key": (access_key or "").strip() or None,
        "secret_key": (secret_key or "").strip() or None,
        "region": (region or "").strip() or None,
    }

    env = {
        "access_key": _first_env(_ACCESS_KEY_VARS),
        "secret_key": _first_env(_SECRET_KEY_VARS),
        "region": _first_env(("BYTEPLUS_REGION",)),
        "session_token": _first_env(_TOKEN_VARS),
    }

    sdk_file = _load_json(SDK_CONFIG_PATH)
    from_sdk = {
        "access_key": (sdk_file.get("ak") or sdk_file.get("access_key") or "").strip() or None,
        "secret_key": (sdk_file.get("sk") or sdk_file.get("secret_key") or "").strip() or None,
        "region": (sdk_file.get("region") or "").strip() or None,
    }

    local_path = Path(config_path) if config_path else Path.cwd() / LOCAL_CONFIG_NAME
    local_file = _load_json(local_path)
    # Accept both a flat shape and HelloBP v1's nested {"byteplus": {...}} shape,
    # so an existing v1 config.json can be pointed at with --config.
    nested = local_file.get("byteplus") if isinstance(local_file.get("byteplus"), dict) else {}
    from_local = {
        "access_key": (
            local_file.get("access_key") or nested.get("access_key") or ""
        ).strip() or None,
        "secret_key": (
            local_file.get("secret_key") or nested.get("secret_key") or ""
        ).strip() or None,
        "region": (local_file.get("region") or nested.get("region") or "").strip() or None,
    }

    # A config file the caller *named* outranks the ambient ones. Anything else
    # silently runs against whichever account ~/.byteplus/config happens to hold
    # — and with several customers' keys around, that deploys to the wrong
    # account while looking like it obeyed you. An unnamed ./bpctl.json stays
    # last, where it is a convenience rather than an instruction.
    if config_path:
        layers = [
            ("argument", explicit),
            (str(local_path), from_local),
            ("env", env),
            (str(SDK_CONFIG_PATH), from_sdk),
        ]
    else:
        layers = [
            ("argument", explicit),
            ("env", env),
            (str(SDK_CONFIG_PATH), from_sdk),
            (str(local_path), from_local),
        ]

    for field_name in ("access_key", "secret_key", "region", "session_token"):
        for origin, layer in layers:
            value = layer.get(field_name)
            if value:
                setattr(creds, field_name, value)
                creds.sources[field_name] = origin
                break

    if not creds.region:
        creds.region = DEFAULT_REGION
        creds.sources["region"] = "default"

    if _flag(local_file.get("read_only")) or _flag(nested.get("read_only")):
        creds.read_only = True
        creds.read_only_source = str(local_path)
    if connector_only_in(local_file):
        creds.connector_only, creds.connector_only_source = True, str(local_path)

    return creds


def connector_only_in(account: dict) -> bool:
    """`"live_writes": "connector"` in an account file."""
    return str(account.get("live_writes") or "").strip().lower() == "connector"


@dataclass
class CloudflareCredentials:
    api_token: str = ""
    sources: dict = None
    read_only: bool = False
    read_only_source: str | None = None
    connector_only: bool = False
    connector_only_source: str | None = None
    profile: str | None = None
    problem: str | None = None
    ignored: list = None          # ambient tokens skipped because profiles are saved

    def __post_init__(self):
        if self.sources is None:
            self.sources = {}

    @property
    def complete(self) -> bool:
        return bool(self.api_token)

    def require(self) -> None:
        if self.problem:
            raise SystemExit(f"bpctl: {self.problem}")
        if self.complete:
            return
        raise SystemExit(
            "bpctl: missing Cloudflare API token.\n"
            "\n"
            "Set it in the environment:\n"
            "    export CLOUDFLARE_API_TOKEN=...\n"
            "\n"
            f"or write {CF_CONFIG_PATH} as {{\"api_token\": \"...\"}}.\n"
            "\n"
            "or, for several tokens, save each under a name (in a terminal):\n"
            "    bpctl cf-token add <name>\n"
            "and pick one with --cf-profile <name>.\n"
            "\n"
            "Create one at https://dash.cloudflare.com/profile/api-tokens.\n"
            "Scope it to the zones you need: Zone:DNS:Edit is enough to publish\n"
            "DCV validation records; Zone:Read plus Zone Settings:Read covers\n"
            "migration extraction."
        )

    def describe(self) -> str:
        if self.problem:
            return f"  api token  : -   [{self.problem}]"
        return f"  api token  : {mask(self.api_token)}   [{self.sources.get('api_token', '-')}]"


def load_cloudflare_credentials(*, api_token: str | None = None, config_path: str | None = None,
                                profile: str | None = None):
    """
    Resolve a Cloudflare token.

    A named profile (``profile`` or $HELLOBP_CF_PROFILE) wins over everything
    but an explicit token. Otherwise: argument -> account file / env /
    ~/.cloudflare/config (as before) -> the default saved profile.
    """
    from . import cftokens

    local_name = Path(config_path) if config_path else Path.cwd() / LOCAL_CONFIG_NAME
    local_file = _load_json(local_name)
    nested = local_file.get("cloudflare") if isinstance(local_file.get("cloudflare"), dict) else {}
    account_read_only = _flag(local_file.get("read_only")) or _flag(nested.get("read_only"))
    account_connector_only = connector_only_in(local_file)

    def from_profile(name: str, origin: str) -> CloudflareCredentials:
        creds = CloudflareCredentials(profile=name)
        meta = cftokens.info(name)
        if meta is None:
            known = ", ".join(cftokens.names()) or "none saved yet"
            creds.problem = f"no Cloudflare profile named {name!r} (saved profiles: {known})"
            return creds
        token = cftokens.get_token(name)
        if not token:
            creds.problem = f"Cloudflare profile {name!r} has no readable token; re-add it with `bpctl cf-token add {name}`"
            return creds
        creds.api_token = token
        creds.sources["api_token"] = f"profile {name} ({origin})"
        if _flag(meta.get("read_only")):
            creds.read_only, creds.read_only_source = True, f"Cloudflare profile {name}"
        if _flag(meta.get("connector_only")):
            creds.connector_only, creds.connector_only_source = True, f"Cloudflare profile {name}"
        if account_read_only:
            creds.read_only, creds.read_only_source = True, str(local_name)
        if account_connector_only:
            creds.connector_only, creds.connector_only_source = True, str(local_name)
        return creds

    explicit = (api_token or "").strip() or None
    chosen = (profile or "").strip() or os.environ.get(cftokens.PROFILE_ENV, "").strip() or None
    if chosen and not explicit:
        return from_profile(chosen, "selected" if profile else cftokens.PROFILE_ENV)

    cf_file = _load_json(CF_CONFIG_PATH)

    named = ((nested.get("api_token") or "").strip() or None, str(local_name))
    ambient = [
        (_first_env(_CF_TOKEN_VARS), "env"),
        ((cf_file.get("api_token") or cf_file.get("token") or "").strip() or None, str(CF_CONFIG_PATH)),
    ]
    # Once the owner has saved named tokens, those are the only tokens in play:
    # a token left in the environment or in ~/.cloudflare/config (say, an
    # edit-everything token from some other job) must not quietly win over them.
    # That includes a token typed into an account file: the saved profiles are
    # the whole list.
    if cftokens.names():
        skipped = [origin for value, origin in [*ambient, named] if value]
        ambient, named = [], (None, named[1])
    else:
        skipped = []

    # Same rule as the BytePlus keys: a named config file wins over the ambient
    # ones, so one file per account switches both halves together.
    if config_path:
        candidates = [((api_token or "").strip() or None, "argument"), named, *ambient]
    else:
        candidates = [((api_token or "").strip() or None, "argument"), *ambient, named]

    creds = CloudflareCredentials()
    for value, origin in candidates:
        if value:
            creds.api_token = value
            creds.sources["api_token"] = origin
            break
    if not creds.api_token:
        default = cftokens.load_index()["default"]
        if default:
            chosen_creds = from_profile(default, "default")
            chosen_creds.ignored = skipped
            return chosen_creds
        if cftokens.names():
            creds.problem = ("Cloudflare tokens are saved but none is the default — pass --cf-profile "
                             f"({', '.join(cftokens.names())})")
    creds.ignored = skipped
    # One account file governs both halves: read-only there means read-only
    # on Cloudflare too.
    if account_read_only:
        creds.read_only = True
        creds.read_only_source = str(local_name)
    if account_connector_only:
        creds.connector_only, creds.connector_only_source = True, str(local_name)
    return creds


def resolve_live(flag: bool) -> bool:
    """
    Decide whether writes actually go to BytePlus.

    Live mode is deliberately awkward to enable by accident: an explicit
    ``--live`` flag, or ``BPCTL_LIVE`` set to a clearly affirmative value.
    Anything else — including the string "false" or an empty variable — is
    dry-run.
    """
    if flag:
        return True
    return os.environ.get("BPCTL_LIVE", "").strip().lower() in ("1", "true", "yes", "on")
