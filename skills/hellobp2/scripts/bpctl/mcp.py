"""
mcp.py — bpctl as a Model Context Protocol server over stdio.

For agents that reach external systems through MCP rather than a shell:
Doubao Work custom connectors (传输类型 STDIO), Claude Desktop, Cursor, and any
other MCP client. Same signing, same clients, same guard as the CLI — this is
a second front door, not a second implementation.

Who decides what
----------------
The person who *configures* the connector decides what it may do. The agent
calling its tools cannot widen that, because none of the controls is a tool
argument:

    --config FILE          which account. Fixed for the life of the server.
    --allow-live           whether confirmed writes may run at all.
    --allow-destructive    whether deletes / stops / disables / unbinds /
                           restores may run, on top of --allow-live.
    HELLOBP_READ_ONLY=1    or "read_only": true in the account file — refuses
                           every write whatever the flags say (guard.py).

``BPCTL_LIVE`` is deliberately ignored here: an environment variable left over
in a shell must not arm a server that an agent drives.

Two-step writes
---------------
With --allow-live, a write still never runs on the first call. The first call
returns a dry-run preview and a ``confirm_token`` bound to that exact request
(service, action, body, query, account) for 10 minutes. Only a second call
carrying the token executes, once. A changed payload needs a new preview. The
signing key and spent tokens persist in ~/.hellobp (HELLOBP_STATE_DIR) so a
"yes" still works when the client restarts the server between turns. The
point is that the human sees the precise request before it is sent — the
server's instructions tell the agent to show the preview and wait for an
explicit yes before using the token.

Protocol
--------
JSON-RPC 2.0, one message per line on stdin/stdout. stdout carries protocol
messages only; diagnostics go to stderr. Implements initialize, ping,
tools/list and tools/call. Stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

from . import guard
from . import probe as probe_mod
from .client import BytePlusError, Client, is_write_action, list_all
from .cloudflare import CloudflareClient, CloudflareError, is_write_method
from . import cftokens
from .config import load_cloudflare_credentials, load_credentials, mask
from .services import SERVICES, resolve

SERVER_NAME = "hellobp2"
# Newest first. A client asking for one of these gets it back; anything else
# gets the newest, and the client decides whether to continue.
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
TOKEN_TTL_SECONDS = 600

INSTRUCTIONS = """\
HelloBP 2.0 — BytePlus CDN, WAF, DNS, GTM and certificates, plus the Cloudflare API, with correct request signing.

Rules:
1. Reads run live. Writes never run on the first call: byteplus_call / cloudflare_call return a dry-run preview and, when this connector allows writes, a confirm_token.
2. Before using a confirm_token, show the user the exact request from the preview and get an explicit yes for that request. "ok" or silence is not a yes. Never chain a preview straight into a confirmed call.
3. A dry run is not a change. Never report something as created, changed or migrated unless a confirmed call returned ok.
4. If a write is refused because the connector does not allow it, say so and stop. Only the person who configured the connector can change that.
5. Never ask for, print or echo a credential. hellobp_status shows which account is in use, masked.
6. Several Cloudflare tokens may be saved under names. Call cloudflare_profiles with the zone to find the one that can see it, then pass that name as `profile` to cloudflare_call. You can choose among saved names only; you cannot add, remove or unlock one.
7. Before writing a config payload, read hellobp_reference topic "gotchas". For a Cloudflare migration, read topic "migrate" first and follow it; report every feature that cannot carry across.
"""


def _log(message: str) -> None:
    sys.stderr.write(f"[hellobp2-mcp] {message}\n")
    sys.stderr.flush()


# ── References ───────────────────────────────────────────────────────────────

def _skill_root() -> Path:
    # .../skills/hellobp2/scripts/bpctl/mcp.py -> .../skills/hellobp2
    return Path(__file__).resolve().parent.parent.parent


def reference_topics() -> dict:
    root = _skill_root()
    migrate = root.parent / "hellobp2-migrate"
    topics = {
        "skill": root / "SKILL.md",
        "gotchas": root / "references" / "gotchas.md",
        "auth": root / "references" / "auth.md",
        "rule-engine": root / "references" / "rule-engine.md",
        "migrate": migrate / "SKILL.md",
    }
    for name in ("extract", "mapping", "execute", "ssl", "cutover", "waf"):
        topics[f"migrate-{name}"] = migrate / "references" / f"{name}.md"
    return {name: path for name, path in topics.items() if path.is_file()}


# ── Confirm tokens ───────────────────────────────────────────────────────────

STATE_ENV = "HELLOBP_STATE_DIR"


def state_dir() -> Path:
    override = os.environ.get(STATE_ENV, "").strip()
    return Path(override).expanduser() if override else Path.home() / ".hellobp"


class Confirmations:
    """
    Single-use, short-lived tokens binding a confirmation to one exact request.

    The signing key and the list of spent tokens live on disk (owner-only), not
    in memory: some MCP clients start a fresh server process for every turn, and
    the user's "yes" arrives in a later turn than the preview it approves.
    """

    KEY_FILE = ".mcp-confirm.key"
    USED_FILE = ".mcp-confirm.used"

    def __init__(self, ttl: int = TOKEN_TTL_SECONDS, directory: Path | None = None):
        self.ttl = ttl
        self.dir = directory or state_dir()
        self._key = self._load_key()
        self.key_id = hashlib.sha256(self._key).hexdigest()[:8]

    def _load_key(self) -> bytes:
        path = self.dir / self.KEY_FILE
        try:
            raw = path.read_text(encoding="ascii").strip()
            if len(raw) == 64:
                return bytes.fromhex(raw)
        except (OSError, ValueError):
            pass
        key = os.urandom(32)
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(key.hex())
        except OSError:
            _log(f"cannot persist {path}; confirm tokens will not survive a restart")
        return key

    def _mac(self, request: dict, expires: int) -> str:
        material = json.dumps({"r": request, "e": expires}, sort_keys=True,
                              separators=(",", ":"), ensure_ascii=False)
        return hmac.new(self._key, material.encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def _spent(self) -> set:
        now = time.time()
        spent = set()
        try:
            for line in (self.dir / self.USED_FILE).read_text(encoding="ascii").splitlines():
                expires, _, token = line.partition(" ")
                if expires.isdigit() and int(expires) >= now:
                    spent.add(token)
        except OSError:
            pass
        return spent

    def _spend(self, token: str, expires: int) -> None:
        path = self.dir / self.USED_FILE
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="ascii") as handle:
                handle.write(f"{expires} {token}\n")
        except OSError:
            _log(f"cannot record spent token in {path}")

    def issue(self, request: dict) -> str:
        expires = int(time.time()) + self.ttl
        return f"{expires}.{self.key_id}.{self._mac(request, expires)}"

    def redeem(self, token: str, request: dict) -> str | None:
        """None if the token is good (and now spent), else the reason it is not."""
        try:
            expires_s, key_id, mac = str(token).split(".", 2)
            expires = int(expires_s)
        except (ValueError, AttributeError):
            return "confirm_token is malformed; preview the request again"
        if key_id != self.key_id:
            return ("confirm_token was issued by a different HelloBP connector (or its key was "
                    "reset); preview the request again")
        if token in self._spent():
            return "confirm_token has already been used; preview the request again"
        if time.time() > expires:
            return "confirm_token has expired; preview the request again"
        if not hmac.compare_digest(mac, self._mac(request, expires)):
            return ("confirm_token does not match this request — the service, action, body or "
                    "query differs from the previewed one. Preview the new request first.")
        self._spend(token, expires)
        return None


# ── Tool definitions ─────────────────────────────────────────────────────────

def _tool(name, title, description, properties, required=(), *, read_only, destructive=False):
    return {
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
            "additionalProperties": False,
        },
        "annotations": {
            "title": title,
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": True,
        },
    }


TOOLS = [
    _tool(
        "hellobp_status",
        "Account and write policy",
        "Which BytePlus account and Cloudflare token this connector uses (masked), its region, "
        "and what it may do: reads only, previews only, confirmed writes, or confirmed writes "
        "including destructive ones. Call this first.",
        {},
        read_only=True,
    ),
    _tool(
        "byteplus_catalog",
        "List BytePlus API actions",
        "Documented actions for a BytePlus service, each marked read, write or destructive, with "
        "its doc URL. Without a service, lists the services. Use it to find the right action "
        "before calling; open the doc URL for exact field names.",
        {
            "service": {"type": "string", "enum": sorted(SERVICES),
                        "description": "cdn, waf, dns, gtm or certificate"},
            "grep": {"type": "string", "description": "only actions whose name or section contains this"},
        },
        read_only=True,
    ),
    _tool(
        "byteplus_call",
        "Call a BytePlus API action",
        "Invoke any BytePlus CDN, WAF, DNS, GTM or Certificate action with correct signing. "
        "Read actions (Describe/List/Query/Get/Check) run live. Write actions return a dry-run "
        "preview first; if the connector allows writes the preview includes a confirm_token. "
        "Show the user the previewed request and get an explicit yes before calling again with "
        "that token. List actions stop at 10 rows unless all_pages is true.",
        {
            "service": {"type": "string", "enum": sorted(SERVICES)},
            "action": {"type": "string", "description": "API action name, e.g. ListCdnDomains"},
            "body": {"type": "object", "description": "request payload"},
            "query": {"type": "object", "description": "extra query-string parameters (the "
                      "Certificate Service reads its parameters from the query string)"},
            "all_pages": {"type": "boolean", "description": "read every page of a List action"},
            "confirm_token": {"type": "string", "description": "from a preview of this exact request, "
                              "only after the user explicitly approved it"},
        },
        required=("service", "action"),
        read_only=False,
        destructive=True,
    ),
    _tool(
        "cloudflare_call",
        "Call the Cloudflare API",
        "Call Cloudflare API v4 with the connector's token (never shown). GET and HEAD run live; "
        "any other method returns a dry-run preview first, exactly like byteplus_call.",
        {
            "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
            "path": {"type": "string", "description": "e.g. /zones or /zones/<id>/dns_records"},
            "query": {"type": "object"},
            "body": {"type": "object"},
            "profile": {"type": "string", "description": "a saved Cloudflare profile name from "
                        "cloudflare_profiles; omit for the connector's default"},
            "confirm_token": {"type": "string"},
        },
        required=("method", "path"),
        read_only=False,
        destructive=True,
    ),
    _tool(
        "cloudflare_profiles",
        "List saved Cloudflare tokens",
        "Names of the Cloudflare tokens the owner saved (values never shown), which is the default, "
        "which are read-only — and, with `zone` or `check`, which zones each token can see. Use it to "
        "pick the `profile` for cloudflare_call.",
        {"zone": {"type": "string", "description": "only profiles whose token can see this zone"},
         "check": {"type": "boolean", "description": "verify every token and list its zones"}},
        read_only=True,
    ),
    _tool(
        "hellobp_reference",
        "Read HelloBP guidance",
        "The skill's procedures and gotchas: field shapes that fail silently, Cloudflare→BytePlus "
        "mapping, and the migration playbook. Without a topic, lists the topics.",
        {"topic": {"type": "string"}},
        read_only=True,
    ),
]


# ── Server ───────────────────────────────────────────────────────────────────

class Server:
    def __init__(self, *, config_path=None, allow_live=False, allow_destructive=False, timeout=30,
                 cf_profile=None):
        self.config_path = config_path
        self.cf_profile = (cf_profile or "").strip() or None
        self.allow_live = bool(allow_live)
        # Destructive without live means nothing; keep the reported policy honest.
        self.allow_destructive = bool(allow_destructive) and self.allow_live
        self.timeout = timeout
        self.protocol = SUPPORTED_PROTOCOLS[0]
        self.confirmations = Confirmations()

    # Credentials are re-read on every call so an edited account file (for
    # instance, adding "read_only": true) takes effect without a restart.
    def _bp_credentials(self):
        return load_credentials(config_path=self.config_path)

    def _cf_credentials(self, profile=None):
        profile = (profile or "").strip() or None
        if self.cf_profile:
            if profile and profile != self.cf_profile:
                from .config import CloudflareCredentials
                return CloudflareCredentials(problem=(
                    f"this connector is pinned to Cloudflare profile {self.cf_profile!r}; "
                    "only its owner can change that"))
            profile = self.cf_profile
        return load_cloudflare_credentials(config_path=self.config_path, profile=profile)

    def _bp_client(self, credentials, live: bool) -> Client:
        verified, _, _ = probe_mod.load_for(credentials)
        return Client(credentials, live=live, timeout=self.timeout,
                      host_overrides=probe_mod.host_overrides_from(verified), surface="mcp")

    def policy(self, credentials=None) -> str:
        if guard.env_read_only() or (credentials is not None and credentials.read_only):
            return "read-only"
        if not self.allow_live:
            return "preview-only"
        return "confirmed-writes+destructive" if self.allow_destructive else "confirmed-writes"

    # ── JSON-RPC ─────────────────────────────────────────────────────────────

    def handle(self, message):
        """Return the response for one message, or None for a notification."""
        if isinstance(message, list):  # 2025-03-26 batching; harmless to support
            replies = [r for r in (self.handle(m) for m in message) if r is not None]
            return replies or None
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, -32600, "invalid request")

        method = message.get("method")
        msg_id = message.get("id")
        is_notification = "id" not in message
        params = message.get("params") or {}

        try:
            if method == "initialize":
                result = self._initialize(params)
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = self._call_tool(params)
            elif method and method.startswith("notifications/"):
                return None
            else:
                return None if is_notification else _error(msg_id, -32601, f"method not found: {method}")
        except _InvalidParams as exc:
            return None if is_notification else _error(msg_id, -32602, str(exc))
        except Exception as exc:  # a bug must not kill the server mid-session
            _log(f"internal error in {method}: {exc!r}")
            return None if is_notification else _error(msg_id, -32603, f"internal error: {exc}")

        return None if is_notification else {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _initialize(self, params):
        requested = params.get("protocolVersion")
        self.protocol = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
        from .cli import VERSION
        return {
            "protocolVersion": self.protocol,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "title": "HelloBP 2.0 (BytePlus)", "version": VERSION},
            "instructions": INSTRUCTIONS,
        }

    def _call_tool(self, params):
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise _InvalidParams("arguments must be an object")
        handler = {
            "hellobp_status": self.tool_status,
            "byteplus_catalog": self.tool_catalog,
            "byteplus_call": self.tool_byteplus_call,
            "cloudflare_call": self.tool_cloudflare_call,
            "cloudflare_profiles": self.tool_cloudflare_profiles,
            "hellobp_reference": self.tool_reference,
        }.get(name)
        if handler is None:
            raise _InvalidParams(f"unknown tool: {name}")
        try:
            payload = handler(args)
        except SystemExit as exc:  # config.require() reports missing credentials this way
            payload = {"ok": False, "error": str(exc.code)}
        except _InvalidParams:
            raise
        except (KeyError, ValueError, TypeError) as exc:
            payload = {"ok": False, "error": str(exc).strip("'\"")}
        return self._result(payload)

    def _result(self, payload: dict) -> dict:
        text = json.dumps(guard.strip_private_keys(payload), indent=2, ensure_ascii=False, default=str)
        result = {"content": [{"type": "text", "text": text}], "isError": not payload.get("ok", True)}
        if self.protocol >= "2025-06-18":
            result["structuredContent"] = payload
        return result

    # ── Tools ────────────────────────────────────────────────────────────────

    def tool_status(self, args):
        bp = self._bp_credentials()
        cf = self._cf_credentials()
        verified, _, _ = probe_mod.load_for(bp)
        from .cli import VERSION
        return {
            "ok": True,
            "version": VERSION,
            "policy": self.policy(bp),
            "policy_meaning": {
                "read-only": "every write is refused",
                "preview-only": "writes return a dry-run preview and never run",
                "confirmed-writes": "writes run after a preview and an explicit user yes; deletes are refused",
                "confirmed-writes+destructive": "writes, including deletes, run after a preview and an explicit user yes",
            }[self.policy(bp)],
            "byteplus": {
                "access_key": mask(bp.access_key),
                "source": bp.sources.get("access_key"),
                "region": bp.region,
                "configured": bp.complete,
            },
            "cloudflare": {
                "token": mask(cf.api_token),
                "source": cf.sources.get("api_token"),
                "configured": cf.complete,
                "profiles": [self.cf_profile] if self.cf_profile else cftokens.names(),
                "pinned_profile": self.cf_profile,
                **({"problem": cf.problem} if cf.problem else {}),
            },
            "verified_services": sorted(k for k, v in (verified.get("services") or {}).items() if v.get("ok")),
            "audit_log": str(guard.audit_path()),
        }

    def tool_catalog(self, args):
        from .cli import catalog_rows, load_catalog
        service = args.get("service")
        if not service:
            services = []
            for key, spec in sorted(SERVICES.items()):
                data = load_catalog(key) or {}
                services.append({"service": key, "host": spec.host, "version": spec.version,
                                 "actions": data.get("count", 0), "doc": spec.doc, "notes": spec.notes})
            return {"ok": True, "services": services}
        spec = resolve(service)
        data = load_catalog(spec.key) or {}
        rows = catalog_rows(spec, grep=args.get("grep"))
        return {"ok": True, "service": spec.key, "note": data.get("note"),
                "count": len(rows), "actions": rows}

    def tool_reference(self, args):
        topics = reference_topics()
        topic = (args.get("topic") or "").strip()
        if not topic:
            return {"ok": True, "topics": sorted(topics)}
        path = topics.get(topic)
        if path is None:
            return {"ok": False, "error": f"unknown topic {topic!r}", "topics": sorted(topics)}
        return {"ok": True, "topic": topic, "text": path.read_text(encoding="utf-8")}

    def _gate(self, *, credentials, request: dict, destructive: bool, token, preview: dict) -> dict | None:
        """
        Decide a write. Returns a response dict to send instead of executing, or
        None when the write is confirmed and may run.
        """
        policy = self.policy(credentials)
        if policy == "read-only":
            return {**preview, "ok": False, "refused": "read-only",
                    "error": "This connector is read-only. Nothing was sent; only its owner can change that."}
        if policy == "preview-only":
            return {**preview, "ok": True, "writes_enabled": False,
                    "note": "Preview only. This connector is not allowed to make changes, so nothing was "
                            "sent and nothing will be. Tell the user; only the person who configured the "
                            "connector can enable writes."}
        if destructive and not self.allow_destructive:
            return {**preview, "ok": False, "refused": "destructive",
                    "error": "This is a destructive action (delete/stop/disable/unbind/restore) and the "
                             "connector does not allow those. Nothing was sent; only its owner can change that."}
        if not token:
            return {**preview, "ok": True, "writes_enabled": True,
                    "confirm_token": self.confirmations.issue(request),
                    "confirm_token_expires_in_s": self.confirmations.ttl,
                    "note": "Nothing was sent. Show the user this exact request and ask for an explicit "
                            "yes. Only then call again with identical arguments plus confirm_token."}
        reason = self.confirmations.redeem(token, request)
        if reason:
            return {"ok": False, "error": reason}
        return None

    def tool_byteplus_call(self, args):
        service = args.get("service")
        action = args.get("action")
        if not service or not action:
            raise _InvalidParams("service and action are required")
        body = args.get("body") or {}
        query = {k: str(v) for k, v in (args.get("query") or {}).items()}
        if not isinstance(body, dict):
            raise _InvalidParams("body must be an object")
        spec = resolve(service)
        credentials = self._bp_credentials()

        if not is_write_action(action, spec):
            client = self._bp_client(credentials, live=False)
            try:
                if args.get("all_pages"):
                    return {"ok": True, "service": spec.key, "action": action,
                            **list_all(client, spec.key, action, body)}
                return client.call(spec.key, action, body, query=query).to_dict()
            except BytePlusError as exc:
                return _bp_error(exc)

        if args.get("all_pages"):
            return {"ok": False, "error": f"all_pages only applies to read actions; {action} is a write"}

        destructive = guard.is_destructive(action)
        preview = _as_preview(self._bp_client(credentials, live=False)
                              .call(spec.key, action, body, query=query).to_dict(), destructive)
        request = {"surface": "byteplus", "service": spec.key, "action": action, "body": body,
                   "query": query, "account": guard.account_label(credentials)}
        held = self._gate(credentials=credentials, request=request, destructive=destructive,
                          token=args.get("confirm_token"), preview=preview)
        if held is not None:
            return held
        try:
            return self._bp_client(credentials, live=True).call(spec.key, action, body, query=query).to_dict()
        except BytePlusError as exc:
            return _bp_error(exc)

    def tool_cloudflare_call(self, args):
        method = str(args.get("method") or "").upper()
        path = args.get("path")
        if not method or not path:
            raise _InvalidParams("method and path are required")
        query = args.get("query") or {}
        body = args.get("body")
        credentials = self._cf_credentials(args.get("profile"))
        if credentials.problem:
            return {"ok": False, "error": credentials.problem,
                    "hint": "call cloudflare_profiles to see the saved names"}

        if not is_write_method(method):
            try:
                return CloudflareClient(credentials, live=False, timeout=self.timeout, surface="mcp") \
                    .call(method, path, params=query, body=body).to_dict()
            except CloudflareError as exc:
                return _cf_error(exc)

        destructive = guard.is_destructive_method(method)
        preview = _as_preview(CloudflareClient(credentials, live=False, surface="mcp")
                              .call(method, path, params=query, body=body).to_dict(), destructive)
        request = {"surface": "cloudflare", "method": method, "path": path, "query": query,
                   "body": body, "account": guard.account_label(credentials),
                   "profile": credentials.profile}
        preview["cloudflare_profile"] = credentials.profile
        held = self._gate(credentials=credentials, request=request, destructive=destructive,
                          token=args.get("confirm_token"), preview=preview)
        if held is not None:
            return held
        try:
            return CloudflareClient(credentials, live=True, timeout=self.timeout, surface="mcp") \
                .call(method, path, params=query, body=body).to_dict()
        except CloudflareError as exc:
            return _cf_error(exc)


    def tool_cloudflare_profiles(self, args):
        from .cli import _zones_for
        index = cftokens.load_index()
        wanted = [self.cf_profile] if self.cf_profile else sorted(index["profiles"])
        zone = (args.get("zone") or "").strip().lower().rstrip(".")
        rows = []
        for name in wanted:
            meta = index["profiles"].get(name)
            if meta is None:
                continue
            row = {"name": name, "default": name == index["default"] or name == self.cf_profile,
                   "read_only": bool(meta.get("read_only")), "note": meta.get("note", "")}
            if zone or args.get("check"):
                ok, zones = _zones_for(cftokens.get_token(name) or "", self.timeout)
                row["valid"] = ok
                if ok:
                    row["sees_zone"] = zone in [z.lower() for z in zones] if zone else None
                    row["zones"] = zones[:200]
                else:
                    row["error"] = zones
            rows.append(row)
        if zone:
            rows = [r for r in rows if r.get("sees_zone")] or rows
            match = [r["name"] for r in rows if r.get("sees_zone")]
        result = {"ok": True, "profiles": rows, "pinned_profile": self.cf_profile}
        if zone:
            result["zone"], result["matches"] = zone, match
            if not match:
                result["hint"] = ("no saved token can see this zone; ask the owner to add one in a terminal "
                                  "with `bpctl cf-token add <name>`")
        if not index["profiles"]:
            result["hint"] = "no Cloudflare profiles saved; the connector uses its account file or env token"
        return result


def _as_preview(dry_run: dict, destructive: bool) -> dict:
    """A client dry-run, reworded for MCP: there is no --live flag here to suggest."""
    preview = dict(dry_run)
    preview["response"] = {"dry_run": True}
    preview["destructive"] = destructive
    return preview


class _InvalidParams(ValueError):
    pass


def _error(msg_id, code, message):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _bp_error(exc: BytePlusError) -> dict:
    return {"ok": False, "error": str(exc).split("\n")[0], "hint": exc.hint, "status": exc.status,
            "code": exc.code, "request_id": exc.request_id}


def _cf_error(exc: CloudflareError) -> dict:
    return {"ok": False, "error": str(exc).split("\n")[0], "hint": exc.hint, "status": exc.status,
            "code": exc.code}


def serve(*, config_path=None, allow_live=False, allow_destructive=False, timeout=30,
          stdin=None, stdout=None, cf_profile=None) -> int:
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    server = Server(config_path=config_path, allow_live=allow_live, cf_profile=cf_profile,
                    allow_destructive=allow_destructive, timeout=timeout)
    _log(f"started; policy={server.policy(server._bp_credentials())}; "
         f"account file={config_path or '(ambient)'}; audit={guard.audit_path()}")
    if allow_destructive and not allow_live:
        _log("--allow-destructive has no effect without --allow-live")

    for raw in iter(stdin.readline, b""):
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            reply = _error(None, -32700, "parse error")
        else:
            reply = server.handle(message)
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0
