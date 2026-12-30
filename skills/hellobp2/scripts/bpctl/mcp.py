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

Migrations
----------
A zone is hundreds of calls, so a migration is not sent through byteplus_call
one request at a time. The agent saves the plan it wrote with
``migration_save`` into ``<work-dir>/migration/<zone>/`` (default work dir
``~/hellobp-work``), then:

    migration_extract   reads the whole Cloudflare zone into the folder (reads
                        only), with coverage.json: everything the report must cite
    migration_check     holds the plan to coverage and safety rules; the agent
                        fixes what it lists (every preview runs it too)
    migration_preview   runs ``bpctl migrate apply <dir>`` (no --live) and, when
                        the connector allows writes, returns one confirm_token
                        bound to that exact plan (its hash) and account
    migration_apply     with that token: starts ``bpctl migrate apply --live``
                        as a detached process, so the run survives a client that
                        restarts the server between turns
    migration_status    progress, problems, whether it is still running
    migration_report    report.html + report.md, and the Markdown as text

The agent cannot write the runner's own state (``run/``, ``preview/``) or the
rendered report, so it cannot fake a preview, and once ``migration_extract`` has
written the extract it cannot edit it (``inventory.json``, ``coverage.json``,
``raw/``), so it cannot make the coverage check pass by deleting what it missed. Changing the plan after the
preview changes its hash: the token no longer matches and the CLI refuses too.
A plan with deletes, stops or unbinds needs --allow-destructive as usual.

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
import re
import subprocess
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
WORK_ENV = "HELLOBP_WORK_DIR"
ZONE_NAME = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
# Files the runner and renderer own. An agent that could write these could
# fake a clean preview or a finished run.
RESERVED = ("run", "preview", "report.html", "report.md")
MAX_FILE_BYTES = 5 * 1024 * 1024
# MCP clients cut or offload large tool results (Claude Code at ~50 KB), and an
# agent without file access never sees the rest. Long topics come in parts.
REFERENCE_PART_CHARS = 20000
PREVIEW_TIMEOUT_S = 900

INSTRUCTIONS = """\
HelloBP 2.0 — BytePlus CDN, WAF, DNS, GTM and certificates, plus the Cloudflare API, with correct request signing.

Rules:
0. Do ALL HelloBP work with this connector's tools. While they are available, never run bpctl, python3 …/bpctl.py, curl or any other shell command against BytePlus or Cloudflare — not to read, not to preview, not to write migration files (use migration_save and migration_read). The shell skips the operator's controls, and on a locked account it is refused. Where a reference shows a `bpctl …` command, use the matching tool instead (topic "migrate" has the table).
1. Reads run live. Writes never run on the first call: byteplus_call / cloudflare_call return a dry-run preview and, when this connector allows writes, a confirm_token.
2. Before using a confirm_token, show the user the exact request from the preview and get an explicit yes for that request. "ok" or silence is not a yes. Never chain a preview straight into a confirmed call.
3. A dry run is not a change. Never report something as created, changed or migrated unless a confirmed call returned ok.
4. If a write is refused because the connector does not allow it, say so and stop. Only the person who configured the connector can change that.
5. Never ask for, print or echo a credential. hellobp_status shows which account is in use, masked.
6. Several Cloudflare tokens may be saved under names. Call cloudflare_profiles with the zone to find the one that can see it, then pass that name as `profile` to cloudflare_call. You can choose among saved names only; you cannot add, remove or unlock one.
7. Before writing a config payload, read hellobp_reference topic "gotchas". For a Cloudflare migration, read topic "migrate" first and follow it; report every feature that cannot carry across.
8. A Cloudflare migration or assessment, in order — always from the start, even if the zone's folder already holds a plan or a report: migration_extract (reads the whole zone; never read it call by call; it moves anything earlier to archive/) → migration_draft (writes and decides the fixed-rule part of the plan — certificates, encryption policy, one delivery policy per host, domains, HTTPS, WAF onboarding, redirects and header rules it can match exactly, managed headers, and Cloudflare-only products as not migrated — and leaves every rule that needs judgment todo; leave the items it decided as they are) → read topic "migrate" and its playbooks → for each todo item: a host-scoped rule goes into those hosts' delivery policies with migration_add_to_policy; a rule only the Rules Engine can express goes into the host's Rules Engine template with migration_add_to_rules_engine; a WAF rule is a new step added with migration_add_steps (a batch at a time; never rewrite steps.json); then migration_update the item with the steps that carry it, a batch at a time → migration_check, fix every error it lists, and check again until it is clean → migration_preview → migration_report. For a migration, then show the user what it will create, get one explicit yes for the whole plan, migration_apply with the token, migration_status until it has finished, migration_report again. Never one byteplus_call per step.
9. An assessment is finished only when migration_report has rendered the report from a plan that passed migration_check in this conversation — show that report. Never show, attach or summarise a report from an earlier run or from archive/, and never read the migration folder with the app's own file tools: only with migration_read. If you cannot finish the plan, say how many items are still todo; don't give an assessment of your own instead.
10. HelloBP moves configuration only. DNS stays on Cloudflare and traffic is not switched: don't recommend or plan a cutover unless the user explicitly asks for one.
11. Migrate what the playbook maps, with its steps — don't hold it back to be safe. Every proxied host becomes a CDN domain with the origin Cloudflare uses, placeholder and documentation addresses included; hold a host back only for mTLS, Cloudflare Access, a Worker or Pages project, or the user leaving it out — and when the user decides a host stays on Cloudflare, take it out with migration_hold_hosts, never by marking its item alone. Settings with a direct BytePlus field (Always Use HTTPS, TLS versions, HTTP/3, Brotli, IPv6, SSL mode, WebSockets, HSTS) migrate. needs_person is only for a decision the customer must make — name it; on a rule, say what BytePlus can't do. Billing, WAF onboarding, 'not built in this assessment' and checks to do before going live are not reasons: they go in the item's notes, never in its status; migration_check refuses a plan that defers what the playbook maps.
12. When a live run starts, tell the user they can ask you about its progress at any time ("How is it going?", "What's left?", "Why is it taking so long?", "Did anything fail?"), and answer such a question straight away with migration_status and wait_s 0 — the digest, the part it's in and how long that usually takes, and each failure's fix. Before the yes, tell the user how long the run will take (migration_preview's timeline.say): a certificate takes 12–25 minutes and WAF onboarding waits for the CDN domains to deploy, so a run can look idle for long stretches. During and after a live run: follow it with migration_status and wait_s (up to 45 seconds a call) and show the user its digest at each change; when status.stage changes to a slow part, say which part it is and how long it usually takes. The run also sends desktop notifications. Every failed step comes with a kind and a fix — pass the fix on in plain words. temporary → preview, then migration_apply with retry_failed. needs_you → tell the user exactly what to do (for example a Cloudflare token permission), wait for them, then preview and retry. plan_bug → fix that field in the plan, check, preview, retry. blocked → it follows an earlier failure; fix that one. made_but_differs → the change was made: never create it again; if what was stored means the same thing, migration_verify clears it. migration_preview also runs a preflight (token permissions, domains already on BytePlus, features switched off): fix what it lists before asking the user for a yes.
"""


READ_THROUGH_CONNECTOR = (
    "You are reading this through the HelloBP connector, so you are in connector mode. Every "
    "`bpctl …` command in this text has a connector tool: bpctl cf → cloudflare_call, bpctl call → "
    "byteplus_call, bpctl migrate extract → migration_extract, bpctl migrate draft → migration_draft, "
    "bpctl migrate update → migration_update, bpctl migrate policy → migration_add_to_policy, "
    "bpctl migrate rules → migration_add_to_rules_engine, "
    "bpctl migrate steps → migration_add_steps, bpctl migrate hold → migration_hold_hosts, "
    "writing migration files → "
    "migration_save, bpctl migrate check → migration_check, bpctl migrate apply → "
    "migration_preview / migration_apply, status → migration_status, verify → migration_verify, report → migration_report. "
    "Use the tools. Do not run bpctl or any other command in a shell for this work.")


def code_stamp() -> str:
    """Names, sizes and modification times of bpctl's code and the skills' text."""
    here = Path(__file__).resolve().parent
    files = sorted(here.glob("*.py"))
    skills = here.parents[2]
    for skill in ("hellobp2", "hellobp2-migrate"):
        files += sorted((skills / skill).glob("*.md")) + sorted((skills / skill / "references").glob("*.md"))
    parts = []
    for path in files:
        try:
            st = path.stat()
        except OSError:
            continue
        parts.append(f"{path.name}:{st.st_size}:{st.st_mtime_ns}")
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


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
    # Every playbook file, so a new one is served without a code change.
    for path in sorted((migrate / "references").glob("*.md")):
        topics[f"migrate-{path.stem}"] = path
    return {name: path for name, path in topics.items() if path.is_file()}


def split_parts(text: str, limit: int = REFERENCE_PART_CHARS) -> list:
    """Split a Markdown file into parts of at most `limit` characters, at
    headings where possible, else at blank lines, else hard."""
    parts, current = [], ""
    for block in re.split(r"(?m)^(?=#{1,3} )", text):
        while len(block) > limit:  # one section longer than a part
            cut = block.rfind("\n\n", 0, limit)
            cut = cut if cut > limit // 2 else limit
            if current:
                parts.append(current)
                current = ""
            parts.append(block[:cut])
            block = block[cut:]
        if current and len(current) + len(block) > limit:
            parts.append(current)
            current = ""
        current += block
    if current or not parts:
        parts.append(current)
    return parts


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
        "including destructive ones. Call this first. Then do all HelloBP work with this "
        "connector's tools — never by running bpctl or other commands in a shell.",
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
        "migration_save",
        "Save a migration file",
        "Write one file of a migration into this connector's migration folder for the zone: the "
        "Cloudflare extract (inventory.json, raw/...) or the plan (plan/steps.json, plan/report.json, "
        "plan/payloads/...). Local only — nothing is sent anywhere. `content` may be a JSON object or "
        "array (saved as JSON) or text. The runner's own files (run/, preview/) and the rendered report "
        "can't be written. Without `content`, nothing is saved.",
        {
            "zone": {"type": "string", "description": "the Cloudflare zone, e.g. example.com"},
            "path": {"type": "string", "description": "relative to the zone's folder, e.g. plan/steps.json"},
            "content": {"description": "the file: a JSON object or array, or a string"},
        },
        required=("zone", "path", "content"),
        read_only=False,
    ),
    _tool(
        "migration_read",
        "Read a migration file",
        "Read one file from the zone's migration folder, or list the folder's files without `path`.",
        {"zone": {"type": "string"}, "path": {"type": "string"}},
        required=("zone",),
        read_only=True,
    ),
    _tool(
        "migration_extract",
        "Read a Cloudflare zone for migration",
        "Stage 1 of a migration, in one call: reads every Cloudflare section a migration needs "
        "(about 70 GETs — DNS, settings, every ruleset phase, page rules, firewall, products, account "
        "lists and rulesets) plus the BytePlus domains and feature flags, into the zone's migration "
        "folder: raw/, inventory.json and coverage.json. Reads only, on both clouds. coverage.json "
        "lists everything the report must cite in cloudflare_refs. Use this instead of reading the "
        "zone with cloudflare_call.",
        {"zone": {"type": "string", "description": "the Cloudflare zone, e.g. example.com"},
         "profile": {"type": "string", "description": "saved Cloudflare token name (cloudflare_profiles)"}},
        required=("zone",),
        read_only=False,
    ),
    _tool(
        "migration_draft",
        "Start the migration plan",
        "Right after migration_extract: write the plan. The part that follows fixed rules is written and "
        "decided for you — certificates, the encryption policy, one delivery policy per proxied host with "
        "its origin and the zone-wide settings, the domains, HTTPS and WAF onboarding, redirects and header rules "
        "it can match exactly, managed headers, and Cloudflare-only products as not migrated. Every rule, product "
        "and setting that needs judgment is an item with status \"todo\" and its ref. Then put "
        "host-scoped rules into the hosts' policies with migration_add_to_policy (Rules Engine rules with "
        "migration_add_to_rules_engine) and decide every todo "
        "item with migration_update. Refuses if the plan already exists. Local only.",
        {"zone": {"type": "string"}},
        required=("zone",),
        read_only=False,
    ),
    _tool(
        "migration_update",
        "Fill in migration plan items",
        "Record your decision for report items, matched by ref, a batch at a time: status (migrated, "
        "approximate, not_migrated), byteplus (the BytePlus target), why, reason (for not_migrated), "
        "steps (ids in plan/steps.json), hosts, differs (for approximate), flag, cloudflare, notes, extra "
        "cloudflare_refs — the item fields in topic migrate-plan-format. Optionally "
        "sets the report's hosts list and stays_on_cloudflare. Returns how many items are still todo "
        "and the next ones. Add steps with migration_add_steps. Local only.",
        {"zone": {"type": "string"},
         "items": {"type": "array", "items": {"type": "object"},
                   "description": "[{ref, status, byteplus, why, reason?, steps?, hosts?, differs?, flag?}]"},
         "hosts": {"type": "array", "items": {"type": "object"},
                   "description": "optional: the report's hosts [{host, origin, policy, steps}]"},
         "stays_on_cloudflare": {"type": "array", "items": {"type": "string"}}},
        required=("zone", "items"),
        read_only=False,
    ),
    _tool(
        "migration_add_to_policy",
        "Add rules to hosts' delivery policies",
        "Put a host-scoped Cloudflare rule into the delivery policy migration_draft wrote for each named "
        "host: fields are delivery-policy fields (RedirectionRewrite, Cache, BrowserCache, ResponseHeader, "
        "RequestHeader, OriginRewrite, IpAccessRule, AreaAccessRule, UaAccessRule, RefererAccessRule, "
        "Origin, ServerSentEvent, …; shapes in topic migrate-mapping). Rule lists are added to — Cache and "
        "BrowserCache rules ahead of the zone-wide ones, since the first match wins; single settings are "
        "replaced; access-rule lists are joined. Returns the step ids to cite in the item's steps. "
        "Local only.",
        {"zone": {"type": "string"},
         "hosts": {"type": "array", "items": {"type": "string"},
                   "description": "the hosts the Cloudflare rule applies to"},
         "fields": {"type": "object", "description": "delivery-policy fields to add"}},
        required=("zone", "hosts", "fields"),
        read_only=False,
    ),
    _tool(
        "migration_add_to_rules_engine",
        "Add Rules Engine rules to hosts",
        "Put a Cloudflare rule the delivery policy can't express (a redirect of a prefix, wildcard or whole "
        "host; a conditional cache or header rule) into each named host's one Rules Engine template. The "
        "first call for a host also adds the steps that create the template, lock it and bind it — the "
        "binding repeats the host's certificate, so HTTPS stays on. rules are sub-rule objects {Desc, "
        "IfBlock: {Condition, Actions}, ElseBlock} as in topic rule-engine; at most 10 per host. Returns the "
        "step ids to cite; Rules Engine items are approximate. Local only.",
        {"zone": {"type": "string"},
         "hosts": {"type": "array", "items": {"type": "string"},
                   "description": "the hosts the Cloudflare rule applies to"},
         "rules": {"type": "array", "items": {"type": "object"}, "description": "Rules Engine sub-rules"}},
        required=("zone", "hosts", "rules"),
        read_only=False,
    ),
    _tool(
        "migration_add_steps",
        "Add steps to a migration plan",
        "Append new steps to plan/steps.json — Rules Engine templates and bindings, WAF rules, IP groups — "
        "a batch at a time (up to 40 per call), after the steps already there. Never rewrite the whole "
        "plan with migration_save: add what is missing with this tool. Each step is an object as in topic "
        "migrate-plan-format (id, stage, what, hosts, service, action, body, region, readback …); put the "
        "payload inline as body. A step can use an earlier step's result as {{<id>.Result.<field>}}. An id "
        "already in the plan is refused, unless replace is true, which replaces that step in place. "
        "Returns the ids to cite in the items' steps. Local only.",
        {"zone": {"type": "string"},
         "steps": {"type": "array", "items": {"type": "object"}, "description": "the new steps, in order"},
         "replace": {"type": "boolean", "description": "replace steps whose id is already in the plan"}},
        required=("zone", "steps"),
        read_only=False,
    ),
    _tool(
        "migration_hold_hosts",
        "Keep hosts on Cloudflare",
        "When the user decides that some hosts stay on Cloudflare, take them out of the plan completely: "
        "removes every step that is theirs alone (policy, lock, domain, HTTPS, per-host WAF rules) and every "
        "step depending on those, removes them from shared steps (WAF onboarding, multi-host rules), and "
        "marks them — and the items that applied only to them — not_migrated, out_of_scope, with the user's "
        "reason. Only for the user's own decision, never to avoid mapping work. Then migration_check and "
        "migration_preview again. Local only.",
        {"zone": {"type": "string"},
         "hosts": {"type": "array", "items": {"type": "string"}, "description": "hosts to keep on Cloudflare"},
         "why": {"type": "string", "description": "the reason the user gave"}},
        required=("zone", "hosts", "why"),
        read_only=False,
    ),
    _tool(
        "migration_check",
        "Check a migration plan",
        "Hold plan/steps.json and plan/report.json to the rules that must not depend on the agent: "
        "every Cloudflare rule, setting, product and unreadable section in the extract is cited by a "
        "report item; every item names its source and the steps that carry it; no WAF allow rule "
        "without a Cloudflare skip or allow behind it; no bot classification switched on; access rule "
        "payloads that apply. Returns a list of errors to fix and warnings. Local only.",
        {"zone": {"type": "string"}},
        required=("zone",),
        read_only=True,
    ),
    _tool(
        "migration_preview",
        "Preview a migration plan",
        "Check the saved plan and run every step as a dry run (`bpctl migrate apply`, no --live): "
        "nothing is created. Returns what the plan would create, by action, and any problems. When "
        "the connector allows writes and the preview is clean, it also returns a confirm_token for "
        "this exact plan. Show the user the summary and ask for one explicit yes for the whole plan.",
        {"zone": {"type": "string"}},
        required=("zone",),
        read_only=True,
    ),
    _tool(
        "migration_apply",
        "Run a previewed migration plan",
        "Start the live run of the previewed plan, only after the user explicitly approved it, with "
        "the confirm_token from migration_preview. It runs in the background on this computer, reads "
        "back every object it creates and can be resumed; follow it with migration_status. "
        "`retry_failed` re-runs steps that failed in an earlier live run (preview again first).",
        {"zone": {"type": "string"},
         "confirm_token": {"type": "string", "description": "from migration_preview, after an explicit yes"},
         "retry_failed": {"type": "boolean"}},
        required=("zone", "confirm_token"),
        read_only=False,
        destructive=True,
    ),
    _tool(
        "migration_status",
        "Migration progress",
        "Whether the live run is still going, how many steps are done, failed or skipped, the "
        "problems so far (each with a kind and a fix), the latest progress lines, the part of the run "
        "it is in, and a short digest to show the user. Call it with wait_s 0 whenever the user asks "
        "how the migration is going, to answer at once; `wait_s` (up to 45) waits for the next change "
        "before answering, to follow a run in a few calls.",
        {"zone": {"type": "string"},
         "wait_s": {"type": "integer", "description": "seconds to wait for progress before answering (0–45)"}},
        required=("zone",),
        read_only=True,
    ),
    _tool(
        "migration_verify",
        "Check a migration for drift",
        "Read back every object the live run created on BytePlus and list any that no longer "
        "match what was sent (changed in the console, deleted, or stored differently). Reads BytePlus "
        "only; a step that was made but first read back differently is marked done when it now "
        "matches (`cleared`).",
        {"zone": {"type": "string"}},
        required=("zone",),
        read_only=True,
    ),
    _tool(
        "migration_report",
        "Write the migration report",
        "Render report.html and report.md from the plan's report and the live run's results, and "
        "return the Markdown so it can be shown to the user. Local only.",
        {"zone": {"type": "string"}},
        required=("zone",),
        read_only=False,
    ),
    _tool(
        "hellobp_reference",
        "Read HelloBP guidance",
        "The skill's procedures and gotchas: field shapes that fail silently, Cloudflare→BytePlus "
        "mapping, and the migration playbook. Without a topic, lists the topics. Long topics come "
        "in parts: read every part (`part` 1, 2, … until `next_part` is absent).",
        {"topic": {"type": "string"},
         "part": {"type": "integer", "minimum": 1, "description": "which part of a long topic; default 1"}},
        read_only=True,
    ),
]


# ── Server ───────────────────────────────────────────────────────────────────

class Server:
    def __init__(self, *, config_path=None, allow_live=False, allow_destructive=False, timeout=30,
                 cf_profile=None, work_dir=None):
        # This process is the connector: it may write to a connector-only
        # account, through its own preview-and-confirm path.
        guard.mark_connector_process()
        self.config_path = config_path
        self.work_dir = Path(work_dir or os.environ.get(WORK_ENV) or Path.home() / "hellobp-work").expanduser()
        self.cf_profile = (cf_profile or "").strip() or None
        self.allow_live = bool(allow_live)
        # Destructive without live means nothing; keep the reported policy honest.
        self.allow_destructive = bool(allow_destructive) and self.allow_live
        self.timeout = timeout
        self.protocol = SUPPORTED_PROTOCOLS[0]
        self.confirmations = Confirmations()
        self._code_at_start = code_stamp()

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
            "migration_extract": self.tool_migration_extract,
            "migration_check": self.tool_migration_check,
            "migration_draft": self.tool_migration_draft,
            "migration_update": self.tool_migration_update,
            "migration_add_to_policy": self.tool_migration_add_to_policy,
            "migration_add_to_rules_engine": self.tool_migration_add_to_rules_engine,
            "migration_add_steps": self.tool_migration_add_steps,
            "migration_hold_hosts": self.tool_migration_hold_hosts,
            "migration_save": self.tool_migration_save,
            "migration_read": self.tool_migration_read,
            "migration_preview": self.tool_migration_preview,
            "migration_apply": self.tool_migration_apply,
            "migration_status": self.tool_migration_status,
            "migration_verify": self.tool_migration_verify,
            "migration_report": self.tool_migration_report,
        }.get(name)
        if handler is None:
            raise _InvalidParams(f"unknown tool: {name}")
        stale = self._stale_code()
        if stale and name != "hellobp_status":
            return self._result({"ok": False, "error": stale})
        try:
            payload = handler(args)
        except SystemExit as exc:  # config.require() reports missing credentials this way
            payload = {"ok": False, "error": str(exc.code)}
        except _InvalidParams:
            raise
        except (KeyError, ValueError, TypeError) as exc:
            payload = {"ok": False, "error": str(exc).strip("'\"")}
        return self._result(payload)

    def _stale_code(self) -> str | None:
        """A message if HelloBP's files changed on disk after this server started."""
        if code_stamp() == self._code_at_start:
            return None
        return ("HelloBP was updated on disk after this connector started, so it is still running the "
                "old code. Ask the person to restart the HelloBP connector (switch it off and on), then "
                "start again from migration_extract. No tool runs until then.")

    def _result(self, payload: dict) -> dict:
        # Both copies an MCP client may keep (the text and the structured result)
        # go through strip_private_keys: either one lands in the transcript.
        shown = guard.strip_private_keys(payload)
        text = json.dumps(shown, indent=2, ensure_ascii=False, default=str)
        result = {"content": [{"type": "text", "text": text}], "isError": not payload.get("ok", True)}
        if self.protocol >= "2025-06-18":
            result["structuredContent"] = shown
        return result

    # ── Tools ────────────────────────────────────────────────────────────────

    def tool_status(self, args):
        bp = self._bp_credentials()
        cf = self._cf_credentials()
        verified, _, _ = probe_mod.load_for(bp)
        from .cli import VERSION
        from .extract import skill_fingerprint
        stale = self._stale_code()
        return {
            "ok": not stale,
            **({"error": stale} if stale else {}),
            "version": VERSION,
            "hellobp_version": skill_fingerprint(),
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
            "cli_locked_to_connector": bool(bp.connector_only or cf.connector_only),
            "audit_log": str(guard.audit_path()),
            "migration_folder": str(self.work_dir / "migration"),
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
        parts = split_parts(path.read_text(encoding="utf-8"))
        try:
            n = int(args.get("part") or 1)
        except (TypeError, ValueError):
            raise _InvalidParams("part must be a whole number")
        if not 1 <= n <= len(parts):
            return {"ok": False, "error": f"{topic} has {len(parts)} part(s)", "parts": len(parts)}
        result = {"ok": True, "topic": topic, "part": n, "parts": len(parts),
                  "read_this_first": READ_THROUGH_CONNECTOR, "text": parts[n - 1]}
        if n < len(parts):
            result["next_part"] = n + 1
            result["note"] = f"Part {n} of {len(parts)}. Read the rest before acting on this topic."
        return result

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

    # ── Migrations ───────────────────────────────────────────────────────────

    def _zone_root(self, zone) -> Path:
        name = str(zone or "").strip().lower().rstrip(".")
        if not ZONE_NAME.match(name):
            raise _InvalidParams(f"{zone!r} is not a zone name like example.com")
        return self.work_dir / "migration" / name

    def _zone_file(self, root: Path, rel) -> Path:
        rel = str(rel or "").strip().replace("\\", "/")
        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            raise _InvalidParams(f"{rel!r} must be a path inside the zone's folder, e.g. plan/steps.json")
        path = (root / rel).resolve()
        if root.resolve() not in path.parents:
            raise _InvalidParams(f"{rel!r} is outside the zone's folder")
        return path

    def _running(self, root: Path) -> dict | None:
        """The live run's process record, if that run has not finished."""
        run_dir = root / "run"
        try:
            info = json.loads((run_dir / "runner.json").read_text(encoding="utf-8"))
            pid = int(info["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        # The CLI writes its result last: once it parses, the run is over,
        # whatever the pid says (it may have been reused).
        try:
            json.loads((run_dir / "apply-result.json").read_text(encoding="utf-8"))
            return None
        except (OSError, json.JSONDecodeError):
            pass
        try:  # reap it if it is our own child, so it doesn't linger as a zombie
            if os.waitpid(pid, os.WNOHANG)[0] == pid:
                return None
        except ChildProcessError:
            pass
        except OSError:
            return None
        try:
            os.kill(pid, 0)
        except OSError:
            return None
        return info

    def _migrate_argv(self, root: Path, *, live=False, destructive=False, retry_failed=False,
                      step="apply") -> list:
        script = Path(__file__).resolve().parent.parent / "bpctl.py"
        argv = [sys.executable, str(script), "migrate", step, str(root)]
        if self.config_path:
            argv += ["--config", str(self.config_path)]
        if self.cf_profile:
            argv += ["--cf-profile", self.cf_profile]
        if destructive:
            argv.append("--allow-destructive")
        if retry_failed:
            argv.append("--retry-failed")
        if live:
            argv.append("--live")
        return argv

    @staticmethod
    def _child_env() -> dict:
        # The flag decides live or not; a stray BPCTL_LIVE must not, nor a
        # grant this process was itself started with.
        env = dict(os.environ)
        env.pop("BPCTL_LIVE", None)
        env.pop(guard.GRANT_ENV, None)
        return env

    def _run_cli(self, argv: list) -> dict:
        """Run a bpctl command to completion and return its JSON (preview)."""
        try:
            done = subprocess.run(argv, capture_output=True, text=True, env=self._child_env(),
                                  timeout=PREVIEW_TIMEOUT_S, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"the preview took longer than {PREVIEW_TIMEOUT_S} s"}
        try:
            return json.loads(done.stdout)
        except json.JSONDecodeError:
            return {"ok": False, "error": "the preview did not return JSON",
                    "stderr_tail": done.stderr.strip().splitlines()[-5:]}

    def _spawn_cli(self, argv: list, run_dir: Path, grant: str | None = None) -> int:
        """Start a bpctl command detached from this server; return its pid.
        `grant` lets that one run write to a connector-only account."""
        run_dir.mkdir(parents=True, exist_ok=True)
        env = self._child_env()
        if grant:
            env[guard.GRANT_ENV] = grant
        out = open(run_dir / "apply-result.json", "w", encoding="utf-8")
        err = open(run_dir / "apply.log", "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    env=env, start_new_session=True, close_fds=True)
        finally:
            out.close()
            err.close()
        return proc.pid

    def _plan_request(self, root: Path, credentials):
        from . import migrate as migrate_mod
        plan = migrate_mod.load_plan(root)
        return plan, {"surface": "migration", "zone": root.name, "folder": str(root),
                      "plan_sha256": migrate_mod.plan_digest(plan),
                      "account": guard.account_label(credentials), "cf_profile": self.cf_profile}

    def tool_migration_extract(self, args):
        from . import extract as extract_mod
        from .cloudflare import CloudflareClient
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run is in progress for this zone; extract after it finishes"}
        cf_creds = self._cf_credentials(args.get("profile"))
        if cf_creds.problem:
            return {"ok": False, "error": cf_creds.problem,
                    "hint": "cloudflare_profiles {zone} lists the saved tokens that can see this zone"}
        credentials = self._bp_credentials()
        bp = self._bp_client(credentials, live=False) if credentials.complete else None
        root.mkdir(parents=True, exist_ok=True)
        extractor = extract_mod.Extractor(CloudflareClient(cf_creds, live=False, timeout=self.timeout,
                                                           surface="mcp"), root, bp=bp, log=_log)
        try:
            summary = extractor.run(root.name)
        except Exception as exc:          # noqa: BLE001 — report, don't crash the server
            return {"ok": False, "error": str(exc)[:500], "folder": str(root)}
        summary.update({"ok": True, "folder": str(root), "files": ["inventory.json", "coverage.json", "raw/"],
                        "next": "Cloudflare and BytePlus are unchanged since the plan was written, so it is "
                                "kept: migration_check, then migration_preview and migration_report"
                        if summary.get("plan_kept") else
                                ("the earlier run is in " + summary["archived"] + "/ and must not be reused; "
                                 if summary.get("archived") else "")
                                + "migration_draft, then read hellobp_reference topic migrate and decide every "
                                "item with migration_update; then migration_check"})
        return summary

    def tool_migration_draft(self, args):
        from . import draft as draft_mod
        root = self._zone_root(args.get("zone"))
        try:
            result = draft_mod.draft(root)
        except draft_mod.DraftError as exc:
            return {"ok": False, "error": str(exc)}
        result.pop("refs", None)
        result["next"] = ("read hellobp_reference topic migrate (mapping, waf, execute, ssl). " + result["next"]
                          + " Then migration_check.")
        return result

    def tool_migration_update(self, args):
        from . import draft as draft_mod
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish"}
        try:
            result = draft_mod.update_items(root, args.get("items"), hosts=args.get("hosts"),
                                            stays_on_cloudflare=args.get("stays_on_cloudflare"))
        except draft_mod.DraftError as exc:
            return {"ok": False, "error": str(exc)}
        result["next"] = ("decide the next todo items with migration_update" if result["todo_left"]
                          else "every item is decided: migration_check")
        return result

    def tool_migration_add_to_policy(self, args):
        from . import scaffold
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish"}
        try:
            return scaffold.add_to_policy(root, args.get("hosts"), args.get("fields"))
        except (scaffold.ScaffoldError, ValueError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def tool_migration_add_to_rules_engine(self, args):
        from . import scaffold
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish"}
        try:
            return scaffold.add_to_rules_engine(root, args.get("hosts"), args.get("rules"))
        except (scaffold.ScaffoldError, ValueError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def tool_migration_add_steps(self, args):
        from . import scaffold
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish"}
        try:
            return scaffold.add_steps(root, args.get("steps"), bool(args.get("replace")))
        except (scaffold.ScaffoldError, ValueError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def tool_migration_hold_hosts(self, args):
        from . import scaffold
        root = self._zone_root(args.get("zone"))
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish"}
        try:
            return scaffold.hold_hosts(root, args.get("hosts"), args.get("why"))
        except (scaffold.ScaffoldError, ValueError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def tool_migration_check(self, args):
        from . import check as check_mod
        from .cli import _catalog_names
        root = self._zone_root(args.get("zone"))
        result = check_mod.check(root, catalog=_catalog_names)
        result["zone"] = root.name
        result["next"] = ("migration_preview" if result["ok"]
                          else "fix each error (a step: migration_add_steps with replace; an item: migration_update; a "
                                "policy rule: migration_add_to_policy; a Rules Engine rule: migration_add_to_rules_engine), then "
                                "migration_check again")
        return result

    def _extract_locked(self, root: Path, rel: str) -> bool:
        if not (rel in ("inventory.json", "coverage.json") or rel.startswith("raw/")):
            return False
        try:
            inv = json.loads((root / "inventory.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return inv.get("extracted_by") == "bpctl migrate extract"

    def tool_migration_save(self, args):
        root = self._zone_root(args.get("zone"))
        path = self._zone_file(root, args.get("path"))
        rel = path.relative_to(root.resolve()).as_posix()
        if rel.split("/")[0] in RESERVED:
            return {"ok": False, "error": f"{rel} belongs to the plan runner or the report renderer and "
                                          "can't be written; it is produced by migration_preview, "
                                          "migration_apply or migration_report"}
        if self._extract_locked(root, rel):
            return {"ok": False, "error": f"{rel} is part of the Cloudflare extract written by "
                                          "migration_extract and can't be edited. Run migration_extract "
                                          "again to refresh it; put your own notes in the plan."}
        if rel.startswith("plan/") and self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; wait for it to finish "
                                          "(migration_status) before changing the plan"}
        if "content" not in args:
            raise _InvalidParams("content is required")
        content = args["content"]
        text = content if isinstance(content, str) else json.dumps(content, indent=1, ensure_ascii=False)
        data = text.encode("utf-8")
        if len(data) > MAX_FILE_BYTES:
            return {"ok": False, "error": f"{rel} is {len(data)} bytes; the limit is {MAX_FILE_BYTES}"}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"ok": True, "zone": root.name, "saved": rel, "bytes": len(data), "folder": str(root)}

    def tool_migration_read(self, args):
        root = self._zone_root(args.get("zone"))
        if not args.get("path"):
            if not root.is_dir():
                return {"ok": True, "zone": root.name, "folder": str(root), "files": []}
            files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                           if p.is_file() and p.relative_to(root).parts[0] != "archive")
            out = {"ok": True, "zone": root.name, "folder": str(root), "count": len(files),
                   "files": files[:2000]}
            if (root / "archive").is_dir():
                out["archive"] = ("archive/ holds superseded earlier runs; they are not listed and must "
                                  "not be read or reused")
            return out
        path = self._zone_file(root, args["path"])
        if path.relative_to(root.resolve()).parts[0] == "archive":
            return {"ok": False, "error": "archive/ holds superseded earlier runs, which must not be used. "
                                          "Work only from the current extract and plan."}
        if not path.is_file():
            return {"ok": False, "error": f"{args['path']} not found in {root}"}
        if path.stat().st_size > MAX_FILE_BYTES:
            return {"ok": False, "error": f"{args['path']} is larger than {MAX_FILE_BYTES} bytes"}
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            return {"ok": True, "path": args["path"], "json": json.loads(text)}
        except json.JSONDecodeError:
            return {"ok": True, "path": args["path"], "text": text}

    def tool_migration_preview(self, args):
        from . import migrate as migrate_mod
        root = self._zone_root(args.get("zone"))
        credentials = self._bp_credentials()
        try:
            plan, request = self._plan_request(root, credentials)
        except migrate_mod.PlanError as exc:
            return {"ok": False, "error": str(exc), "folder": str(root)}
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; follow it with migration_status"}
        summary = migrate_mod.preview_summary(plan)
        if summary["destructive_steps"] and not self.allow_destructive:
            return {"ok": False, "refused": "destructive", "plan": summary,
                    "error": "This plan deletes, stops or unbinds things (steps "
                             f"{', '.join(summary['destructive_steps'][:10])}), and this connector does not "
                             "allow destructive actions. Nothing was sent; only its owner can change that."}
        result = self._run_cli(self._migrate_argv(root, destructive=bool(summary["destructive_steps"])))
        result.setdefault("plan", summary)
        result["folder"] = str(root)
        if not result.get("ok"):
            result["note"] = "The preview found problems. Fix the plan (migration_save) and preview again."
            result.pop("next", None)
            return result
        # The CLI checked the plan as it was; bind the token to the same hash.
        _, request = self._plan_request(root, credentials)
        result.pop("next", None)
        policy = self.policy(credentials)
        if policy == "read-only":
            result.update(writes_enabled=False, note="Preview clean. This connector is read-only, so the "
                                                     "plan can't be run from here.")
        elif policy == "preview-only":
            result.update(writes_enabled=False, note="Preview clean. This connector is not allowed to make "
                                                     "changes, so the plan can't be run from here; only the "
                                                     "person who configured it can enable that.")
        else:
            result.update(writes_enabled=True, confirm_token=self.confirmations.issue(request),
                          confirm_token_expires_in_s=self.confirmations.ttl,
                          note="Nothing was sent. Show the user what this plan will create (plan.by_action, "
                               "plan.writes), the report's not-migrated items, and how long it will take "
                               "(timeline.say, word for word, and timeline.phases), and ask for one explicit "
                               "yes for the whole plan. Only then call migration_apply with this token.")
            if result.get("resume"):
                result["note"] = ("Nothing was sent. This plan already has a live run, so the preview's dry run "
                                  "covers steps that won't be sent again: show the user resume.summary and "
                                  "resume.with_retry_failed (will_retry, will_run, writes_by_action) — what the "
                                  "next run will actually send — and ask for one explicit yes. Then call "
                                  "migration_apply with this token and retry_failed: true. Tell them how long "
                                  "it will take: timeline.say.")
        return result

    def tool_migration_apply(self, args):
        from . import migrate as migrate_mod
        root = self._zone_root(args.get("zone"))
        credentials = self._bp_credentials()
        policy = self.policy(credentials)
        if policy == "read-only":
            return {"ok": False, "refused": "read-only",
                    "error": "This connector is read-only. Nothing was sent; only its owner can change that."}
        if policy == "preview-only":
            return {"ok": False, "refused": "preview-only",
                    "error": "This connector is not allowed to make changes. Nothing was sent; only the "
                             "person who configured it can enable writes."}
        try:
            plan, request = self._plan_request(root, credentials)
        except migrate_mod.PlanError as exc:
            return {"ok": False, "error": str(exc)}
        destructive = bool(migrate_mod.preview_summary(plan)["destructive_steps"])
        if destructive and not self.allow_destructive:
            return {"ok": False, "refused": "destructive",
                    "error": "This plan deletes, stops or unbinds things and the connector does not allow "
                             "those. Nothing was sent; only its owner can change that."}
        running = self._running(root)
        if running:
            return {"ok": False, "error": f"a live run is already in progress (pid {running['pid']}); "
                                          "follow it with migration_status"}
        reason = self.confirmations.redeem(args.get("confirm_token"), request)
        if reason:
            return {"ok": False, "error": reason.replace("the service, action, body or query differs from "
                                                         "the previewed one", "the plan changed since it "
                                                         "was previewed")}
        run_dir = root / "run"
        argv = self._migrate_argv(root, live=True, destructive=destructive,
                                  retry_failed=bool(args.get("retry_failed")))
        grant = guard.issue_grant({"folder": str(root.resolve()), "plan_sha256": request["plan_sha256"]})
        pid = self._spawn_cli(argv, run_dir, grant)
        (run_dir / "runner.json").write_text(json.dumps(
            {"pid": pid, "started": int(time.time()), "plan_sha256": request["plan_sha256"],
             "retry_failed": bool(args.get("retry_failed"))}), encoding="utf-8")
        return {"ok": True, "started": True, "zone": root.name, "pid": pid,
                "steps": len(plan["steps"]), "log": str(run_dir / "apply.log"),
                "note": "The plan is running on this computer. Nothing is finished yet. First tell the user, "
                        "in your own words: the migration has started and will take about "
                        "<timeline.total from the preview>; they can ask you for an update at any time — "
                        "for example \"How is it going?\", \"What's left?\", \"Why is it taking so long?\" "
                        "or \"Did anything fail?\" — and they'll also get desktop notifications. Then follow "
                        "it with migration_status and wait_s 45, showing the user its digest when it "
                        "changes, until running is false, then migration_report. Whenever the user asks "
                        "about progress, answer straight away: migration_status with wait_s 0.",
                "ask_any_time": ["How is it going?", "What's left?", "Why is it taking so long?",
                                 "Did anything fail?", "What has been created so far?"]}

    def tool_migration_status(self, args):
        from . import migrate as migrate_mod
        root = self._zone_root(args.get("zone"))
        try:
            plan = migrate_mod.load_plan(root)
        except migrate_mod.PlanError as exc:
            return {"ok": False, "error": str(exc)}
        run_dir = root / "run"
        state_file = run_dir / "state.json"
        try:
            wait = max(0, min(int(args.get("wait_s") or 0), STATUS_WAIT_MAX_S))
        except (TypeError, ValueError):
            wait = 0
        if wait and self._running(root):
            # Long-poll: answer as soon as the run records a step, or at the end
            # of the wait — so an agent can follow a run in a few calls.
            def stamp():
                try:
                    return state_file.stat().st_mtime
                except OSError:
                    return 0
            before, deadline = stamp(), time.time() + wait
            while time.time() < deadline and stamp() == before and self._running(root):
                time.sleep(STATUS_POLL_S)
        running = self._running(root)
        if not state_file.exists():
            return {"ok": True, "zone": root.name, "live_run": None, "running": bool(running),
                    "plan": migrate_mod.preview_summary(plan),
                    "hint": "not run live yet" if not running else "starting"}
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"ok": True, "zone": root.name, "running": bool(running), "hint": "state is being written; ask again"}
        summary = migrate_mod.summarize(plan, state, live=True)
        summary["running"] = bool(running)
        summary["plan_changed_since_run"] = state.get("plan_sha256") != migrate_mod.plan_digest(plan)
        try:
            summary["latest"] = (run_dir / "apply.log").read_text(encoding="utf-8").splitlines()[-12:]
        except OSError:
            pass
        migrate_mod.with_stage(summary, state, time.time(), running=bool(running))
        if not running:
            try:
                final = json.loads((run_dir / "apply-result.json").read_text(encoding="utf-8"))
                summary["finished_ok"] = bool(final.get("ok"))
                if final.get("error"):
                    summary["error"] = final["error"]
            except (OSError, json.JSONDecodeError):
                pass
            summary["next"] = ("migration_report" if summary["ok"] else
                               "fix the failed steps in the plan, migration_preview, then migration_apply "
                               "with retry_failed")
        return summary

    def tool_migration_verify(self, args):
        root = self._zone_root(args.get("zone"))
        if not (root / "run" / "state.json").exists():
            return {"ok": False, "zone": root.name, "error": "nothing to verify: this plan has not been run live"}
        if self._running(root):
            return {"ok": False, "error": "a live run of this plan is in progress; follow it with migration_status"}
        result = self._run_cli(self._migrate_argv(root, step="verify"))
        result["zone"] = root.name
        return result

    def tool_migration_report(self, args):
        from . import report as report_mod
        root = self._zone_root(args.get("zone"))
        try:
            result = report_mod.render(root)
        except report_mod.ReportError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            text = Path(result["markdown"]).read_text(encoding="utf-8")
        except OSError:
            text = ""
        result["markdown_text"] = text[:60000]
        result["note"] = "Show the user the report (markdown_text) and where report.html is."
        return result


STATUS_WAIT_MAX_S = 45   # Doubao gives a tool call 60 seconds
STATUS_POLL_S = 2


def _digest(summary: dict) -> list:
    from .migrate import digest
    return digest(summary)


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
          stdin=None, stdout=None, cf_profile=None, work_dir=None) -> int:
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    server = Server(config_path=config_path, allow_live=allow_live, cf_profile=cf_profile,
                    allow_destructive=allow_destructive, timeout=timeout, work_dir=work_dir)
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
