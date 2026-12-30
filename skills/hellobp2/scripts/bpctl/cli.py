"""
cli.py — the bpctl command line.

This is the surface an agent drives, so two properties matter more than they
would in a human-only tool:

* **Machine-readable by default.** ``bpctl call`` writes JSON to stdout, on
  success and on failure alike, so an agent can branch on ``.ok`` instead of
  parsing prose. Human-facing commands (``whoami``, ``services``, ``probe``)
  print tables, and take ``--json`` when a caller wants structure.
* **Failures are still JSON.** An error that arrives as an exception trace is
  an error an agent cannot reason about. Every failure path emits
  ``{"ok": false, "error": ..., "hint": ...}`` and exits non-zero.

Commands:

    bpctl whoami                     which account and mode are in effect
    bpctl services                   the service registry
    bpctl probe [service ...]        verify signing against a live account
    bpctl call <service> <Action>    invoke any BytePlus API action (--all reads every page)
    bpctl cf <method> <path>         call the Cloudflare API
    bpctl catalog <service>          list documented actions for a service
    bpctl mcp                        run as an MCP server over stdio
    bpctl setup [name]               save and check a customer's keys (you, in a terminal)
    bpctl migrate extract <dir> --zone Z   read a whole Cloudflare zone (reads only)
    bpctl migrate draft <dir>        start the plan: the fixed-rule steps, and todo items for the rest
    bpctl migrate update <dir> --body-file F   record decisions for items, by ref
    bpctl migrate policy <dir> --body-file F   add a host-scoped rule to hosts' delivery policies
    bpctl migrate steps <dir> --body-file F    append steps ({"steps": [...], "replace": false})
    bpctl migrate hold <dir> --body-file F     keep hosts on Cloudflare ({"hosts": [...], "why": "..."})
    bpctl migrate check <dir>        hold the plan to coverage and safety rules
    bpctl migrate apply <dir>        check, preview, then run (--live) an agent-written plan
    bpctl migrate status|report <dir>

Mapping a Cloudflare zone is the agent's job — the procedure lives in the
hellobp2-migrate skill. `migrate apply` only runs the plan the agent wrote, so
a whole zone is one approval instead of hundreds, and `migrate report` draws
the results page the same way every time.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import guard
from . import probe as probe_mod
from .client import BytePlusError, Client, is_write_action, list_all
from .cloudflare import CloudflareClient, CloudflareError
from . import cftokens
from . import migrate as migrate_mod
from . import report as report_mod
from . import check as check_mod
from . import extract as extract_mod
from .config import account_files, connector_only_in, load_cloudflare_credentials, load_credentials, mask, resolve_live
from .services import SERVICES, resolve, service_table

VERSION = "2.6.0"

# The skill directory: .../skills/hellobp2/, two levels above this module
# (bpctl/ -> scripts/ -> hellobp2/). Reference files are resolved from here.
SKILL_ROOT = Path(__file__).resolve().parent.parent.parent

# Where `bpctl probe --save` writes. Probe results are per-account, not per
# checkout, and a skill installed as a plugin may live on a read-only path —
# so this goes beside the credentials, not inside the skill.


def _emit(payload: dict, *, code: int = 0) -> int:
    json.dump(guard.strip_private_keys(payload), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return code


def _fail(message: str, *, hint: str | None = None, **extra) -> int:
    return _emit({"ok": False, "error": message, "hint": hint, **extra}, code=1)


def _out_path(raw: str) -> Path:
    """--out may only write inside the current folder: bpctl is pre-approved for
    agents, so it must not become a way to overwrite files elsewhere."""
    here = Path.cwd().resolve()
    target = (here / raw).resolve()
    if target != here and here not in target.parents:
        raise SystemExit(f"--out must be a path inside the current folder ({here}), got {raw!r}")
    if target.is_dir():
        raise SystemExit(f"--out {raw!r} is a folder; give a file name")
    return target


def _save(raw: str, data, envelope: dict) -> int:
    """Write the data to --out and print a short receipt instead of the data."""
    try:
        target = _out_path(raw)
    except SystemExit as exc:
        return _fail(str(exc))
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(guard.strip_private_keys(data), indent=1, ensure_ascii=False) + "\n"
    target.write_text(text, encoding="utf-8")
    count = len(data) if isinstance(data, list) else None
    receipt = {k: envelope[k] for k in ("ok", "service", "action", "status", "dry_run", "complete", "pages")
               if k in envelope}
    return _emit({**receipt, "saved_to": str(target), "items": count, "bytes": len(text.encode())})


def _credentials(args):
    return load_credentials(
        access_key=getattr(args, "access_key", None),
        secret_key=getattr(args, "secret_key", None),
        region=getattr(args, "region", None),
        config_path=getattr(args, "config", None),
    )


def _client(args, credentials):
    verified, _, _ = probe_mod.load_for(credentials)
    # Hosts pinned by a previous `bpctl probe --save`. A per-call `--host` is
    # passed straight to Client.call and takes precedence over these.
    overrides = probe_mod.host_overrides_from(verified)

    # A probe that verified a Host-signing variant is respected; otherwise the
    # documented default (Host not signed) applies.
    sign_host = False
    for entry in (verified.get("services") or {}).values():
        if entry.get("ok") and entry.get("sign_host"):
            sign_host = True
            break

    return Client(
        credentials,
        live=resolve_live(getattr(args, "live", False)),
        timeout=getattr(args, "timeout", 30),
        host_overrides=overrides,
        sign_host=sign_host,
    )


def _parse_payload(args) -> dict:
    """Build the request payload from --body, --body-file, and repeated -p."""
    payload = {}

    if getattr(args, "body_file", None):
        try:
            raw = Path(args.body_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"bpctl: cannot read --body-file {args.body_file}: {exc}")
        payload.update(_decode_json(raw, "--body-file"))

    if getattr(args, "body", None):
        payload.update(_decode_json(args.body, "--body"))

    for item in getattr(args, "param", None) or []:
        if "=" not in item:
            raise SystemExit(f"bpctl: -p expects Key=Value, got {item!r}")
        key, _, value = item.partition("=")
        payload[key] = _coerce(value)

    return payload


def _decode_json(raw: str, label: str) -> dict:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"bpctl: {label} is not valid JSON — {exc}")
    if not isinstance(data, dict):
        raise SystemExit(f"bpctl: {label} must be a JSON object, got {type(data).__name__}")
    return data


def _coerce(value: str):
    """Let -p carry JSON so nested values do not require --body."""
    stripped = value.strip()
    if stripped[:1] in "[{" or stripped in ("true", "false", "null"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return value
    if stripped.lstrip("-").isdigit():
        return int(stripped)
    return value


# ── Commands ─────────────────────────────────────────────────────────────────

def cmd_whoami(args) -> int:
    credentials = _credentials(args)
    live = resolve_live(args.live)
    verified, verified_file, verified_shared = probe_mod.load_for(credentials)

    if args.json:
        return _emit(
            {
                "ok": True,
                "version": VERSION,
                "live": live,
                "region": credentials.region,
                "credentials_present": credentials.complete,
                "account_files": [] if credentials.complete else [str(p) for p in account_files()],
                "cloudflare_token_present": load_cloudflare_credentials(
                    config_path=args.config, profile=args.cf_profile
                ).complete,
                "cloudflare_profiles": cftokens.names(),
                "sources": credentials.sources,
                "verified": bool(verified),
                "read_only": guard.env_read_only() or credentials.read_only,
                "connector_only": credentials.connector_only,
                "audit_log": str(guard.audit_path()),
            }
        )

    print(f"bpctl {VERSION}")
    print()
    print("Credentials")
    print(credentials.describe())
    if not credentials.complete:
        accounts = account_files()
        if accounts:
            print("  No account chosen. Account files on this machine — pick one with --config:")
            for path in accounts:
                print(f"    --config {path}")
    cf = load_cloudflare_credentials(config_path=args.config, profile=args.cf_profile)
    print()
    print("Cloudflare")
    print(cf.describe())
    saved = cftokens.load_index()
    if saved["profiles"]:
        listed = ", ".join(n + (" (default)" if n == saved["default"] else "") for n in sorted(saved["profiles"]))
        print(f"  profiles   : {listed}")
    for origin in cf.ignored or []:
        where = "the environment ($CLOUDFLARE_API_TOKEN / $CF_API_TOKEN)" if origin == "env" else origin
        print(f"  ignored    : a token in {where} — saved profiles are used instead")
    print()
    print("Mode")
    if guard.env_read_only() or credentials.read_only:
        why = guard.READ_ONLY_ENV if guard.env_read_only() else credentials.read_only_source
        print(f"  🔒 READ-ONLY — every live write is refused ({why})")
    elif live:
        print("  ⚠️  LIVE — write actions will really execute")
    else:
        print("  dry-run — reads run live, writes are simulated (use --live to arm)")
    if credentials.connector_only or cf.connector_only:
        where = credentials.connector_only_source or cf.connector_only_source
        print(f"  🔌 CONNECTOR-ONLY — live writes only through the HelloBP connector ({where})")
    print(f"  audit log: {guard.audit_path()}")
    print()
    print("Verified facts")
    if verified:
        ok = [k for k, v in (verified.get("services") or {}).items() if v.get("ok")]
        print(f"  {verified_file}: {len(ok)}/{len(SERVICES)} services verified ({', '.join(sorted(ok)) or 'none'})")
        if verified_shared:
            print("  (the old shared file, not this account's own — run `bpctl probe --save` to give this account its own)")
    else:
        print("  none yet — run `bpctl probe --save` to verify signing against this account")
    return 0


def cmd_services(args) -> int:
    if args.json:
        return _emit(
            {
                "ok": True,
                "services": {
                    key: {
                        "host": spec.host,
                        "signing_name": spec.signing_name,
                        "version": spec.version,
                        "alt_hosts": list(spec.alt_hosts),
                        "get_actions": sorted(spec.get_actions),
                        "doc": spec.doc,
                        "notes": spec.notes,
                    }
                    for key, spec in SERVICES.items()
                },
            }
        )

    print(service_table())
    print()
    for spec in SERVICES.values():
        if spec.notes:
            print(f"{spec.key}: {spec.notes}")
            print()
    return 0


def cmd_probe(args) -> int:
    credentials = _credentials(args)
    credentials.require()

    keys = args.service or list(SERVICES)
    for key in keys:
        resolve(key)  # validate before making network calls

    report = probe_mod.run(
        credentials,
        services=[resolve(k).key for k in keys],
        check_params=args.params,
        timeout=args.timeout,
    )

    if args.save:
        report["account"] = probe_mod.account_id(credentials)
        target = probe_mod.verified_path(credentials)
        probe_mod.save(report, target)
        report["saved_to"] = str(target)

    if args.json:
        return _emit({"ok": True, **report})

    print(f"Probing {len(keys)} service(s) in region {credentials.region!r}, read-only.\n")
    failures = 0
    for key, entry in report["services"].items():
        if entry["ok"]:
            variant = "Host signed" if entry["sign_host"] else "Host not signed"
            print(f"  ✓ {key:<12} {entry['host']}  ({variant})")
            print(f"      {entry['detail']}")
        else:
            failures += 1
            print(f"  ✗ {key:<12} {entry['detail']}")
            for attempt in entry["attempts"]:
                marker = "signed Host" if attempt["sign_host"] else "unsigned Host"
                print(
                    f"      tried {attempt['host']} ({marker}): "
                    f"{attempt.get('code') or attempt.get('status')}"
                )

    if "waf_parameters" in report:
        print("\nWAF parameter shapes (read back from the account)")
        observed = report["waf_parameters"].get("observed") or {}
        if observed:
            for key, value in observed.items():
                print(f"  {key} = {value!r}")
        print(f"  {report['waf_parameters']['note']}")

    print("\nDisputed facts")
    for entry in report["discrepancies"]:
        state = f"RESOLVED → {entry['resolved']}" if entry.get("resolved") else "still unresolved"
        print(f"  {entry['topic']}: {state}")
        if not entry.get("resolved"):
            print(f"      docs say {entry['documented']}; v1 used {entry['v1_used']}")
            print(f"      to settle: {entry['how_to_settle']}")

    if args.save:
        print(f"\nWritten to {report['saved_to']}")
    else:
        print("\n(Not saved. Re-run with --save to pin these facts for other commands.)")

    return 1 if failures else 0


def cmd_call(args) -> int:
    credentials = _credentials(args)
    try:
        payload = _parse_payload(args)
    except SystemExit as exc:
        return _fail(str(exc))

    client = _client(args, credentials)

    if args.all:
        try:
            spec = resolve(args.service)
        except KeyError as exc:
            return _fail(str(exc).strip("'\""))
        if is_write_action(args.action, spec):
            return _fail(f"--all only applies to read actions; {args.action} is a write")
        try:
            listing = list_all(client, spec.key, args.action, payload, page_size=args.page_size)
        except BytePlusError as exc:
            return _fail(str(exc).split("\n")[0], hint=exc.hint, status=exc.status, code=exc.code, request_id=exc.request_id)
        envelope = {"ok": True, "service": spec.key, "action": args.action, **listing}
        if args.out:
            return _save(args.out, listing.get("items"), envelope)
        return _emit(envelope)

    query = {}
    for item in getattr(args, "query", None) or []:
        if "=" not in item:
            return _fail(f"--query expects KEY=VALUE, got {item!r}")
        key, value = item.split("=", 1)
        query[key] = value

    try:
        response = client.call(
            args.service,
            args.action,
            payload,
            method=args.method,
            host=args.host,
            query=query,
        )
    except BytePlusError as exc:
        return _fail(
            str(exc).split("\n")[0],
            hint=exc.hint,
            status=exc.status,
            code=exc.code,
            request_id=exc.request_id,
            response=exc.body,
        )
    except (KeyError, ValueError) as exc:
        return _fail(str(exc))

    if args.out:
        body = response.body or {}
        return _save(args.out, body.get("Result", body), response.to_dict())
    return _emit(response.to_dict())


def cmd_cf(args) -> int:
    credentials = load_cloudflare_credentials(
        api_token=args.api_token, config_path=args.config, profile=args.cf_profile
    )
    if credentials.problem:
        return _fail(credentials.problem)
    try:
        payload = _parse_payload(args)
    except SystemExit as exc:
        return _fail(str(exc))

    params = {}
    for item in args.query or []:
        if "=" not in item:
            return _fail(f"--query expects KEY=VALUE, got {item!r}")
        key, value = item.split("=", 1)
        params[key] = value

    client = CloudflareClient(
        credentials, live=resolve_live(args.live), timeout=args.timeout or 20
    )

    if getattr(args, "all", False):
        if args.method.lower() != "get":
            return _fail("--all only applies to GET")
        try:
            return _cf_all(client, args, params)
        except CloudflareError as exc:
            return _fail(str(exc).split("\n")[0], hint=exc.hint, status=exc.status, code=exc.code)

    try:
        response = client.call(args.method, args.path, params=params, body=payload)
    except CloudflareError as exc:
        return _fail(
            str(exc).split("\n")[0],
            hint=exc.hint,
            status=exc.status,
            code=exc.code,
            response=exc.body,
        )

    if getattr(args, "out", None):
        return _save(args.out, (response.body or {}).get("result"), response.to_dict())
    return _emit(response.to_dict())


def _cf_all(client, args, params) -> int:
    """Every page of a Cloudflare list — page numbers or cursors — merged."""
    params = dict(params)
    params.setdefault("per_page", "100")
    items, pages, cursor = [], 0, None
    while True:
        query = dict(params)
        if cursor:
            query["cursor"] = cursor
        elif pages:
            query["page"] = str(pages + 1)
        body = client.call("GET", args.path, params=query).body or {}
        result = body.get("result")
        if not isinstance(result, list):
            return _fail("--all needs an endpoint that returns a list", response=body)
        items += result
        pages += 1
        info = body.get("result_info") or {}
        cursor = (info.get("cursors") or {}).get("after")
        if cursor:
            continue
        if pages >= int(info.get("total_pages") or 1) or pages >= 500:
            break
    envelope = {"ok": True, "service": "cloudflare", "action": f"GET {args.path}", "pages": pages,
                "complete": pages < 500, "count": len(items)}
    if args.out:
        return _save(args.out, items, envelope)
    return _emit({**envelope, "items": items})


def _zones_for(token: str, timeout: int = 20) -> tuple:
    """(ok, zone names or error text) for one token. A read: GET /zones."""
    from .config import CloudflareCredentials
    if not token:
        return False, "no readable token"
    creds = CloudflareCredentials(api_token=token)
    try:
        names, page = [], 1
        while True:
            body = CloudflareClient(creds, timeout=timeout).call(
                "GET", "/zones", params={"per_page": 50, "page": page}).to_dict()["response"]
            names += [z.get("name") for z in body.get("result") or []]
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1) or page >= 20:
                return True, names
            page += 1
    except CloudflareError as exc:
        return False, str(exc).split("\n")[0]


def _read_token(tty) -> str:
    """Piped stdin if there is one, else a hidden prompt on the terminal."""
    if not sys.stdin.isatty():
        return sys.stdin.readline().strip()
    import getpass
    return getpass.getpass("Paste the Cloudflare API token (input hidden): ", stream=tty).strip()


def cmd_cf_token(args) -> int:
    action = args.action
    try:
        if action == "list":
            index = cftokens.load_index()
            rows = []
            for name in sorted(index["profiles"]):
                meta = index["profiles"][name]
                row = {"name": name, "default": name == index["default"], "store": meta.get("store"),
                       "read_only": bool(meta.get("read_only")), "note": meta.get("note", ""),
                       "token": mask(cftokens.get_token(name))}
                if args.check:
                    ok, zones = _zones_for(cftokens.get_token(name) or "", args.timeout or 20)
                    row.update({"valid": ok, "zones": zones if ok else [], "error": None if ok else zones})
                rows.append(row)
            if args.json:
                return _emit({"ok": True, "profiles": rows})
            if not rows:
                print("No Cloudflare profiles saved. Add one in a terminal: bpctl cf-token add <name>")
                return 0
            for r in rows:
                flags = " ".join(f for f in ("default" if r["default"] else "", "read-only" if r["read_only"] else "") if f)
                print(f"{r['name']:<20} {r['token']:<14} {r['store']:<9} {flags}  {r['note']}".rstrip())
                if args.check:
                    print("    " + (f"{len(r['zones'])} zone(s): " + ", ".join(r["zones"][:12])
                                    + (" …" if len(r["zones"]) > 12 else "") if r["valid"] else f"INVALID: {r['error']}"))
            return 0

        if action == "which":
            zone = (args.name or "").strip().lower().rstrip(".")
            if not zone:
                return _fail("usage: bpctl cf-token which <zone>")
            hits = []
            for name in cftokens.names():
                ok, zones = _zones_for(cftokens.get_token(name) or "", args.timeout or 20)
                if ok and zone in [z.lower() for z in zones]:
                    hits.append(name)
            return _emit({"ok": True, "zone": zone, "profiles": hits,
                          **({} if hits else {"hint": "no saved token can see this zone"})})

        name = cftokens.check_name(args.name or "")
        tty = cftokens.require_owner(f"`bpctl cf-token {action}`")
        with tty:
            if action == "add":
                token = _read_token(tty)
                ok, zones = _zones_for(token, args.timeout or 20)
                if not ok and not args.force:
                    return _fail(f"Cloudflare rejected that token: {zones}. Nothing was saved.",
                                 hint="check the token, or pass --force to save it anyway")
                meta = cftokens.put(name, token, read_only=args.read_only, note=args.note or "")
                where = "macOS Keychain" if meta["store"] == "keychain" else str(cftokens.state_dir())
                tty.write(f"Saved {name!r} to the {where}"
                          + (" as read-only" if meta["read_only"] else "") + ".\n")
                if ok:
                    tty.write(f"It can see {len(zones)} zone(s): {', '.join(zones[:12])}"
                              + (" …" if len(zones) > 12 else "") + "\n")
                return 0
            if action == "remove":
                tty.write(f"Delete the saved Cloudflare token {name!r}? Type the name to confirm: ")
                tty.flush()
                if tty.readline().strip() != name:
                    tty.write("Not removed.\n")
                    return 1
                cftokens.remove(name)
                tty.write(f"Removed {name!r}.\n")
                return 0
            if action == "default":
                cftokens.update(name, default=True)
                tty.write(f"{name!r} is now the default Cloudflare profile.\n")
                return 0
            if action in ("lock", "unlock"):
                cftokens.update(name, read_only=(action == "lock"))
                tty.write(f"{name!r} is now {'read-only' if action == 'lock' else 'writable'}.\n")
                return 0
    except cftokens.ProfileError as exc:
        return _fail(str(exc))
    return _fail(f"unknown action {action!r}")


# ── setup: one guided pass for a new customer ────────────────────────────────

FLAGS_THAT_MATTER = (
    "OriginPathRewrite", "OriginCertCheck", "ConditionalOrigin", "CacheKey", "OfflineCache",
    "ServerSentEvent", "Timeout", "CustomizeAccessRule", "RuleEngine", "RuleEngineRegex",
    "VariableRequestHeader", "VariableResponseHeader",
)
# Cloudflare zone permissions the migration needs: read the config, and edit
# DNS to publish certificate validation records.
CF_NEEDS = {"#zone:read": "read the zone", "#zone_settings:read": "read zone settings",
            "#dns_records:read": "read DNS", "#dns_records:edit": "publish certificate validation records"}


# What a migration reads from Cloudflare, and the token permission each needs.
# A 404 means "nothing configured" and counts as readable.
CF_READS = [
    ("DNS records", "/dns_records", {"per_page": 1}, "DNS Read"),
    ("zone settings", "/settings", None, "Zone Settings Read"),
    ("redirect rules", "/rulesets/phases/http_request_dynamic_redirect/entrypoint", None, "Single Redirect Read"),
    ("URL rewrite rules", "/rulesets/phases/http_request_transform/entrypoint", None, "Transform Rules Read"),
    ("request header rules", "/rulesets/phases/http_request_late_transform/entrypoint", None, "Transform Rules Read"),
    ("response header rules", "/rulesets/phases/http_response_headers_transform/entrypoint", None, "Transform Rules Read"),
    ("cache rules", "/rulesets/phases/http_request_cache_settings/entrypoint", None, "Cache Rules Read"),
    ("origin rules", "/rulesets/phases/http_request_origin/entrypoint", None, "Origin Rules Read"),
    ("configuration rules", "/rulesets/phases/http_config_settings/entrypoint", None, "Config Rules Read"),
    ("compression rules", "/rulesets/phases/http_response_compression/entrypoint", None, "Compression Rules Read"),
    ("WAF custom rules", "/rulesets/phases/http_request_firewall_custom/entrypoint", None, "Zone WAF Read"),
    ("rate limiting rules", "/rulesets/phases/http_ratelimit/entrypoint", None, "Zone WAF Read"),
    ("IP access rules", "/firewall/access_rules/rules", {"per_page": 1}, "Firewall Services Read"),
    ("User-Agent rules", "/firewall/ua_rules", {"per_page": 1}, "Firewall Services Read"),
    ("Page Rules", "/pagerules", None, "Page Rules Read, on a user token (My Profile → API Tokens)"),
    ("certificates", "/ssl/certificate_packs", {"per_page": 1}, "SSL and Certificates Read"),
]
CF_CORE = {"DNS records", "zone settings"}


def cf_read_check(client, zone_id: str) -> list:
    """Try every read a migration needs on one zone. Reads only. Returns the
    areas the token can't read, each with the permission to add."""
    missing = []
    for area, path, params, permission in CF_READS:
        try:
            client.call("GET", f"/zones/{zone_id}{path}", params=params)
        except CloudflareError as exc:
            if exc.status == 404:
                continue
            missing.append({"area": area, "permission": permission,
                            "error": str(exc).split("\n")[0][:160]})
    return missing


def account_path(name: str) -> Path:
    return Path.home() / ".hellobp" / f"{name}.json"


def connector_fields(name: str) -> dict:
    """The MCP connector for account <name> on this machine, as absolute paths:
    what to type into Doubao Work (or any MCP client) to add it. No secrets —
    the connector only points at the account file and the Keychain profile."""
    import os
    mac_python = Path("/usr/bin/python3")
    command = str(mac_python) if sys.platform == "darwin" and mac_python.exists() else sys.executable
    script = Path(__file__).resolve().parent.parent / "bpctl.py"
    args = [str(script), "mcp", "--config", str(account_path(name))]
    if cftokens.info(name):          # pin the customer's own Cloudflare token, if saved under this name
        args += ["--cf-profile", name]
    skills_dir = script.parent.parent.parent          # <checkout>/skills
    skills = [str(skills_dir / s) for s in ("hellobp2", "hellobp2-migrate")]
    return {"server_name": f"hellobp2-{name}", "transport": "STDIO", "command": command,
            "args": args, "env": {}, "skills": skills,
            "cli_locked": connector_only_in(json.loads(account_path(name).read_text(encoding="utf-8"))),
            "write_policy": "preview-only; add the parameter --allow-live for a migration window",
            "mcp_json": {"mcpServers": {f"hellobp2-{name}": {"command": command, "args": args}}},
            "prompts": connector_prompts(f"hellobp2-{name}")}


def connector_prompts(server: str) -> list:
    """Copy-paste prompts for any agent with the connector: replace <zone>
    (and <host>, <reason>) and send. They name the tools, so the agent stays on
    the connector and follows the same path every time."""
    use = f"Use only the {server} connector's tools (no shell, no other skill, no console)."
    build = ("migration_extract, migration_draft, decide every item from the playbook, migration_check "
             "until it is clean, then migration_preview")
    approve = ("Origins stay where they are and DNS stays on Cloudflare: no cutover. Fix anything the "
               "preview's preflight lists. Show me what it will create, what may be billed (WAF), any "
               "DNS validation records it will add and how long each part will take, and ask me once "
               "before migration_apply. Then follow the run with migration_status (wait_s 45), show me "
               "its digest as it changes — tell me when a slow part (certificates, WAF) starts and how "
               "long it usually takes — and finish with migration_verify and migration_report. When it "
               "starts, remind me I can ask you for an update at any time.")
    return [
        {"title": "Check the connector",
         "prompt": f"{use} Call hellobp_status and tell me which BytePlus account and Cloudflare token it "
                   "uses and whether it may make changes."},
        {"title": "Assess a zone (changes nothing)",
         "prompt": f"{use} Start with hellobp_status. Assess <zone> for a migration to BytePlus without "
                   f"changing anything: {build}, then migration_report. Show me the report."},
        {"title": "Migrate a zone",
         "prompt": f"{use} Start with hellobp_status. Migrate <zone>'s configuration to BytePlus: "
                   f"{build}. {approve}"},
        {"title": "Migrate, keeping a host on Cloudflare",
         "prompt": f"{use} Start with hellobp_status. Migrate <zone>'s configuration to BytePlus, but keep "
                   f"<host> on Cloudflare because <reason>: {build}, taking <host> out with "
                   f"migration_hold_hosts before the check. {approve}"},
        {"title": "How is it going?",
         "prompt": f"{use} How is the <zone> migration going? Call migration_status now (wait_s 0) and show "
                   "me its digest: which part it's in, how long that usually takes, and what's left. For "
                   "each failed step, tell me its fix in plain words."},
        {"title": "Resume after a failure",
         "prompt": f"{use} Resume the <zone> migration. Don't re-extract or redraft. For each failed step in "
                   "migration_status, tell me its fix in plain words and do the part that's yours; never "
                   "create a made_but_differs step again (migration_verify clears it if it matches). Then "
                   "migration_check and migration_preview, show me what will run, and after my yes "
                   "migration_apply with retry_failed: true."},
        {"title": "Check and report",
         "prompt": f"{use} Run migration_verify for <zone>, then migration_report. Show me the report and "
                   "any drift, and keep planned exclusions apart from failures. Don't change anything."},
    ]


def prompts_markdown(server: str = "hellobp2-acme") -> str:
    """The prompts as MIGRATION-GUIDE.md shows them (a test keeps the guide identical)."""
    return "\n".join(f"**{p['title']}**\n\n```text\n{p['prompt']}\n```\n" for p in connector_prompts(server))


def _connector_text(name: str) -> str:
    """The connector laid out like Doubao Work's form, field by field. Every
    value sits alone on its own line with nothing before or after it, so a
    triple-click copies exactly the value — no label, space or backtick."""
    c = connector_fields(name)

    def head(title, note=""):
        bar = "─" * max(4, 58 - len(title) - len(note))
        return f"\n── {title} {bar}{(' ' + note) if note else ''}\n"

    boxes = "".join(f"Box {i}\n{a}\n" for i, a in enumerate(c["args"], 1))
    n = len(c["args"]) + 1
    return ("\nDoubao Work → 插件 → + 添加 → 新建自定义连接器 (Create custom connector)\n"
            "Fill in each field below, top to bottom. Copy only the value lines:\n"
            "triple-click one to select it, then paste it into the matching field.\n"
            + head("Server name") + f"{c['server_name']}\n"
            + head("Transport type") + "STDIO   ← choose it from the dropdown\n"
            + head("Command") + f"{c['command']}\n"
            + head("Parameters", "click + Install once per box") + boxes
            + f"Box {n}   only if the agent may make changes (each one still needs your yes)\n"
            "--allow-live\n"
            + head("Environment variables") + "leave empty\n"
            "\nThen Save.\n"
            + ("\n🔌 This account is locked to the connector: an agent can't make changes by running\n"
               "   bpctl in a shell, only through the connector, with your yes.\n" if c["cli_locked"] else
               f"\nRecommended for Doubao Work: lock this account to the connector, so an agent can't\n"
               f"make changes by running bpctl in a shell. In Terminal:  bpctl setup --lock-cli {name}\n")
            + "\nNo skill upload is needed: the connector gives the agent HelloBP's instructions\n"
            "itself. (To upload them anyway — 技能 → Upload Skill, once per folder — lock the\n"
            "account first: an uploaded skill brings its own copy of bpctl.)\n"
            + head("Skill 1 (optional)") + f"{c['skills'][0]}\n"
            + head("Skill 2 (optional)") + f"{c['skills'][1]}\n"
            + head("Prompts to paste into a new task", "replace <zone>")
            + "".join(f"{p['title']}:\n{p['prompt']}\n\n" for p in c["prompts"])
            + f"Other MCP apps: `bpctl setup --connector {name} --json` gives the same as JSON.\n")


def _write_account(path: Path, data: dict) -> None:
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2) + "\n")
    os.chmod(path, 0o600)


def readiness(name: str, *, cf_profile: str | None = None, timeout: int = 20,
              zone: str | None = None) -> dict:
    """Read-only checks for account <name>: BytePlus signing, feature flags,
    and what the Cloudflare token can see and do. No secrets in the result."""
    out = {"account": name, "account_file": str(account_path(name)), "byteplus": {}, "cloudflare": {}}
    path = account_path(name)
    if not path.exists():
        out["byteplus"] = {"ok": False, "error": f"no account file {path}; run `bpctl setup {name}` in a terminal"}
    else:
        creds = load_credentials(config_path=str(path))
        out["byteplus"]["access_key"] = mask(creds.access_key)
        out["byteplus"]["read_only"] = creds.read_only
        try:
            creds.require()
            report = probe_mod.run(creds, check_params=False, timeout=timeout)
            report["account"] = probe_mod.account_id(creds)
            probe_mod.save(report, probe_mod.verified_path(creds))
            failed = [k for k, v in report["services"].items() if not v["ok"]]
            out["byteplus"]["signing"] = "ok" if not failed else f"failed for {', '.join(failed)}"
            out["byteplus"]["ok"] = "cdn" not in failed and "waf" not in failed
            flags = {}
            try:
                body = _client(argparse.Namespace(config=str(path), live=False, timeout=timeout), creds) \
                    .call("cdn", "DescribeCdnWhitelist").body
                flags = {w.get("Name"): w.get("Value") for w in (body.get("Result") or {}).get("Whitelist") or []}
            except BytePlusError as exc:
                out["byteplus"]["flags_error"] = str(exc).split("\n")[0]
            out["byteplus"]["flags_off"] = [f for f in FLAGS_THAT_MATTER if f in flags and not flags[f]]
        except (SystemExit, BytePlusError) as exc:
            out["byteplus"].update(ok=False, error=str(exc).split("\n")[0])

    profile = cf_profile or name
    out["cloudflare_profile"] = profile
    token = cftokens.get_token(profile) if cftokens.info(profile) else None
    if not token:
        out["cloudflare"] = {"ok": False, "error": f"no saved Cloudflare token named {profile!r}; run `bpctl setup {name}`"}
        return out
    from .config import CloudflareCredentials
    client = CloudflareClient(CloudflareCredentials(api_token=token), timeout=timeout)
    try:
        zones = client.call("GET", "/zones", params={"per_page": 50}).body.get("result") or []
    except CloudflareError as exc:
        out["cloudflare"] = {"ok": False, "error": str(exc).split("\n")[0]}
        return out
    rows = []
    for z in zones:
        perms = set(z.get("permissions") or [])
        missing = [why for p, why in CF_NEEDS.items() if perms and p not in perms]
        rows.append({"zone": z.get("name"), "plan": (z.get("plan") or {}).get("name"),
                     "ready": not missing, "missing": missing})
    out["cloudflare"] = {"ok": bool(rows), "zones": rows,
                         **({} if rows else {"error": "the token can see no zones"})}
    if zone:
        match = next((z for z in zones if (z.get("name") or "").lower() == zone.lower()), None)
        if not match:
            out["cloudflare"].update(ok=False, error=f"the token can't see {zone}")
            return out
        unreadable = cf_read_check(client, match["id"])
        out["cloudflare"]["reads"] = {"zone": zone, "unreadable": unreadable}
        if any(u["area"] in CF_CORE for u in unreadable):
            out["cloudflare"]["ok"] = False
            out["cloudflare"]["error"] = "the token can't read the zone's DNS records or settings"
    return out


def _print_readiness(r: dict, write) -> None:
    bp, cf = r["byteplus"], r["cloudflare"]
    write("\nBytePlus\n")
    if bp.get("ok"):
        write(f"  ✓ keys work ({bp.get('access_key')}), signing {bp.get('signing')}\n")
        if bp.get("read_only"):
            write("  ! this account is read-only: previews only\n")
        off = bp.get("flags_off") or []
        if off:
            write(f"  ! switched off on this account: {', '.join(off)}\n"
                  "    Features that need them are reported as 'needs a BytePlus feature switched on'.\n")
        else:
            write("  ✓ every feature flag a migration uses is on\n")
    else:
        write(f"  ✗ {bp.get('error') or bp.get('signing')}\n")
    write("\nCloudflare\n")
    if not cf.get("ok"):
        write(f"  ✗ {cf.get('error')}\n")
        return
    for z in cf["zones"]:
        if z["ready"]:
            write(f"  ✓ {z['zone']} ({z.get('plan') or 'plan unknown'})\n")
        else:
            write(f"  ! {z['zone']}: token cannot {', '.join(z['missing'])}\n")
    reads = cf.get("reads")
    if reads:
        if not reads["unreadable"]:
            write(f"  ✓ can read everything a migration of {reads['zone']} needs\n")
        for u in reads["unreadable"]:
            write(f"  ! can't read {u['area']} — add {u['permission']}\n")
        if reads["unreadable"]:
            write("    Until then those are reported as 'not read', never as 'nothing configured'.\n")


def set_connector_lock(name: str, locked: bool) -> list:
    """Lock (or unlock) account <name> to the connector: its account file and
    its Cloudflare profile, if one is saved under the same name."""
    path = account_path(name)
    data = json.loads(path.read_text(encoding="utf-8"))
    if locked:
        data["live_writes"] = guard.CONNECTOR_ONLY_VALUE
    else:
        data.pop("live_writes", None)
    _write_account(path, data)
    changed = [str(path)]
    if cftokens.info(name):
        cftokens.update(name, connector_only=locked)
        changed.append(f"Cloudflare profile {name}")
    return changed


def cmd_setup(args) -> int:
    if args.lock_cli or args.unlock_cli:
        try:
            name = cftokens.check_name(args.name or "")
            tty = cftokens.require_owner("Locking or unlocking an account")
        except cftokens.ProfileError as exc:
            return _fail(str(exc), hint="The account's owner runs `bpctl setup --lock-cli <name>` in Terminal.")
        tty.close()
        if not account_path(name).exists():
            return _fail(f"no account file {account_path(name)}", hint=f"Run `bpctl setup {name}` first.")
        changed = set_connector_lock(name, bool(args.lock_cli))
        state = ("locked: only the HelloBP connector can make changes" if args.lock_cli
                 else "unlocked: the bpctl CLI can make changes again (with --live)")
        sys.stdout.write(f"{name} {state}.\nUpdated: {', '.join(changed)}\n")
        return 0
    if args.connector:
        try:
            name = cftokens.check_name(args.name or "")
        except cftokens.ProfileError as exc:
            return _fail(str(exc), hint="usage: bpctl setup --connector <name>")
        if not account_path(name).exists():
            return _fail(f"no account file {account_path(name)}", hint=f"Run `bpctl setup {name}` first.")
        if args.json:
            return _emit({"ok": True, "account": name, "connector": connector_fields(name)})
        sys.stdout.write(_connector_text(name))
        return 0
    if args.check:
        name = args.name
        if not name:
            return _fail("usage: bpctl setup --check <name>")
        result = readiness(cftokens.check_name(name), cf_profile=args.cf_profile,
                           timeout=args.timeout or 20, zone=args.zone)
        ready = result["byteplus"].get("ok") and result["cloudflare"].get("ok")
        return _emit({"ok": bool(ready), **result, "connector": connector_fields(name)})

    import getpass
    try:
        tty = cftokens.require_owner("`bpctl setup`")
    except cftokens.ProfileError as exc:
        return _fail(str(exc), hint="An agent can check a saved account with `bpctl setup --check <name>`.")
    with tty:
        write = tty.write

        def ask(prompt, default=None):
            write(prompt + (f" [{default}]" if default else "") + ": ")
            tty.flush()
            return (tty.readline().strip() or default or "")

        def secret(prompt):
            return getpass.getpass(prompt + " (hidden): ", stream=tty).strip()

        write("HelloBP setup: saves one customer's BytePlus keys and Cloudflare token on this Mac,\n"
              "then checks both. Nothing is sent anywhere except BytePlus and Cloudflare.\n\n")
        try:
            name = cftokens.check_name(args.name or ask("Name for this customer or account (e.g. acme)"))
        except cftokens.ProfileError as exc:
            write(f"{exc}\n")
            return 1

        path = account_path(name)
        keep = path.exists() and ask(f"{path} exists. Keep its BytePlus keys? (y/n)", "y").lower().startswith("y")
        if not keep:
            write("\n1/2  BytePlus — console → your name → API Access Keys\n")
            ak, sk = secret("     Access Key ID"), secret("     Secret Access Key")
            if not ak or not sk:
                write("Both keys are needed. Nothing was saved.\n")
                return 1
            region = ask("     Region", "singapore")
            old = json.loads(path.read_text()) if path.exists() else {}
            _write_account(path, {**{k: v for k, v in old.items() if k in ("read_only", "live_writes")},
                                  "access_key": ak, "secret_key": sk, "region": region})
            write(f"     Saved to {path} (only you can read it).\n")

        has_token = bool(cftokens.info(name))
        if not (has_token and ask("\nA Cloudflare token is saved under this name. Keep it? (y/n)", "y").lower().startswith("y")):
            write("\n2/2  Cloudflare — dash.cloudflare.com → My Profile → API Tokens → Create Token.\n"
                  "     Give it, for the zones to migrate: Zone Read, Zone Settings Read, DNS Edit,\n"
                  "     Page Rules Read, Firewall Services Read, Zone WAF Read. Create it under My Profile\n"
                  "     (a user token): an account token can't read Page Rules. DNS Edit is only used for\n"
                  "     certificate validation records.\n")
            token = secret("     Cloudflare API token")
            ok, zones = _zones_for(token, args.timeout or 20)
            if not ok:
                write(f"     Cloudflare rejected that token: {zones}. Nothing was saved.\n")
                return 1
            try:
                cftokens.put(name, token, note=f"saved by bpctl setup for {name}")
            except cftokens.ProfileError as exc:
                write(f"     {exc}\n")
                return 1
            write(f"     Saved as Cloudflare profile {name!r}.\n")

        write("\nChecking (read-only)…\n")
        result = readiness(name, timeout=args.timeout or 20)
        _print_readiness(result, write)
        ready = result["byteplus"].get("ok") and result["cloudflare"].get("ok")
        if ready:
            locked = connector_only_in(json.loads(path.read_text(encoding="utf-8")))
            answer = ask("\nWill an app like Doubao Work use this account through the HelloBP connector?\n"
                         "If so, lock it: then only the connector — preview first, your yes — can make\n"
                         "changes, and an agent running bpctl in a shell cannot. (Claude Code users: n.)\n"
                         "Lock it to the connector? (y/n)", "y" if locked else "n")
            if answer.lower().startswith("y") != locked:
                set_connector_lock(name, not locked)
                write("     Locked to the connector.\n" if not locked else "     Unlocked.\n")
            zone = next((z["zone"] for z in result["cloudflare"]["zones"] if z["ready"]), "<zone>")
            write("\nReady. Next, tell your agent:\n"
                  f"  Claude Code:  /hellobp2:migrate {zone} {name}\n"
                  f"  Other agents: \"Use HelloBP to migrate {zone} to BytePlus with account {name}.\"\n"
                  f"  Look first, change nothing:  /hellobp2:assess {zone} {name}\n")
            write(_connector_text(name))
        else:
            write("\nNot ready yet — fix the ✗ items above, then run `bpctl setup "
                  f"{name}` again (it keeps what already works).\n")
        return 0 if ready else 1


# ── migrate: run an approved plan ────────────────────────────────────────────

def _migration_root(raw: str) -> Path:
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"{raw!r} is not a folder")
    return root


def _catalog_names(service: str) -> set:
    return {a.get("name") for a in (load_catalog(service) or {}).get("actions") or []}


def run_check(root: Path) -> dict:
    return check_mod.check(root, catalog=_catalog_names)


def cmd_migrate_extract(args) -> int:
    """Stage 1 in code: read the whole Cloudflare zone into the folder."""
    if not args.zone:
        return _fail("extract needs --zone example.com")
    root = Path(args.dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    cf_creds = load_cloudflare_credentials(config_path=args.config, profile=args.cf_profile)
    if cf_creds.problem:
        return _fail(cf_creds.problem)
    cf = CloudflareClient(cf_creds, live=False, timeout=args.timeout or 20)
    bp = None
    credentials = _credentials(args)
    if credentials.complete:
        bp = _client(args, credentials)
    extractor = extract_mod.Extractor(cf, root, bp=bp, log=lambda m: print(m, file=sys.stderr, flush=True))
    try:
        summary = extractor.run(args.zone)
    except (extract_mod.ExtractError, CloudflareError) as exc:
        return _fail(str(exc), hint="check the token can see this zone: bpctl cf-token which " + args.zone)
    summary.update({"ok": True, "folder": str(root), "inventory": "inventory.json", "coverage": "coverage.json",
                    "byteplus_read": bp is not None,
                    "next": (f"Cloudflare and BytePlus are unchanged since the plan was written, so it is kept: "
                             f"`bpctl migrate check {args.dir}`") if summary.get("plan_kept") else
                            (f"the earlier run is in {summary['archived']}/ and must not be reused; "
                             if summary.get("archived") else "")
                            + f"`bpctl migrate draft {args.dir}`, decide every item, then "
                            f"`bpctl migrate check {args.dir}`"})
    return _emit(summary)


def cmd_migrate(args) -> int:
    if args.step == "extract":
        return cmd_migrate_extract(args)
    try:
        root = _migration_root(args.dir)
    except SystemExit as exc:
        return _fail(str(exc))

    if args.step == "policy":
        from . import scaffold
        if not args.body_file:
            return _fail('policy needs --body-file with {"hosts": [...], "fields": {...}}')
        try:
            body = _decode_json(Path(args.body_file).read_text(encoding="utf-8"), "--body-file")
            result = scaffold.add_to_policy(root, body.get("hosts"), body.get("fields"))
        except (scaffold.ScaffoldError, ValueError, OSError, AttributeError) as exc:
            return _fail(str(exc))
        return _emit(result, code=0 if result["ok"] else 1)

    if args.step == "rules":
        from . import scaffold
        if not args.body_file:
            return _fail('rules needs --body-file with {"hosts": [...], "rules": [sub-rule, ...]}')
        try:
            body = _decode_json(Path(args.body_file).read_text(encoding="utf-8"), "--body-file")
            result = scaffold.add_to_rules_engine(root, body.get("hosts"), body.get("rules"))
        except (scaffold.ScaffoldError, ValueError, OSError, AttributeError) as exc:
            return _fail(str(exc))
        result["next"] = result["next"].replace("migration_update", f"`bpctl migrate update {args.dir}`")
        return _emit(result, code=0 if result["ok"] else 1)

    if args.step == "hold":
        from . import scaffold
        if not args.body_file:
            return _fail('hold needs --body-file with {"hosts": [...], "why": "the user\'s reason"}')
        try:
            body = _decode_json(Path(args.body_file).read_text(encoding="utf-8"), "--body-file")
            result = scaffold.hold_hosts(root, body.get("hosts"), body.get("why"))
        except (scaffold.ScaffoldError, ValueError, OSError, AttributeError) as exc:
            return _fail(str(exc))
        result["next"] = f"`bpctl migrate check {args.dir}`, then `bpctl migrate apply {args.dir}` (preview)"
        return _emit(result, code=0)

    if args.step == "steps":
        from . import scaffold
        if not args.body_file:
            return _fail('steps needs --body-file with {"steps": [...]} (and "replace": true to change a step)')
        try:
            body = _decode_json(Path(args.body_file).read_text(encoding="utf-8"), "--body-file")
            steps = body.get("steps") if isinstance(body, dict) else body
            result = scaffold.add_steps(root, steps, bool(isinstance(body, dict) and body.get("replace")))
        except (scaffold.ScaffoldError, ValueError, OSError, AttributeError) as exc:
            return _fail(str(exc))
        result["next"] = result["next"].replace("migration_update", f"`bpctl migrate update {args.dir}`") \
                                       .replace("migration_check", f"`bpctl migrate check {args.dir}`")
        return _emit(result, code=0 if result["ok"] else 1)

    if args.step in ("draft", "update"):
        from . import draft as draft_mod
        try:
            if args.step == "draft":
                result = draft_mod.draft(root)
                result.pop("refs", None)
                result["next"] = (result["next"].replace("migration_add_to_policy", f"`bpctl migrate policy {args.dir} --body-file rule.json` ({{hosts, fields}})")
                                  .replace("migration_add_to_rules_engine", f"`bpctl migrate rules {args.dir} --body-file rules.json` ({{hosts, rules}})")
                                  .replace("migration_update", f"`bpctl migrate update {args.dir} --body-file decisions.json`")
                                  .replace("migration_add_steps", f"`bpctl migrate steps {args.dir} --body-file steps.json`")
                                  .replace("migration_save", "a file under plan/")
                                  .replace("topic migrate-mapping", "skills/hellobp2-migrate/references/mapping.md"))
            else:
                if not args.body_file:
                    return _fail("update needs --body-file with {\"items\": [{\"ref\": ..., \"status\": ...}]}")
                body = _decode_json(Path(args.body_file).read_text(encoding="utf-8"), "--body-file")
                items = body.get("items") if isinstance(body, dict) else body
                result = draft_mod.update_items(root, items,
                                                hosts=body.get("hosts") if isinstance(body, dict) else None,
                                                stays_on_cloudflare=body.get("stays_on_cloudflare")
                                                if isinstance(body, dict) else None)
        except (draft_mod.DraftError, OSError) as exc:
            return _fail(str(exc))
        return _emit(result, code=0 if result["ok"] else 1)

    if args.step == "check":
        result = run_check(root)
        result["next"] = (f"bpctl migrate apply {args.dir}" if result["ok"]
                          else "fix each error in plan/ and run check again")
        return _emit(result, code=0 if result["ok"] else 1)

    if args.step == "report":
        try:
            return _emit(report_mod.render(root))
        except report_mod.ReportError as exc:
            return _fail(str(exc))

    try:
        plan = migrate_mod.load_plan(root)
    except migrate_mod.PlanError as exc:
        return _fail(str(exc))

    if args.step == "status":
        live = (root / "run" / "state.json")
        state = json.loads(live.read_text()) if live.exists() else None
        if state is None:
            return _emit({"ok": True, "zone": plan.get("zone"), "live_run": None,
                          "plan": migrate_mod.preview_summary(plan),
                          "hint": "not run live yet; `bpctl migrate apply <dir>` previews it"})
        summary = migrate_mod.summarize(plan, state, live=True)
        summary["plan_changed_since_run"] = state.get("plan_sha256") != migrate_mod.plan_digest(plan)
        # A run records the part it is in and clears it when it ends; one that
        # was killed leaves it behind, so trust it only for a few hours.
        import time as _time
        stage = state.get("stage") or {}
        running = bool(stage) and _time.time() - stage.get("started", 0) < 3 * 3600
        try:
            summary["latest"] = (root / "run" / "apply.log").read_text(encoding="utf-8").splitlines()[-12:]
        except OSError:
            pass
        migrate_mod.with_stage(summary, state, _time.time(), running=running)
        return _emit(summary)

    # apply and verify
    live = resolve_live(args.live) and args.step == "apply"
    summary = migrate_mod.preview_summary(plan)
    if args.step == "verify":
        if not (root / "run" / "state.json").exists():
            return _fail("nothing to verify: this plan has not been run live")
    elif summary["destructive_steps"] and not args.allow_destructive:
        return _fail(f"this plan deletes, stops or unbinds things (steps {', '.join(summary['destructive_steps'][:10])}).",
                     hint="Teardown plans need --allow-destructive, and you to approve it.")
    digest = migrate_mod.plan_digest(plan)
    if args.step == "apply":
        # The checker runs before every preview and live run: a plan that drops
        # Cloudflare config, widens access or names no source never runs.
        checked = run_check(root)
        if not checked["ok"]:
            return _emit({"ok": False, "error": f"the plan check found {len(checked['errors'])} problem(s); "
                                                "nothing was previewed or sent",
                          "errors": checked["errors"], "warnings": checked["warnings"],
                          "coverage": checked["coverage"],
                          "hint": "fix each one in plan/, then run the same command again"}, code=1)
    if live:
        # A run started by the connector carries a single-use grant for this
        # exact plan; it lets a connector-only account accept the writes.
        grant = os.environ.pop(guard.GRANT_ENV, "")
        if grant:
            guard.redeem_grant(grant, {"folder": str(root), "plan_sha256": digest})
        preview = root / "preview" / "state.json"
        prior = json.loads(preview.read_text()) if preview.exists() else {}
        if prior.get("plan_sha256") != digest:
            return _fail("this plan has not been previewed as it is now.",
                         hint=f"Run `bpctl migrate apply {args.dir}` (no --live) first, check it, then add --live.")
        bad = [r["id"] for r in prior.get("steps", {}).values() if r.get("status") in ("failed", "skipped")]
        if bad and not args.only:
            return _fail(f"the preview had failures (steps {', '.join(bad[:10])}). Fix the plan and preview again.")
        blockers = (prior.get("preflight") or {}).get("problems") or []
        if blockers and not args.only:
            return _fail("the preview's preflight found what would stop this run: "
                         + "; ".join(p.get("error", "") for p in blockers[:5]),
                         hint="fix each one (the preview lists how), then preview again")

    credentials = _credentials(args)
    if not credentials.complete:
        return _fail("no BytePlus keys", hint="pass --config ~/.hellobp/<name>.json (bpctl setup writes it)")
    bp = _client(args, credentials)
    cf = None
    if any(s.get("kind") == "cloudflare" or "cloudflare" in (s.get("poll") or {}) for s in plan["steps"]):
        cf_creds = load_cloudflare_credentials(config_path=args.config,
                                               profile=args.cf_profile or (plan.get("cloudflare") or {}).get("profile"))
        if cf_creds.problem:
            return _fail(cf_creds.problem)
        cf = CloudflareClient(cf_creds, live=live, timeout=args.timeout or 20)

    only = set(args.only.split(",")) if args.only else None

    def bp_for_region(region):
        import dataclasses
        return _client(args, dataclasses.replace(credentials, region=region))

    if args.step == "verify":
        # Reads only. The runner is pointed at the live run's results so
        # placeholders resolve to the real ids; its client is not live, so
        # nothing it could send would be a write.
        runner = migrate_mod.Runner(root, plan, bp_client=bp, cf_client=cf, live=False, bp_for_region=bp_for_region)
        runner.live_results(root / "run")
        return _emit(migrate_mod.verify(runner))

    if live:
        # A run started from another program can inherit "ignore SIGTERM"
        # (Doubao's connector does): put the defaults back so it can be stopped.
        # Every finished step is already saved, so a stop is safe to resume.
        import signal
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, signal.SIG_DFL)
            except (ValueError, OSError):
                pass
    runner = migrate_mod.Runner(root, plan, bp_client=bp, cf_client=cf, live=live, bp_for_region=bp_for_region,
                                notify=migrate_mod.notify if live else None)
    mode = "LIVE" if live else "preview"
    print(f"{mode}: {plan.get('zone')} — {len(plan['steps'])} steps, {summary['writes']} writes"
          f"{', ' + str(summary['waits']) + ' waits' if summary['waits'] else ''}", file=sys.stderr, flush=True)
    result = runner.run(only=only, retry_failed=args.retry_failed)
    result["plan"] = summary
    if args.step == "apply":
        result["check"] = {"warnings": checked["warnings"], "coverage": checked["coverage"]}
    if not live:
        # What would stop the live run that can be seen now: the Cloudflare
        # token's permissions, domains already on BytePlus, switched-off
        # features, WAF steps without a region. Reads only.
        result["preflight"] = migrate_mod.preflight(plan, bp=bp, cf=cf, root=root)
        try:
            live_state = json.loads((root / "run" / "state.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            live_state = None
        result["timeline"] = migrate_mod.timeline(plan, live_state)
        print(f"time: {result['timeline']['say']}", file=sys.stderr, flush=True)
        resume = migrate_mod.resume_scope(plan, live_state)
        if resume:
            # The dry run covers the whole plan; this says what a live run would send.
            result["resume"] = resume
            print(f"resume: {resume['summary']}", file=sys.stderr, flush=True)
        runner.state["preflight"] = result["preflight"]
        runner._save_state()
        if not result["preflight"]["ok"]:
            result["ok"] = False
        result["next"] = (f"bpctl migrate apply {args.dir} --live" if result["ok"] else
                          "fix what the preflight or the failed steps name, then preview again")
    else:
        try:
            result["report"] = report_mod.render(root)
        except report_mod.ReportError as exc:
            result["report_error"] = str(exc)
    return _emit(result, code=0 if result["ok"] else 1)


def load_catalog(service_key: str) -> dict | None:
    path = SKILL_ROOT / "references" / "actions" / f"{service_key}.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def action_kind(spec, action: str) -> str:
    """read | write | destructive — the same classification the clients enforce."""
    if not is_write_action(action, spec):
        return "read"
    return "destructive" if guard.is_destructive(action) else "write"


def catalog_rows(spec, *, grep: str | None = None) -> list:
    data = load_catalog(spec.key) or {}
    needle = (grep or "").lower()
    rows = []
    for entry in data.get("actions", []):
        if needle and needle not in entry["name"].lower() and needle not in entry.get("section", "").lower():
            continue
        rows.append({**entry, "kind": action_kind(spec, entry["name"])})
    return rows


def cmd_catalog(args) -> int:
    spec = resolve(args.service)
    data = load_catalog(spec.key)
    if data is None:
        return _fail(
            f"no action catalog for {spec.key}",
            hint=f"Browse {spec.doc}, then call any action with `bpctl call {spec.key} <Action>`.",
        )
    rows = catalog_rows(spec, grep=args.grep)
    if args.json:
        return _emit({"ok": True, "service": spec.key, "source": data.get("source"),
                      "scraped": data.get("scraped"), "note": data.get("note"),
                      "count": len(rows), "actions": rows})

    width = max((len(r["name"]) for r in rows), default=10) + 2
    section = None
    for row in rows:
        if row.get("section") != section:
            section = row.get("section")
            print(f"\n{section}")
        print(f"  {row['name']:<{width}} {row['kind']}")
    print(f"\n{len(rows)} action(s). Docs: {data.get('source')}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_mcp(args) -> int:
    from . import mcp
    return mcp.serve(
        config_path=args.config,
        allow_live=args.allow_live,
        allow_destructive=args.allow_destructive,
        timeout=args.timeout,
        cf_profile=args.cf_profile,
        work_dir=args.work_dir,
    )


# ── Argument parsing ─────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bpctl",
        description="Call any BytePlus CDN, WAF, DNS, or Certificate API with correct signing.",
    )
    parser.add_argument("--version", action="version", version=f"bpctl {VERSION}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--access-key", help="BytePlus access key (else $BYTEPLUS_ACCESS_KEY)")
    common.add_argument("--secret-key", help="BytePlus secret key (else $BYTEPLUS_SECRET_KEY)")
    common.add_argument("--region", help="signing region (default: singapore)")
    common.add_argument("--config", help="path to a JSON credentials file")
    common.add_argument("--cf-profile", help="saved Cloudflare token to use (see `bpctl cf-token list`)")
    common.add_argument("--timeout", type=int, default=30, help="request timeout in seconds")
    common.add_argument("--json", action="store_true", help="emit JSON instead of a table")

    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("whoami", parents=[common], help="show the active account and mode")
    p.add_argument("--live", action="store_true", help="report as if live mode were on")
    p.set_defaults(func=cmd_whoami)

    p = sub.add_parser("services", parents=[common], help="show the service registry")
    p.set_defaults(func=cmd_services)

    p = sub.add_parser(
        "probe",
        parents=[common],
        help="verify signing against a live account (read-only)",
    )
    p.add_argument("service", nargs="*", help="services to probe (default: all)")
    p.add_argument("--save", action="store_true", help="save the results for this account (~/.byteplus/verified/<account>.json)")
    p.add_argument(
        "--params",
        action="store_true",
        default=True,
        help="also read back WAF enum shapes (default: on)",
    )
    p.add_argument("--no-params", dest="params", action="store_false")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("call", parents=[common], help="invoke any BytePlus API action")
    p.add_argument("service", help="cdn | waf | dns | certificate")
    p.add_argument("action", help="the API action name, e.g. ListCdnDomains")
    p.add_argument("--body", help="request payload as a JSON object")
    p.add_argument("--body-file", help="read the JSON payload from a file")
    p.add_argument(
        "-p",
        "--param",
        action="append",
        metavar="KEY=VALUE",
        help="a single payload field; repeatable. Values that look like JSON are parsed.",
    )
    p.add_argument(
        "-q",
        "--query",
        action="append",
        metavar="KEY=VALUE",
        help="a query-string parameter; repeatable. The Certificate Service reads "
             "its parameters from the query string even on POST.",
    )
    p.add_argument("--method", choices=["GET", "POST"], help="override the HTTP method")
    p.add_argument("--host", help="override the API host")
    p.add_argument("--live", action="store_true", help="actually execute write actions")
    p.add_argument("--all", action="store_true", help="read every page of a List* action and merge the rows")
    p.add_argument("--page-size", type=int, default=100, help="page size used with --all (default 100)")
    p.add_argument("--out", metavar="FILE",
                   help="save the result (Result, or the rows with --all) to FILE inside the current folder; print only a receipt")
    p.set_defaults(func=cmd_call)

    p = sub.add_parser(
        "cf",
        parents=[common],
        help="call the Cloudflare API v4 (bearer token; GET/HEAD are reads)",
    )
    p.add_argument("method", help="HTTP method: get, post, put, patch, delete")
    p.add_argument("path", help="API path, e.g. /zones or /zones/<id>/dns_records")
    p.add_argument("--api-token", help="Cloudflare API token (else $CLOUDFLARE_API_TOKEN)")
    p.add_argument("--all", action="store_true", help="GET every page (page numbers or cursors) and merge the results")
    p.add_argument("--out", metavar="FILE",
                   help="save the result to FILE (inside the current folder) and print only a receipt")
    p.add_argument("--body", help="request payload as a JSON object")
    p.add_argument("--body-file", help="read the JSON payload from a file")
    p.add_argument(
        "-p", "--param", dest="param", action="append", metavar="KEY=VALUE",
        help="a single body field; repeatable. Values that look like JSON are parsed.",
    )
    p.add_argument(
        "-q", "--query", action="append", metavar="KEY=VALUE",
        help="a query-string parameter; repeatable",
    )
    p.add_argument("--live", action="store_true", help="actually execute writes")
    p.set_defaults(func=cmd_cf)

    p = sub.add_parser("cf-token", parents=[common],
                       help="save, list and pick named Cloudflare tokens (add/remove: terminal only)")
    p.add_argument("action", choices=["list", "which", "add", "remove", "default", "lock", "unlock"])
    p.add_argument("name", nargs="?", help="profile name (or, for `which`, a zone name)")
    p.add_argument("--check", action="store_true", help="list: verify each token and show its zones")
    p.add_argument("--read-only", action="store_true", help="add: refuse writes with this token")
    p.add_argument("--note", help="add: a reminder of whose token this is")
    p.add_argument("--force", action="store_true", help="add: save even if Cloudflare rejects it")
    p.set_defaults(func=cmd_cf_token)

    p = sub.add_parser("catalog", parents=[common], help="list documented actions for a service")
    p.add_argument("service", help="cdn | waf | dns | gtm | certificate")
    p.add_argument("--grep", help="only actions whose name or section contains this")
    p.set_defaults(func=cmd_catalog)

    p = sub.add_parser(
        "mcp",
        help="run as an MCP server over stdio (for Doubao Work, Claude Desktop, Cursor, ...)",
    )
    p.add_argument("--config", help="the account file this server acts for; the agent cannot change it")
    p.add_argument("--allow-live", action="store_true",
                   help="permit confirmed writes. Off: every write is a dry-run preview")
    p.add_argument("--allow-destructive", action="store_true",
                   help="also permit deletes, stops, disables, unbinds and restores (needs --allow-live)")
    p.add_argument("--cf-profile",
                   help="pin one saved Cloudflare token. Unset: the agent may choose among saved profiles")
    p.add_argument("--timeout", type=int, default=30, help="request timeout in seconds")
    p.add_argument("--work-dir", help="where migration folders live (default ~/hellobp-work; "
                                      "each zone in migration/<zone>)")
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("setup", parents=[common],
                       help="save and check one customer's BytePlus keys and Cloudflare token (you, in a terminal)")
    p.add_argument("name", nargs="?", help="a short name for the customer or account, e.g. acme")
    p.add_argument("--check", action="store_true",
                   help="only re-run the read-only checks for a saved account (agents may run this)")
    p.add_argument("--zone", help="with --check: also try every read a migration of this zone needs")
    p.add_argument("--lock-cli", action="store_true",
                   help="only the HelloBP connector may make changes for this account (you, in a terminal)")
    p.add_argument("--unlock-cli", action="store_true", help="undo --lock-cli (you, in a terminal)")
    p.add_argument("--connector", action="store_true",
                   help="print the Doubao Work / MCP connector fields for a saved account (no secrets)")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("migrate", parents=[common],
                       help="extract a Cloudflare zone, check and run an agent-written plan, report")
    p.add_argument("step", choices=["extract", "draft", "update", "policy", "rules", "steps", "hold", "check", "apply", "status", "verify", "report"])
    p.add_argument("--body-file", help="update: JSON {items: [{ref, status, byteplus, why, steps, ...}]}")
    p.add_argument("dir", help="the migration folder, e.g. migration/example.com")
    p.add_argument("--zone", help="extract: the Cloudflare zone name, e.g. example.com")
    p.add_argument("--live", action="store_true", help="apply: run the previewed plan for real")
    p.add_argument("--only", help="apply: only these step ids, comma-separated")
    p.add_argument("--retry-failed", action="store_true", help="apply --live: run failed and skipped steps again")
    p.add_argument("--allow-destructive", action="store_true",
                   help="apply: allow a plan with deletes, stops or unbinds (teardown)")
    p.set_defaults(func=cmd_migrate)

    return parser


# Options shared by the subcommands. Written before the subcommand
# (`bpctl --config a.json whoami`) they are moved after it, where argparse
# reads them, so both orders work.
_LEADING_VALUED = {"--region", "--config", "--cf-profile", "--timeout"}
_LEADING_FLAGS = {"--json", "--live"}


def _options_after_command(argv):
    argv = list(argv)
    moved = []
    while argv:
        head = argv[0]
        name = head.split("=", 1)[0]
        if name in _LEADING_VALUED and "=" in head:
            moved.append(argv.pop(0))
        elif name in _LEADING_VALUED and len(argv) >= 2:
            moved += [argv.pop(0), argv.pop(0)]
        elif head in _LEADING_FLAGS:
            moved.append(argv.pop(0))
        else:
            break
    return argv + moved


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(_options_after_command(sys.argv[1:] if argv is None else argv))
    try:
        return args.func(args)
    except SystemExit as exc:
        if isinstance(exc.code, str):
            return _fail(exc.code)
        raise
    except KeyboardInterrupt:
        return _fail("interrupted")


if __name__ == "__main__":
    sys.exit(main())
