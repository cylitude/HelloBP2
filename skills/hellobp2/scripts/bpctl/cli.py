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

There are deliberately no workflow commands. Migrations, certificates and WAF
moves are procedures an agent carries out with `call` and `cf` — the steps live
in the hellobp2-migrate skill's references, not in code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import guard
from . import probe as probe_mod
from .client import BytePlusError, Client, is_write_action, list_all
from .cloudflare import CloudflareClient, CloudflareError
from . import cftokens
from .config import account_files, load_cloudflare_credentials, load_credentials, mask, resolve_live
from .services import SERVICES, resolve, service_table

VERSION = "2.2.0"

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
    p.set_defaults(func=cmd_mcp)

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
