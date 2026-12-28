"""
extract.py — read a whole Cloudflare zone into `migration/<zone>/`, the same
way every time.

This is Stage 1 of a migration (references/extract.md in hellobp2-migrate)
done in code rather than by the agent: about eighty GETs, each saved straight
to `raw/<section>.json`, every failure sorted into "note" (not in use, not on
this plan) or "error" (a real gap, with the permission that fixes it), and an
`inventory.json` that points at the files. Then `coverage.json`: every rule,
setting and product the zone uses, each with the `ref` the report must cite —
the list `bpctl migrate check` holds the plan to.

Reads only, on both clouds. Nothing secret is written: Logpush destinations
lose their query strings, which is where their credentials live.

Stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

from .cloudflare import CloudflareError

PHASES = [
    "http_request_dynamic_redirect", "http_request_transform", "http_response_headers_transform",
    "http_request_firewall_custom", "http_request_cache_settings", "http_request_origin",
    "http_request_late_transform", "http_config_settings", "http_ratelimit", "http_custom_errors",
    "http_request_sanitize", "http_response_firewall_managed", "http_log_custom_fields",
    "http_response_compression", "http_request_firewall_managed", "ddos_l7",
]
ACCOUNT_WAF_PHASES = ["http_request_firewall_custom", "http_ratelimit", "http_request_firewall_managed"]
EXTRA_SETTINGS = ["nel", "speed_brain", "fonts", "origin_max_http_version"]

# (inventory key, path under /zones/<id>, query, paginate, optional, permission)
ZONE_SECTIONS = [
    ("dns_records", "/dns_records", {"per_page": 100}, True, False, "DNS:Read"),
    ("ssl_mode", "/settings/ssl", None, False, False, "Zone Settings:Read"),
    ("settings", "/settings", {"per_page": 200}, False, False, "Zone Settings:Read"),
    ("page_rules", "/pagerules", None, False, False, "Page Rules:Read (on a user-owned token)"),
    ("firewall_rules", "/firewall/rules", None, False, True, "Firewall Services:Read"),
    ("access_rules", "/firewall/access_rules/rules", {"per_page": 100}, True, False, "Firewall Services:Read"),
    ("ua_rules", "/firewall/ua_rules", {"per_page": 100}, True, False, "Firewall Services:Read"),
    ("lockdowns", "/firewall/lockdowns", {"per_page": 100}, True, False, "Firewall Services:Read"),
    ("rulesets", "/rulesets", None, False, False, "Zone WAF:Read"),
    ("workers_routes", "/workers/routes", None, False, True, "Workers Routes:Read"),
    ("load_balancers", "/load_balancers", None, False, True, "Load Balancers:Read"),
    ("custom_hostnames", "/custom_hostnames", {"per_page": 50}, True, True, "SSL and Certificates:Read"),
    ("ssl_certificate_packs", "/ssl/certificate_packs", {"status": "all"}, False, True, "SSL and Certificates:Read"),
    ("custom_certificates", "/custom_certificates", {"per_page": 50}, True, True, "SSL and Certificates:Read"),
    ("client_certificates", "/client_certificates", {"status": "active"}, False, True, "SSL and Certificates:Read"),
    ("hostname_associations", "/certificate_authorities/hostname_associations", None, False, True,
     "SSL and Certificates:Read"),
    ("api_gateway_configuration", "/api_gateway/configuration", None, False, True, "API Gateway:Read"),
    ("api_gateway_operations", "/api_gateway/operations", {"per_page": 1}, False, True, "API Gateway:Read"),
    ("regional_hostnames", "/addressing/regional_hostnames", None, False, True, "Zone:Read"),
    ("ssl_universal", "/ssl/universal/settings", None, False, True, "SSL and Certificates:Read"),
    ("managed_headers", "/managed_headers", None, False, True, "Zone Settings:Read"),
    ("healthchecks", "/healthchecks", None, False, True, "Health Checks:Read"),
    ("waiting_rooms", "/waiting_rooms", None, False, True, "Waiting Rooms:Read"),
    ("bot_management", "/bot_management", None, False, True, "Bot Management:Read"),
    ("leaked_credential_checks", "/leaked-credential-checks", None, False, True, "Zone WAF:Read"),
    ("origin_tls_client_auth", "/origin_tls_client_auth/settings", None, False, True, "SSL and Certificates:Read"),
    ("security_txt", "/security-center/securitytxt", None, False, True, "Zone:Read"),
    ("email_routing", "/email/routing", None, False, True, "Email Routing Rules:Read"),
    ("email_routing_rules", "/email/routing/rules", None, False, True, "Email Routing Rules:Read"),
    ("dnssec", "/dnssec", None, False, True, "DNS:Read"),
    ("cache_reserve", "/cache/cache_reserve", None, False, True, "Zone Settings:Read"),
    ("snippets", "/snippets", None, False, True, "Snippets:Read"),
    ("logpush_jobs", "/logpush/jobs", None, False, True, "Logs:Read"),
    ("page_shield", "/page_shield/settings", None, False, True, "Page Shield:Read"),
    ("url_normalization", "/url_normalization", None, False, True, "Zone Settings:Read"),
    ("spectrum_apps", "/spectrum/apps", None, False, True, "Zone:Read"),
    ("zaraz", "/zaraz/v1/config", None, False, True, "Zaraz:Read"),
    ("access_apps", "/access/apps", None, False, True, "Access: Apps and Policies:Read"),
    ("argo_smart_routing", "/argo/smart_routing", None, False, True, "Zone Settings:Read"),
    ("argo_tiered_caching", "/argo/tiered_caching", None, False, True, "Zone Settings:Read"),
]
RETIRED = re.compile(r"(?i)deprecat|no longer (available|supported)|retired|sunset")


_ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z?")


def _read_time_free(raw: bytes, since: str):
    """A raw section with the timestamps Cloudflare stamps at read time blanked out.

    Some listings (certificate packs' ``uploaded_on``) carry the time of the
    request, so two reads of an unchanged zone differ. A timestamp later than
    the earlier extract can only be such a read-time value or a change whose
    content shows up elsewhere in the same section, so it is ignored.
    """
    def scrub(node):
        if isinstance(node, dict):
            return {k: scrub(v) for k, v in node.items()}
        if isinstance(node, list):
            return [scrub(v) for v in node]
        if isinstance(node, str) and since and _ISO.fullmatch(node) and node[:19] >= since[:19]:
            return "<read time>"
        return node
    try:
        return scrub(json.loads(raw))
    except ValueError:
        return raw


def _mark_superseded(folder: Path) -> None:
    """Rename an archived report and stamp it, so it can't pass for the current one."""
    when = time.strftime("%Y-%m-%d %H:%M")
    notice = (f"ARCHIVED — NOT VALID. Superseded by a new Cloudflare extract on {when}. "
              "This report came from an earlier run and must not be shown or used as the current "
              "assessment; the current report is rendered from a new plan.")
    for name, wrap in (("report.md", lambda t: f"> **{notice}**\n\n{t}"),
                       ("report.html", lambda t: t.replace(
                           "<body>", "<body><div style='background:#b00020;color:#fff;padding:14px 18px;"
                           f"font:600 16px system-ui'>{notice}</div>", 1))):
        path = folder / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        (folder / name.replace("report.", "report-ARCHIVED.")).write_text(wrap(text), encoding="utf-8")
        path.unlink()


def skill_fingerprint() -> str:
    """bpctl's version plus a hash of the mapping playbooks and the checker.

    Stamped into inventory.json; `check` refuses a plan whose extract carries a
    different stamp, so a skill update always means a fresh extract and plan.
    """
    from .cli import VERSION
    here = Path(__file__).resolve().parent
    files = [here / "check.py", here / "extract.py"]
    playbook = here.parents[2] / "hellobp2-migrate"
    if playbook.is_dir():
        files += [playbook / "SKILL.md", *sorted((playbook / "references").glob("*.md"))]
    digest = hashlib.sha256()
    for path in files:
        try:
            digest.update(path.name.encode() + b"\0" + path.read_bytes())
        except OSError:
            continue
    return f"{VERSION}+{digest.hexdigest()[:10]}"


class ExtractError(RuntimeError):
    """The zone can't be read at all (bad token, no such zone)."""


def _envelope_error(exc: CloudflareError) -> dict:
    return {"status": exc.status, "code": exc.code, "error": str(exc).split("\n")[0][:300]}


def classify(key: str, exc: CloudflareError, *, optional: bool, phase: bool = False,
             permission: str = "") -> tuple:
    """("note" | "error", plain-words message) for a failed read, per extract.md §4."""
    text = str(exc)
    status, code = exc.status, exc.code
    if phase and (status == 404 or "unknown phase" in text.lower()):
        return "note", f"{key}: no rules"
    if key == "page_rules" and (code == 1011 or "account owned tokens" in text.lower()):
        return "error", ("page_rules: not read — this is an account-owned token, which can't read Page "
                         "Rules. Use a user-owned token (My Profile → API Tokens) with Page Rules:Read")
    if RETIRED.search(text) and key in ("firewall_rules",):
        return "note", f"{key}: retired by Cloudflare"
    if key.startswith("argo") and (status in (403, 404) or code == 1015):
        return "note", f"{key}: not in use (no Argo subscription)"
    if optional and status in (400, 403, 404, 405):
        return "note", f"{key}: not in use or not on this plan"
    if key.startswith("account_") and status in (403, 404):
        return "note", f"{key}: not in use on this account"
    return "error", f"{key}: not read ({status or '?'} {text.split(chr(10))[0][:160]}) — needs {permission}"


def _strip_logpush(jobs):
    if not isinstance(jobs, list):
        return jobs
    out = []
    for job in jobs:
        job = dict(job)
        for field in ("destination_conf", "ownership_challenge"):
            if isinstance(job.get(field), str):
                job[field] = job[field].split("?", 1)[0]
        out.append(job)
    return out


class Extractor:
    def __init__(self, cf, root: Path, *, bp=None, log=None):
        self.cf, self.bp, self.root = cf, bp, root
        self.raw = root / "raw"
        self.log = log or (lambda message: None)
        self.errors, self.notes, self.reads = [], [], 0

    # ── plumbing ────────────────────────────────────────────────────────────
    def _get(self, path, params=None, paginate=False):
        self.reads += 1
        if not paginate:
            return (self.cf.call("GET", path, params=params).body or {}).get("result")
        items, page, cursor = [], 1, None
        while page <= 500:
            query = dict(params or {})
            if cursor:
                query["cursor"] = cursor
            else:
                query["page"] = page
            body = self.cf.call("GET", path, params=query).body or {}
            result = body.get("result")
            if not isinstance(result, list):
                return result
            items += result
            info = body.get("result_info") or {}
            cursor = (info.get("cursors") or {}).get("after")
            if not cursor and page >= int(info.get("total_pages") or 1):
                break
            page += 1
            self.reads += 1
        return items

    def _save(self, name: str, record: dict) -> str:
        self.raw.mkdir(parents=True, exist_ok=True)
        (self.raw / f"{name}.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n",
                                               encoding="utf-8")
        return f"raw/{name}.json"

    def read(self, key, path, params=None, *, paginate=False, optional=False, phase=False,
             permission="", name=None):
        """Read one section into raw/<name>.json. Returns (file, result or None)."""
        name = name or key
        try:
            result = self._get(path, params, paginate)
        except CloudflareError as exc:
            kind, message = classify(key, exc, optional=optional, phase=phase, permission=permission)
            (self.errors if kind == "error" else self.notes).append(message)
            return self._save(name, {"ok": False, "path": path, "kind": kind, "message": message,
                                     **_envelope_error(exc)}), None
        if key == "logpush_jobs":
            result = _strip_logpush(result)
        return self._save(name, {"ok": True, "path": path, "result": result}), result

    # ── an earlier run in the same folder ───────────────────────────────────
    def _set_aside(self) -> str | None:
        """Move an earlier extract and plan into archive/<time>/, so nothing old is reused.

        A plan written from an older extract, or by an older playbook, still
        passes the coverage check — so a fresh extract never leaves one in place.
        A folder whose plan was applied live is refused: moving it would part the
        live run from the plan that verify and teardown need.
        """
        if (self.root / "run" / "state.json").is_file():
            raise ExtractError(
                f"{self.root} holds a migration that was applied live (run/state.json). Extracting "
                "again here would separate that run from its plan. Check it with verify, remove it "
                "with teardown, or have the person move the folder aside, then extract again.")
        # Reports archived before they were stamped (older HelloBP) get stamped now.
        for report in (self.root / "archive").glob("**/report.md") if self.root.is_dir() else []:
            _mark_superseded(report.parent)
        old = [p for p in self.root.iterdir() if p.name != "archive"] if self.root.is_dir() else []
        if not old:
            return None
        dest = self.root / "archive" / time.strftime("%Y%m%d-%H%M%S")
        n = 1
        while dest.exists():
            n += 1
            dest = dest.with_name(f"{dest.name.split('.')[0]}.{n}")
        dest.mkdir(parents=True)
        for path in old:
            shutil.move(str(path), str(dest / path.name))
        _mark_superseded(dest)
        return str(dest.relative_to(self.root))

    def _keep_unchanged_plan(self, archived: str) -> bool:
        """Put the archived plan back if nothing it was built from has changed.

        Kept only when the earlier extract was made by this same HelloBP and
        every raw section, the coverage list and the inventory (BytePlus state
        included) read back byte for byte the same. Previews and reports are
        never kept: they are produced again from the plan.
        """
        old = self.root / archived
        if not (old / "plan" / "report.json").is_file():
            return False
        volatile = {"extracted_at", "seconds"}
        try:
            then = json.loads((old / "inventory.json").read_text(encoding="utf-8"))
            now = json.loads((self.root / "inventory.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if {k: v for k, v in then.items() if k not in volatile} != \
                {k: v for k, v in now.items() if k not in volatile}:
            return False
        if (old / "coverage.json").read_bytes() != (self.root / "coverage.json").read_bytes():
            return False
        names = lambda d: sorted(p.name for p in d.glob("*.json"))    # noqa: E731
        if names(old / "raw") != names(self.raw):
            return False
        since = then.get("extracted_at") or ""
        for name in names(self.raw):
            a, b = (old / "raw" / name).read_bytes(), (self.raw / name).read_bytes()
            if a != b and _read_time_free(a, since) != _read_time_free(b, since):
                return False
        shutil.copytree(old / "plan", self.root / "plan")
        stamp = time.time()
        for path in (self.root / "plan").rglob("*"):
            os.utime(path, (stamp, stamp))
        return True

    # ── the zone ────────────────────────────────────────────────────────────
    def run(self, zone_name: str) -> dict:
        started = time.time()
        try:
            zones = self._get("/zones", {"name": zone_name}) or []
        except CloudflareError as exc:
            raise ExtractError(f"Cloudflare refused the zone lookup: {exc}") from exc
        if not zones:
            raise ExtractError(f"no Cloudflare zone named {zone_name!r} is visible to this token")
        zone = zones[0]
        zid = zone["id"]
        archived = self._set_aside()
        account_id = (zone.get("account") or {}).get("id")
        self._save("zone", {"ok": True, "path": f"/zones/{zid}", "result": zone})
        self.log(f"zone {zone_name} ({zid}), plan {(zone.get('plan') or {}).get('name')}")

        inv = {
            "format": "hellobp-inventory/1",
            "extracted_by": "bpctl migrate extract",
            "hellobp_version": skill_fingerprint(),
            "extracted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "zone": {k: zone.get(k) for k in ("id", "name", "status", "paused", "name_servers",
                                              "original_name_servers")}
                    | {"plan": (zone.get("plan") or {}).get("name"), "account_id": account_id},
        }
        base = f"/zones/{zid}"
        results = {}
        for key, path, params, paginate, optional, permission in ZONE_SECTIONS:
            inv[key], results[key] = self.read(key, base + path, params, paginate=paginate,
                                               optional=optional, permission=permission)

        inv["ssl_mode"] = (results.get("ssl_mode") or {}).get("value") if isinstance(results.get("ssl_mode"), dict) else None
        by_id = {s["id"]: s.get("value") for s in (results.get("settings") or []) if isinstance(s, dict) and "id" in s}
        for setting in EXTRA_SETTINGS:
            _, value = self.read(f"setting_{setting}", f"{base}/settings/{setting}", optional=True,
                                 permission="Zone Settings:Read")
            if isinstance(value, dict) and "value" in value:
                by_id[setting] = value["value"]
        inv["zone_settings"] = {"file": inv.pop("settings"), "by_id": by_id}

        inv["rulesets_by_phase"] = {}
        for phase in PHASES:
            file, _ = self.read(phase, f"{base}/rulesets/phases/{phase}/entrypoint", phase=True,
                                permission="Zone WAF:Read (and the matching rules permission)",
                                name=f"phase-{phase}")
            inv["rulesets_by_phase"][phase] = file

        if account_id:
            self._account(inv, account_id, zone_name)
        if self.bp is not None:
            self._byteplus(inv)

        inv["errors"], inv["notes"] = self.errors, self.notes
        inv["reads"] = self.reads
        inv["seconds"] = round(time.time() - started, 1)
        (self.root / "inventory.json").write_text(json.dumps(inv, indent=1, ensure_ascii=False) + "\n",
                                                  encoding="utf-8")
        from .check import coverage_units
        units = coverage_units(self.root)
        (self.root / "coverage.json").write_text(json.dumps(
            {"format": "hellobp-coverage/1", "zone": zone_name,
             "note": "Every unit here must be cited, by its ref, in some report item's cloudflare_refs.",
             "units": units}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        kept = self._keep_unchanged_plan(archived) if archived else False
        if archived:
            self.log(f"plan kept: Cloudflare and BytePlus read back exactly as when it was written"
                     if kept else f"earlier extract and plan moved to {archived}/ — write a new plan")
        return {"zone": zone_name, "zone_id": zid, "plan": inv["zone"]["plan"], "reads": self.reads,
                "seconds": inv["seconds"], "errors": self.errors, "notes": len(self.notes),
                "coverage_units": len(units), "archived": archived, "plan_kept": kept,
                "hellobp_version": inv["hellobp_version"]}

    def _account(self, inv, account_id, zone_name):
        acct = f"/accounts/{account_id}"
        inv["account_access_rules"], _ = self.read(
            "account_access_rules", f"{acct}/firewall/access_rules/rules", {"per_page": 100},
            paginate=True, optional=True, permission="Account Firewall Access Rules:Read")
        _, lists = self.read("account_lists", f"{acct}/rules/lists", optional=True,
                             permission="Account Filter Lists:Read", name="account_lists_index")
        full = []
        for item in lists or []:
            try:
                items = self._get(f"{acct}/rules/lists/{item['id']}/items", {"per_page": 500}, paginate=True)
            except CloudflareError as exc:
                self.errors.append(f"account list {item.get('name')}: items not read ({exc.status})")
                items = None
            full.append({**item, "items": items})
        inv["account_lists"] = self._save("account_lists", {"ok": lists is not None, "result": full})

        account_rules = {}
        for phase in ACCOUNT_WAF_PHASES:
            _, entry = self.read(f"account_{phase}", f"{acct}/rulesets/phases/{phase}/entrypoint",
                                 phase=True, optional=True, permission="Account Rulesets:Read",
                                 name=f"account-phase-{phase}")
            executed = []
            for rule in (entry or {}).get("rules") or []:
                rid = (rule.get("action_parameters") or {}).get("id")
                if rule.get("action") != "execute" or not rid:
                    continue
                if zone_name not in (rule.get("expression") or "") and "cf.zone.name" in (rule.get("expression") or ""):
                    continue      # aimed at other zones
                try:
                    executed.append({"execute_rule": rule, "ruleset": self._get(f"{acct}/rulesets/{rid}")})
                except CloudflareError as exc:
                    self.errors.append(f"account ruleset {rid}: not read ({exc.status})")
            if executed:
                account_rules[phase] = executed
        inv["account_rulesets"] = self._save("account_rulesets", {"ok": True, "result": account_rules})
        inv["bulk_redirects"], _ = self.read(
            "account_bulk_redirects", f"{acct}/rulesets/phases/http_request_redirect/entrypoint",
            phase=True, optional=True, permission="Account Rulesets:Read", name="bulk_redirects")

    def _byteplus(self, inv):
        from .client import BytePlusError, list_all
        out = {}
        try:
            domains = list_all(self.bp, "cdn", "ListCdnDomains").get("items") or []
            out["cdn_domains"] = [{"Domain": d.get("Domain"), "Cname": d.get("Cname"),
                                   "Status": d.get("Status")} for d in domains]
        except BytePlusError as exc:
            self.errors.append(f"byteplus cdn_domains: not read ({exc})")
        try:
            result = (self.bp.call("cdn", "DescribeCdnWhitelist", {}).body or {}).get("Result") or {}
            flags = result.get("Whitelist") or []
            out["feature_flags"] = {f.get("Name"): f.get("Value") for f in flags if isinstance(f, dict)} \
                if isinstance(flags, list) else flags
        except BytePlusError as exc:
            self.notes.append(f"byteplus feature_flags: not read ({exc})")
        inv["byteplus"] = out
