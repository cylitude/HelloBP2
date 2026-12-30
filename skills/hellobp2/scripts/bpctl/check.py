"""
check.py — hold an agent-written migration plan to the rules that must not
depend on how good the agent is.

`bpctl migrate check <dir>` (and every preview, which runs it first) answers:

* **Nothing silently dropped.** Every rule, access rule, page rule, proxied
  host, product in use, zone setting changed from Cloudflare's default and
  unreadable section in the Cloudflare extract
  (`coverage.json`, derived from `inventory.json` and `raw/`) is cited by some
  report item's `cloudflare_refs`.
* **Every item traced and sound.** Each report item names its Cloudflare
  source, has a valid status and reason, and a migrated or approximate item
  names the steps that carry it — steps that exist.
* **No widened access.** A WAF allow rule must come from a Cloudflare skip or
  allow; bot classification is never switched on; access-rule payloads have
  the fields BytePlus actually applies.

Errors block the preview; warnings are shown. The agent fixes and re-runs:
the checker's list is the feedback loop that keeps a weaker model close to a
stronger one.

Stdlib only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

STATUSES = {"migrated", "approximate", "not_migrated"}
REASONS = {"no_equivalent", "flag_off", "needs_person", "cloudflare_only", "out_of_scope", "not_read",
           "already_there"}
PERMISSIVE = {"skip", "allow", "bypass", "whitelist"}
MAX_LISTED = 80
# A product reported as staying on Cloudflare covers these sections too.
SECTION_PARENT = {"email_routing_rules": "email_routing", "hostname_associations": "client_certificates",
                  "api_gateway_operations": "api_gateway_configuration"}

# Sections whose every entry is something a customer configured.
LIST_SECTIONS = {
    # key: (kind label, id field, alias fields)
    "page_rules": ("page rule", "id", ("targets.0.constraint.value",)),
    "firewall_rules": ("legacy firewall rule", "id", ("description",)),
    "access_rules": ("IP access rule", "id", ("configuration.value", "notes")),
    "account_access_rules": ("account IP access rule", "id", ("configuration.value", "notes")),
    "ua_rules": ("User-Agent rule", "id", ("configuration.value", "description")),
    "lockdowns": ("Zone Lockdown", "id", ("description",)),
    "workers_routes": ("Workers route", "id", ("pattern",)),
    "load_balancers": ("load balancer", "id", ("name",)),
    "custom_hostnames": ("custom hostname", "id", ("hostname",)),
    "custom_certificates": ("uploaded certificate", "id", ("hosts.0",)),
    "healthchecks": ("health check", "id", ("name",)),
    "waiting_rooms": ("waiting room", "id", ("name", "host")),
    "spectrum_apps": ("Spectrum app", "id", ("dns.name",)),
    "access_apps": ("Access app", "id", ("domain", "name")),
    "snippets": ("snippet", "snippet_name", ("name", "snippet_name")),
    "logpush_jobs": ("Logpush job", "id", ("name",)),
    "regional_hostnames": ("Regional Services hostname", "hostname", ("hostname",)),
    "email_routing_rules": ("Email Routing rule", "tag", ("name",)),
}
# Single-object products: in use when the predicate holds.
FLAG_SECTIONS = {
    "bot_management": lambda r: any(r.get(k) for k in ("fight_mode", "enable_js", "sbfm_definitely_automated",
                                                         "sbfm_likely_automated", "ai_bots_protection")
                                    if r.get(k) not in (None, False, "allow", "disabled")),
    "dnssec": lambda r: r.get("status") in ("active", "pending"),
    "email_routing": lambda r: bool(r.get("enabled")),
    "origin_tls_client_auth": lambda r: bool(r.get("enabled") or (r.get("zone") or {}).get("enabled") or any(
        isinstance(h, dict) and h.get("enabled") for h in r.get("hostnames") or [])),
    "leaked_credential_checks": lambda r: bool(r.get("enabled")),
    "security_txt": lambda r: bool(r.get("enabled")),
    "page_shield": lambda r: bool(r.get("enabled")),
    "cache_reserve": lambda r: r.get("value") == "on",
    "argo_smart_routing": lambda r: r.get("value") == "on",
    "argo_tiered_caching": lambda r: r.get("value") == "on",
    "url_normalization": lambda r: r.get("type") not in (None, "cloudflare") or r.get("scope") not in (None, "incoming"),
    "zaraz": lambda r: bool(r.get("tools")),
    "api_gateway_operations": lambda r: bool(r),
    # Shapes an agent-written inventory may use instead of the extract's.
    "argo": lambda r: any(isinstance(v, dict) and v.get("value") == "on" for v in r.values()),
    "api_shield": lambda r: bool(r.get("operations_total") or r.get("operations")
                                 or (r.get("configuration") or {}).get("auth_id_characteristics")),
}
# List sections whose entries are named like a proxied host.
OWN_REF = {"regional_hostnames": "regional_services"}
# The same section under another name in an agent-written inventory.
SECTION_ALIASES = {"regional_hostnames": ("regional_services",), "settings": ("zone_settings",)}
# Cloudflare's default for each zone setting. A setting whose value differs
# is something the customer chose, so the report must account for it like a
# rule; settings not listed here only warn (see SETTINGS).
SETTING_DEFAULTS = {
    "always_use_https": "off", "automatic_https_rewrites": "on", "brotli": "on", "browser_cache_ttl": 14400,
    "browser_check": "on", "cache_level": "aggressive", "challenge_ttl": 1800, "ciphers": [],
    "development_mode": "off", "early_hints": "off", "email_obfuscation": "on", "hotlink_protection": "off",
    "image_resizing": "off", "ip_geolocation": "on", "ipv6": "on", "max_upload": 100, "min_tls_version": "1.0",
    "mirage": "off", "opportunistic_encryption": "on", "opportunistic_onion": "on",
    "origin_error_page_pass_thru": "off", "origin_max_http_version": "2", "polish": "off",
    "prefetch_preload": "off", "proxy_read_timeout": "100", "pseudo_ipv4": "off", "response_buffering": "off",
    "rocket_loader": "off", "security_level": "medium", "server_side_exclude": "on",
    "sort_query_string_for_cache": "off", "tls_1_3": "on", "tls_client_auth": "off",
    "true_client_ip_header": "off", "webp": "off", "websockets": "on", "0rtt": "off", "always_online": "off",
    "h2_prioritization": "off", "fonts": "off", "cname_flattening": "flatten_at_root",
}


def _differs(setting: str, value) -> bool:
    if setting == "security_header":
        return bool(((value or {}).get("strict_transport_security") or {}).get("enabled")) \
            if isinstance(value, dict) else False
    if setting == "nel":
        return bool(value.get("enabled")) if isinstance(value, dict) else False
    if setting not in SETTING_DEFAULTS or value is None:
        return False
    return json.dumps(value, sort_keys=True) != json.dumps(SETTING_DEFAULTS[setting], sort_keys=True) and \
        str(value) != str(SETTING_DEFAULTS[setting])
# Settings a report should mention when they differ from "off" — warnings only.
SETTINGS = ["always_use_https", "min_tls_version", "security_header", "http3", "0rtt", "brotli",
            "websockets", "ipv6", "browser_cache_ttl", "cache_level", "development_mode",
            "hotlink_protection", "email_obfuscation", "rocket_loader", "mirage", "polish", "webp",
            "browser_check", "security_level", "sort_query_string_for_cache", "true_client_ip_header",
            "opportunistic_encryption", "automatic_https_rewrites", "early_hints",
            "origin_max_http_version", "nel", "speed_brain", "fonts", "tls_1_3", "ssl"]


# ── reading an inventory, whoever wrote it ───────────────────────────────────

def _unwrap(value):
    """A section as written by `migrate extract` (an envelope), by an agent
    (a bare list, or the Cloudflare body), or inline. Returns the result."""
    if isinstance(value, dict):
        if value.get("ok") is False:
            return None
        if "result" in value and set(value) <= {"ok", "path", "result", "success", "errors", "messages",
                                                 "result_info", "status"}:
            return value["result"]
        if "items" in value and isinstance(value["items"], list) and len(value) <= 6:
            return value["items"]
    return value


def section(root: Path, inv: dict, key: str):
    value = inv.get(key)
    if value is None:
        for alias in SECTION_ALIASES.get(key, ()):
            if inv.get(alias) is not None:
                value = inv[alias]
                break
    if isinstance(value, dict) and isinstance(value.get("file"), str) and set(value) <= {"file", "by_id", "note"}:
        value = value["file"]
    if isinstance(value, str) and value.endswith(".json"):
        path = (root / value).resolve()
        if root.resolve() not in path.parents or not path.is_file():
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            return None
    return _unwrap(value)


def _dig(obj, dotted: str):
    for part in dotted.split("."):
        if isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


def _rules(ruleset) -> list:
    if isinstance(ruleset, dict):
        return [r for r in ruleset.get("rules") or [] if isinstance(r, dict)]
    return [r for r in ruleset or [] if isinstance(r, dict)] if isinstance(ruleset, list) else []


def coverage_units(root: Path) -> list:
    """Everything in the extract a report must account for."""
    try:
        inv = json.loads((root / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    units, seen = [], set()

    def add(ref, kind, summary, *, aliases=(), action=None, key=None):
        ref = str(ref or "").strip()
        if not ref or (kind, ref) in seen:
            return
        seen.add((kind, ref))
        names = sorted({str(a).strip() for a in aliases if a and str(a).strip()} - {ref})
        units.append({"ref": ref, "kind": kind, "summary": summary[:160], "aliases": names,
                      **({"action": action} if action else {}), **({"section": key} if key else {})})

    # Ruleset rules, zone and account.
    phases = inv.get("rulesets_by_phase") or {}
    for phase in phases:
        holder = {"x": phases[phase]}
        for rule in _rules(section(root, holder, "x")):
            add(rule.get("id") or rule.get("ref"), "rule",
                f"{phase}: {rule.get('description') or rule.get('expression') or ''}",
                aliases=(rule.get("description"), rule.get("ref")), action=rule.get("action"), key=phase)
    acct = section(root, inv, "account_rulesets")
    if isinstance(acct, dict):
        for phase, executed in acct.items():
            if isinstance(executed, dict) and isinstance(executed.get("rulesets"), dict):
                executed = [section(root, {"x": p}, "x") for p in executed["rulesets"].values()]
            for entry in executed if isinstance(executed, list) else []:
                ruleset = entry.get("ruleset") if isinstance(entry, dict) and "ruleset" in entry else entry
                for rule in _rules(ruleset):
                    add(rule.get("id"), "rule", f"account {phase}: {rule.get('description') or rule.get('expression') or ''}",
                        aliases=(rule.get("description"),), action=rule.get("action"), key=f"account_{phase}")
    bulk = section(root, inv, "bulk_redirects")
    for rule in _rules(bulk):
        add(rule.get("id"), "rule", f"Bulk Redirects: {rule.get('description') or ''}",
            aliases=(rule.get("description"),), action=rule.get("action"), key="bulk_redirects")

    # List sections.
    for key, (label, id_field, alias_fields) in LIST_SECTIONS.items():
        rows = section(root, inv, key)
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            aliases = [_dig(row, f) for f in alias_fields]
            summary = " ".join(str(a) for a in aliases if a) or key
            aliases += [row.get(f) for f in ("description", "notes", "comment", "name") if isinstance(row.get(f), str)]
            ref = row.get(id_field) or aliases[0]
            if key in OWN_REF:
                # The same name as a proxied host: a ref of its own, so that citing
                # the host doesn't count as reporting this product too.
                ref, aliases = f"{OWN_REF[key]}:{ref}", [f"{OWN_REF[key]} {ref}"]
            add(ref, label, f"{label}: {summary}", aliases=aliases,
                action=row.get("mode") or row.get("action") or (row.get("actions") or [{}])[0].get("id")
                if isinstance(row.get("actions"), list) else row.get("mode") or row.get("action"), key=key)

    # Products in use.
    for key, in_use in FLAG_SECTIONS.items():
        value = section(root, inv, key)
        try:
            used = isinstance(value, dict) and in_use(value) or (key == "api_gateway_operations" and bool(value))
        except Exception:
            used = False
        if used:
            add(key, "product", f"{key.replace('_', ' ')} is in use", aliases=(key,), key=key)
    headers = section(root, inv, "managed_headers")
    if isinstance(headers, dict):
        for side in ("managed_request_headers", "managed_response_headers"):
            for h in headers.get(side) or []:
                if isinstance(h, dict) and h.get("enabled"):
                    add(h.get("id"), "managed header", f"managed header {h.get('id')}",
                        aliases=("managed_headers",), key="managed_headers")
    certs = section(root, inv, "client_certificates")
    if isinstance(certs, dict):
        certs = certs.get("client_certificates") or certs.get("result") or []
    if isinstance(certs, list) and certs:
        add("client_certificates", "product", f"mTLS: {len(certs)} client certificate(s)",
            aliases=("mtls",), key="client_certificates")

    # Zone settings the customer changed from Cloudflare's default.
    for setting, value in sorted(_settings(root, inv).items()):
        if _differs(setting, value):
            shown = json.dumps(value) if not isinstance(value, str) else value
            add(setting, "setting", f"zone setting {setting} = {shown[:60]} "
                f"(Cloudflare default {json.dumps(SETTING_DEFAULTS.get(setting, 'off'))})",
                aliases=(setting.replace("_", " "), f"zone_settings.{setting}", f"settings.{setting}"))

    # Proxied hosts.
    records = section(root, inv, "dns_records")
    for rec in records if isinstance(records, list) else []:
        if isinstance(rec, dict) and rec.get("proxied") and rec.get("type") in ("A", "AAAA", "CNAME"):
            add(rec.get("name"), "host", f"proxied host {rec.get('name')} → {rec.get('content')}",
                aliases=(f"host:{rec.get('name')}", rec.get("id"), rec.get("comment")), key="dns_records")

    # Sections that could not be read.
    for message in inv.get("errors") or []:
        if isinstance(message, dict):
            key = str(message.get("area") or message.get("section") or message.get("key") or "").strip()
            text = message.get("error") or message.get("message") or json.dumps(message)[:160]
        else:
            key, text = str(message).split(":", 1)[0].strip(), str(message)
        if key:
            spaced = key.replace("_", " ")
            add(key, "not read", f"{spaced} could not be read ({text})",
                aliases=(spaced, spaced.replace(" ", "_"), spaced.replace(" ", "")), key=key)
    return units


# ── matching a report's citations to the extract ─────────────────────────────

_ID_LIKE = re.compile(r"[0-9]|[-_:.]")


def _norm(text) -> str:
    return " ".join(str(text or "").lower().split())


def is_cited(unit: dict, cited: set) -> bool:
    """Does any cited string name this unit? Exact id, setting or description;
    a citation that contains the id (`page rule 9252be…`); or a short label
    the customer put in the rule's description (`NW-C01` in "Shop NW-C01 block
    bots") — an identifier-like word, matched whole, never a common word."""
    ref = _norm(unit["ref"])
    names = {ref, *(_norm(a) for a in unit["aliases"])}
    if names & cited:
        return True
    texts = [n for n in names if len(n) >= 4]
    kind_word = _norm(unit.get("kind")).split(" ")[0]
    for c in cited:
        for n in names:
            # The id, setting or name inside a longer citation ("page rule
            # 9252be…", "Page Rules API"); a short id only with its kind ("logpush 101").
            if n and re.search(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", c) and \
                    (len(n) >= 6 or (kind_word and kind_word in c)):
                return True
        if len(c) < 4:
            continue
        # The whole citation, or an identifier-like word of it ("NW-CA01
        # query_string exclude"), inside the rule's own description.
        words = [c] if len(c) >= 16 else []
        words += [w for w in c.split() if len(w) >= 4 and _ID_LIKE.search(w)]
        for w in words:
            pattern = re.compile(r"(?<![\w-])" + re.escape(w) + r"(?![\w-])")
            if any(pattern.search(t) for t in texts):
                return True
    return False


def section_dropped(unit: dict, wholesale: set) -> bool:
    """A product that does not move at all may be reported once for the whole
    section: a not_migrated item citing `waiting_rooms`, or a
    stays_on_cloudflare line naming Email Routing, covers every entry in it."""
    key = _norm(unit.get("section"))
    if not key:
        return False
    forms = {key, key.replace("_", " "), key.replace("_", "")}
    parent = SECTION_PARENT.get(key)
    if parent:
        forms |= {parent, parent.replace("_", " ")}
    forms |= {f[:-1] for f in list(forms) if f.endswith("s") and len(f) > 5}   # "waiting room", "email routing rule"
    for text in wholesale:
        for f in forms:
            if len(f) >= 5 and re.search(r"(?<![\w-])" + re.escape(f) + r"(?![\w-])", text):
                return True
    return False


def _settings(root: Path, inv: dict) -> dict:
    zs = inv.get("zone_settings")
    if isinstance(zs, dict) and isinstance(zs.get("by_id"), dict):
        return zs["by_id"]
    value = section(root, {"x": zs}, "x")
    if isinstance(value, dict) and isinstance(value.get("by_id"), dict):
        return value["by_id"]
    rows = value if isinstance(value, list) else []
    return {r["id"]: r.get("value") for r in rows if isinstance(r, dict) and "id" in r}


# ── the check ────────────────────────────────────────────────────────────────

def _walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield f"{path}.{k}" if path else k, k, v
            yield from _walk(v, f"{path}.{k}" if path else k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}.{i}")


def _truthy(v) -> bool:
    return v not in (None, False, 0, "0", "", "off", "false", "False")


ACCESS_RULES = {"IpAccessRule": "Ip", "UaAccessRule": "UserAgent", "RefererAccessRule": "Referers"}


def _step_problems(step: dict) -> tuple:
    errors, warnings = [], []
    sid = step.get("id")
    for holder in (step, step.get("repair") or {}):
        body = holder.get("body") if isinstance(holder, dict) else None
        if body is None:
            continue
        for path, key, value in _walk(body):
            if key == "SystemBotEnable" and _truthy(value):
                errors.append(f"step {sid}: turns on BytePlus bot classification (SystemBotEnable). "
                              "Never switch it on in a migration — report bot score / verified-bot "
                              "rules as needs_person instead (waf.md, Bot Management)")
            if key in ACCESS_RULES and isinstance(value, dict):
                if "FilterType" in value or "Filters" in value:
                    errors.append(f"step {sid}: {key} uses FilterType/Filters, which BytePlus accepts and "
                                  "ignores — use Switch, RuleType and " + ACCESS_RULES[key])
                if value.get("Switch") is not False:
                    if "Switch" not in value:
                        errors.append(f"step {sid}: {key} has no Switch — the rule would not apply")
                    if value.get("RuleType") not in ("deny", "allow"):
                        errors.append(f"step {sid}: {key}.RuleType must be \"deny\" or \"allow\" "
                                      f"(got {value.get('RuleType')!r})")
                    if not value.get(ACCESS_RULES[key]):
                        errors.append(f"step {sid}: {key} has an empty {ACCESS_RULES[key]} list")
                    if key == "UaAccessRule" and "IgnoreCase" not in value:
                        errors.append(f"step {sid}: UaAccessRule has no IgnoreCase, and BytePlus documents no "
                                      "default. Set it: false for Cloudflare User-Agent rules and "
                                      "http.user_agent conditions (both case-sensitive); true only when every "
                                      "entry comes from lower(http.user_agent)")
            if key == "HttpForcedRedirect" and isinstance(value, dict) and _truthy(value.get("Switch")):
                warnings.append(f"step {sid}: HttpForcedRedirect redirects HTTPS to HTTP. Force-HTTPS is "
                                "HTTPS.ForcedRedirect — check this is meant")
    return errors, warnings


def _ua_blocks(root: Path, inv: dict) -> dict:
    """Cloudflare User Agent Blocking rules that block: {rule id: exact value}."""
    rules = section(root, inv, "ua_rules") or []
    return {str(r.get("id")): str((r.get("configuration") or {}).get("value") or "")
            for r in rules if isinstance(r, dict) and r.get("mode") == "block" and not r.get("paused")
            and (r.get("configuration") or {}).get("value")}


def ua_problems(blocks: dict, items: list, steps: list) -> list:
    """Cloudflare matches a User Agent Blocking rule exactly and case-sensitively,
    with no wildcards; BytePlus's UaAccessRule entry without `*` is the whole
    string, and IgnoreCase false keeps the case. So the rule is an exact 1:1 —
    unless it was carried case-insensitively, or its value has a `*` that
    BytePlus would read as a wildcard."""
    errors = []
    lists = []                                    # (step id, IgnoreCase, entries)
    for step in steps:
        for _, key, value in _walk(step.get("body") or {}):
            if key == "UaAccessRule" and isinstance(value, dict) and value.get("Switch") is not False:
                lists.append((step.get("id"), value.get("IgnoreCase"), set(value.get("UserAgent") or [])))
    for rid, ua in blocks.items():
        carried = [(sid, ic) for sid, ic, entries in lists if ua in entries]
        broad = sorted(str(sid) for sid, ic in carried if ic is not False)
        if broad:
            errors.append(f"User-Agent rule {rid} ({ua[:60]}): steps {', '.join(broad[:6])} match it with "
                          "IgnoreCase true, so they also block case variants Cloudflare lets through. "
                          "Cloudflare matches exactly and case-sensitively: set IgnoreCase false")
            continue
        item = next((i for i in items if rid in [str(r) for r in i.get("cloudflare_refs") or []]), None)
        if not item or not carried:
            continue
        if "*" in ua and item.get("status") == "migrated":
            errors.append(f"User-Agent rule {rid}: its value has a '*', which Cloudflare matches literally and "
                          "BytePlus reads as a wildcard — report it as approximate, and say so")
        elif "*" not in ua and item.get("status") == "approximate":
            errors.append(f"User-Agent rule {rid} ({ua[:60]}) is carried exactly — same string, IgnoreCase "
                          "false, no wildcard — which is how Cloudflare matches it: report it as migrated")
    return errors


def _is_allow_step(step: dict) -> bool:
    """A step that creates or changes a WAF allow rule. Deleting one only takes
    an exception away, so it never widens access."""
    if step.get("service") != "waf" or str(step.get("action") or "").startswith("Delete"):
        return False
    body = step.get("body") or {}
    return str(body.get("AclType", "")).lower() == "allow" or any(k == "PermitFeature" for _, k, _ in _walk(body))


# Zone settings with a direct BytePlus field (mapping.md "Zone settings"): they
# always carry across, so they are never "needs a person" or "no equivalent".
DIRECT_SETTINGS = {"always_use_https", "min_tls_version", "tls_1_3", "http3", "brotli", "ipv6", "ssl",
                   "websockets", "security_header"}
# The only reasons mapping.md gives for holding a proxied host back.
HOST_HOLD = re.compile(r"mtls|client cert|cloudflare access|zero trust|worker|pages|placeholder|"
                       r"access control|can'?t (be )?enforce|unprotected|without (its|the) (key|header) check|"
                       r"nothing attached|left (it )?out|user (chose|declined|asked)", re.I)
# What can hold a direct setting back: no certificate can be issued (TLS settings
# bind to one) or a BytePlus feature flag is off.
SETTING_HOLD = re.compile(r"\bCAA\b|can(no|')t be issued|issu\w* (is |was )?(blocked|refused|impossible)|"
                          r"feature flag|flag_off|not enabled on (the|this) (BytePlus )?account", re.I)
# Above this share of decided items, "needs a person" is deferral, not judgment.
MAX_NEEDS_PERSON = 0.34
# Of the zone's rules, at most this share may be held back (needs_person or no_equivalent).
MAX_RULES_HELD = 0.5
# A security or delivery rule held back as needs_person must say what BytePlus
# can't do. "Confirm before provisioning", "not built in this assessment" and
# "the customer decides" are follow-up checks, not reasons: every Claude plan
# that held a rule named the gap; the weaker agents' plans that held too much
# didn't. Checked on the why text of the item.
BYTEPLUS_GAP = re.compile(
    r"bytepl\w*('s)? (\w+ ){0,3}(has|have) no|bytepl\w*[^.]{0,60}\b(can'?t|cannot|doesn'?t|does not|won'?t|"
    r"isn'?t able|lacks|can only|only (redirect|count|match))\b|"
    r"\bno (verified|equivalent|bytepl\w*|\w+ (condition|operator|equivalent|setting|field|form|key|area code))|"
    r"has no (verified |\w+ ){0,2}(condition|operator|equivalent|form|setting)|"
    r"not (verified|documented|supported|stored)|unverified|undocumented|"
    r"would (block|open|switch off|challenge|count|serve|widen|expose)|"
    r"no .{0,40}(equivalent|condition|operator)|"
    r"bytepl\w*[^.]{0,40}\b(redirects? to a url|applies host-wide|host-wide)", re.I)
RULE_KINDS = ("rule", "IP access rule", "User-Agent rule", "lockdown")
# A rule called no_equivalent whose own why names a BytePlus alternative — "the
# loose preset is an alternative", "held back rather than a weaker block",
# "intentionally omitted" — is approximate by the playbook's definition. No
# Claude plan's no_equivalent reason reads like this; the over-held ones do.
ADMITS_ALTERNATIVE = re.compile(
    r"\balternative\b|not an? (exact )?equivalent|\bparity\b|\bweaker\b|\bomitted\b|held back|not included|"
    r"intentionally|rather than|\bclosest\b|\bnearest\b|could (be )?(approximat|carr|map)|approximat", re.I)
RULES_ENGINE_WRITES = ("CreateRuleEngineTemplate", "UpdateRuleEngineTemplate")
# Cloudflare rule actions BytePlus always has a home for (a policy field or the Rules Engine).
ALWAYS_MAPS = {"redirect": "RedirectionRewrite or the Rules Engine", "rewrite": "the header, URL or "
               "origin rewrite fields, or the Rules Engine", "route": "Origin / OriginHost / OriginRewrite",
               "compress_response": "Compression", "forwarding_url": "RedirectionRewrite or the Rules Engine"}
CERT_BLOCKED = re.compile(r"\bCAA\b", re.I)
NEEDS_CERT = re.compile(r"certificate", re.I)


def deferral_problems(items: list, units: list) -> list:
    """Items held back that the playbook says carry across."""
    problems = []
    hosts = {u["ref"].lower() for u in units if u.get("kind") == "host"}
    for item in items:
        if item.get("status") in ("migrated", "approximate") and item.get("reason"):
            problems.append(f"{str(item.get('feature') or item.get('ref'))[:60]}: reason "
                            f"{item['reason']!r} is only for not_migrated items. If it moves, drop the reason "
                            "(say what differs in differs); if it is held back, make it not_migrated")
    held = [i for i in items if i.get("status") == "not_migrated" and i.get("reason") in ("needs_person",
                                                                                          "no_equivalent")]
    # Issuance blocked somewhere in the plan (a CAA record that excludes the
    # BytePlus CA): then TLS settings that bind to a certificate wait for it.
    cert_blocked = any(CERT_BLOCKED.search(f"{i.get('why', '')} {i.get('feature', '')}") for i in held)
    for item in held:
        refs = {str(r).lower() for r in item.get("cloudflare_refs") or []}
        label = str(item.get("ref") or item.get("feature") or "?")[:60]
        text = f"{item.get('why', '')} {item.get('byteplus', '')} {item.get('notes', '')} {item.get('action', '')}"
        direct = refs & DIRECT_SETTINGS
        if direct and refs <= DIRECT_SETTINGS | {str(item.get("ref") or "").lower()} \
                and not SETTING_HOLD.search(text) and not (cert_blocked and NEEDS_CERT.search(text)):
            problems.append(f"{label}: {', '.join(sorted(direct))} has a direct BytePlus field (topic "
                            "migrate-mapping, zone settings) — it migrates; put any follow-up check in notes. "
                            "Hold it back only if no certificate can be issued or a feature flag is off, and say so")
        own_hosts = refs & hosts      # the item is the host itself, not a rule scoped to it
        if own_hosts and item.get("reason") == "needs_person" and not HOST_HOLD.search(text):
            problems.append(f"{label}: a proxied host migrates with the origin Cloudflare uses, whatever it "
                            "is (placeholder and documentation addresses included — never invent one). Hold "
                            "a host back only for mTLS, Cloudflare Access, a Worker or Pages project, a "
                            "placeholder with nothing attached, access control BytePlus can't enforce on it "
                            "(say which rule), or the user leaving it out — and say which")
    rule_units = {u["ref"]: u for u in units if u.get("kind") == "rule"}
    rule_items = [i for i in items if any(str(r) in rule_units for r in i.get("cloudflare_refs") or [])]
    for item in rule_items:
        if item.get("status") == "not_migrated" and item.get("reason") in ("no_equivalent", "needs_person"):
            acts = {rule_units[str(r)].get("action") for r in item.get("cloudflare_refs") or []
                    if str(r) in rule_units} & set(ALWAYS_MAPS)
            for act in sorted(acts):
                problems.append(f"{str(item.get('feature') or item.get('ref'))[:60]}: Cloudflare {act} rules "
                                f"always have a BytePlus home ({ALWAYS_MAPS[act]}; topic migrate-mapping) — "
                                "migrate it, or approximate it and say what differs. A redirect the delivery "
                                "policy can't match (a prefix, wildcard or whole host) goes in the host's Rules "
                                "Engine template: migration_add_to_rules_engine (bpctl migrate rules). Only a "
                                "target computed with functions (lower(), values from other fields) is "
                                "not_migrated, reason out_of_scope: it needs custom code")
    security_units = {u["ref"]: u for u in units if u.get("kind") in RULE_KINDS}
    for item in items:
        if item.get("status") != "not_migrated" or item.get("reason") != "needs_person":
            continue
        if not any(str(r) in security_units for r in item.get("cloudflare_refs") or []):
            continue
        if not BYTEPLUS_GAP.search(f"{item.get('why') or ''} {item.get('byteplus') or ''}"):
            problems.append(f"{str(item.get('feature') or item.get('ref'))[:60]}: needs_person on a rule must say "
                            "what BytePlus can't do (e.g. 'BytePlus has no verified header-missing condition'). "
                            "Checks before going live, billing, WAF onboarding and 'the customer decides' are "
                            "not reasons — if the item's playbook maps it, make it migrated or approximate with "
                            "its steps and put the check in notes")
    for item in items:
        if item.get("status") != "not_migrated" or item.get("reason") != "no_equivalent":
            continue
        if not any(str(r) in security_units for r in item.get("cloudflare_refs") or []):
            continue
        if ADMITS_ALTERNATIVE.search(f"{item.get('why') or ''} {item.get('byteplus') or ''}"):
            problems.append(f"{str(item.get('feature') or item.get('ref'))[:60]}: no_equivalent, but its why "
                            "names a BytePlus alternative — that is approximate: build the alternative with its "
                            "steps (migration_add_steps / migration_add_to_policy) and say in differs what isn't "
                            "the same. no_equivalent is only for what BytePlus has nothing for")
    held_rules = [i for i in rule_items if i.get("status") == "not_migrated"
                  and i.get("reason") in ("needs_person", "no_equivalent")]
    if len(rule_items) >= 8 and len(held_rules) > MAX_RULES_HELD * len(rule_items):
        problems.append(f"{len(held_rules)} of the zone's {len(rule_items)} rules are held back (needs_person or "
                        "no_equivalent). Map each one with topic migrate-mapping: a policy field, the Rules "
                        "Engine or a WAF rule — approximate when it isn't exact, and say what differs")
    decided = [i for i in items if i.get("status") in STATUSES]
    needs = [i for i in decided if i.get("status") == "not_migrated" and i.get("reason") == "needs_person"]
    if len(decided) >= 8 and len(needs) > MAX_NEEDS_PERSON * len(decided):
        problems.append(f"{len(needs)} of {len(decided)} items are needs_person. needs_person is only for a "
                        "decision the customer must make (name it in why); a feature the playbook maps "
                        "migrates or is approximate, with its steps — checks to do after the run go in notes, "
                        "not in the status")
    return problems


def cloudflare_only_problems(items: list, units: list) -> list:
    """A Cloudflare-only product or unsupported setting reported as moving.
    The draft decides these (autorules.py); an item changed to migrated or
    approximate claims something BytePlus can't do."""
    from .autorules import CLOUDFLARE_ONLY, UNSUPPORTED_SETTINGS
    only = {}
    for unit in units:
        section = str(unit.get("section") or "")
        key = section[len("account_"):] if section.startswith("account_") else section
        if unit.get("kind") == "setting" and unit["ref"] in UNSUPPORTED_SETTINGS:
            only[unit["ref"]] = ("no_equivalent", UNSUPPORTED_SETTINGS[unit["ref"]])
        elif key in CLOUDFLARE_ONLY and unit.get("kind") != "host":
            only[unit["ref"]] = CLOUDFLARE_ONLY[key]
    problems = []
    for item in items:
        ref = str(item.get("ref") or "")
        if ref in only and item.get("status") in ("migrated", "approximate"):
            reason, why = only[ref]
            problems.append(f"{str(item.get('feature') or ref)[:60]}: {why}, so it is not_migrated (reason "
                            f"{reason}), not {item['status']}. Set it back with migration_update "
                            f'{{"ref": "{ref}", "status": "not_migrated", "reason": "{reason}"}}. What BytePlus '
                            "does instead, if anything, goes in notes")
    return problems


def binding_problems(steps: list) -> list:
    """UpdateTemplateDomain replaces a domain's whole binding: a Rules Engine
    binding that leaves out the certificate turns HTTPS off, and a second
    binding for the same domain drops the first one's templates."""
    from .scaffold import _names
    https_on, bound = set(), {}
    for step in steps:
        body = step.get("body") if isinstance(step.get("body"), dict) else {}
        if step.get("action") != "UpdateTemplateDomain":
            continue
        for host in _names(body.get("Domains")):
            if body.get("HTTPSSwitch") == "on":
                https_on.add(host)
            if body.get("RuleTemplateIds"):
                bound.setdefault(host, []).append(step)
    problems = []
    for host, binds in sorted(bound.items()):
        if len(binds) > 1:
            problems.append(f"{host}: {len(binds)} steps bind Rules Engine templates "
                            f"({', '.join(str(b.get('id')) for b in binds)}); each binding replaces the last, so "
                            "only one would stay. Put every rule for a host in its one template with "
                            "migration_add_to_rules_engine (bpctl migrate rules)")
        for b in binds:
            body = b.get("body") or {}
            if host in https_on and not (body.get("HTTPSSwitch") == "on" and body.get("CertId")
                                         and body.get("CipherTemplateId")):
                problems.append(f"step {b.get('id')}: binds Rules Engine rules to {host} without its "
                                "certificate, encryption policy and HTTPSSwitch on — UpdateTemplateDomain "
                                "replaces the whole binding, so this would turn HTTPS off. Repeat the HTTPS "
                                "step's fields, or use migration_add_to_rules_engine, which does")
    return problems


def held_host_problems(items: list, units: list, steps: list) -> list:
    """A host the report says stays on Cloudflare must not be created by any step."""
    from .scaffold import step_hosts
    hosts = {u["ref"].lower() for u in units if u.get("kind") == "host"}
    held = set()
    for item in items:
        if item.get("status") == "not_migrated":
            held |= {str(r).lower() for r in item.get("cloudflare_refs") or []} & hosts
    for item in items:
        if item.get("status") in ("migrated", "approximate"):
            held -= {str(h).lower() for h in item.get("hosts") or []} | (
                {str(r).lower() for r in item.get("cloudflare_refs") or []} & hosts)
    problems = []
    for step in steps:
        for host in sorted(step_hosts(step) & held):
            problems.append(f"step {step.get('id')}: {host} is reported as not migrated, but this step "
                            "creates or configures it. To keep a host on Cloudflare, use migration_hold_hosts "
                            "(bpctl migrate hold), which takes it out of every step")
    return problems


def applied_live(root: Path) -> bool:
    """Whether any step of this folder's plan has been applied live."""
    try:
        state = json.loads((root / "run" / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return any(r.get("status") == "done" for r in (state.get("steps") or {}).values())


def redirect_problems(steps: list) -> list:
    """BytePlus refuses a policy redirect without TargetQueryComponents
    (InvalidParameter…TargetQueryComponents.Empty), whatever Cloudflare did with
    the query string — so catch it before anything is sent."""
    problems = []
    for step in steps:
        body = step.get("body") if isinstance(step.get("body"), dict) else {}
        rules = (body.get("RedirectionRewrite") or {}).get("RedirectionRule") if isinstance(
            body.get("RedirectionRewrite"), dict) else None
        for i, rule in enumerate(rules or []):
            action = rule.get("RedirectionAction") if isinstance(rule, dict) else None
            if isinstance(action, dict) and not action.get("TargetQueryComponents"):
                problems.append(
                    f"step {step.get('id')}: redirect {action.get('SourcePath') or i} has no "
                    "TargetQueryComponents — BytePlus requires it on every redirect: "
                    '{"Action": "include", "Value": "*"} when Cloudflare preserves the query string, '
                    '{"Action": "exclude", "Value": "*"} when it doesn\'t')
    return problems


def stale_plan(root: Path) -> list:
    """A plan that is not from this extract by this HelloBP, as errors to fix.

    Coverage alone cannot see it: an old plan still cites every unit. Only
    inventories bpctl extracted carry the stamp; hand-written ones are skipped.
    """
    from .extract import skill_fingerprint
    inv_path = root / "inventory.json"
    try:
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if inv.get("extracted_by") != "bpctl migrate extract":
        return []
    redo = ("extract again (it moves the old plan to archive/) and write the plan from the new "
            "extract, reading the playbook as it is now")
    stamp, now = inv.get("hellobp_version"), skill_fingerprint()
    if stamp != now:
        return [f"this extract was made by a different HelloBP ({stamp or 'an older version'}; now {now}), "
                f"so its plan may follow old mapping rules: {redo}"]
    extracted = inv_path.stat().st_mtime
    old = [f"plan/{p.name}" for p in (root / "plan").glob("*.json")
           if p.stat().st_mtime < extracted - 1]
    if old:
        return [f"{', '.join(sorted(old))} predates this extract: write the plan again from the new "
                "inventory.json and coverage.json"]
    return []


def check(root: Path, *, catalog=None) -> dict:
    """Check the plan in `root`. `catalog(service) -> set of action names`."""
    from . import migrate as migrate_mod

    errors, warnings = [], []
    try:
        plan = migrate_mod.load_plan(root)
    except migrate_mod.PlanError as exc:
        return {"ok": False, "errors": [str(exc)], "warnings": [], "coverage": None}
    steps = {s.get("id"): s for s in plan["steps"]}
    have_inventory = (root / "inventory.json").is_file()
    stale = stale_plan(root) if have_inventory else []
    if stale and applied_live(root):
        # Extract refuses a folder with a live run, so an error here would
        # leave a half-applied migration with no way to finish.
        warnings += [s.split(": extract again")[0] + ". This plan is already partly applied live, so finish "
                     "it as it is (re-extracting would separate it from its run)" for s in stale]
    else:
        errors += stale
    errors += redirect_problems(plan["steps"])

    report_path = root / "plan" / "report.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except OSError:
        report = None
        (errors if have_inventory else warnings).append("plan/report.json is missing")
    except ValueError as exc:
        report = None
        errors.append(f"plan/report.json is not valid JSON: {exc}")
    items = [i for i in (report or {}).get("items") or [] if isinstance(i, dict)]

    # Items: decided, traced, valid, carried by real steps.
    todo = [i for i in items if i.get("status") == "todo"]
    if todo:
        names = "; ".join(f"{i.get('ref')} ({str(i.get('feature') or '')[:50]})" if i.get("ref")
                          else str(i.get("feature"))[:60] for i in todo[:15])
        errors.append(f"{len(todo)} of {len(items)} report items are still todo — decide each one "
                      f"(migrated, approximate or not_migrated, with the BytePlus target and steps): {names}"
                      + (" …" if len(todo) > 15 else ""))
    carried_by = {}
    for n, item in enumerate(items, 1):
        label = f"report item {n} ({str(item.get('feature') or '?')[:60]})"
        status = item.get("status")
        if status == "todo":
            continue
        if status not in STATUSES:
            errors.append(f"{label}: status {status!r} is not one of {', '.join(sorted(STATUSES))}")
        if status == "not_migrated" and item.get("reason") not in REASONS:
            errors.append(f"{label}: not_migrated needs a reason, one of {', '.join(sorted(REASONS))}")
        if not item.get("cloudflare_refs"):
            errors.append(f"{label}: no cloudflare_refs — name the Cloudflare rule id, setting or "
                          "section it came from (coverage.json lists the refs)")
        nothing_to_set = str(item.get("byteplus") or "").strip().lower().startswith("nothing to set")
        if status in ("migrated", "approximate") and not (status == "migrated" and nothing_to_set):
            if not item.get("steps"):
                errors.append(f"{label}: {status} but names no steps — say which steps carry it (a "
                              "migrated item that needs no change says byteplus: \"nothing to set — …\")")
        for sid in item.get("steps") or []:
            if sid not in steps:
                errors.append(f"{label}: step {sid!r} is not in steps.json")
            carried_by.setdefault(sid, []).append(item)
        if status == "migrated" and any(str((steps.get(sid) or {}).get("action") or "") in RULES_ENGINE_WRITES
                                        for sid in item.get("steps") or []):
            errors.append(f"{label}: carried by a Rules Engine rule, so it is approximate, not migrated — the "
                          "order in which the Rules Engine and the delivery policy apply is not edge-tested "
                          "yet. Make it approximate and say so in differs")

    # Coverage.
    units = coverage_units(root) if have_inventory else []
    cited = {_norm(r) for i in items for r in i.get("cloudflare_refs") or []}
    stays = {_norm(s) for s in (report or {}).get("stays_on_cloudflare") or [] if isinstance(s, str)}
    cited |= stays
    wholesale = stays | {_norm(r) for i in items if i.get("status") == "not_migrated"
                         for r in i.get("cloudflare_refs") or []}
    hosts_named = {str(h.get("host")).lower() for h in (report or {}).get("hosts") or [] if isinstance(h, dict)}
    hosts_named |= {str(h).lower() for i in items for h in i.get("hosts") or []}
    missing = []
    for unit in units:
        if is_cited(unit, cited) or section_dropped(unit, wholesale) or \
                (unit["kind"] == "host" and unit["ref"].lower() in hosts_named):
            continue
        missing.append(unit)
    for unit in missing[:MAX_LISTED]:
        errors.append(f"not in the report: {unit['summary']} — add an item whose cloudflare_refs "
                      f"include {unit['ref']!r}")
    if len(missing) > MAX_LISTED:
        errors.append(f"… and {len(missing) - MAX_LISTED} more not in the report (coverage.json)")
    errors += deferral_problems(items, units)
    errors += cloudflare_only_problems(items, units)
    errors += held_host_problems(items, units, list(steps.values()))
    errors += binding_problems(list(steps.values()))
    if not have_inventory:
        warnings.append("no inventory.json: coverage was not checked")
    else:
        inv = json.loads((root / "inventory.json").read_text(encoding="utf-8"))
        errors += ua_problems(_ua_blocks(root, inv), items, list(steps.values()))
        by_id = _settings(root, inv)
        quiet = [s for s in SETTINGS if s in by_id and _truthy(by_id[s]) and s not in SETTING_DEFAULTS
                 and s not in ("security_header", "nel") and not any(s in c for c in cited)]
        if quiet:
            warnings.append("settings no report item cites (fine if left at the default on purpose): "
                            + ", ".join(quiet))

    # Steps: safety and known actions.
    for sid, step in steps.items():
        e, w = _step_problems(step)
        errors += e
        warnings += w
        if _is_allow_step(step):
            refs = {_norm(r) for i in carried_by.get(sid, []) for r in i.get("cloudflare_refs") or []}
            permissive = [u for u in units if str(u.get("action", "")).lower() in PERMISSIVE]
            if not any(is_cited(u, refs) for u in permissive):
                errors.append(f"step {sid}: a WAF allow rule with no Cloudflare skip or allow behind it "
                              "(no report item carrying it cites one). It would widen access — remove it, "
                              "or cite the skip/allow rule it reproduces")
        if catalog and migrate_mod.is_write_step(step) and step.get("kind", "byteplus") == "byteplus":
            known = catalog(step.get("service"))
            if known and step.get("action") not in known:
                warnings.append(f"step {sid}: {step.get('service')} {step.get('action')} is not in the "
                                "documented action list — check the name")

    return {"ok": not errors, "errors": errors, "warnings": warnings,
            "coverage": {"units": len(units), "cited": len(units) - len(missing), "missing": len(missing)}
            if have_inventory else None}
