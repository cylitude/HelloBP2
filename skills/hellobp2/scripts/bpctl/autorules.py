"""
autorules.py — Cloudflare features whose BytePlus form follows a fixed rule.

`scaffold.build` calls `apply` after it has written the delivery policies, so
that these come out the same whichever model plans the migration:

  redirects         dynamic redirects with a host and path scope the policy or
                    the Rules Engine can match (mapping.md, Redirects)
  header rules      zone-wide and per-host response and request header rules
                    that set a fixed value or remove a header (Header transforms)
  managed headers   Cloudflare's managed transforms with a fixed mapping
  Cloudflare-only   products and settings BytePlus has nothing for: decided
                    not_migrated with the playbook's reason

Anything that doesn't match one of these shapes exactly — another condition, a
computed value, a disabled rule — stays todo for the agent, as before.
"""

from __future__ import annotations

import copy
import json
import re
from urllib.parse import urlsplit

# Products and sections BytePlus has nothing for (mapping.md, "Unsupported" and
# section 7). section -> (reason, why)
CLOUDFLARE_ONLY = {
    "waiting_rooms": ("cloudflare_only", "BytePlus has no waiting room (virtual queue)"),
    "spectrum_apps": ("cloudflare_only", "BytePlus CDN proxies HTTP and HTTPS only; Spectrum's TCP/UDP "
                                         "proxying has no equivalent"),
    "page_shield": ("cloudflare_only", "BytePlus has no client-side script monitoring like Page Shield"),
    "cache_reserve": ("cloudflare_only", "BytePlus has no persistent cache tier like Cache Reserve"),
    "argo": ("cloudflare_only", "Argo Smart Routing and Tiered Cache are Cloudflare network features; "
                                "BytePlus routes to the origin its own way"),
    "argo_smart_routing": ("cloudflare_only", "Argo Smart Routing is a Cloudflare network feature; BytePlus "
                                              "routes to the origin its own way"),
    "argo_tiered_caching": ("cloudflare_only", "Tiered Cache is a Cloudflare network feature; BytePlus "
                                               "manages its own cache tiers"),
    "zaraz": ("cloudflare_only", "BytePlus has no edge tag manager like Zaraz"),
    "custom_hostnames": ("cloudflare_only", "Custom Hostnames (SSL for SaaS) have no BytePlus equivalent: each "
                                            "customer hostname would be its own CDN domain"),
    "regional_hostnames": ("cloudflare_only", "BytePlus has no Regional Services (data localisation): TLS is "
                                              "terminated wherever the visitor lands"),
    "leaked_credential_checks": ("cloudflare_only", "BytePlus WAF has no leaked-credential check"),
    "access_apps": ("cloudflare_only", "Cloudflare Access (Zero Trust) has no BytePlus CDN equivalent"),
    "snippets": ("out_of_scope", "Snippets are code; HelloBP migrates configuration, never code"),
    "workers_routes": ("out_of_scope", "Workers routes run code; HelloBP migrates configuration, never code"),
    "security_txt": ("out_of_scope", "security.txt is a served file, not a setting: serve it from the origin"),
    "api_shield": ("out_of_scope", "BytePlus WAF API protection is set up in the BytePlus console; HelloBP "
                                   "doesn't configure it"),
    "api_gateway_operations": ("out_of_scope", "BytePlus WAF API protection is set up in the BytePlus "
                                               "console; HelloBP doesn't configure it"),
    "dnssec": ("out_of_scope", "DNS stays on Cloudflare, so DNSSEC does too"),
    "email_routing": ("out_of_scope", "DNS and email stay on Cloudflare"),
    "email_routing_rules": ("out_of_scope", "DNS and email stay on Cloudflare"),
    "ddos_l7": ("cloudflare_only", "DDoS L7 overrides tune Cloudflare's own DDoS rules; BytePlus DDoS "
                                   "protection has no per-rule overrides"),
}
# Zone settings, when changed from Cloudflare's default, that BytePlus has no setting for.
UNSUPPORTED_SETTINGS = {
    "ciphers": "BytePlus sets TLS versions only, not cipher suites",
    "polish": "BytePlus has no automatic image optimisation like Polish",
    "mirage": "BytePlus has no Mirage (image loading for mobile)",
    "prefetch_preload": "BytePlus has no prefetch from Link headers",
    "0rtt": "BytePlus has no TLS 1.3 0-RTT setting",
    "early_hints": "BytePlus doesn't send 103 Early Hints",
    "automatic_https_rewrites": "BytePlus doesn't rewrite http:// links in pages",
    "email_obfuscation": "BytePlus doesn't rewrite pages to hide email addresses",
    "rocket_loader": "BytePlus doesn't rewrite pages' JavaScript loading",
    "server_side_exclude": "BytePlus doesn't rewrite pages for Server Side Excludes",
    "opportunistic_encryption": "BytePlus has no opportunistic encryption setting",
    "opportunistic_onion": "BytePlus has no Onion Routing",
    "pseudo_ipv4": "BytePlus has no Pseudo IPv4 header",
    "speed_brain": "BytePlus has no Speed Brain prefetching",
    "fonts": "BytePlus has no Cloudflare Fonts",
    "nel": "BytePlus has no Network Error Logging",
    "challenge_ttl": "BytePlus WAF challenges have no zone-wide passage TTL like Cloudflare's",
}
RE_DIFFERS = ("a Rules Engine rule, since the delivery policy's redirect matches exact paths only; the order "
              "in which BytePlus applies the Rules Engine and the delivery policy isn't checked at the edge yet")
SECURITY_HEADERS = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "SAMEORIGIN"),
                    ("Referrer-Policy", "same-origin"), ("X-XSS-Protection", "1; mode=block")]

_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_HOST_EQ = re.compile(r'http\.host\s+(?:eq|==)\s+"([^"]+)"')
_HOST_IN = re.compile(r'http\.host\s+in\s+\{((?:\s*"[^"]+"\s*)+)\}')
_PATH_EQ = re.compile(r'http\.request\.uri\.path\s+(?:eq|==)\s+"([^"]+)"')
_PATH_PREFIX = re.compile(r'starts_with\(\s*http\.request\.uri\.path\s*,\s*"([^"]+)"\s*\)')
_PATH_WILD = re.compile(r'http\.request\.uri\.path\s+wildcard\s+r?"([^"]+)"')
_CONCAT = re.compile(r'concat\(\s*"(https?)://([^"/]+)"\s*,\s*http\.request\.uri\.path\s*\)')


def _esc(text: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", text)


def _wrapped(text: str) -> bool:
    """Is the whole of `text` one parenthesised group?"""
    if not (text.startswith("(") and text.endswith(")")):
        return False
    depth = 0
    plain = _STRING.sub('""', text)
    for n, c in enumerate(plain):
        depth += c == "("
        depth -= c == ")"
        if depth == 0 and n < len(plain) - 1:
            return False
    return True


def _unwrap(text: str) -> str:
    text = text.strip()
    while _wrapped(text):
        text = text[1:-1].strip()
    return text


def _terms(expr: str):
    """The and-joined terms of a Cloudflare expression, or None when it uses or / not."""
    expr = _unwrap(expr)
    parts, cur, depth, i, quoted = [], "", 0, 0, False
    while i < len(expr):
        c = expr[i]
        if quoted:
            cur += c
            if c == "\\" and i + 1 < len(expr):
                cur += expr[i + 1]
                i += 2
                continue
            quoted = c != '"'
            i += 1
            continue
        if c == '"':
            quoted = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if depth == 0:
            m = re.match(r"\s+and\s+|\s*&&\s*", expr[i:])
            if m:
                parts.append(cur)
                cur, i = "", i + m.end()
                continue
        cur += c
        i += 1
    parts.append(cur)
    out = []
    for p in parts:
        p = _unwrap(p)
        if not p or re.search(r"\bor\b|\bnot\b|\|\||&&|!", _STRING.sub('""', p)):
            return None
        out.append(p)
    return out


def parse_scope(expr) -> dict | None:
    """{"hosts": set or None (every host), "path": (kind, value) or None} when the
    expression is only a host and/or one path test; None for anything else."""
    expr = str(expr or "").strip()
    if _unwrap(expr) == "true":
        return {"hosts": None, "path": None}
    terms = _terms(expr)
    if not terms:
        return None
    hosts, path = None, None
    for t in terms:
        m = _HOST_EQ.fullmatch(t)
        n = _HOST_IN.fullmatch(t)
        found = None
        if m or n:
            if hosts is not None:
                return None
            hosts = {m[1].lower()} if m else {s.strip('"').lower() for s in re.findall(r'"[^"]+"', n[1])}
            continue
        for kind, pattern in (("exact", _PATH_EQ), ("prefix", _PATH_PREFIX), ("wild", _PATH_WILD)):
            hit = pattern.fullmatch(t)
            if hit:
                found = (kind, hit[1])
                break
        if not found or path is not None or not found[1].startswith("/"):
            return None
        if found[0] == "wild" and "*" not in found[1]:
            found = ("exact", found[1])
        path = found
    return {"hosts": hosts, "path": path}


def parse_target(from_value: dict) -> dict | None:
    target = from_value.get("target_url") or {}
    if isinstance(target.get("value"), str):
        u = urlsplit(target["value"])
        if u.scheme not in ("http", "https") or not u.netloc or u.fragment:
            return None
        return {"scheme": u.scheme, "host": u.netloc.lower(), "path": u.path or "/", "query": u.query,
                "keep_path": False}
    m = _CONCAT.fullmatch(str(target.get("expression") or "").strip())
    if m:
        return {"scheme": m[1], "host": m[2].lower(), "path": None, "query": "", "keep_path": True}
    return None


def subrule(desc: str, action: str, params: list) -> dict:
    """One Rules Engine sub-rule, unconditional (the template is the host's own)."""
    return {"Desc": str(desc)[:100],
            "IfBlock": {"Condition": {"IsGroup": False, "Condition": {"Object": "always"}},
                        "Actions": [{"Action": action, "Groups": [{"Dimension": action, "GroupParameters": [
                            {"Parameters": [{"Name": n, "Values": [str(v)]} for n, v in params]}]}]}],
                        "SubRules": []},
            "ElseBlock": {"Actions": [], "SubRules": []}}


def map_redirect(rule: dict) -> dict | None:
    """Where a Cloudflare dynamic redirect goes, or None when it needs judgment."""
    if rule.get("enabled") is False or rule.get("action") != "redirect":
        return None
    fv = (rule.get("action_parameters") or {}).get("from_value") or {}
    scope, target = parse_scope(rule.get("expression")), parse_target(fv)
    if not scope or not target:
        return None
    code = str(fv.get("status_code") or 301)
    keep_query = bool(fv.get("preserve_query_string"))
    kind, value = scope["path"] or ("all", None)
    if target["query"] and (keep_query or kind != "exact"):
        return None
    label = str(rule.get("description") or rule.get("id") or "redirect")
    if kind == "exact":
        path = value if target["keep_path"] else target["path"]
        action = {"RedirectCode": code, "SourcePath": value, "TargetProtocol": target["scheme"],
                  "TargetHost": target["host"],
                  "TargetPath": path + (f"?{target['query']}" if target["query"] else ""),
                  "TargetQueryComponents": {"Action": "include" if keep_query else "exclude", "Value": "*"}}
        return {"where": "policy", "hosts": scope["hosts"], "field": {"RedirectionAction": action},
                "byteplus": f"RedirectionRewrite {value} → {target['scheme']}://{target['host']}{path} ({code})",
                "differs": "the target's fixed query goes into TargetPath, which BytePlus may encode; check the "
                           "Location header after the run" if target["query"] else ""}
    body = {"all": ".*", "prefix": _esc(value or "") + ".*",
            "wild": ".*".join(_esc(p) for p in str(value).split("*"))}[kind]
    source, path = (f"^({body})$", "$1") if target["keep_path"] else (f"^{body}$", target["path"])
    params = [("source_path", source), ("target_path", path), ("status_code", code),
              ("protocol", target["scheme"]), ("target_host", target["host"]),
              ("target_query_action", "include_all" if keep_query else "exclude_all")]
    differs = RE_DIFFERS + ("; Cloudflare's wildcard ignores case, the BytePlus regex doesn't"
                            if kind == "wild" else "")
    return {"where": "rules_engine", "hosts": scope["hosts"],
            "subrule": subrule(f"Cloudflare redirect: {label}", "redirect_request", params),
            "byteplus": f"Rules Engine redirect_request {source} → {target['scheme']}://{target['host']}{path} "
                        f"({code})", "differs": differs}


def map_header_rule(rule: dict, key: str) -> dict | None:
    """A header rule the delivery policy takes as it is: zone-wide or per host,
    each header set to a fixed value or removed."""
    if rule.get("enabled") is False or rule.get("action") != "rewrite":
        return None
    headers = (rule.get("action_parameters") or {}).get("headers")
    scope = parse_scope(rule.get("expression"))
    if not isinstance(headers, dict) or not headers or not scope or scope["path"]:
        return None
    instances = []
    for name, op in headers.items():
        op = op if isinstance(op, dict) else {}
        if op.get("operation") == "set" and isinstance(op.get("value"), str) and "expression" not in op:
            instances.append({"Action": "set", "Key": name, "ValueType": "constant", "Value": op["value"]})
        elif op.get("operation") == "remove":
            instances.append({"Action": "delete", "Key": name})
        else:
            return None
    return {"hosts": scope["hosts"], "key": key,
            "entry": [{f"{key}Action": {f"{key}Instances": instances}}],
            "byteplus": f"{key} on the hosts' delivery policies: " + ", ".join(
                f"{i['Action']} {i['Key']}" for i in instances)}


def _rules_of(root, inv, phase):
    from .check import _rules, section
    holder = {"x": (inv.get("rulesets_by_phase") or {}).get(phase)}
    return _rules(section(root, holder, "x")) if holder["x"] is not None else []


def apply(root, inv: dict, zone: str, units: list, settings: dict, plan_hosts: list, steps: list,
          payloads: dict, decisions: dict) -> None:
    """Decide the fixed-rule features, adding to the policies' payloads and the steps."""
    from .scaffold import _label, add_policy_field, attach_rules

    hosts = list(plan_hosts)
    in_plan = set(hosts)

    def policy(host):
        return payloads.get(f"payloads/p-{_label(host, zone)}.json")

    def targets(scope_hosts):
        if scope_hosts is None:
            return hosts
        return sorted(scope_hosts) if scope_hosts <= in_plan else None

    # Cloudflare-only products and sections, and unsupported settings.
    for unit in units:
        section = str(unit.get("section") or "")
        key = section[len("account_"):] if section.startswith("account_") else section
        if unit.get("kind") == "setting" and unit["ref"] in UNSUPPORTED_SETTINGS:
            decisions[unit["ref"]] = {"status": "not_migrated", "reason": "no_equivalent", "steps": [],
                                      "why": UNSUPPORTED_SETTINGS[unit["ref"]], "byteplus": ""}
        elif key in CLOUDFLARE_ONLY and unit.get("kind") != "host":
            reason, why = CLOUDFLARE_ONLY[key]
            decisions[unit["ref"]] = {"status": "not_migrated", "reason": reason, "steps": [], "why": why,
                                      "byteplus": ""}
        elif section == "client_certificates":
            certs = _client_certs(root, inv)
            if certs and all(str((c.get("certificate_authority") or {}).get("id") or "").startswith("cf")
                             or "cloudflare" in str((c.get("certificate_authority") or {}).get("name") or "").lower()
                             for c in certs):
                decisions[unit["ref"]] = {
                    "status": "not_migrated", "reason": "cloudflare_only", "steps": [], "byteplus": "",
                    "why": "the client certificates were issued by Cloudflare's managed CA, which nothing "
                           "outside Cloudflare can verify: the clients need new certificates from the "
                           "customer's own CA before BytePlus can require them"}

    if not hosts:
        return

    # Redirects.
    for rule in _rules_of(root, inv, "http_request_dynamic_redirect"):
        mapped = map_redirect(rule)
        rid = rule.get("id")
        on = targets(mapped["hosts"]) if mapped else None
        if not mapped or not rid or not on:
            continue
        if mapped["where"] == "policy":
            sids = [add_policy_field(policy(h), "RedirectionRewrite",
                                     {"Switch": True, "RedirectionRule": [copy.deepcopy(mapped["field"])]},
                                     f"p-{_label(h, zone)}") for h in on]
            status = "approximate" if mapped["differs"] else "migrated"
        else:
            sids = []
            try:
                for h in on:
                    sids += attach_rules(steps, payloads, h, zone, [mapped["subrule"]])
            except ValueError:
                continue
            status = "approximate"
        decisions[rid] = {"status": status, "steps": sorted(set(sids)), "hosts": on,
                          "byteplus": mapped["byteplus"] + f" on {', '.join(on)}", "why": "",
                          **({"differs": mapped["differs"]} if mapped["differs"] else {})}

    # Header rules.
    for phase, key in (("http_response_headers_transform", "ResponseHeader"),
                       ("http_request_late_transform", "RequestHeader")):
        for rule in _rules_of(root, inv, phase):
            mapped = map_header_rule(rule, key)
            rid = rule.get("id")
            on = targets(mapped["hosts"]) if mapped else None
            if not mapped or not rid or not on:
                continue
            sids = [add_policy_field(policy(h), key, mapped["entry"], f"p-{_label(h, zone)}") for h in on]
            decisions[rid] = {"status": "migrated", "steps": sorted(set(sids)), "hosts": on,
                              "byteplus": mapped["byteplus"], "why": ""}

    # Managed transforms.
    for unit in units:
        if unit.get("kind") != "managed header":
            continue
        ref = unit["ref"]
        if ref == "add_security_headers":
            entry = [{"ResponseHeaderAction": {"ResponseHeaderInstances": [
                {"Action": "set", "Key": k, "ValueType": "constant", "Value": v} for k, v in SECURITY_HEADERS]}}]
            sids = [add_policy_field(policy(h), "ResponseHeader", entry, f"p-{_label(h, zone)}") for h in hosts]
            decisions[ref] = {"status": "approximate", "steps": sorted(set(sids)), "hosts": hosts, "why": "",
                              "byteplus": "ResponseHeader on every delivery policy: " + ", ".join(
                                  f"{k}: {v}" for k, v in SECURITY_HEADERS),
                              "differs": "BytePlus sets them on every response; Cloudflare adds them only when "
                                         "the origin hasn't sent them"}
        elif ref in ("remove_x-powered-by_header", "remove_x_powered_by_header"):
            entry = [{"ResponseHeaderAction": {"ResponseHeaderInstances": [
                {"Action": "delete", "Key": "X-Powered-By"}]}}]
            sids = [add_policy_field(policy(h), "ResponseHeader", entry, f"p-{_label(h, zone)}") for h in hosts]
            decisions[ref] = {"status": "migrated", "steps": sorted(set(sids)), "hosts": hosts, "why": "",
                              "byteplus": "ResponseHeader delete X-Powered-By on every delivery policy"}
        elif ref == "add_visitor_location_headers":
            decisions[ref] = {"status": "not_migrated", "reason": "out_of_scope", "steps": [], "byteplus": "",
                              "why": "BytePlus has no country or city variable for headers; it would need custom "
                                     "code"}
        elif ref == "remove_visitor_ip_headers":
            decisions[ref] = {"status": "not_migrated", "reason": "no_equivalent", "steps": [], "byteplus": "",
                              "why": "BytePlus always adds X-Real-IP and X-Forwarded-For to origin requests"}


def _client_certs(root, inv) -> list:
    from .check import section
    certs = section(root, inv, "client_certificates")
    if isinstance(certs, dict):
        certs = certs.get("client_certificates") or certs.get("result") or []
    return [c for c in certs if isinstance(c, dict)] if isinstance(certs, list) else []
