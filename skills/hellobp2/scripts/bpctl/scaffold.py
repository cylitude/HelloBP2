"""
scaffold.py — the part of a migration plan that follows fixed rules.

`draft` calls `build` to write, for every proxied host the playbook says moves,
the steps and payloads it always gets (mapping.md sections 1 and 4, ssl.md,
plan-format.md "Step templates"):

  certificates  free Let's Encrypt orders, their validation records, the waits
  encryption    one encryption policy from the zone's TLS settings
  per host      a delivery policy (origin, origin protocol, IPv6, WebSocket,
                timeout, compression, zone-wide cache and nosniff), its lock,
                AddTemplateDomain, and HTTPS on once the certificate is issued
  WAF           the hosts put in WAF, when the zone has security rules

and decides the report items those steps carry. Everything that needs judgment
— each rule, product and setting without a fixed field — stays todo for the
agent, which adds a host's own rules to its policy with `add_to_policy`.

Every host gets its own delivery policy: a policy applies to every domain on
it, so this is always exactly the host's own configuration.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

REGION = "outside_chinese_mainland"
# Cloudflare's default cacheable file types (mapping.md, zone-wide cache settings).
CF_CACHEABLE = ("7z;avi;avif;apk;bin;bmp;bz2;class;css;csv;doc;docx;dmg;ejs;eot;eps;exe;flac;gif;gz;ico;"
                "iso;jar;jpeg;jpg;js;mid;midi;mkv;mp3;mp4;ogg;otf;pdf;pict;pls;png;ppt;pptx;ps;rar;svg;"
                "svgz;swf;tar;tif;tiff;ttf;webm;webp;woff;woff2;xls;xlsx;zip;zst")
TLS = ["tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3"]
WAF_SECTIONS = {"http_request_firewall_custom", "http_ratelimit", "http_request_firewall_managed",
                "access_rules", "account_access_rules", "lockdowns", "ua_rules", "bot_management",
                "account_http_request_firewall_custom", "account_http_ratelimit",
                "account_http_request_firewall_managed"}
# Policy fields that are one setting each: a rule replaces them. Every other
# field is a rule list (or holds one) and the host's rules are added to it.
REPLACE = {"Title", "Message", "Origin", "OriginProtocol", "OriginHost", "OriginSni", "OriginCertCheck",
           "IPv6", "Websocket", "Timeout", "Compression", "ServerSentEvent", "OfflineCache"}
FIRST_MATCH = {"Cache", "BrowserCache"}     # host rules go before the zone-wide ones
HEADERS = {"ResponseHeader": ("ResponseHeaderAction", "ResponseHeaderInstances"),
           "RequestHeader": ("RequestHeaderAction", "RequestHeaderInstances")}


def _merge_headers(key: str, base: list, add: list) -> list:
    """Header rules with the same condition (or none) share one entry, as BytePlus shows them."""
    action, inst = HEADERS[key]
    out = copy.deepcopy(base)
    for entry in add:
        twin = next((e for e in out if e.get("Condition") == entry.get("Condition")), None)
        if twin is None:
            out.append(copy.deepcopy(entry))
            continue
        have = twin.setdefault(action, {}).setdefault(inst, [])
        for header in (entry.get(action) or {}).get(inst) or []:
            have[:] = [h for h in have if h.get("Key", "").lower() != str(header.get("Key", "")).lower()]
            have.append(copy.deepcopy(header))
    return out


class ScaffoldError(ValueError):
    pass


def _on(value) -> bool:
    return str(value).lower() in ("on", "true", "1", "yes", "zrt")


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "-", text)


def _label(host: str, zone: str) -> str:
    if host == zone:
        return "apex"
    short = host[: -len(zone) - 1] if host.endswith("." + zone) else host
    return _slug(short.replace("*", "wildcard").replace(".", "-"))


def _caa(records: list) -> dict:
    """name -> [(tag, value)] for every CAA record."""
    out = {}
    for rec in records:
        if rec.get("type") != "CAA":
            continue
        data = rec.get("data") or {}
        tag, value = data.get("tag"), data.get("value")
        if not tag:
            parts = str(rec.get("content") or "").split(None, 2)
            if len(parts) == 3:
                tag, value = parts[1], parts[2]
        if tag:
            out.setdefault(rec["name"].lower(), []).append((tag.lower(), str(value or "").strip('"').lower()))
    return out


def caa_allows(name: str, wildcard: bool, caa: dict, zone: str) -> tuple:
    """(allowed, where): ssl.md "Check CAA before ordering", closest name with records."""
    probe = name[2:] if name.startswith("*.") else name
    while True:
        if probe in caa:
            recs = caa[probe]
            issuewild = [v for t, v in recs if t == "issuewild"]
            if wildcard and issuewild:
                return any(v.startswith("letsencrypt.org") for v in issuewild), probe
            return any(t == "issue" and v.startswith("letsencrypt.org") for t, v in recs), probe
        if probe == zone or "." not in probe:
            return True, None
        probe = probe.split(".", 1)[1]


def _records(root: Path, inv: dict) -> list:
    from .check import section
    value = section(root, inv, "dns_records")
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


_HOSTS_IN = re.compile(r'http\.host\s+(?:eq|==)\s+"([^"]+)"|http\.host\s+in\s+\{([^}]*)\}')


def _client_cert_hosts(root: Path, inv: dict) -> set:
    """Hosts a Cloudflare security rule lets in only with a verified client
    certificate (cf.tls_client_auth…): mTLS enforced by a rule rather than by a
    hostname association."""
    from .check import _rules, section
    out = set()
    phases = inv.get("rulesets_by_phase") or {}
    for phase in ("http_request_firewall_custom",):
        if phase not in phases:
            continue
        for rule in _rules(section(root, {"x": phases[phase]}, "x")):
            expr = str(rule.get("expression") or "")
            if rule.get("enabled") is False or "cf.tls_client_auth" not in expr or \
                    rule.get("action") not in ("block", "challenge", "js_challenge", "managed_challenge"):
                continue
            for one, many in _HOSTS_IN.findall(expr):
                out |= {one.lower()} if one else {h.lower() for h in re.findall(r'"([^"]+)"', many)}
    return out


def _hold(host: str, rec: dict, root: Path, inv: dict, worker_mail: set):
    """(reason, why) when the playbook keeps this host off BytePlus by default."""
    from .check import section
    content = str(rec.get("content") or "").lower().rstrip(".")
    assoc = section(root, inv, "hostname_associations")
    mtls = set((assoc or {}).get("hostnames") or []) if isinstance(assoc, dict) else set()
    if host in mtls or host in _client_cert_hosts(root, inv):
        return ("needs_person", "Cloudflare checks client certificates (mTLS) on this host, and BytePlus "
                "can't verify certificates from Cloudflare's managed CA; creating the domain would open it "
                "to everyone (mapping.md, Approximate). Its rules stay with it.")
    apps = section(root, inv, "access_apps")
    for app in apps if isinstance(apps, list) else []:
        domain = str((app or {}).get("domain") or "").split("/")[0].lower()
        if domain and domain == host:
            return ("needs_person", "Cloudflare Access protects this host; BytePlus has no equivalent, and "
                    "creating the domain would open it to everyone.")
    if content.endswith(".pages.dev"):
        return ("out_of_scope", f"a Cloudflare Pages project ({content}): the site's code stays on "
                "Cloudflare. If the user wants it, a CDN domain in front of that address is possible "
                "(mapping.md, Workers / Pages placeholders).")
    if content.endswith(".workers.dev"):
        return ("out_of_scope", f"a Cloudflare Worker ({content}): its code can't move as configuration.")
    if rec.get("type") == "AAAA" and content in ("100::", "100::0"):
        mail = " It also receives Email Routing for a Worker." if host in worker_mail else ""
        return ("out_of_scope", "AAAA 100:: is the address Cloudflare gives a Worker custom domain, so a "
                f"Worker serves this host and its code can't move as configuration.{mail} If nothing is "
                "attached, the user can ask to carry the placeholder 1:1.")
    return None


def _hosts(root: Path, inv: dict, zone: str) -> tuple:
    """Proxied hosts → (plan, held, already). plan: host -> origin facts."""
    from .check import section
    records = _records(root, inv)
    by_name = {}
    for rec in records:
        if rec.get("type") in ("A", "AAAA", "CNAME"):
            by_name.setdefault(rec["name"].lower(), []).append(rec)
    on_bp = {str(d.get("Domain") or "").lower() for d in ((inv.get("byteplus") or {}).get("cdn_domains") or [])}
    worker_mail = set()
    rules = section(root, inv, "email_routing_rules")
    for rule in rules if isinstance(rules, list) else []:
        if any(a.get("type") == "worker" for a in rule.get("actions") or []):
            for m in rule.get("matchers") or []:
                if "@" in str(m.get("value") or ""):
                    worker_mail.add(str(m["value"]).split("@", 1)[1].lower())

    plan, held, already = {}, {}, {}
    for name in sorted(by_name, key=lambda n: (n != zone, n)):
        recs = [r for r in by_name[name] if r.get("proxied")]
        if not recs:
            continue
        if name in on_bp:
            already[name] = "already a BytePlus CDN domain on this account"
            continue
        a = next((r for r in recs if r["type"] in ("A", "CNAME")), recs[0])
        aaaa = next((r for r in recs if r["type"] == "AAAA"), None)
        hold = _hold(name, a, root, inv, worker_mail)
        if hold:
            held[name] = hold
            continue
        # A proxied CNAME to another proxied name here: use that name's origin (mapping.md §1).
        seen, cur, via = {name}, a, None
        while cur["type"] == "CNAME":
            target = str(cur.get("content") or "").lower().rstrip(".")
            nxt = [r for r in by_name.get(target, []) if r.get("proxied") and r["type"] in ("A", "CNAME")]
            if not nxt or target in seen:
                break
            seen.add(target)
            via, cur = target, nxt[0]
        content = str(cur.get("content") or "").rstrip(".")
        notes = []
        if via:
            notes.append(f"Cloudflare points this host at {via}; it uses that host's origin {content}, "
                         "since the in-zone name would loop back into BytePlus once DNS moves.")
        if content in ("192.0.2.1",):
            notes.append("192.0.2.1 is Cloudflare's placeholder origin for hosts that only redirect; it is "
                         "carried 1:1, so requests no rule answers fail as they do on Cloudflare.")
        if aaaa is not None and a is not aaaa:
            notes.append(f"Also has an AAAA origin {aaaa.get('content')}: outside the Chinese mainland "
                         "BytePlus fetches origins over IPv4 only, so the IPv6 origin is not used.")
        plan[name] = {"address": content, "instance": "domain" if cur["type"] == "CNAME" else "ip",
                      "notes": notes}
    return plan, held, already


def _certificates(hosts: list, zone: str, caa: dict) -> tuple:
    """[(cert name, wildcard, hosts)] to order, and {host: why} for those that can't get one."""
    groups, blocked = {}, {}
    parents = {}
    for h in hosts:
        if h != zone and not h.startswith("*."):
            parents.setdefault(h.split(".", 1)[1], []).append(h)
    for h in hosts:
        if h == zone:
            key, wild = zone, False
        elif h.startswith("*."):
            key, wild = h, True
        else:
            parent = h.split(".", 1)[1]
            if parent == zone or len(parents[parent]) > 1:
                key, wild = f"*.{parent}", True
            else:
                key, wild = h, False
        groups.setdefault((key, wild), []).append(h)
    orders = []
    for (name, wild), members in groups.items():
        ok, where = caa_allows(name, wild, caa, zone)
        if ok:
            orders.append((name, wild, members))
        else:
            for h in members:
                blocked[h] = (f"the CAA records at {where} don't allow Let's Encrypt, so BytePlus can't issue "
                              f"a free certificate for {name}. BytePlus binds the encryption policy only "
                              "together with a certificate. To unblock: upload a certificate, or add "
                              f"0 {'issuewild' if wild else 'issue'} \"letsencrypt.org\" at {where}")
    return orders, blocked


def _tls_versions(settings: dict) -> list:
    minimum = str(settings.get("min_tls_version") or "1.0")
    start = {"1.0": 0, "1.1": 1, "1.2": 2, "1.3": 3}.get(minimum, 0)
    versions = TLS[start:]
    if not _on(settings.get("tls_1_3", "on")) and len(versions) > 1:
        versions = [v for v in versions if v != "tlsv1.3"]
    return versions


def build(root: Path, inv: dict, zone: str, settings: dict, units: list) -> dict:
    """Steps, payload files and report decisions for the fixed-rule part of the plan."""
    plan, held, already = _hosts(root, inv, zone)
    caa = _caa(_records(root, inv))
    hosts = list(plan)
    orders, blocked = _certificates(hosts, zone, caa)
    ws = _on(settings.get("websockets"))
    try:
        read_timeout = int(settings.get("proxy_read_timeout") or 100)
    except (TypeError, ValueError):
        read_timeout = 100
    ssl = str(inv.get("ssl_mode") or settings.get("ssl") or "full").lower()
    flags = (inv.get("byteplus") or {}).get("feature_flags") or {}
    hsts = ((settings.get("security_header") or {}).get("strict_transport_security") or {}) \
        if isinstance(settings.get("security_header"), dict) else {}
    zslug = _slug(zone)
    steps, payloads, decisions, host_rows = [], {}, {}, []
    cert_step = {}

    # Certificates: orders and validation records first, waits after the policies.
    for n, (name, wild, members) in enumerate(orders, 1):
        cid = f"c{n:02d}"
        steps += [
            {"id": cid, "stage": "certificates", "what": f"Order the free certificate {name}",
             "service": "certificate", "action": "CertificateAddFreeInstance",
             "body": {"plan": f"lets_encrypt_{'wildcard' if wild else 'standard'}_dv",
                      "ssl": {"common_name": name, "order_validation_type": "dns_txt", "san": [name],
                              "certificate": {"csr": "", "private_key": "", "key_type": "rsa"}}}},
            {"id": f"{cid}-dcv", "stage": "certificates", "what": f"Get the validation record for {name}",
             "service": "certificate", "action": "CertificateGetDcvParam", "query": {"instance_id": f"{{{{{cid}.Result}}}}"}},
            {"id": f"{cid}-txt", "stage": "certificates", "what": f"Publish {name}'s validation record in Cloudflare DNS",
             "kind": "cloudflare", "method": "POST", "path": "/zones/{{zone_id}}/dns_records",
             "body": {"type": "TXT", "name": f"{{{{{cid}-dcv.Result.domains_to_be_validated.0.validation_domain}}}}",
                      "content": f"{{{{{cid}-dcv.Result.domains_to_be_validated.0.value}}}}", "ttl": 60,
                      "comment": "BytePlus certificate validation (HelloBP); safe to delete once issued"}},
        ]
        for h in members:
            cert_step[h] = cid

    # Encryption policy, when any host can get a certificate.
    tls = _tls_versions(settings)
    if cert_step:
        https = {"HTTP2": _on(settings.get("http2", "on")) and not ws, "OCSP": True, "TlsVersion": tls}
        if _on(settings.get("always_use_https")):
            https["ForcedRedirect"] = {"EnableForcedRedirect": True, "StatusCode": "301"}
        if hsts.get("enabled"):
            https["Hsts"] = {"Switch": True, "Ttl": int(hsts.get("max_age") or 0),
                             "Subdomain": "include" if hsts.get("include_subdomains") else "exclude"}
        cipher = {"Title": f"encryption-{zslug}", "Message": f"Encryption policy migrated from Cloudflare - {zone}",
                  "HTTPS": https}
        if _on(settings.get("http3")):
            cipher["Quic"] = {"Switch": True}
        payloads["payloads/enc.json"] = cipher
        steps += [
            {"id": "enc", "stage": "policies", "what": "Create the encryption policy", "service": "cdn",
             "action": "CreateCipherTemplate", "body_file": "payloads/enc.json",
             "readback": {"service": "cdn", "action": "DescribeCipherTemplate",
                          "body": {"TemplateId": "{{enc.Result.TemplateId}}"}}},
            {"id": "enc-lock", "stage": "policies", "what": "Lock the encryption policy", "service": "cdn",
             "action": "LockTemplate", "body": {"TemplateId": "{{enc.Result.TemplateId}}"}},
        ]

    # One delivery policy per host.
    nosniff = bool(hsts.get("nosniff"))
    cache_level = str(settings.get("cache_level") or "")
    edge_ttl = settings.get("edge_cache_ttl")
    for h in hosts:
        info, lab = plan[h], _label(h, zone)
        pid, title = f"p-{lab}", f"policy-{_slug(h)}"
        body = {"Title": title, "Message": f"Migrated from Cloudflare - {zone} ({h})",
                "Origin": [{"OriginAction": {"OriginLines": [{
                    "Address": info["address"], "InstanceType": info["instance"], "OriginType": "primary",
                    "HttpPort": "80", "HttpsPort": "443", "Weight": "100"}]}}],
                "OriginProtocol": "https" if ssl in ("full", "strict") else "http",
                "IPv6": {"Switch": _on(settings.get("ipv6"))}}
        if ssl == "strict" and flags.get("OriginCertCheck"):
            body["OriginCertCheck"] = {"Switch": True}
        if ws:
            body["Websocket"] = {"Switch": True, "Timeout": min(max(read_timeout, 1), 300)}
        if read_timeout != 100:
            body["Timeout"] = {"Switch": True, "TimeoutRules": [{"TimeoutAction": {
                "HttpTimeout": read_timeout, "TcpTimeout": 2}}]}
        if _on(settings.get("brotli")):
            body["Compression"] = {"Switch": True, "CompressionRules": [{"CompressionAction": {
                "CompressionType": ["gzip", "br"], "CompressionFormat": "default", "CompressionTarget": "*"}}]}
        if cache_level == "aggressive" and edge_ttl:
            body["Cache"] = [{"CacheAction": {"Action": "cache", "DefaultPolicy": "origin_first",
                                              "Ttl": int(edge_ttl)},
                              "Condition": {"Connective": "OR", "ConditionRule": [{
                                  "Object": "filetype", "Operator": "match", "Type": "url",
                                  "Value": CF_CACHEABLE}]}}]
        if _on(settings.get("always_online")):
            body["OfflineCache"] = {"Switch": True, "Object": "request_error,error_code", "StatusCode": "502;504"}
        if nosniff:
            body["ResponseHeader"] = [{"ResponseHeaderAction": {"ResponseHeaderInstances": [{
                "Action": "set", "Key": "X-Content-Type-Options", "ValueType": "constant", "Value": "nosniff"}]}}]
        payloads[f"payloads/{pid}.json"] = body
        steps += [
            {"id": pid, "stage": "policies", "what": f"Create the delivery policy for {h}", "hosts": [h],
             "service": "cdn", "action": "CreateServiceTemplate", "body_file": f"payloads/{pid}.json",
             "readback": {"service": "cdn", "action": "DescribeServiceTemplate",
                          "body": {"TemplateId": f"{{{{{pid}.Result.TemplateId}}}}"}}},
            {"id": f"{pid}-lock", "stage": "policies", "what": f"Lock {h}'s delivery policy", "service": "cdn",
             "action": "LockTemplate", "body": {"TemplateId": f"{{{{{pid}.Result.TemplateId}}}}"}},
            {"id": f"d-{lab}", "stage": "domains", "what": f"Add {h}", "hosts": [h], "service": "cdn",
             "action": "AddTemplateDomain",
             "body": {"Domain": h, "ServiceTemplateId": f"{{{{{pid}.Result.TemplateId}}}}",
                      "ServiceRegion": REGION, "HTTPSSwitch": "off"}},
        ]
        host_rows.append({"host": h, "origin": info["address"], "policy": title,
                          "steps": [pid, f"{pid}-lock", f"d-{lab}"] + ([f"h-{lab}"] if h in cert_step else [])})

    # Waits, then HTTPS on.
    for n, (name, wild, members) in enumerate(orders, 1):
        cid = f"c{n:02d}"
        steps.append({"id": f"{cid}-wait", "stage": "certificates", "what": f"Wait for {name} to be issued",
                      "kind": "wait", "poll": {"service": "certificate", "action": "CertificateGetInstance",
                                               "query": {"instance_id": f"{{{{{cid}.Result}}}}"}},
                      "until": {"path": "Result.content.0.order_status", "equals": 300},
                      "after": [f"{cid}-txt"], "timeout_s": 3600, "interval_s": 60})
    for h in hosts:
        if h not in cert_step:
            continue
        lab = _label(h, zone)
        steps.append({"id": f"h-{lab}", "stage": "https", "what": f"HTTPS on for {h}", "hosts": [h],
                      "service": "cdn", "action": "UpdateTemplateDomain",
                      "body": {"Domains": [h], "ServiceTemplateId": f"{{{{p-{lab}.Result.TemplateId}}}}",
                               "CipherTemplateId": "{{enc.Result.TemplateId}}",
                               "CertId": f"{{{{{cert_step[h]}.Result}}}}", "HTTPSSwitch": "on",
                               "ServiceRegion": REGION}})

    # WAF, when the zone has security rules to carry.
    waf = hosts and any(u.get("section") in WAF_SECTIONS for u in units)
    if waf:
        steps.append({"id": "waf-on", "stage": "waf", "what": f"Put the {len(hosts)} CDN domains behind WAF (billed)",
                      "region": "byteplus-global", "pace_s": 2, "service": "waf",
                      "action": "CreateVolcWafServicesByBytePlusCDN",
                      "body": {"ProjectName": "", "ProjectFollow": 1, "TLSEnable": 0,
                               "TLSFieldsConfig": {"HeadersConfig": {"Enable": 0}}, "Domains": hosts}})

    # Rules whose BytePlus form follows a fixed rule (redirects, header rules,
    # managed headers) and Cloudflare-only features: decided the same way for
    # every model (autorules.py).
    from . import autorules
    autorules.apply(root, inv, zone, units, settings, hosts, steps, payloads, decisions)

    # Report decisions for what these steps carry.
    policy_steps = [s["id"] for s in steps if s.get("action") == "CreateServiceTemplate"]
    https_steps = [s["id"] for s in steps if s["id"].startswith("h-")]
    tls_steps = (["enc"] + https_steps) if cert_step else []
    for h, info in plan.items():
        row = next(r for r in host_rows if r["host"] == h)
        why = "" if h in cert_step else f"HTTPS can't be switched on yet: {blocked.get(h, 'no certificate')}"
        decisions[h] = {"status": "migrated", "hosts": [h], "steps": row["steps"],
                        "byteplus": f"CDN domain {h} on its own delivery policy {row['policy']} (origin "
                                    f"{info['address']})", "why": why, "notes": " ".join(info["notes"])}
    for h, (reason, why) in held.items():
        decisions[h] = {"status": "not_migrated", "reason": reason, "hosts": [h], "steps": [], "why": why,
                        "byteplus": "no CDN domain"}
    for h, why in already.items():
        decisions[h] = {"status": "not_migrated", "reason": "already_there", "hosts": [h], "steps": [],
                        "why": why, "byteplus": "left as it is"}
    if hosts:
        tls_decision = ({"status": "migrated", "steps": tls_steps} if cert_step else
                        {"status": "not_migrated", "reason": "needs_person", "steps": [],
                         "why": next(iter(blocked.values()), "no certificate can be issued")})
        if blocked and cert_step:
            tls_decision["notes"] = "Not on " + ", ".join(sorted(blocked)) + ": " + next(iter(blocked.values()))
        fixed = {
            "ssl": {"status": "migrated", "steps": policy_steps,
                    "byteplus": f"OriginProtocol {'https' if ssl in ('full', 'strict') else 'http'} on every policy"
                                + ("" if ssl != "strict" else
                                   (", OriginCertCheck on" if flags.get("OriginCertCheck") else ""))},
            "ipv6": {"status": "migrated", "steps": policy_steps, "byteplus": "IPv6 on every delivery policy"},
            "brotli": {"status": "migrated", "steps": policy_steps,
                       "byteplus": "Compression gzip + br on every delivery policy"},
            "websockets": {"status": "migrated", "steps": policy_steps + (["enc"] if cert_step else []),
                           "byteplus": f"Websocket on (timeout {min(max(read_timeout, 1), 300)} s); HTTP/2 is off "
                                       "in the encryption policy, which WebSocket needs"},
            "min_tls_version": dict(tls_decision, byteplus=f"HTTPS.TlsVersion {', '.join(tls)}"),
            "tls_1_3": dict(tls_decision, byteplus="tlsv1.3 in HTTPS.TlsVersion"),
            "http3": dict(tls_decision, byteplus="Quic on in the encryption policy"),
            "always_use_https": dict(tls_decision, byteplus="HTTPS.ForcedRedirect 301"),
        }
        if ssl == "strict" and not flags.get("OriginCertCheck"):
            fixed["ssl"] = {"status": "approximate", "steps": policy_steps, "byteplus": "OriginProtocol https",
                            "differs": "BytePlus doesn't verify the origin's certificate: OriginCertCheck is "
                                       "not enabled on this account (ask BytePlus to enable it)",
                            "flag": "OriginCertCheck"}
        if hsts.get("enabled") or nosniff:
            parts = []
            if hsts.get("enabled"):
                parts.append(f"HSTS max-age {hsts.get('max_age')} in the encryption policy")
            if nosniff:
                parts.append("X-Content-Type-Options: nosniff on every delivery policy")
            sh = dict(tls_decision) if hsts.get("enabled") else {"status": "migrated", "steps": []}
            sh["steps"] = sorted(set(sh.get("steps", []) + (policy_steps if nosniff else [])))
            sh["byteplus"] = "; ".join(parts)
            if hsts.get("preload") and sh.get("status") == "migrated":
                sh.update(status="approximate", differs="BytePlus HSTS has no preload directive")
            fixed["security_header"] = sh
        if cache_level == "aggressive" and edge_ttl:
            fixed["cache_level"] = {"status": "migrated", "steps": policy_steps,
                                    "byteplus": f"Cache rule on Cloudflare's default cacheable file types: follow "
                                                f"the origin, {edge_ttl} s when it sends no cache headers"}
        for name, d in fixed.items():
            if _on_or_set(settings.get(name)):
                decisions[name] = d
        extra = []
        if ws and _on(settings.get("http2", "on")) and cert_step:
            extra.append({"ref": "http2", "feature": "HTTP/2 to visitors", "status": "approximate",
                          "cloudflare_refs": ["http2"], "hosts": ["all"], "steps": ["enc"],
                          "byteplus": "HTTPS.HTTP2 off", "why": "",
                          "differs": "WebSocket needs HTTP/1.1, so visitors get HTTP/1.1 or HTTP/3 instead of HTTP/2"})
        if read_timeout != 100:
            extra.append({"ref": "proxy_read_timeout", "feature": f"Proxy read timeout {read_timeout} s",
                          "status": "migrated", "cloudflare_refs": ["proxy_read_timeout"], "hosts": ["all"],
                          "steps": policy_steps, "byteplus": f"Timeout HttpTimeout {read_timeout}, TcpTimeout 2",
                          "why": ""})
    else:
        extra = []
    return {"steps": steps, "payloads": payloads, "decisions": decisions, "extra_items": extra,
            "hosts": host_rows, "held": sorted(held), "already": sorted(already),
            "certificates": [o[0] for o in orders], "blocked": sorted(blocked), "waf": bool(waf)}


def _on_or_set(value) -> bool:
    if isinstance(value, dict):
        return bool(value)
    return value not in (None, "", 0, "0") and str(value).lower() not in ("off", "false", "no")


# ── adding a host's own rules to its delivery policy ─────────────────────────

def _merge(base, add, key=None):
    if isinstance(base, dict) and isinstance(add, dict):
        out = dict(base)
        for k, v in add.items():
            if k == "RuleType" and k in out and out[k] != v:
                raise ScaffoldError(f"{key}: RuleType {out[k]!r} is already set; a {v!r} list can't join it "
                                    "(BytePlus takes one list per access rule)")
            out[k] = _merge(out[k], v, k) if k in out else copy.deepcopy(v)
        return out
    if isinstance(base, list) and isinstance(add, list):
        new = [copy.deepcopy(x) for x in add if x not in base]
        return new + base if key in FIRST_MATCH else base + new
    return copy.deepcopy(add)


def add_policy_field(body: dict, key: str, value, step_id: str) -> str:
    """Add one delivery-policy field to a policy payload, as add_to_policy does;
    returns the policy step's id, to cite."""
    if key in HEADERS and isinstance(body.get(key), list) and isinstance(value, list):
        body[key] = _merge_headers(key, body[key], value)
    else:
        body[key] = copy.deepcopy(value) if key in REPLACE or key not in body else _merge(body[key], value, key)
    return step_id


def add_to_policy(root: Path, hosts: list, fields: dict) -> dict:
    """Add policy fields to each named host's delivery policy payload.

    Rule lists are added to (Cache and BrowserCache rules go first, ahead of the
    zone-wide ones, since the first match wins); single settings are replaced;
    access-rule lists are joined.
    """
    if not isinstance(hosts, list) or not hosts:
        raise ScaffoldError("hosts must be a non-empty list of host names")
    if not isinstance(fields, dict) or not fields:
        raise ScaffoldError("fields must be an object of delivery-policy fields, e.g. "
                            '{"RedirectionRewrite": {…}} — the shapes are in topic migrate-mapping')
    if {"Title", "Message"} & set(fields):
        raise ScaffoldError("Title and Message are set by the draft; leave them out")
    steps_path = root / "plan" / "steps.json"
    try:
        plan = json.loads(steps_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScaffoldError("no plan/steps.json: run migration_draft first") from exc
    by_host = {}
    for step in plan.get("steps") or []:
        if step.get("action") == "CreateServiceTemplate" and step.get("body_file"):
            for h in step.get("hosts") or []:
                by_host.setdefault(str(h).lower(), step)
    done, missing = [], []
    for host in hosts:
        step = by_host.get(str(host).lower())
        if step is None:
            missing.append(host)
            continue
        path = (root / "plan" / step["body_file"]).resolve()
        if (root / "plan").resolve() not in path.parents:
            raise ScaffoldError(f"{step['body_file']} is outside the plan folder")
        body = json.loads(path.read_text(encoding="utf-8"))
        for key, value in fields.items():
            add_policy_field(body, key, value, step["id"])
        path.write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        done.append({"host": host, "file": f"plan/{step['body_file']}", "steps": [step["id"]]})
    if missing:
        known = ", ".join(sorted(by_host)) or "none"
        return {"ok": False, "updated": done,
                "error": f"no delivery policy for {', '.join(missing)} in this plan (hosts with one: {known})"}
    return {"ok": True, "updated": done,
            "steps": sorted({s for d in done for s in d["steps"]}),
            "next": "cite these step ids in the item's steps (migration_update)"}


# ── a host's Rules Engine template ───────────────────────────────────────────

MAX_RULES_PER_DOMAIN = 10   # BytePlus: QuotaExceeded.Domain.RuleCount past 10 (rule-engine.md)


def _rule_top(host: str, subrules: list) -> dict:
    return {"Desc": f"Cloudflare rules for {host}"[:100],
            "IfBlock": {"Condition": {"IsGroup": False, "Condition": {"Object": "always"}}, "Actions": [],
                        "SubRules": subrules},
            "ElseBlock": {"Actions": [], "SubRules": []}}


def _host_steps(steps: list, host: str):
    """The host's delivery-policy step and the step that turns its HTTPS on."""
    host = host.lower()
    policy = next((s for s in steps if s.get("action") == "CreateServiceTemplate"
                   and host in {str(h).lower() for h in s.get("hosts") or []}), None)
    https = next((s for s in steps if s.get("action") == "UpdateTemplateDomain"
                  and isinstance(s.get("body"), dict) and s["body"].get("HTTPSSwitch") == "on"
                  and not s["body"].get("RuleTemplateIds")
                  and host in _names(s["body"].get("Domains"))), None)
    return policy, https


def attach_rules(steps: list, payloads, host: str, zone: str, subrules: list) -> list:
    """Add sub-rules to the host's one Rules Engine template, creating the
    template, its lock and its binding the first time. `payloads` is a dict of
    payload files (draft) or a callable pair (read, write) (the tool). The
    binding repeats the host's HTTPS binding — UpdateTemplateDomain replaces the
    whole binding, so leaving out the certificate would turn HTTPS off."""
    if isinstance(payloads, dict):
        read, write = payloads.get, payloads.__setitem__
    else:
        read, write = payloads
    if not isinstance(subrules, list) or not subrules:
        raise ScaffoldError("rules must be a non-empty list of Rules Engine sub-rules (shape in topic rule-engine)")
    for rule in subrules:
        actions = ((rule or {}).get("IfBlock") or {}).get("Actions") if isinstance(rule, dict) else None
        if not isinstance(actions, list) or not actions:
            raise ScaffoldError("each rule is a sub-rule object {Desc, IfBlock: {Condition, Actions: [...]}, "
                                "ElseBlock} with at least one action (topic rule-engine)")
    policy, https = _host_steps(steps, host)
    if policy is None:
        raise ScaffoldError(f"no delivery policy for {host} in this plan")
    lab = str(policy["id"])[2:] if str(policy["id"]).startswith("p-") else _label(host, zone)
    rid, rel = f"r-{lab}", f"payloads/r-{lab}.json"
    ids = [rid, f"{rid}-lock", f"{rid}-bind"]
    have = []
    if any(s.get("id") == rid for s in steps):
        body = read(rel) or {}
        try:
            have = json.loads(body.get("Rule") or "{}")["IfBlock"]["SubRules"]
        except (ValueError, KeyError, TypeError):
            have = []
    if len(have) + len(subrules) > MAX_RULES_PER_DOMAIN:
        raise ScaffoldError(f"{host} would have {len(have) + len(subrules)} Rules Engine rules; BytePlus takes "
                            f"at most {MAX_RULES_PER_DOMAIN} per domain. Merge redirects that share a target "
                            "pattern into one regex (topic rule-engine), or report the rest as not migrated")
    rule = _rule_top(host, [*have, *copy.deepcopy(subrules)])
    write(rel, {"Project": "default", "Title": f"rules-{_slug(host)}",
                "Rule": json.dumps(rule, ensure_ascii=False, separators=(",", ":"))})
    if have:
        return ids
    tid = f"{{{{{rid}.Result.TemplateId}}}}"
    if https is not None:
        bind = dict(copy.deepcopy(https["body"]), RuleTemplateIds=[tid])
        after = [https["id"]]
    else:
        domain = next((s for s in steps if s.get("action") == "AddTemplateDomain"
                       and str((s.get("body") or {}).get("Domain") or "").lower() == host.lower()), None)
        bind = {"Domains": [host], "ServiceTemplateId": f"{{{{{policy['id']}.Result.TemplateId}}}}",
                "RuleTemplateIds": [tid], "HTTPSSwitch": "off", "ServiceRegion": REGION}
        after = [domain["id"]] if domain else []
    steps += [
        {"id": rid, "stage": "rules", "what": f"Create the Rules Engine rules for {host}", "hosts": [host],
         "service": "cdn", "action": "CreateRuleEngineTemplate", "body_file": rel,
         "readback": {"service": "cdn", "action": "DescribeRuleEngineTemplate", "body": {"TemplateId": tid}}},
        {"id": f"{rid}-lock", "stage": "rules", "what": f"Lock {host}'s Rules Engine rules", "service": "cdn",
         "action": "LockTemplate", "body": {"TemplateId": tid}},
        {"id": f"{rid}-bind", "stage": "rules", "what": f"Attach the Rules Engine rules to {host}",
         "hosts": [host], "service": "cdn", "action": "UpdateTemplateDomain", "body": bind,
         **({"after": after} if after else {})},
    ]
    return ids


def add_to_rules_engine(root: Path, hosts: list, rules: list) -> dict:
    """The tool form of attach_rules: add sub-rules to each named host's Rules
    Engine template in plan/, creating template, lock and binding once."""
    if not isinstance(hosts, list) or not hosts:
        raise ScaffoldError("hosts must be a non-empty list of host names")
    steps_path = root / "plan" / "steps.json"
    try:
        plan = json.loads(steps_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScaffoldError("no plan/steps.json: run migration_draft first") from exc
    plan_dir = (root / "plan").resolve()

    def read(rel):
        try:
            return json.loads((plan_dir / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def write(rel, body):
        path = (plan_dir / rel).resolve()
        if plan_dir not in path.parents:
            raise ScaffoldError(f"{rel} is outside the plan folder")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    steps = plan.setdefault("steps", [])
    zone = str(plan.get("zone") or root.name)
    done = []
    for host in hosts:
        done += attach_rules(steps, (read, write), str(host), zone, rules)
    steps_path.write_text(json.dumps(plan, indent=1, ensure_ascii=False), encoding="utf-8")
    return {"ok": True, "steps": sorted(set(done)),
            "next": "cite these step ids in the item's steps (migration_update); Rules Engine items are "
                    "approximate"}


MAX_STEPS_PER_CALL = 40


def add_steps(root: Path, steps: list, replace: bool = False) -> dict:
    """Append steps to plan/steps.json, a batch at a time, so no agent has to
    rewrite the whole plan. A step whose id already exists is refused unless
    `replace` is set, then it is replaced in place (same position). A step may
    carry its payload inline as `body` instead of a payload file."""
    if not isinstance(steps, list) or not steps:
        raise ScaffoldError("steps must be a non-empty list of step objects (shape in topic migrate-plan-format)")
    if len(steps) > MAX_STEPS_PER_CALL:
        raise ScaffoldError(f"at most {MAX_STEPS_PER_CALL} steps per call; send the rest in another call")
    steps_path = root / "plan" / "steps.json"
    try:
        plan = json.loads(steps_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScaffoldError("no plan/steps.json: run migration_draft first") from exc
    existing = plan.setdefault("steps", [])
    index = {str(s.get("id")): n for n, s in enumerate(existing)}
    added, replaced, refused = [], [], []
    for step in steps:
        if not isinstance(step, dict) or not step.get("id"):
            refused.append({"step": str(step)[:80], "why": "a step is an object with an id"})
            continue
        sid = str(step["id"])
        if not (step.get("service") and step.get("action")) and step.get("kind") != "cloudflare" \
                and step.get("kind") != "wait":
            refused.append({"id": sid, "why": "a BytePlus step needs service and action (a Cloudflare step "
                                              "kind: cloudflare; a pause kind: wait)"})
            continue
        if sid in index:
            if not replace:
                refused.append({"id": sid, "why": "this id is already in the plan; use another id, or "
                                                  "replace: true to change that step"})
                continue
            existing[index[sid]] = step
            replaced.append(sid)
        else:
            index[sid] = len(existing)
            existing.append(step)
            added.append(sid)
    if added or replaced:
        steps_path.write_text(json.dumps(plan, indent=1, ensure_ascii=False), encoding="utf-8")
    return {"ok": not refused, "added": added, "replaced": replaced, "refused": refused,
            "steps_in_plan": len(existing),
            "next": "cite these ids in the items they carry with migration_update, then migration_check"}


_REF = re.compile(r"\{\{\s*([^{}.\s]+)\.")
HOST_KEYS = ("Domain", "Host")
HOST_LIST_KEYS = ("Domains", "HostList")


def _names(value):
    if isinstance(value, str):
        return [v.strip().lower() for v in value.split(",") if v.strip()]
    return [str(v).lower() for v in value] if isinstance(value, list) else []


def step_hosts(step: dict) -> set:
    """Every host a step creates, attaches or configures."""
    body = step.get("body") if isinstance(step.get("body"), dict) else {}
    out = {str(h).lower() for h in step.get("hosts") or []}
    for key in HOST_KEYS:
        if isinstance(body.get(key), str):
            out.update(_names(body[key]))
    for key in HOST_LIST_KEYS:
        out.update(_names(body.get(key)))
    return out


def hold_hosts(root: Path, hosts: list, why: str) -> dict:
    """Take hosts out of the plan: they stay on Cloudflare by the user's choice.

    Drops every step that is theirs alone (and every step that depends on a
    dropped one), removes them from shared steps (WAF onboarding, multi-host
    rules), and marks them — and items that applied only to them — not_migrated.
    """
    if not isinstance(hosts, list) or not hosts:
        raise ScaffoldError("hosts must be a non-empty list of host names")
    if not str(why or "").strip():
        raise ScaffoldError("why is required: the reason the user gave for keeping these hosts on Cloudflare")
    held = {str(h).strip().lower() for h in hosts}
    plan_dir = root / "plan"
    try:
        plan = json.loads((plan_dir / "steps.json").read_text(encoding="utf-8"))
        report = json.loads((plan_dir / "report.json").read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScaffoldError("no plan: run migration_draft first") from exc
    steps = plan.get("steps") or []
    dropped = set()
    changed = []
    while True:
        more = False
        for step in steps:
            sid = str(step.get("id"))
            if sid in dropped:
                continue
            body = step.get("body") if isinstance(step.get("body"), dict) else {}
            mine = step_hosts(step)
            refs = set(_REF.findall(json.dumps({k: v for k, v in step.items() if k != "readback"}))) - {sid}
            alone = bool(mine) and mine <= held
            if alone or any(isinstance(body.get(k), str) and _names(body[k]) and set(_names(body[k])) <= held
                            for k in HOST_KEYS) or (refs & dropped):
                dropped.add(sid)
                more = True
        if not more:
            break
    kept = []
    for step in steps:
        sid = str(step.get("id"))
        if sid in dropped:
            if step.get("body_file"):
                try:
                    (plan_dir / step["body_file"]).unlink()
                except OSError:
                    pass
            continue
        body = step.get("body") if isinstance(step.get("body"), dict) else {}
        touched = False
        for key in HOST_LIST_KEYS:
            names = _names(body.get(key))
            if names and set(names) & held:
                left = [h for h in (body[key].split(",") if isinstance(body[key], str) else body[key])
                        if str(h).strip().lower() not in held]
                body[key] = ",".join(x.strip() for x in left) if isinstance(body[key], str) else left
                touched = True
                if isinstance(step.get("what"), str) and len(names) != len(left):
                    # "Put the 10 CDN domains behind WAF" → 9
                    step["what"] = re.sub(rf"\b{len(names)}\b", str(len(left)), step["what"], count=1)
                    if len(left) == 1:
                        step["what"] = re.sub(r"\b1 (CDN )?(domain|host)s\b", r"1 \1\2", step["what"])
        if step.get("hosts") and {str(h).lower() for h in step["hosts"]} & held:
            step["hosts"] = [h for h in step["hosts"] if str(h).lower() not in held]
            touched = True
        if touched:
            changed.append(sid)
        kept.append(step)
    plan["steps"] = kept
    note = str(why).strip()
    items_changed = []
    for item in report.get("items") or []:
        refs = {str(r).lower() for r in item.get("cloudflare_refs") or []}
        before_steps = list(item.get("steps") or [])
        before_hosts = list(item.get("hosts") or [])
        if refs & held and not (refs - held - {str(item.get("ref") or "").lower()}):
            host = sorted(refs & held)[0]
            item.update(status="not_migrated", reason="out_of_scope", steps=[],
                        why=f"kept on Cloudflare by the user's choice: {note}", byteplus="")
            item.pop("differs", None)
            item.pop("decided_by", None)
            items_changed.append(item.get("ref") or host)
            continue
        item["steps"] = [s for s in before_steps if str(s) not in dropped]
        if before_hosts:
            item["hosts"] = [h for h in before_hosts if str(h).lower() not in held]
        lost_all = (before_hosts and not item["hosts"]) or (before_steps and not item["steps"])
        if lost_all and item.get("status") in ("migrated", "approximate") and not \
                str(item.get("byteplus") or "").lower().startswith("nothing to set"):
            item.update(status="not_migrated", reason="out_of_scope", steps=[],
                        why=f"applies only to {', '.join(sorted(held))}, kept on Cloudflare by the user's "
                            f"choice: {note}")
            item.pop("differs", None)
            items_changed.append(item.get("ref") or item.get("feature"))
        elif item["steps"] != before_steps or item.get("hosts", []) != before_hosts:
            items_changed.append(item.get("ref") or item.get("feature"))
    if isinstance(report.get("hosts"), list):
        report["hosts"] = [h for h in report["hosts"] if str((h or {}).get("host", "")).lower() not in held]
    stays = report.setdefault("stays_on_cloudflare", [])
    for host in sorted(held):
        line = f"{host} (the user's choice: {note})"
        if line not in stays:
            stays.append(line)
    (plan_dir / "steps.json").write_text(json.dumps(plan, indent=1, ensure_ascii=False), encoding="utf-8")
    (plan_dir / "report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return {"ok": True, "held": sorted(held), "steps_removed": sorted(dropped), "steps_changed": changed,
            "items_changed": items_changed, "steps_in_plan": len(kept),
            "next": "migration_check, then migration_preview — the preview no longer creates these hosts"}
