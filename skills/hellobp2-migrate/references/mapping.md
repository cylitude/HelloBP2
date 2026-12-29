# Stage 2 — Build the migration plan

No API calls. Read `inventory.json`, write `migration/<zone>/plan.json`, and
tell the user what will and will not carry across **before** anything is
created.

## 1. Decide which hostnames become CDN domains

Only hostnames that Cloudflare **proxies** become BytePlus CDN domains.

| Record | Becomes |
|---|---|
| A / AAAA / CNAME with `proxied: true` | a CDN domain (unless one of the rows below applies) |
| A / AAAA / CNAME with `proxied: false` (DNS-only) | **a DNS record only** — Cloudflare never served it, so BytePlus mustn't either |
| content already on BytePlus CDN — ends in `.bplslb.com`, or a host under `byteplusfcdn*`, `bytepluscdn*` or another BytePlus CDN domain — **or** the name is already in `inventory.byteplus.cdn_domains` | **already on BytePlus** — no new CDN domain, no change at cutover. Report it as such |
| proxied CNAME whose content is another **proxied** name in the same zone | a CDN domain whose origin is **that name's origin** — follow the chain to the first non-proxied value. Using the in-zone name as the origin loops back into BytePlus after cutover |
| proxied `AAAA 100::` or `A 192.0.2.1` | a Workers / Pages placeholder — `cf_worker: true` (see below) |

Then group the CDN domains by **their whole configuration**, not just their
origin.

> **Each domain must end up with exactly its own Cloudflare configuration —
> nothing it didn't have, nothing missing.** A delivery policy applies to every
> domain attached to it, so two hosts share a policy **only if their effective
> configuration is identical**: same origin, same zone-wide settings, and the
> same host-scoped rules (redirects, rewrites, headers, cache, compression,
> origin rules, access rules, timeouts, WebSocket/SSE). If anything differs,
> the host gets **its own new delivery policy**. There is no limit on how many
> policies an account can have, so never compromise a host's config to reuse
> one.

1. Take every CDN-domain record. Put the apex first.
2. Group by origin `content`. A name with both A and AAAA records is **one**
   domain: group it by the A content and record the AAAA address in
   `ipv6_origin` (report it — one origin line carries one address family).
   BytePlus's `OriginIPv6` (`ipv6_first` / `ipv4_first` / `followclient`) only
   works on origin fetches from Chinese-mainland nodes. When the domain's
   `ServiceRegion` is `outside_chinese_mainland`, BytePlus reaches the origin
   over IPv4 only: report the AAAA origin as **manual** ("not used outside the
   mainland"), never as configured.
3. **Split until every group's hosts have identical config.** Work out each
   host's effective configuration — zone-wide settings plus every rule whose
   scope includes that host — then group hosts whose configuration is
   byte-for-byte the same once the hostname is taken out. A rule that matches
   only some of a group's hosts splits the group. Never put a host-scoped rule
   on a shared policy, and never leave a host's rule out so it can share.
   Record each split's reason in `split_reason`, and in the report list which
   hosts share which policy.
4. Per group:
   - `template_title` = `policy-<first domain>` with every character outside
     `[A-Za-z0-9_-]` replaced by `-`
   - `instance_type` = `ip` for A/AAAA, `domain` for CNAME
   - `cf_worker` = true for the Workers placeholders above. **Find out what is
     really behind each one** (all reads):
     `bpctl cf get /accounts/<account_id>/workers/domains` (Worker custom
     domains), `/zones/<zone_id>/workers/routes` (Worker routes) and
     `/accounts/<account_id>/pages/projects` (each project's `domains`).
     - **Nothing attached:** the host serves only errors on Cloudflare. Ask the
       user whether to skip it or carry the placeholder address 1:1 (BytePlus
       accepts `192.0.2.1` and even `100::` as origins). Never invent an origin.
     - **A Worker or Pages project:** the code can't move as configuration. Ask
       the user. The 1:1 option is a CDN domain in front of the project's
       `<script>.<subdomain>.workers.dev` / `<project>.pages.dev` address
       (`/accounts/<id>/workers/subdomain` and `…/scripts/<name>/subdomain`
       say whether workers.dev is on), with the policy's top-level
       `"OriginHost"` and `"OriginSni": {"Switch": true, "SniDomain": …}` set to
       that address — Cloudflare picks the project by Host and SNI, and the
       custom-domain name would loop back through the zone. Not yet sent live.
     - Email Routing to a Worker has no BytePlus equivalent; it is unaffected
       while DNS stays on Cloudflare.
5. A proxied **wildcard** (`*.example.com`) is a wildcard CDN domain. It needs
   a wildcard certificate in the certificate stage.

## 2. Classify DNS records

| Types | Treatment |
|---|---|
| A, AAAA, CNAME, TXT, MX, SRV, CAA, NS | carried in the plan — convert the value as below |
| PTR, Alias | manual — not in `CreateRecord`'s `Type` list |
| HTTPS, SVCB, DS, DNSKEY, TLSA, SSHFP, LOC, NAPTR, CERT, URI, SMIMEA | **no BytePlus equivalent** — warn loudly |

Dropping an `HTTPS` or `SVCB` record silently disables ECH and ALPN hints for
that hostname. These record tables only apply if the user has asked to move DNS
(see the skill's Scope section); by default DNS stays on Cloudflare.

MX and TXT records for **Cloudflare Email Routing** (MX targets
`route*.mx.cloudflare.net`, SPF `include:_spf.mx.cloudflare.net`) only work
while Cloudflare hosts the zone's DNS — see Email Routing in section 6.

### Converting a record to BytePlus DNS `CreateRecord`

BytePlus puts **everything in one `Value` string**. `Weight` is a load-balancing
weight for A/AAAA/CNAME record sets — **never** the MX or SRV priority.
`Host` is the name relative to the zone (`@` for the apex).

| Cloudflare record | BytePlus `Value` | Check first |
|---|---|---|
| A / AAAA / CNAME / NS | `content` as is | a `proxied: true` record's real origin is `content`, not Cloudflare's IP |
| MX `{content, priority}` | `"<priority> <content>"`, e.g. `"10 mail.example.com"` | priority must be **1–99**. Cloudflare allows 0–65535: priority 0, or any above 99, needs the user's choice (rescale keeping the order) — report it |
| TXT `content` | `content` with surrounding `"` removed | **max 255 characters, no `"` or `'`**. Long DKIM keys (2048-bit is ~400 chars), multi-string TXT values (`"a" "b"`) and values containing a quote **cannot** be created — report each one as a failure; email authentication breaks without it. Never truncate or merge the strings |
| SRV `data {priority, weight, port, target}` | `"<priority> <weight> <port> <target>"` | `Host` is `_service._proto[.name]` |
| CAA `data {flags, tag, value}` | `<flags> <tag> "<value>"`, e.g. `0 issue "letsencrypt.org"` — the value **in double quotes** | `Line` must be `default`, or some CAs fail validation. If BytePlus issues the certificates, the CAA set must allow its CA |

TTL: Cloudflare's `1` means "automatic" — send `600`. The lowest TTL BytePlus
accepts depends on the zone's edition; report records that were rounded up.

## 3. Read a rule's scope before mapping it

Every Cloudflare rule has an `expression`. Classify it **before** choosing a
BytePlus target, and never drop any part of it.

| Expression | Scope |
|---|---|
| `true`, or empty | **zone-wide** — every CDN domain |
| `http.host eq "a"`, `http.host in {"a" "b"}`, `(http.host eq "a" or http.host eq "b")` | **hosts** — those domains only |
| hosts `and http.request.uri.path eq "/x"` | **hosts + exact path** — redirects and rewrites only |
| `http.request.uri.path eq "/x"` alone | **exact path**, zone-wide — redirects and rewrites only |
| hosts or zone-wide `and starts_with(http.request.uri.path, "/dir/")` | **hosts + folder** — cache rules only |
| hosts or zone-wide `and (starts_with(path, "/a/") or starts_with(path, "/b/") …)` | **hosts + folders** — cache rules only: one policy cache rule per folder, same action. Not the Rules Engine |
| hosts or zone-wide `and http.request.uri.path.extension in {"jpg" "png"}` (or `eq`) | **hosts + file type** — cache rules only |
| hosts `and http.response.content_type.media_type in {…}` (or `eq`) | **hosts + content type** — compression rules only |
| anything else: other fields, `contains`, `wildcard`, `matches`, `starts_with`, `not`, functions, cookies, headers, country, User-Agent, response fields | **conditional** |

- **Zone-wide** and **hosts** rules can go on delivery policies (step 3 of
  section 1 keeps a hosts rule off domains it doesn't match).
- **Conditional** rules go to the CDN Rules Engine, with the condition
  recreated (see `rule-engine.md` in the `hellobp2` skill). They are
  **Approximate** (section 6) — Rules Engine fields, operators and rule order
  don't match Cloudflare's exactly — and stay **manual** only when the Rules
  Engine can't express the condition or the action at all. Never map one to a
  flat policy field: a "mobile visitors only" redirect becomes a redirect for
  everyone, a CORS header for one origin becomes a header on every response.

Wherever a row below says **manual — Rules Engine**, read it as
**Approximate** under this rule: build the Rules Engine rule and report what
differs.
- A host that is not a CDN domain of this migration (DNS-only, already on
  BytePlus, or another zone) gets nothing — note it.

## 4. Map settings and rules

Read a setting from `zone_settings.by_id`. `on`, `true`, `1` and `yes` are
true.

### Where each rule goes — delivery policy first

**Put a rule in the delivery policy whenever the policy can express it**, even
when that means a separate policy for its hosts. Use the Rules Engine **only**
when no policy field can — a condition on a header, cookie, User-Agent, query
string or country, a regex or prefix match the policy can't take, or an action
the policy lacks. The delivery policy is what the user sees and edits in the
console, it needs no allowlisted features, and it is one object per host
instead of a policy plus N rule templates.

Before sending anything to the Rules Engine, check in this order:

1. A policy field with a matching condition — cache, browser-cache, header and
   compression rules take path, directory and file-type conditions;
   `RedirectionRewrite` takes exact paths; `OriginRewrite` takes a regex.
2. A **separate delivery policy** for the hosts the rule is scoped to.
3. Only then the Rules Engine — and say in the plan why 1 and 2 don't fit.

If one part of a Cloudflare rule needs the Rules Engine (an `or` with a header
test, say), keep the whole rule there rather than splitting it across two
places.

### Encryption policy — usually one per zone

All TLS settings sit inside one `HTTPS` object. The same rule applies as for
delivery policies: if a host's TLS settings differ (a configuration rule that
changes them for some hosts, or WebSocket only on some, which turns HTTP/2
off), that host gets its own encryption policy. Full payload in `execute.md`.

| Cloudflare | BytePlus `CreateCipherTemplate` |
|---|---|
| `min_tls_version` | `HTTPS.TlsVersion` — every version from the minimum up, lowercase: `1.0` → `["tlsv1.0","tlsv1.1","tlsv1.2","tlsv1.3"]`, `1.1` → from `tlsv1.1`, `1.2` → `["tlsv1.2","tlsv1.3"]`, `1.3` → `["tlsv1.3"]`. **Never wider than Cloudflare** — that's a security downgrade |
| `tls_1_3` off | drop `tlsv1.3` from that list |
| `websockets` on | `HTTPS.HTTP2: false` — WebSocket needs an HTTP/1.1 Upgrade. Report **two** items: WebSocket **migrated** (it works as on Cloudflare), and HTTP/2 **approximate**, citing `http2`: visitors to those hosts get HTTP/1.1 or HTTP/3 instead of HTTP/2 |
| `websockets` off | `HTTPS.HTTP2: true` |
| `http3` on | `Quic: {"Switch": true}` |
| `always_use_https` on | `HTTPS.ForcedRedirect: {"EnableForcedRedirect": true, "StatusCode": "301"}` |
| `security_header.strict_transport_security.enabled` | `HTTPS.Hsts: {"Switch": true, "Ttl": max_age, "Subdomain": "include" or "exclude"}` |
| (always) | `HTTPS.OCSP: true` |

TLS, HTTP/2, HTTP/3, HSTS and forced redirect belong **only** in the encryption
policy — never in the delivery policy. **Don't use `HttpForcedRedirect`** for
"Always Use HTTPS": it redirects HTTPS → HTTP.

`security_header.strict_transport_security.nosniff` is a response header
(`X-Content-Type-Options: nosniff`) — add it to `ResponseHeader`.

### Delivery policy — one per group of identically configured hosts

| Cloudflare | BytePlus `CreateServiceTemplate` |
|---|---|
| record content | `Origin[0].OriginAction.OriginLines[0].Address`, `InstanceType`, `OriginType: "primary"`, `HttpPort: "80"`, `HttpsPort: "443"`, `Weight: "100"` |
| `ssl` mode `full` / `strict` | `OriginProtocol: "https"`, otherwise `"http"`. **`strict`** (also from a configuration rule) adds `OriginCertCheck: {"Switch": true}` — **allowlisted**: refused with `AccessControlDenied.OriginCertCheck` unless BytePlus has enabled it. Once enabled it reads back as `{"Switch": true, "Type": "unilateral", …}`. If refused, drop the field, retry, and report it as manual: the host will not verify its origin's certificate, which Cloudflare did |
| (always) | leave out `OriginHost` — the origin Host header is then the domain name |
| `ipv6` | `IPv6: {"Switch": true/false}` — a boolean, not a string |
| `websockets` | `Websocket: {"Switch": true, "Timeout": N}` — `Timeout` is required when on: `proxy_read_timeout` (default 100), at most 300 |
| `brotli` on | `Compression: {"Switch": true, "CompressionRules": [{"CompressionAction": {"CompressionType": ["gzip","br"], "CompressionFormat": "default", "CompressionTarget": "*"}}]}` |

### Header transforms

| Cloudflare phase | BytePlus |
|---|---|
| `http_request_late_transform` — where Cloudflare keeps request-header rules | `RequestHeader` |
| `http_request_transform` rules that have `action_parameters.headers` (older zones) | `RequestHeader` |
| `http_response_headers_transform` | `ResponseHeader` |

`action_parameters.headers` is `{Name: {"operation", "value" | "expression"}}`:

| Operation | BytePlus instance |
|---|---|
| `set` with a `value` | `{"Action": "set", "Key": name, "ValueType": "constant", "Value": value}` |
| `remove` | `{"Action": "delete", "Key": name}` — **migrated**. Removing `Server` (or `Date`) removes the origin's copy on both: each edge then adds its own, Cloudflare `cloudflare`, BytePlus its own name, so that's no difference to report |
| `add` (append another copy, e.g. a second `Set-Cookie`) | **manual** — `set` would replace the origin's header |
| `set` with an `expression` (a value from a field) | the client IP, URI, query, scheme and host have BytePlus header variables (`${client_ip}`, `${uri}`, `${args}`, `${scheme}`, `${http_host}`) — **Approximate**, read it back. Anything else, including **country** (`ip.geoip.country`), has no variable: Edge Functions (end of this file) or **manual** |

Collected into `ResponseHeader: [{"ResponseHeaderAction": {"ResponseHeaderInstances": […]}}]`
and the equivalent `RequestHeader` shape. **Zone-wide** and **hosts** rules go
on the policy; a header rule with a path, directory or file-type condition can
go on the policy too (`Condition` on the header entry — in the SDK model, not
yet sent live, so read it back); any other conditional
header rule goes to the Rules Engine (**Approximate**, section 3).

### Redirects

Sources:
- page rules with an action `id == "forwarding_url"`: source is
  `targets[0].constraint.value`, target `value.url`, code `value.status_code`
- `http_request_dynamic_redirect` rules with `action == "redirect"`: target
  `action_parameters.from_value.target_url.value`, code
  `from_value.status_code`, default 301
- **Bulk Redirects** — items of the account's redirect lists
  (`inventory.bulk_redirects`) whose `source_url` host is in this zone:
  `source_url`, `target_url`, `status_code`, `preserve_query_string`,
  `include_subdomains`, `subpath_matching`, `preserve_path_suffix`

BytePlus's `RedirectionRewrite` matches an **exact path only** — no wildcards,
no prefixes, no operators, no conditions. Split redirects by their source:

| Source | Treatment |
|---|---|
| exact path — page rule `host/path` with no `*`; dynamic redirect whose scope is exact path, or hosts + exact path; bulk redirect with `include_subdomains` and `subpath_matching` both false | **auto** — a `RedirectionRewrite` rule on the policy of the source host (or every policy when zone-wide) |
| contains `*`, e.g. `example.com/old/*` | **Approximate** — Rules Engine `redirect_request` (its `source_path` is a regex) |
| dynamic target (`target_url.expression`) | **Approximate** — Rules Engine, when the target follows from a regex capture; anything else (`lower()`, values from other fields) is Edge Functions or **manual** |
| static target with a **conditional** scope (country, User-Agent, cookie, query string…) | **Approximate** — Rules Engine with the condition. As a plain `RedirectionRewrite` it would redirect everyone |
| bulk redirect with `include_subdomains` or `subpath_matching` | **Approximate** — Rules Engine (rule-engine.md has the bulk-redirect mapping) |
| exact path, but the **target carries a fixed query** (`/sale?utm_source=go`) | **Approximate** — a `RedirectionRewrite` with the query written into `TargetPath`. BytePlus may encode the `?`; until the edge test confirms the Location header, say so in `differs` |
| page rule `forwarding_url` with a source host that isn't a CDN domain here | note — nothing to attach it to |

For an auto redirect, split the target URL into protocol, host and path:

```json
{"RedirectionAction": {"RedirectCode": "301", "SourcePath": "/old-page",
  "TargetProtocol": "https", "TargetHost": "example.com", "TargetPath": "/new-page",
  "TargetQueryComponents": {"Action": "include", "Value": "*"}}}
```

Collected into `RedirectionRewrite: {"Switch": true, "RedirectionRule": [ … ]}`.
`RedirectCode` is a string — keep Cloudflare's code (301, 302, 303, 307, 308),
never round it to 301. Use `"TargetProtocol": "followclient"` when the
Cloudflare target has no scheme. **Every redirect needs `TargetQueryComponents`**
— BytePlus refuses one without it (`…TargetQueryComponents.Empty`), and
`migration_check` does too: `{"Action": "include", "Value": "*"}` when the
Cloudflare rule preserves the query string (`preserve_query_string: true`),
`{"Action": "exclude", "Value": "*"}` when it doesn't.

### URI rewrites

`http_request_transform` rules with `action == "rewrite"` and
`action_parameters.uri`:

| Cloudflare rewrite | BytePlus `OriginRewriteAction` |
|---|---|
| static `uri.path.value`, scope exact path or hosts + exact path (`http.request.uri.path eq "/a"`) | **auto** — `RewriteType: "rewrite_path"`, `SourcePath: "^/a$"`, `TargetPath: "/b"`, on the matching policies |
| static path with any other scope | **manual** — the match can't be expressed as one regex safely |
| `uri.path.expression` with `wildcard_replace` or `regex_replace` | **auto** — the policy's `OriginRewrite` takes a regex: `wildcard_replace(path, "/legacy/*", "/${1}")` is `SourcePath: "^/legacy/(.*)$"`, `TargetPath: "/$1"`. Keep the rule's host scope (own policy) |
| `uri.path.expression` `concat("<literal>", http.request.uri.path)` (a fixed prefix added in front of the path) | **auto** — `SourcePath: "^(/.*)$"`, `TargetPath: "<literal>$1"`; when the rule also tests a path prefix (`starts_with(path, "/v1/")`), put it in the regex: `^(/v1/.*)$` → `/api$1`. Same request reaches the origin: report **migrated**, not approximate |
| `uri.path.expression` with other functions (`lower`, values from fields, `concat` of anything but a literal and the path…) | **manual** — the Rules Engine has no origin-path action |
| `uri.query` (static or dynamic), alone or with a path | **manual** — Rules Engine. Report it; don't drop it |

`SourcePath` is a regular expression, so escape regex characters in the literal
path. Collected into `OriginRewrite: {"Switch": true, "OriginRewriteRule": [{"OriginRewriteAction": {…}}]}`
— an **object**, not a list.

### Origin rules

`http_request_origin` rules with `action == "route"`:

| Cloudflare | BytePlus |
|---|---|
| only `origin.port`, scope **hosts** or zone-wide | **auto** — the group's `HttpsPort` (when `OriginProtocol` is `https`) or `HttpPort`, as a string |
| `origin.port` with a path, file-type, query, header or country condition | **auto** — the host's policy `ConditionalOrigin` (below), not the Rules Engine |
| DNS resolve override (`origin.host`, `resolve_override`) with a path, file-type, query, header or country condition | **approximate** — the host's policy `ConditionalOrigin`: the host's own origin line with `Address` set to the override's hostname and `InstanceType: "domain"`; keep `OriginHost` as it was (Cloudflare keeps the Host header). Approximate until a domain origin line inside `ConditionalOrigin` has been checked live |
| DNS resolve override for a whole host | **auto** — that host's own policy, with the override as its origin |
| `host_header`, `sni` | **manual** — a separate policy with `OriginHost`, or the Rules Engine |

`ConditionalOrigin` (checked live 2026-12-24): an origin line used when its
condition matches; everything else uses `Origin`.

```json
"ConditionalOrigin": {"Switch": true, "OriginRules": [{
  "Actions": {"OriginLines": [{"Address": "203.0.113.10", "InstanceType": "ip", "OriginType": "primary",
                               "HttpPort": "80", "HttpsPort": "2096", "Weight": "100", "OriginHost": ""}]},
  "Condition": {"IsGroup": true, "Connective": "and", "ConditionGroups": [
    {"IsGroup": false, "Condition": {"Object": "path", "Operator": "equal", "Value": ["/admin*"]}}]}}]}
```

Copy the host's own origin line and change only what the rule changes. For a
Cloudflare `starts_with(path, "/admin")` use `equal` with `"/admin*"` —
**`match` is refused** (`InvalidParameter…Condition.Operator`). Other objects in
BytePlus's examples: `directory`, `filetype`, `query_name` (with `Name`),
`full_querystring`, `customize` request header (with `Name`), `client_ip`
`belong` country codes.

### Compression rules

`http_response_compression` rules with `action == "compress_response"`:

| Cloudflare | BytePlus |
|---|---|
| scope hosts or zone-wide, algorithms from gzip / brotli / default / auto | **auto** — `Compression` on the policy: `CompressionType` `["gzip","br"]` (brotli or default/auto) or `["gzip"]`, `CompressionFormat: "default"`, `CompressionTarget: "*"` |
| scope **hosts + content type**, algorithms as above | a `CompressionRules` entry with `CompressionFormat: "customize"` and `CompressionTarget` the content types joined with `,` (e.g. `"image/svg+xml,font/ttf"`). **A policy takes only one such unconditioned rule** (checked live 2026-12-24), so it replaces the zone default rule: list the default types plus the extra ones in `CompressionTarget`. **Auto** when the algorithms match the zone default; **Approximate** when they differ (e.g. gzip-only for some types under zone-wide Brotli) — one rule can't give different types different algorithms |
| `zstd` in the list | drop `zstd` and report it — BytePlus has no Zstandard |
| `none` for content types **outside** BytePlus's default list, on hosts whose other rules don't name them | **auto** — nothing to configure: BytePlus doesn't compress those types. Say so in the report |
| `none` on a path or file type | **Approximate** — a conditional `CompressionRules` entry first (`Condition` directory/path/filetype, `CompressionFormat: "all"`, `MinFileSizeKB: 4194304`) so nothing there is large enough to compress. Accepted live; confirm at the edge that the first matching rule wins |
| `none` on any other conditional scope | **manual** — BytePlus has no "don't compress" action |

BytePlus's default list (`CompressionFormat: "default"`): `text/html`,
`text/xml`, `text/plain`, `text/css`, `application/javascript`,
`application/x-javascript`, `application/rss+xml`, `text/javascript`,
`image/tiff`, `image/svg+xml`, `application/json`, `application/xml`.
`text/event-stream` and video types are not in it.

> **Caveat — one compression rule per policy, one algorithm set for all its
> types.** BytePlus refuses a second unconditioned `CompressionRules` entry
> (`InvalidParameter.Compression.CompressionRules.ContentType`, checked live
> 2026-12-24), so a host with a content-type compression rule gets **one**
> `customize` rule: the default list above plus the rule's extra types, with the
> algorithms of the zone default. When the Cloudflare rule used different
> algorithms for its types — e.g. gzip only for SVG and fonts while the zone has
> Brotli on — those types now also get Brotli. Classify it **Approximate**, and
> in the report say: "<types> may be served Brotli-compressed to browsers that
> accept it; on Cloudflare they were gzip only. This affects compression only,
> not access." The alternative, gzip only for every type, loses Brotli for the
> whole host — offer it only if the user asks.
>
> **Closer option (checked live 2026-12-25):** conditional rules are allowed
> alongside the one unconditioned rule. Put a rule first with `Condition`
> `filetype` (e.g. `"svg;ttf"`), `CompressionFormat: "all"`, `CompressionTarget:
> "*"` and that rule's algorithms (gzip only), then the zone-default rule. This
> matches by file extension rather than Content-Type — say so — and needs an
> edge test to confirm the first matching rule wins.

### Cache rules

`http_request_cache_settings`. Read the scope first (section 3).

**Scope zone-wide, hosts, hosts + folder, hosts + file type, or exact path —
the cache part is auto.** Each becomes one entry in the policy's `Cache` list
(edge) and, when there is a browser TTL, one in `BrowserCache`:

```json
{"Cache": [{"CacheAction": {"Action": "cache", "DefaultPolicy": "force_cache", "Ttl": 86400},
            "Condition": {"Connective": "OR", "ConditionRule": [
              {"Object": "directory", "Operator": "match", "Type": "url", "Value": "/static/"}]}}],
 "BrowserCache": [{"CacheAction": {"Action": "cache", "DefaultPolicy": "cache", "Ttl": 3600},
            "Condition": {"Connective": "OR", "ConditionRule": [
              {"Object": "directory", "Operator": "match", "Type": "url", "Value": "/static/"}]}}]}
```

| Cloudflare | `Cache` → `CacheAction` |
|---|---|
| `cache: false` | `DefaultPolicy: "no_cache"`, `Ttl: 0` |
| `cache: true`, `edge_ttl.mode: override_origin`, `default: N` | `DefaultPolicy: "force_cache"`, `Ttl: N` |
| `cache: true`, `edge_ttl.mode: respect_origin`, or no `edge_ttl` | `DefaultPolicy: "origin_first_Replenish"` (follow the origin, no fallback TTL), `Ttl: 0` |

| Cloudflare | `BrowserCache` → `CacheAction` |
|---|---|
| `browser_ttl.mode: override_origin`, `default: N` | `DefaultPolicy: "cache"`, `Ttl: N` |
| `browser_ttl.mode: bypass` | `DefaultPolicy: "no_cache"`, `Ttl: 0` |
| `browser_ttl.mode: respect_origin`, or none | nothing to add |

`Condition` — `Object` is `directory` for a folder (`/static/` — only when the
Cloudflare prefix ends in `/`; `starts_with(path, "/checkout")` also matches
`/checkout-old`, so it is conditional), `filetype`
for extensions (no dot), `path` for an exact
path. `Operator` is always `match` and `Type` always `url`. A zone-wide or
hosts-only rule matches everything: `{"Object": "directory", "Value": "/"}`.
**One `ConditionRule` per cache rule, several values joined with `;`** —
`{"Object": "filetype", …, "Value": "php;aspx"}`. BytePlus rejects a second
`ConditionRule` (`InvalidParameter.Cache.Condition.ConditionRule.Length`,
checked live 2026-12-24). Keep `Connective: "OR"`. A Cloudflare rule that mixes
kinds (a folder **and** extensions) becomes one BytePlus cache rule per kind,
with the same action.

Each rule goes on the policy of the hosts it names (they get their own policy,
section 1 step 3), in Cloudflare's order — **later Cloudflare rules win, so add
them in reverse order** if BytePlus applies the first match. Say in the report
that the order should be checked in the console after the first run.

**Report the rest of the rule separately, never drop it:**

| Also in the rule | Bucket |
|---|---|
| `cache_key` query string **sort** (ignore order) | `CacheKey` `[{Condition: directory /, CacheKeyAction: {CacheKeyComponents: [{Object: "queryString", Action: "excludePart", Subobject: "<unused-name>"}]}}]` — BytePlus sorts kept parameters (accepted live; confirm at the edge) |
| `cache_key` query-string include / exclude | `CacheKey` `queryString` with `includePart` / `excludePart` and the names — **auto**, confirm at the edge |
| `cache_key` headers, cookies, host or user features | `CacheKey` if the docs list that `Object`; otherwise **manual** |
| `serve_stale`, `respect_strong_etags` | **not possible** — `OfflineCache` covers Always Online only |
| `origin_error_page_passthru`, `additional_cacheable_ports` | **manual** — no policy field |
| `cache_deception_armor` | **unsupported** — no equivalent |

**Conditional scope** (cookie, header, query, method, anything else) — the
whole rule is **manual**: Rules Engine, condition recreated.

### Configuration rules

`http_config_settings` — per setting; list every rule with each of its settings:

| Setting | BytePlus |
|---|---|
| `ssl` | `OriginProtocol` on the matching policy |
| `hotlink_protection` | **automatic, in the host's delivery policy:** `RefererAccessRule: {"Switch": true, "RuleType": "allow", "Referers": ["<zone>", "*.<zone>"], "AllowEmpty": true}` (Cloudflare lets requests with no Referer through). Approximate: Cloudflare checks image types only, BytePlus every file. Accepted live |
| `security_level`, `bic` | WAF bot / CC protection |

**A rule that turns a feature *off* that BytePlus doesn't have** (`bic` off,
`rocket_loader`, `email_obfuscation`, `polish`, `mirage`, `automatic_https_rewrites`,
`fonts` off, `security_level` `essentially_off`…) needs nothing on BytePlus:
those hosts already behave as the rule asks. Report the rule **migrated**, with
`byteplus: "nothing to set — BytePlus has no <feature>"` and no steps
(`steps: []` is allowed for this). Report the zone-wide feature that is still
*on* for the other hosts as its own item (`no_equivalent`). The same goes for a
setting that is **off** on Cloudflare when it is also off by default on
BytePlus (e.g. `hotlink_protection` off): migrated, nothing to set.
| `rocket_loader`, `email_obfuscation`, `automatic_https_rewrites`, `opportunistic_encryption`, `server_side_excludes`, `fonts`, `disable_zaraz`, `disable_rum`, `polish`, `mirage` | unsupported — no equivalent |

### More policy fields that close gaps

BytePlus's full domain-config reference (`DescribeCdnConfig`) has fields that
match Cloudflare features this guide otherwise calls gaps. Every payload below
was **created and read back exactly as sent** (2026-12-27); BytePlus upper-cases
`Methods` and adds `"Connective": "OR"` to conditions, so compare those
case-insensitively and ignore the added default.

| Cloudflare | BytePlus policy field | Notes |
|---|---|---|
| Custom rule that only blocks HTTP methods, host-wide (`http.request.method in {"PUT" "DELETE"}` → block, no other condition) | `MethodDeniedRule: {"Switch": true, "Methods": "put,delete"}` — lower case, comma-separated; `get post delete put head patch connect options` | 1:1. With any other condition it stays a WAF rule |
| Cache rule `status_code_ttl` (e.g. cache 404 for 60 s) | `NegativeCache: [{"Condition": {"ConditionRule": [{"Object": "directory", "Operator": "match", "Type": "url", "Value": "/"}]}, "NegativeCacheRule": {"Action": "cache", "StatusCode": "404", "Ttl": 60, "IgnoreCase": true}}]` — `StatusCode` one code, or `4xx` / `5xx`; condition `filetype`, `directory` or `path` | 1:1 when the rule's scope is one of those three |
| URL normalization (`GET /zones/<id>/url_normalization`) with `scope: "both"` (the normalized URL also goes to the origin) | `UrlNormalize: {"Switch": true, "NormalizeObject": ["dot_segments", "back_slashes", "successive_slashes"]}` | Approximate: Cloudflare's own normalization also decodes percent-encoding. `scope: "incoming"` (the default) changes only what rules see, so leave `UrlNormalize` off |
| Custom error rule / custom error page that sends visitors to a page | `CustomErrorPage: {"Switch": true, "ErrorPageRule": [{"ErrorPageAction": {"Action": "redirect", "StatusCode": "5xx", "RedirectCode": "302", "RedirectUrl": "https://…"}}]}` — **`StatusCode` goes inside `ErrorPageAction`** (400–599, `4xx` or `5xx`); beside it, as the reference shows, is refused | Approximate: BytePlus redirects to the page; Cloudflare serves it in place. Page content served inline from the rule stays `needs_person` |
| URI rewrite of the query string alone (`uri.query`) | `OriginArg` rules: `include`, `exclude`, `includePart` / `excludePart` (`"a;b"`), `addPart` / `set` (`"k=v;k2=v2"`), per `filetype` / `directory` / `path` / `regex` | replaces the Rules Engine route for static query rewrites. A dynamic query (from a field) stays Rules Engine |
| WAF rule on the `Origin` header (allow or block listed sites) | `OriginAccessRule: {"Switch": true, "RuleType": "allow"|"deny", "Origins": [...], "AllowEmpty": true, "IgnoreCase": true}` | 1:1 for a plain host-wide list |
| Origin redirects (Cloudflare passes an origin's 3xx to the visitor) | `FollowRedirect` stays **off** — BytePlus's default, read back on new domains | nothing to set; never turn it on in a migration |

No Cloudflare counterpart — leave these off: `OriginRetry`, `PageOptimization`
(Auto Minify was retired), `IpFreqLimit`, `IpSpeedLimit`, `BandwidthLimit`,
`DownloadSpeedLimit`, `MultiRange`, `VideoDrag`, `VideoPreview`, `RewriteHLS`,
`SignedUrlAuth`, `RemoteAuth`, `ProxyProtocol`, `HeaderLogging`.

### Origin timeout and server-sent events

| Cloudflare | BytePlus |
|---|---|
| `proxy_read_timeout` = N, when not the default 100 | **auto** — `Timeout: {"Switch": true, "TimeoutRules": [{"TimeoutAction": {"HttpTimeout": N, "TcpTimeout": 2}}]}` on every policy. `HttpTimeout` is the wait between reads after the first byte, Cloudflare's meaning; BytePlus's default is 60 s |
| a host serving **event streams** — any rule on it names `text/event-stream` (content type or `Accept` header), or its rules call it SSE | **auto** — `ServerSentEvent: {"Switch": true}` on that host's policy |

Cloudflare streams `text/event-stream` responses without being asked; BytePlus
buffers them unless `ServerSentEvent` is on. The rules only reveal hosts that
were configured for streaming, so add one line to the report: "any other host
that serves server-sent events needs `ServerSentEvent` on — tell me which".
`ServerSentEvent` is not in the public API reference, but `CreateServiceTemplate`
accepts it and `DescribeServiceTemplate` returns it (checked live 2026-12-24).

### Firewall rules → CDN access rules

Parse `http_request_firewall_custom` rules (`expression`) and legacy
`firewall_rules` (`filter.expression`, where present). Resolve `$name` list
references from `inventory.account_lists` first.

| Pure expression on one field | Field |
|---|---|
| `ip.src eq 192.0.2.1`, `ip.src in {192.0.2.1 198.51.100.0/24}`, `ip.src in $list` | IP |
| `ip.geoip.country eq "DE"`, `in {"DE" "FR"}` | geo |
| `http.user_agent eq "x"` / `contains "x"` | User-Agent (`contains` → `*x*`), `IgnoreCase: false` |
| `lower(http.user_agent) eq "x"` / `contains "x"` | User-Agent, `IgnoreCase: true` — a policy has one `IgnoreCase`, so don't mix these with case-sensitive entries on one policy (the mixed ones are **Approximate**) |
| `http.referer eq "x"` / `contains "x"` | Referer (`contains` → `*x*`) |

Actions: `block` is **deny**. `challenge`, `js_challenge` and
`managed_challenge` go to a **WAF bot rule** (`js` / `captcha`, waf.md) when the
domains go into WAF — the default run does. Only without WAF do they become a
CDN **deny** (stricter: a challenge becomes a block — say so). `allow` and
**`skip`** (Cloudflare's replacement for allow) are **allow**; `log` is a note.

| Bucket | BytePlus |
|---|---|
| deny IP | `IpAccessRule: {"Switch": true, "RuleType": "deny", "Ip": […]}` |
| deny User-Agent | `UaAccessRule: {"Switch": true, "RuleType": "deny", "UserAgent": […], "IgnoreCase": false}` — always send `IgnoreCase`: BytePlus documents no default |
| deny Referer | `RefererAccessRule: {"Switch": true, "RuleType": "deny", "Referers": […], "AllowEmpty": false}` |
| **allow / skip** | **not mapped** — see below |
| deny geo | `AreaAccessRule: {"Switch": true, "RuleType": "deny", "Area": ["RUS", "PRK"]}` — country codes converted below. No WAF needed. (WAF `UpdateAreaBlockRule` is the alternative when the domain is already in WAF) |

**Country codes.** Cloudflare uses ISO 3166 **two-letter** codes (`RU`);
`AreaAccessRule.Area` takes **three-letter** codes (`RUS`). Convert each, then
check it is in `bpctl call cdn DescribeCdnRegionAndIsp --body '{"Area":"Global"}'`
(`Result.Regions[].Code`, a read). Cloudflare's `T1` (Tor), `XX` (unknown) and
`EU` have no BytePlus area — report those as **manual**.

**Never map a country allow to `RuleType: "allow"`.** Cloudflare's allow
(or `skip`, or an IP access rule in `whitelist` mode) for a country means "skip
my other rules for these visitors". BytePlus's allow means "block everyone
else" — it would take the site down for the rest of the world.

`Switch`, `RuleType` and the list are all required. `RuleType` is `deny` or
`allow` — **not** `blacklist` / `whitelist`, which the API rejects. And there is
no `FilterType` or `Filters` field: a payload using them is accepted and applies
**nothing** (that was HelloBP v1's bug).

Only map an expression that is a pure match on one field. An expression that
combines fields (`ip.src … and http.request.uri.path …`), ORs different
fields, or negates one (`not ip.src …`) is **manual** — as a plain list it
would block far more, or the opposite, of what Cloudflare blocked.

> **Never turn a Cloudflare allow or skip rule into `"RuleType": "allow"`.** On
> Cloudflare, `allow`/`skip` means "skip the other security checks for these
> visitors". On a BytePlus access rule, `allow` means "block everyone who isn't
> on this list". Translating one into the other turns an allow-list into an
> outage. Report allow rules and migrate IP allow-lists with the WAF stage
> instead.

**Every other custom rule is manual — list each one with its target.** Name
the fields it uses:

| Cloudflare field | BytePlus target |
|---|---|
| `http.request.method`, `http.request.uri.path` / `.query` / `.extension`, `http.cookie`, `ip.src.asnum`, an empty User-Agent | WAF per-host bot rule (`CreateCustomBotConfig`, `Accurate` conditions) — waf.md |
| `http.request.headers["name"]` | WAF access rule with advanced conditions (`CreateAclRule`, `Advanced: 1`) — the bot-rule API drops named-header conditions (waf.md) |
| `http.request.version` | **manual** — no WAF condition for the HTTP version |
| `ip.geoip.continent` | WAF `UpdateAreaBlockRule` with the continent's countries |
| `cf.tls_version` | encryption policy `TlsVersion` (raise the minimum) |
| `cf.waf.score*` | WAF vulnerability protection preset (waf.md); managed-rule exceptions — see the buckets below |
| `cf.bot_management.ja3_hash` | WAF condition `request.ja3-hash` (waf.md) |
| `cf.client.bot`, other `cf.bot_management.*` fields | **manual** — no equivalent condition (waf.md, Bot Management) |
| `cf.waf.credential_check.*` | **unsupported** — no leaked-credential detection |
| a custom block response (`action_parameters.response`) | WAF custom block page |
| rate limiting (`http_ratelimit`) | WAF CC rule — `CreateCCRule` (see section 6) |

### User-Agent blocking and Zone Lockdown

| Source | Treatment |
|---|---|
| `ua_rules` with `mode: block`, not paused | **Migrated** — added to every policy's `UaAccessRule` deny list as the exact string, `IgnoreCase: false` (these rules are zone-wide). It is 1:1: Cloudflare matches the whole User-Agent, case-sensitively, with no wildcards, and so does a BytePlus entry without `*`. **Approximate** only if the value contains `*`, which BytePlus reads as a wildcard |
| `ua_rules` with a challenge mode | **Approximate** — a WAF bot rule per proxied host, `request.header.ua` (`ObjType 6`, `Opretar 2` equals), `Action` `js` or `captcha` (waf.md). Never a CDN deny: that would block visitors Cloudflare only challenged. Needs the domain in WAF |
| `lockdowns` (Zone Lockdown — URLs open only to listed IPs) | **manual** — WAF: an `Allow` ACL for the IPs plus a `Block` ACL on the same URL. **Never** a CDN allow list: it would lock out every other path |

### Zone-wide cache settings → every delivery policy

Checked live 2026-12-24. These go into **every** policy, **after** the host's
own `Cache` / `BrowserCache` rules (first match wins, so host rules keep
priority).

| Cloudflare | BytePlus | Bucket |
|---|---|---|
| `cache_level` (`aggressive` = standard) + `edge_cache_ttl` N | `Cache` rule on Cloudflare's default cacheable file types (`7z;avi;avif;apk;bin;bmp;bz2;class;css;csv;doc;docx;dmg;ejs;eot;eps;exe;flac;gif;gz;ico;iso;jar;jpeg;jpg;js;mid;midi;mkv;mp3;mp4;ogg;otf;pdf;pict;pls;png;ppt;pptx;ps;rar;svg;svgz;swf;tar;tif;tiff;ttf;webm;webp;woff;woff2;xls;xlsx;zip;zst` — HTML is not cached), `{"Action":"cache","DefaultPolicy":"origin_first","Ttl":N}` — follow the origin, N seconds when it sends no cache headers. Skip it when the host already has a catch-all (`directory` `/`) rule | auto |
| `browser_cache_ttl` N | `BrowserCache` rule `directory` `/`, `{"Action":"cache","DefaultPolicy":"origin_first","Ttl":N}` | **approximate** — BytePlus passes the origin's headers unchanged; Cloudflare raises a missing or shorter max-age to N. `DefaultPolicy: "cache"` would match more closely but forces `max-age=N` on responses the origin marks private or no-cache, so use it only if the user asks |
| `always_online` on | `OfflineCache: {"Switch": true, "Object": "request_error,error_code", "StatusCode": "502;504"}` | auto (documented as "submit a ticket", accepted on a test account) |

## 5. Settings that need the console

These have BytePlus equivalents, but the API shape or valid range differs
enough that automating them breaks. Put each one the zone uses into
`plan.manual_console_config` with its exact instruction:

| Cloudflare setting | BytePlus console path | Instruction |
|---|---|---|
| `true_client_ip_header` | CDN Features → Origin Fetch → Origin Request Headers | set `True-Client-IP` from the client-IP variable. Through the API this is a `RequestHeader` `set` with `${client_ip}` (gotchas) — not yet sent live, so read it back |
| `ip_geolocation` | — | **not possible** as configuration: BytePlus has no country header variable. Edge Functions (end of this file) can send `CF-IPCountry` where the account allows them |
| `origin_max_http_version` | CDN Features → Origin Fetch | match the origin HTTP version if offered |

Cloudflare retired Auto Minify in 2024 — there's nothing to carry.

## 6. Coverage — what you tell the user

List every feature the zone actually uses, in exactly one bucket. **Omitting a
feature is the one failure this skill must never have.**

**Auto** — the execute stage configures it exactly:
delivery policies (one per group of identically configured hosts) · the encryption policy · zone-wide and
host-scoped header transforms · exact-path redirects (dynamic redirects, page
rules, bulk redirects) · static exact-path and regex (`wildcard_replace`) rewrites ·
origin ports, including conditional ones (`ConditionalOrigin`) · compression,
including conditional rules · cache rules on host, folder, file type or exact path ·
zone-wide cache level and edge TTL · Always Online (`OfflineCache`) · cache-key
query-string sorting and include/exclude · origin timeout, WebSocket and
server-sent events · strict SSL (`OriginCertCheck`, when the account has it) ·
IP, User-Agent, Referer and country **block** rules · User-Agent blocking rules ·
WAF IP lists, country and ASN blocks, rate limits and custom rules (stage 6) ·
managed WAF rules switched off or in log mode, JA3 conditions and JA3 rate-limit
keys (waf.md)

**Already on BytePlus** — records and hostnames from section 1 that need
nothing. List them so the user sees they were considered.

**Approximate** — no exact BytePlus field, so the execute stage builds the
closest equivalent. For each item give: the Cloudflare rule (id and
description), the BytePlus rule you'll create, and **what differs** in one
line. Mark them 🟡.

| Feature | Closest BytePlus equivalent |
|---|---|
| conditional redirects and headers; wildcard and query redirects | Rules Engine, with the condition. **Not** origin-path rewrites, origin-port changes or compression off: the Rules Engine has no action for them (rule-engine.md) |
| `add` header operations, headers set from a field | Rules Engine / system variables |
| cache rules with a conditional scope | Rules Engine `cache_time` |
| compression `none` on a path or file type | a conditional `CompressionRules` entry that never compresses (section 4) |
| a content-type compression rule whose algorithms differ from the zone default | one merged `customize` rule with the zone default algorithms — see the caveat under compression |
| bulk redirects with subdomain or subpath matching | Rules Engine `redirect_request` |
| challenge, JS challenge and managed challenge actions | WAF bot rule `captcha` / `js` (managed challenge → `js`: Cloudflare picks the challenge itself); without WAF, a CDN deny — stricter, say so |
| `lower()` / `url_decode()` around a WAF condition | WAF regex condition with character classes (waf.md) — exact for case and `%3c`, Approximate for other encodings |
| managed security headers (`add_security_headers`) | `set` on every host's `ResponseHeader` — BytePlus sets them always, Cloudflare only when the origin hasn't |
| `browser_cache_ttl` | `BrowserCache` `origin_first` — section 4, zone-wide cache settings |
| hotlink protection | `RefererAccessRule` allow-list — every file, not only images |
| rate limiting (`http_ratelimit`) | WAF CC rule (`CreateCCRule`) — note what doesn't carry: response-code counting, verified-bot exclusions, challenge actions |
| Advanced Rate Limiting: several counting keys, counting expressions, periods over 30 minutes | `CreateCCRule` with up to 10 `Field` keys (IP, header, cookie, query argument, JA3) — keys BytePlus can't count by (ASN, country, host, JA4, body) are left out, which is stricter; a rule left with no per-client key is not migrated (waf.md) |
| managed WAF rulesets (Free Managed, Cloudflare Managed, OWASP Core) | vulnerability protection preset `loose` / `normal` / `strict`, with `block` or `observe` (waf.md). Per-rule overrides are listed, not copied: BytePlus rule ids differ |
| managed-rule exceptions that skip **all** managed rules (`skip` with `ruleset: "current"`) | WAF allow with `PermitFeature: ["vuln_signature"]` — the same scope Cloudflare skipped (waf.md). A skip of **specific** managed rules is Manual, below |
| custom rules on other fields that the WAF can express | WAF custom rule — the field table in section 4 |

**Rules for approximating** — each exists to stop an approximation from doing
harm:

- **Never widen access or drop a restriction.** If the closest equivalent
  would let through traffic Cloudflare blocked, or remove a check, the item is
  **Manual**, not Approximate. Allow and skip rules are never approximated
  with a BytePlus allow list (section 4).
- **A host whose access control BytePlus can't enforce is not created at
  all** — for example mTLS with client certificates from Cloudflare's managed
  CA, or Cloudflare Access in front of it. A BytePlus CDN domain answers on its
  CNAME as soon as it is added, before any cutover, so creating it would open
  the host to everyone. Leave the host, and every rule scoped only to it, out
  of the plan; report the host `not_migrated` (`needs_person`) with what
  BytePlus can't check, and list its rules under it.
- **Never drop the condition.** If the Rules Engine can't express part of it,
  the item is **Manual**.
- **Check WAF allow rules against block rules.** On BytePlus a WAF Allow match
  ends every WAF check, so an allowed range or country that contains a blocked
  IP or ASN lets it through — carve it out (waf.md). If it can't be carved out,
  the allow item is **Manual**.
- **Approximations are named in the one approval.** The approval summary lists
  them separately from the exact items, one line each with what differs, so the
  user can leave any out.
- If the user leaves one out, drop its steps and mark it `not_migrated`
  (`needs_person`) in the report.

**Manual** — has a BytePlus equivalent, needs a person or another stage:

| Feature | What to do |
|---|---|
| allow and skip rules | WAF stage for IP allow-lists |
| geo rules that aren't a plain country deny (country allow, challenge-only, combined with other fields), or a country deny the customer wants in WAF | WAF `CreateAclRule` with `IpAddType: 4` and `IpLocationCountry` (waf.md — a country **allow** must not cover blocked IPs), or `UpdateAreaBlockRule {Host, Action: "block", Location: [...]}`. A plain country deny is **auto** — CDN `AreaAccessRule` (section 4). Codes come from `GetAreaBlockInfo` → `OverSeaAreaInfoList[].AreaCode` (ISO-style, e.g. `"ES"`): check every Cloudflare country code is listed there and report any that are not. Needs the domain in WAF first (`CreateVolcWafServicesByBytePlusCDN`) |
| console settings | `plan.manual_console_config` |
| rules the Rules Engine or WAF can't express, and approximations the user declined | per feature — say why |
| Zone Lockdown | WAF Allow + Block ACLs on the URL |
| the cache-key parts of a cache rule | `CacheKey` in the delivery policy (query-string sort, include/exclude) — see section 4; only what `CacheKey` can't express is manual |
| serve-stale parts of a cache rule (`serve_stale`, `disable_stale_while_updating`), `respect_strong_etags` | no equivalent — **not possible**; `OfflineCache` covers Always Online only |
| configuration rules | per setting — section 4 |
| page rules other than `forwarding_url` | each action: cache settings → console caching; `ssl` → `OriginProtocol`; the rest per the settings tables |
| managed transforms (`managed_headers`) | `add_security_headers` → set `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `X-XSS-Protection: 1; mode=block` and delete `X-Powered-By` in every host's `ResponseHeader` (**approximate**: BytePlus sets them always, Cloudflare only when the origin hasn't; a host's own header rule wins). Visitor location headers and `remove_visitor_ip_headers`: **not possible** without Edge Functions / at all |
| Bot Fight Mode, Super Bot Fight Mode, AI-crawler blocking, `security_level`, `browser_check` | WAF bot protection — no 1:1 |
| rules using Bot Management score or verified bots (`cf.bot_management.score`, `cf.bot_management.verified_bot`, `cf.client.bot`) | the nearest is BytePlus managed bot classification (`SystemBotEnable`), which judges by its own signatures — a person decides; never switched on by the migration (waf.md) |
| managed-rule skips of **specific** rules (`action_parameters.rules`) | keep full vulnerability protection; a person adds a field exception (`CreateVulWhiteField`) if BytePlus blocks requests Cloudflare let through — an allow would skip every rule (waf.md) |
| WAF on the CDN domain | `CreateVolcWafServicesByBytePlusCDN {Domains: [...]}` puts existing CDN domains behind BytePlus WAF. Every WAF rule above needs this first; it is a write with billing impact — confirm with the user |
| uploaded certificates (`custom_certificates`) | the customer's own PEM chain and key, uploaded as in ssl.md "Bringing an existing certificate" — Cloudflare never returns the key. Until then the host gets a free certificate; say which hosts and the issuer they had |
| mTLS (client certificates, `cf.tls_client_auth` conditions) | only when the customer has their **own** CA: the encryption policy's `HTTPS.CertCheck` with that CA (in the official SDK, not yet checked live). Client certificates issued by Cloudflare's managed CA can't be verified anywhere else — the clients need new certificates |
| API Shield (schema validation, endpoint management, JWT validation) | BytePlus WAF API protection, set up in the console — not covered by this skill |
| load balancers | **BytePlus GTM** (`gtm` service): pools → `CreatePool`, steering → `CreateRule` / `UpdatePolicy`, monitors → `UpdateProbe`. GTM is a separate product: a 403 `AccessDenied` on `ListGtms` means the key has no GTM grant or GTM is not activated — say so and stop. Without GTM, only CDN origin weights carry |
| Workers routes | Edge Functions — see the end of this file: the account's `OverseaFunction` / `SparrowGlobal` flag decides whether they can run at all. Deployment is API-driven; porting the code is manual — the runtime APIs differ |
| custom error rules | Custom Error Pages — Cloudflare doesn't export the HTML |
| Logpush jobs | CDN real-time log delivery; fields differ |
| healthchecks | GTM health-check probes (`GetProbe` / `UpdateProbe`) — for GTM-managed records only. CDN origins have no active health checks |

**Unsupported** — Cloudflare-only; report it, never drop it:
Waiting Rooms · Spectrum · Zaraz · Page Shield · Cache Reserve · Network Error
Logging · Access / Zero Trust apps · Custom Hostnames (SSL for SaaS) · DDoS L7
overrides · Snippets · custom log fields · cipher suite choice (`ciphers`,
Advanced Certificate Manager — BytePlus sets TLS versions only) · Regional
Services / Data Localization · `cf.bot_management.ja4`, JS detection and
detection ids, `cf.threat_score` · complexity-based rate limits · Exposed
Credentials Check · DNS record types with no BytePlus
equivalent · leaked-credential checks and rules · security.txt · managed
robots.txt · Tiered Cache · cache deception armor · Zstandard · these zone
settings when on: `0rtt`, `early_hints`, `automatic_https_rewrites`,
`email_obfuscation`, `rocket_loader`, `server_side_exclude`,
`opportunistic_encryption`, `opportunistic_onion`, `pseudo_ipv4`,
`speed_brain`, `fonts`, `nel` (Network Error Logging), `challenge_ttl`,
`polish`, `mirage`

Any other setting in `zone_settings.by_id` that is turned on and isn't covered
in this file goes under **Unsupported**, marked "not assessed — check". Better
a line the user can dismiss than a feature nobody looked at.

**Not read** — every section of `inventory.errors`. A section that couldn't be
read is **not** a section with nothing in it: say which, why, and which token
permission fixes it (Page Rules need a **user-owned** token — see extract.md).

**Stays on Cloudflare** — DNS records, DNSSEC and Email Routing. DNS isn't
part of the migration (the skill's Scope section), so these are unaffected.
Give them one line, not work items.

### Warnings: what will break on BytePlus

Put these at the top of the report when they apply:

- **Authenticated Origin Pulls is on** (`origin_tls_client_auth.enabled`).
  The origin accepts only connections presenting Cloudflare's client
  certificate, so it will **refuse BytePlus**. The origin's mTLS requirement
  must change before BytePlus can serve the host.
- **Workers placeholders as origins** (`cf_worker`) — there is no origin
  behind them for BytePlus to fetch.
- **An origin firewall that admits only Cloudflare's IPs** will refuse BytePlus.
  Say so whenever the zone's hosts have real origins: the origin's allow-list
  must add BytePlus's back-to-origin addresses first. `DescribeCdnUpperIp
  {Domain, IpVersion: "ipv4"}` lists them, but only once BytePlus enables it for
  the account (`AccessDenied.WhitelistUnauthorized` otherwise) — then add it to
  `account_requests`.
- Only if the user asked to move DNS: Email Routing stops once MX leaves
  Cloudflare, and HTTPS/SVCB and over-long TXT records can't be created.

## Plan file

`plan.json`:

```json
{
  "domain": "example.com",
  "zone_id": "<cloudflare zone id>",
  "ssl_mode": "full",
  "origin_groups": [
    {"template_title": "policy-example-com",
     "origin": {"host": "192.0.2.10", "type": "A", "instance_type": "ip", "cf_worker": false,
                "https_port": "443", "ipv6_origin": null},
     "domains": ["example.com", "api.example.com"]}
  ],
  "cdn_domains": ["example.com", "api.example.com"],
  "already_on_byteplus": [],
  "dns_only_records": [],
  "dns_records": [],
  "cipher_payload": {"HTTPS": {}},
  "service_payloads": {"policy-example-com": {}},
  "manual_console_config": [],
  "coverage": {"auto": [], "approximate": [], "already_on_byteplus": [], "manual": [], "unsupported": [], "not_read": [], "stays_on_cloudflare": []},
  "warnings": []
}
```

Store the finished payloads in the plan, so the execute stage sends exactly
what the user reviewed.

## 7. Edge Functions — what configuration can't express

**Check the account flag first.** A function only receives traffic through a
forwarding rule, and BytePlus refuses forwarding rules unless the account has
`OverseaFunction: true` (domains outside the mainland) or `SparrowGlobal: true`
(global domains) in `DescribeCdnWhitelist` — in the API and in the console
alike, even after Edge Functions is activated and functions are published. If
the flag is `false`, every row below is **not possible** until BytePlus support
enables it: say so in the plan rather than building functions that can't run.
With the flag on, try one path-scoped rule on one domain first and read
`GetForwardRulesTicket` (gotchas, Edge Functions).

Use a function (one per distinct behaviour set, bound only to the hosts that
need it) for:

| Cloudflare | Function |
|---|---|
| Response header `add` (a second `Set-Cookie`, `Vary` append) | `fetch(…, {proxy: "cdn"})`, then `headers.append` |
| Header value copied from a request header (CORS `Origin` echo) | read the request header, set it on the response |
| `lower()` / other transforms in a redirect target | compute it; `Response.redirect(url, status)` |
| `ip.geoip.country` in a header or query (`X-…-Country`, `CF-IPCountry`, visitor location headers) | `event.info.geo` (map HK/MO/TW from `province`); city and region too; lat/long, postcode, timezone have no source — Approximate |
| security.txt (zone setting) | answer `/.well-known/security.txt` directly; forwarding rule on that path only |

Managed robots.txt: check what Cloudflare actually serves at `/robots.txt`
before building anything — it may serve nothing extra. `remove_visitor_ip_headers`
can't be reproduced: BytePlus adds `X-Real-IP` / `X-Forwarded-For` to origin
requests after any function runs.
