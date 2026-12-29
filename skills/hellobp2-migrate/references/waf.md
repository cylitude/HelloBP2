# Stage 6 — WAF rules

Move Cloudflare IP access rules, country and ASN rules, custom firewall rules,
rate limits and challenges to BytePlus WAF. This stage also stands on its own.

> **An Allow match ends every WAF check on BytePlus** — block rules, country
> blocks, bot rules and rate limits are all skipped (BytePlus's "Priority of
> global policies"). Cloudflare lets the more specific rule win instead: IP
> beats IP range beats ASN beats country. Every Allow rule below must be checked
> against the Block rules first (section 2, "Overlapping allow and block").

## 1. Check WAF exists on the account

```bash
bpctl call waf ListDomain --body '{"Page":1,"PageSize":100,"AccurateQuery":0,"Region":"byteplus-global"}'
```

`Page`, `PageSize` and `AccurateQuery` are required by BytePlus's reference —
note `Page`, not `PageNum`. `Region` is the WAF instance's region; the only value
BytePlus documents is **`byteplus-global`**, and the API echoes it back in
`ResponseMetadata.Region`. The API accepts any `Region` without complaint, so if
the user's WAF console shows a different region, use that one.

An empty `Data` means **no domains are onboarded to WAF** — there's nothing to
attach a rule to, and every `CreateAclRule` will fail however correct the
payload is. Authenticating against WAF does not mean the account has it. For
CDN domains, `CreateVolcWafServicesByBytePlusCDN` onboards them (billing
impact — confirm first).

When WAF isn't enabled: **say so and stop the WAF strategy.** Don't retry with
different payloads, don't guess enum values, and never present a dry run as a
created rule. Offer the CDN strategy (section 5) for block lists, or ask the
user to enable WAF and onboard the domains.

## 2. Collect the IP rules

| Source | Call |
|---|---|
| IP access rules — zone | `bpctl cf get /zones/<zone_id>/firewall/access_rules/rules -q per_page=1000` (paginate) |
| IP access rules — account | `bpctl cf get /accounts/<account_id>/firewall/access_rules/rules -q per_page=1000` |
| Legacy firewall rules | `bpctl cf get /zones/<zone_id>/firewall/rules` |
| Custom firewall rules | `bpctl cf get /zones/<zone_id>/rulesets/phases/http_request_firewall_custom/entrypoint` (404 = none) |
| Lists referenced as `$name` | `bpctl cf get /accounts/<account_id>/rules/lists`, then `/rules/lists/<list_id>/items` |
| Zone Lockdown | `bpctl cf get /zones/<zone_id>/firewall/lockdowns` |

Legacy firewall rules were retired by Cloudflare in 2025; an error saying the
API is unavailable means there are none to read there — note it and carry on.

### What carries across

**IP access rules** (`configuration.target`, `configuration.value`, `mode`):

| Condition | Result |
|---|---|
| target `ip`, `ip_range` or `ip6`, mode `block` | **Block** |
| target `ip`, `ip_range` or `ip6`, mode `whitelist` (Cloudflare's name for allow) | **Allow** — report it **migrated** when no Cloudflare block or challenge rule covers any of its addresses (see "Overlapping allow and block"); CDN-level deny lists that don't include the address don't make it differ. Approximate only when the overlap check had to change something |
| mode `challenge`, `js_challenge`, `managed_challenge` | not an ACL — **WAF bot rule**, Approximate — one `CreateCustomBotConfig` per proxied host (these rules are zone-wide), `Action` `js` (`js_challenge`, `managed_challenge`) or `captcha` (`challenge`), conditions OR'ed: one address `ObjType 12` / `Opretar 2`, a country `Opretar 25`, an ASN `Opretar 28` (see "Per-host conditions and challenges"). An IP **range** goes in an IP group (`AddIpGroup`) and the condition is `Opretar 23` with the group id **as a string** (verified 2026-12-28) |
| target `country`, mode `block` | not an IP list — CDN `AreaAccessRule` deny (mapping.md, country codes), or WAF `UpdateAreaBlockRule` when the domain is in WAF |
| target `country`, mode `whitelist` | **never** an `AreaAccessRule` allow (that blocks every other country). WAF `CreateAclRule` with `AclType: "Allow"`, `IpAddType: 4`, `IpLocationCountry: ["SG"]`. Codes from `GetAreaBlockInfo`. **But** it also lets through every blocked IP or ASN located in that country, which Cloudflare didn't — see "Overlapping allow and block" |
| target `asn` | not an IP list — a WAF custom rule (`AccurateGroup`, operator 28 = ASN) |

**Firewall expressions** — migrate a rule only when it is a **pure IP match**:
`ip.src eq <ip>` or `ip.src in {…}` and nothing else.

| Expression | Result |
|---|---|
| pure IP match, action `block` | **Block** |
| pure IP match, action `allow` or `skip` (Cloudflare's replacement for allow) | **Allow** |
| negated (`not ip.src …`, `ip.src ne …`) | skip — as a plain list it would do the opposite |
| IP combined with another field (`… and http.request.uri.path …`) | skip — a bare IP list would broaden the rule; recreate as a WAF custom rule |
| `challenge` actions | not an ACL — a WAF bot rule ("Per-host conditions and challenges" below) |
| `ip.src in $named_list` | resolve the list's items (kind `ip`), then treat as a pure IP match. If the list can't be read, skip and say so |
| `ip.src … or <another field>` | skip — each part needs its own rule; report it |

Normalise every value to CIDR: a single IPv4 address becomes `/32`, a single
IPv6 address `/128`. Drop duplicates. A rule sent with `IpAddType: 3` and a
**one-entry** `IpList` is stored as `IpAddType: 1` with the address in
`ClientIp` and `IpList: null` — still that one IP, not all IPs. The runner's
read-back treats the two forms as the same; don't re-create such a rule. **The same value in both Block and Allow
is a conflict** — Block wins (an approximation never widens access); report
the conflict in `report.json`.

### Overlapping allow and block

Cloudflare resolves an overlap by specificity: a blocked `192.0.2.50` inside an
allowed `192.0.2.0/24` stays blocked, and a blocked IP or ASN inside an allowed
country stays blocked. BytePlus doesn't — the Allow ends all checks. So before
creating any Allow rule:

1. **IP and range allows:** remove every blocked address from the allowed
   ranges. Python's `ipaddress` does it exactly:
   `list(ip_network("192.0.2.0/24").address_exclude(ip_network("192.0.2.50/32")))`
   gives the 8 ranges that cover the rest. Put those in the Allow group instead
   of the original range, and say in the report that the range was split.
2. **Country allows:** the allow must not apply to any IP, range or ASN that a
   Cloudflare IP access rule blocks or challenges (they beat a country rule on
   Cloudflare). Put those IPs and ranges in their own IP group (`AddIpGroup`),
   then give the country Allow rule advanced conditions, AND'ed (checked live
   2026-12-26: stored and read back exactly):

   ```json
   "Advanced": 1,
   "AccurateGroup": {"Logic": 1, "AccurateRules": [
     {"HttpObj": "request.header.clientip", "ObjType": 12, "Property": 0, "Opretar": 24, "ValueString": "<IpGroupId>"},
     {"HttpObj": "request.header.clientip", "ObjType": 12, "Property": 0, "Opretar": 29, "ValueString": "64496"}]}
   ```

   `24` is "does not belong to IP group" (`ValueString` is the group id as a
   string), `29` "does not belong to ASN" — one rule per ASN. Keep
   `IpAddType: 4` and `IpLocationCountry`. If BytePlus won't store it, the
   country allow is **Manual** — it would widen access — and the user decides.
3. **ASN allows:** the same as countries, with `IpAddType: 3` and the ASN as an
   advanced condition.

A Block rule never needs carving: a block inside an allowed range is exactly
what step 1 handles.

Put the counts, the skipped rules with reasons, and the conflicts in
`report.json`. On request, write `migration/<zone>/block-ips.csv`,
`allow-ips.csv` and `all-ips.csv` (columns `ip, cidr, action, source, note`)
for review.

### Zone Lockdown

Each lockdown says "these URLs answer only these IPs". On BytePlus that is two
WAF ACL rules on the same `Url` and hosts: an `Allow` rule for the lockdown's
IPs, then a `Block` rule for everyone else. Both need the domains in WAF. **Never
build it from a CDN `allow` list** — that blocks every other visitor on every
path of the domain.

Because an Allow match ends every WAF check, the lockdown's IPs would also skip
rate limits and bot rules on that URL, which Cloudflare didn't do. Closer:
give the Allow a `PermitFeature` list that skips only the access rules, or use
a single Block rule on the URL with an advanced condition "client IP not in the
lockdown set" (`Opretar 15`). Neither is checked live yet: create one, read it
back, and report the lockdown as Approximate until an edge test confirms it.

## 3. Pick a strategy

| | WAF (preferred) | CDN (fallback) |
|---|---|---|
| Needs | WAF enabled with the domains onboarded | nothing extra |
| Block lists | ✓ | ✓ |
| Allow lists | ✓ | **✗ never** |
| Calls | a few, whatever the domain count | one per domain |

## 4. WAF strategy

**Checked live 2026-12-24** — every payload in this section, as written here,
was accepted. Sign WAF calls with `--region byteplus-global` (BytePlus's own
samples do; `singapore` works for reads).

### Put the CDN domains behind WAF first

The console's "Add website" for CDN domains is this one call — there is no
other onboarding API. It is billed: name it in the approval summary.

```bash
bpctl call waf CreateVolcWafServicesByBytePlusCDN --region byteplus-global --body '{
  "ProjectName": "", "ProjectFollow": 1,
  "TLSEnable": 0, "TLSFieldsConfig": {"HeadersConfig": {"Enable": 0}},
  "Domains": ["example.com", "www.example.com"]
}'
```

**Send `TLSFieldsConfig` even with logging off.** Without it BytePlus answers
`InternalError` ("Internal service error") for every domain — it looks like an
outage or a missing subscription, and it is neither. `TLSEnable` is request
logging (log service, may cost extra); leave it `0` unless the user asks.
`Result.DomainList` echoes the onboarded domains; WAF starts with vulnerability
protection on (normal, block), and AutoCC, API protection and system bots off.

### Switch on the modules your rules need (checked live 2026-12-27)

Each WAF domain has a switch per protection module, and **two modules the
migration writes rules into start switched off.** A rule created in a module
that is off is stored and listed, but the module doesn't run. Read the switches
with `ListDomain` (`{"Domain": "<host>", "Page": 1, "PageSize": 5, "Region":
"byteplus-global"}`, fields ending in `Enable`); set them with one call per host:

```bash
bpctl call waf UpdateWafServiceControl --region byteplus-global --body '{
  "Host": "www.example.com", "WafEnable": 1, "CustomBotEnable": 1}'
```

| Module | Default after onboarding | Holds | Switch |
|---|---|---|---|
| Vulnerability protection | **on** | managed rules (next section) | `WafEnable` |
| Rate limiting | on | `CreateCCRule` | `CcEnable` |
| IP allow / block lists | on | `CreateAclRule` | `WhiteEnable`, `BlackIpEnable` |
| **Custom bot rules** | **off** | `CreateCustomBotConfig` — challenges, ASN and condition rules | `CustomBotEnable` |
| **Bot statistics / frequency** | **off** | `CreateBotAnalyseProtectRule` (`StatisticalType` 2 / 1) | `BotRepeatEnable`, `BotFrequencyEnable` |
| Managed bot classification | off | BytePlus's own bot signatures — **never switched on by a migration** (see Bot Management below) | `SystemBotEnable` |

Plan one `UpdateWafServiceControl` step per host after its WAF rules, turning
on exactly the modules that host has rules in, plus `WafEnable` from the
managed-rules mapping below. Never switch on a module the host has no rules
in: that changes behaviour Cloudflare didn't have.

### Managed rules → vulnerability protection (checked live 2026-12-27)

Cloudflare's managed rulesets are deployed in the `http_request_firewall_managed`
phase as `execute` rules; `action_parameters.id` names the ruleset:

| Ruleset | id | Plans |
|---|---|---|
| Cloudflare Free Managed Ruleset | `77454fe2d30c4220b5701f6fdfb893ba` | Free (on by default) |
| Cloudflare Managed Ruleset | `efb7b8c949ac4650a09736fc376e9aee` | Pro and up |
| Cloudflare OWASP Core Ruleset | `4814384a9e5d4991b9815dcfc25d2f1f` | Pro and up |
| Exposed Credentials Check | `c2e184081120413c86c3ab7e14069605` | Pro and up (retired) |

BytePlus has one managed module, **vulnerability protection** (about 2,250
rules in four sets: common detection — SQLi, XSS, code execution, SSRF and the
rest — logical vulnerabilities, scanners, web backdoors). It has three presets
and an action, set per host:

```bash
bpctl call waf UpdateVulnerabilityConfig --region byteplus-global --body '{
  "Host": "www.example.com", "RuleMode": "normal", "Action": "block",
  "AdvanceConfig": {"AutoTraversal": {"Enable": false}, "FreqScan": {"Enable": false}}}'
```

`AdvanceConfig` with both objects is required. Read back with
`GetVulnerabilityConfig {"Host": …}` — `RuleMode` and `Action` come back as sent.

| Cloudflare (enabled `execute` rules for the host) | BytePlus | Bucket |
|---|---|---|
| none, or every one disabled | `UpdateWafServiceControl` `WafEnable: 0` — BytePlus would otherwise block by default | Migrated; say in the report that BytePlus can add this protection |
| Free Managed Ruleset only | `RuleMode: "loose"` | Approximate |
| Cloudflare Managed Ruleset | `RuleMode: "normal"` | Approximate |
| OWASP Core Ruleset — anomaly score threshold (rule `6179ae15870a4bb7b2d480d4843b323c`, `score_threshold`) 60 / low sensitivity, paranoia level 1 | `loose` | Approximate |
| OWASP — threshold 40 / medium, or no threshold override; paranoia 1–2 | `normal` | Approximate |
| OWASP — threshold 25 / high, or paranoia level 3–4 enabled | `strict` | Approximate |
| several rulesets | the strictest preset among them | Approximate |
| `overrides.action: "log"` (whole ruleset in log mode) | `Action: "observe"` | Migrated |
| `overrides.action: "block"`, or no override | `Action: "block"` | Migrated |
| `overrides.action` a challenge | `Action: "block"` — vulnerability protection only blocks or observes; stricter | Approximate |
| `overrides.rules` / `overrides.categories` disabling or changing individual rules | keep the preset; list each overridden rule in the report | Approximate — BytePlus rule ids are unrelated to Cloudflare's, and `RuleMode: "custom"` starts with **every** rule off (`UpdateCustomSystemVulRule` turns them on one by one), so never use custom mode to imitate an override |
| `execute` rule with an `expression` narrower than the host (a path, a method) | the preset applies to the whole host | Approximate — broader |
| Exposed Credentials Check, leaked-credential checks, payload logging | — | No equivalent |

**Exceptions.** A Cloudflare `skip` rule that skips managed rules — in the
managed phase with `action_parameters.ruleset: "current"`, or anywhere with
`phases` naming `http_request_firewall_managed` — becomes a WAF `CreateAclRule`
`AclType: "Allow"` with its conditions and `PermitFeature: ["vuln_signature"]`
(add `"scan_freqvuln"` and `"scan_direnum"` when those scans are on). That
skips the same thing Cloudflare skipped — all managed rules for those requests
— so it doesn't widen access; it is Approximate only where the conditions are.

A skip of **specific** managed rules (`action_parameters.rules`, or
`action_parameters.rulesets` naming only some of the zone's managed rulesets)
has no per-rule equivalent. **Don't create the allow:** it would switch off every
vulnerability rule for those requests, letting through attacks Cloudflare still
blocked. Keep full protection and report the skip `not_migrated`
(`needs_person`): BytePlus may block requests Cloudflare let through there
(false positives); if the customer sees them, a person adds a
`CreateVulWhiteField` exception for the field involved, or accepts the wider
allow knowingly.

`CreateVulWhiteField` (`FieldArea`: `url`, `args`, `cookies`, `headers` or
`bodydetail`, with `FieldList` the name) stops vulnerability rules inspecting
one field. Cloudflare has no field exceptions, so a migration never needs it;
use it only when a customer asks to stop a false positive on one field.

`ListVulnerabilityRule` needs `Host`, and ignores `PageSize`: it returns every
rule (about 2,000) in one answer. Don't page through it.

For each action (`Block`, then `Allow`), split the CIDRs into groups of at most
500 and create one IP group per chunk:

```bash
bpctl call waf AddIpGroup --region byteplus-global --body '{"AddType":"List","Name":"cfblock1","IpList":["192.0.2.1/32","198.51.100.0/24"]}'
```

`Result.IpGroupId` is an integer. Then one ACL rule per action, covering every
domain at once:

```bash
bpctl call waf CreateAclRule --body '{
  "Name": "cf-migration-block",
  "AclType": "Block",
  "Enable": 1,
  "Url": "/*",
  "HostAddType": 3,
  "HostList": ["example.com", "www.example.com"],
  "IpAddType": 2,
  "IpGroupId": [101, 102],
  "Description": "Migrated from Cloudflare IP access rules"
}'
```

- **`AclType` is capitalised: `Block` or `Allow`.** The API rejects lowercase,
  so HelloBP v1's `deny` / `allow` never worked.
- **`Enable` is the integer `1`**, not `true`. `IpGroupId` holds integers.
- **`HostAddType` and `IpAddType` are settled** by BytePlus's official Terraform
  provider documentation:

  | Field | Value | Then send |
  |---|---|---|
  | `HostAddType` | `3` — a list of domain names | `HostList` |
  | `IpAddType` | `2` — IP groups | `IpGroupId` (integers) |
  | `IpAddType` | `3` — a manual IP list | `IpList` |

  HelloBP v1 used `1` for both, which was wrong. If the API still rejects these,
  report the error — don't cycle through other numbers.
- **`AddIpGroup`: `AddType` is `"List"`** (`"File"` is upload). `"ip"` is refused
  (`Invalid Parameter. AddType`). `Name` is 3–63 letters, digits or Chinese
  characters — **no hyphens or other symbols**.
- **`Url` `"/*"` is the whole site.** `"/"` matches only the home page; `/test/*`
  a prefix; `*` may appear once.
- **`Description`** may hold letters, digits, spaces and `. _ - = ,` only —
  parentheses are refused (`Invalid Parameter. Description`). `Name` allows
  letters, digits, `.`, `_`, `-`.
  `Name`, `AclType`, `Enable`, `HostAddType`, `IpAddType` and `Url` are all
  required.

### Rate limits → `CreateCCRule` (Approximate)

One rule per host × path; `Host` must already be in WAF. Checked live 2026-12-24:

```json
{"Name": "cf-rl01-www-login", "Host": "www.example.com", "Url": "/login",
 "Field": "CLIENTIP", "CountTime": 10, "SingleThreshold": 20, "PathThreshold": 20,
 "CCType": 2, "EffectTime": 10, "Enable": 1, "RulePriority": 0, "CronEnable": 0}
```

- **`PathThreshold` is required** in practice, though documented as optional
  (`PathThreshold and SingleThreshold error` without it). It counts all requests
  to the path. **Set it equal to `SingleThreshold`**: one IP reaching the
  threshold already means the path has, so the rule fires exactly when one
  client passes it — Cloudflare's per-IP meaning. A lower value is not allowed to
  stand in; a higher one would loosen it.
- Cloudflare `period` → `CountTime` (5–1800), `requests_per_period` →
  `SingleThreshold`, `mitigation_timeout` → `EffectTime` (1–86400), action
  `block` → `CCType: 2` (`managed_challenge`/`js_challenge` → 6, `challenge` → 7,
  `log` → 0). `ip.src` → `Field: "CLIENTIP"`; a header or cookie characteristic
  → `HEADER:Name` / `COOKIE:Name`.
- `Url` is one exact path or `/dir/*`; a Cloudflare `in {…}` set becomes one rule
  per path, per host.
- **Advanced Rate Limiting (Business, Enterprise) — checked live 2026-12-27.**
  `Field` takes up to 10 counting keys, comma-separated, and conditions go in
  `AccurateGroup` (same `HttpObj` / `ObjType` / `Opretar` table as the bot
  rules below). This rule was created and read back exactly as sent:

  ```json
  {"Host": "www.example.com", "Name": "cf-arl-api", "Url": "/api/*",
   "Field": "CLIENTIP,HEADER:X-Api-Key,ARGS:token,JA3HASH",
   "CountTime": 60, "SingleThreshold": 100, "PathThreshold": 100,
   "CCType": 2, "EffectTime": 600, "Enable": 1, "RulePriority": 0, "CronEnable": 0,
   "AccurateGroup": {"Logic": 1, "AccurateRules": [
     {"HttpObj": "request.header.clientip", "ObjType": 12, "Opretar": 28, "Property": 0, "ValueString": "13335"}]}}
  ```

  | Cloudflare `characteristics` | `Field` |
  |---|---|
  | `ip.src` | `CLIENTIP` |
  | `http.request.headers["x"]` | `HEADER:x` |
  | `http.request.cookies["x"]` | `COOKIE:x` |
  | `http.request.uri.args["x"]` | `ARGS:x` |
  | `cf.bot_management.ja3_hash` | `JA3HASH` |
  | `cf.colo.id` | leave out (see below) |
  | `ip.src.asnum`, `ip.src.country`, `http.host`, `http.request.uri.path`, `cf.bot_management.ja4`, `cf.unique_visitor_id`, JSON body fields, `ip.src.subnet` | **no counting key** — see the rule below |

  - **Leaving a key out is only safe while a per-client key remains**
    (`CLIENTIP`, `HEADER:`, `COOKIE:`, `ARGS:` or `JA3HASH`): BytePlus then
    counts those clients across the dropped values together — stricter,
    Approximate, say so. **If no per-client key would remain** (the rule counts
    only by ASN, country, host, path, JA4 or body fields), BytePlus would count
    every visitor as one and block the whole host at the threshold. Don't
    create it: report it `not_migrated` (`needs_person`), with the threshold it
    would have hit, and suggest a per-IP limit instead.
  - A separate **counting expression** (`counting_expression`) has no
    equivalent: BytePlus counts the requests the rule matches. Approximate.
  - **`period` above 1800 seconds** (Enterprise allows 3600): use
    `CountTime: 1800` and halve `requests_per_period`. Approximate.
  - **Complexity-based limits** (`score_per_period`, `score_response_header_name`)
    and `requests_to_origin`: no equivalent — report Manual.
- **Why Approximate:** BytePlus counts per client across all its nodes, where
  Cloudflare counts per data centre (`cf.colo.id`) — BytePlus is stricter; and a
  `not cf.client.bot` exemption has no equivalent, so verified bots are limited
  too. Say both in the report.

Pause about 0.3 seconds between live calls.

### Custom rules, countries, ASNs and challenges (checked live 2026-12-24)

Cloudflare custom rules (`http_request_firewall_custom`) and IP access rules
with a country, ASN or challenge action map to two WAF features.

**Country and IP-list rules for many hosts → `CreateAclRule`.**

| Cloudflare | `CreateAclRule` |
|---|---|
| block countries (`ip.src.country in {…}`) | `AclType: "Block"`, `IpAddType: 4`, `IpLocationCountry: ["KP","SY"]` |
| allow a country (IP access rule `whitelist`, target `country`) | `AclType: "Allow"`, `IpAddType: 4`, `IpLocationCountry: ["SG"]` |
| block an IP list (`$list`) | `AddIpGroup` with the list's items, then `IpAddType: 2` |
| `skip` action for some phases on a path | `AclType: "Allow"` on that `Url`, with `PermitFeature` naming only what to skip. Map each skipped Cloudflare part to the BytePlus feature that now holds it: `phases: ["http_ratelimit"]` → `httpflood`; `http_request_firewall_custom` (or `ruleset: "current"`) → `user_ua_bot`. `products` such as `uaBlock`, `bic`, `securityLevel` and `hot` map to **nothing**: Cloudflare User-Agent blocking became a CDN `UaAccessRule`, which a WAF allow can't skip, and the rest have no BytePlus equivalent. Never add `user_ua_bot` for `uaBlock` — it would skip every custom bot rule (ASN blocks, challenges) for those clients |
| the `skip` rule's IPs include one that a Cloudflare IP access rule blocks | leave that IP out: on Cloudflare the IP block runs first and the skip never applies to it |

- **WAF country codes are 2-letter** (ISO 3166-1 alpha-2). The CDN's Rules
  Engine `client_area` and a policy's `ConditionalOrigin` `client_ip belong`
  take **3-letter** codes (`SGP`, `MYS`). Convert per destination.
- An allow rule without `PermitFeature` lets the request skip **every** WAF
  check. For a Cloudflare `skip` that names phases, list only those — never
  widen it.
- `Description` also refuses `/`. Write "the health path", not "/health".

**Per-host conditions and challenges → `CreateCustomBotConfig`.** One rule per
host and action. Conditions are OR'ed (`Logic: 2`) or AND'ed (`Logic: 1`):

```json
{"Host": "www.example.com", "BotType": "cf-js-www", "Action": "js", "Enable": 1,
 "VerificationExemptionTime": 1800, "Description": "Cloudflare custom rule - managed challenge",
 "Accurate": {"Logic": 2, "AccurateRules": [
   {"HttpObj": "request.path", "ObjType": 3, "Opretar": 10, "Property": 0, "ValueString": ".env"},
   {"HttpObj": "request.header.clientip", "ObjType": 12, "Opretar": 28, "Property": 0, "ValueString": "64496"},
   {"HttpObj": "request.header.clientip", "ObjType": 12, "Opretar": 25, "Property": 0, "ValueString": "IR"}]}}
```

- `Action`: `block`, `observe`, `js`, `captcha`, `pow`, `permit`. Cloudflare
  `block` → `block`; `js_challenge` and `managed_challenge` → `js`
  (**Approximate**: Cloudflare picks the challenge type itself); `challenge` →
  `captcha`; `log` → `observe`.
- **`js` and `captcha` need `VerificationExemptionTime`** (30–3600 seconds,
  how long a passed challenge lasts). Use the zone's `challenge_ttl`. The error
  says **`ActionExemptionTime`**, but that name is refused too — the field is
  `VerificationExemptionTime`. Leave it out for `block`.
- **Condition fields — every row below was created and read back exactly as
  sent (live, 2026-12-24 to 12-26).** Use these; do not mark a rule Manual
  because a code "is unconfirmed" when it is in this table:

  | Cloudflare field | `HttpObj` | `ObjType` | `Opretar` used |
  |---|---|---|---|
  | `http.request.uri.path` | `request.path` | 3 | 2 equals, 6 contains, 8 starts with, 10 ends with |
  | `http.request.uri.path.extension in {"env" "git"}` | `request.path` | 3 | 10 ends with `.env`, one condition per extension, OR'ed — the rule is then **Approximate**: Cloudflare's extension ignores case and is only the part after the last dot; "ends with" is case-sensitive on the raw path. Say so in `differs` |
  | `http.request.uri.query` | `request.queryargs` | 4 | 6 contains, 16 regex |
  | `http.user_agent` | `request.header.ua` | 6 | 2 equals, 6 contains, 16 regex |
  | `http.request.method` | `request.method` | 2 | 2 equals (`"POST"`) |
  | `ip.src` (one address) | `request.header.clientip` | 12 | 2 equals |
  | `ip.src.country` | `request.header.clientip` | 12 | 25 IP location (2-letter code) |
  | `not ip.src.country in {"SG" "MY" …}` | `request.header.clientip` | 12 | 26 not in IP location — **one condition per country**, all AND'ed (`Logic: 1`) with the rule's other tests (verified 2026-12-28). A comma list in one value is stored too, but whether it is read as several countries is undocumented: don't use it |
  | `ip.src in {192.0.2.0/24}` (a range) | `request.header.clientip` | 12 | 23 in IP group — `ValueString` is the `IpGroupId` as a string (`"6926"`; an integer is refused with `decode error`); create the group first with `AddIpGroup` (verified 2026-12-28). In a plan write `"ValueString": "{{<AddIpGroup step>.Result.IpGroupId}}"` — HelloBP always sends `ValueString` as a string, so this works as is and is **not** a reason to hold the rule. `Opretar 2` with a CIDR is stored, but "equal to" a range is undocumented: don't use it |
  | `ip.src.asnum` | `request.header.clientip` | 12 | 28 in ASN (number as a string) |
  | `http.request.headers["x-name"]` | `request.header.x-name` | 14 | 5 not equal — **access rules only**, see below |
  | `cf.bot_management.ja3_hash` (Enterprise Bot Management) | `request.ja3-hash` | 23 | 2 equals — checked live 2026-12-27, `byteplus-global` only |

  **Enterprise Bot Management fields** other than JA3 have no condition:
  `cf.bot_management.score` and `cf.bot_management.verified_bot` /
  `cf.client.bot` have no equivalent condition. A rule that uses them is
  `not_migrated` (`needs_person`), like Bot Fight Mode: BytePlus's managed bot
  classification (`SystemBotEnable`) is the nearest feature, but it decides by
  its own signatures, not a score — it would let through some bots Cloudflare
  challenged and may block bots Cloudflare allowed. Name it as the suggestion;
  **don't switch it on**. When the rule also has conditions BytePlus can
  express (a path, a method), report the whole rule — dropping the bot test
  would widen it to every visitor. `cf.bot_management.ja4`,
  `cf.bot_management.js_detection.passed`, `cf.bot_management.detection_ids`
  and `cf.threat_score` → **not possible**; report each rule that uses them.

  **Bot statistics rules** (`CreateBotAnalyseProtectRule`, checked live
  2026-12-27) count per `Field` (`CLIENTIP`, `HEADER:x`, `ARGS:x`, `COOKIE:x`,
  `JA3HASH`) over `StatisticalDuration` seconds and act with `ActionType` (0
  observe, 2 block, 6 JS challenge, 7 CAPTCHA, 10 proof of work, 11 drop;
  `EffectTime` 30–86400). Use them only for a Cloudflare rate limit keyed on
  JA3 that also challenges — a plain rate limit is a `CreateCCRule`. Listing
  them needs `Region: "byteplus-global"` and `BotSpace`: `"BotRepeat"`
  (`StatisticalType` 2) or `"BotFrequency"` (`StatisticalType` 1); the id
  comes back as `Result.Id`, and `DeleteBotAnalyseProtectRule` takes `{"Id": …}`.

  `Property` is `0` throughout. **`ObjType 2` is the method, not the path** —
  a path test written with `ObjType 2` matches nothing useful. An empty
  User-Agent (`http.user_agent eq ""`) has no verified form: carry the other
  branches and report that one as Manual.
- No HTTP-version condition exists: a Cloudflare `http.request.version` test is
  **manual**. Matching is on the raw value: Cloudflare's `url_decode` or
  `lower` have no equivalent wrappers, but **operator 16 (regex) gets close**
  (accepted and read back live, 2026-12-25). Write the regex with character
  classes, not inline flags, so it works whatever the regex dialect:
  `lower(ua) contains "curl"` → `Opretar: 16`, `"[cC][uU][rR][lL]"`;
  `lower(url_decode(query)) contains "<script"` → `"(<|%3[cC])[sS][cC][rR][iI][pP][tT]"`.
  In an "any of" rule (`Logic: 2`) **add** the regex beside the plain condition
  rather than replacing it; in an "all of" rule (`Logic: 1`) replace the
  contains test with the regex, which matches a superset. Either way the rule
  can only get stricter. Report it as 1:1 for case and `%3c`; other encodings
  (double encoding, `&lt;`) remain Approximate.
- **A condition on a named request header** (`request.header.<name>`, `ObjType`
  14), e.g. Cloudflare `not any(http.request.headers["x-key"][*] eq "…")`: put it
  in a `CreateAclRule` with `Advanced: 1` and `"AccurateGroup": {"Logic": 1,
  "AccurateRules": [...]}`, the path in `Url`, and `IpAddType: 3`,
  `IpList: ["0.0.0.0/0", "::/0"]`. As a bot rule it is answered OK and never
  stored (re-checked 2026-12-28, with a regex too). Whether a request without
  the header counts as "not equal" is undocumented — say so in the report.
- **A rule on a header being absent** (`not any(len(http.request.headers["x"][*]) > 0)`,
  `not http.request.headers["x"]` …) has no verified form: there is no
  "header exists" operator, a bot rule with the header is never stored, and an
  empty-value regex can't tell missing from empty. Report it `not_migrated`
  (`needs_person`), naming an access rule that blocks the path unless the
  header has the expected value as the suggestion.
- `cf.client.bot` (verified bots) has no equivalent: a rule that exempts them
  becomes stricter (Approximate); a rule that *targets* them is manual.
- **`ListCustomBotConfig` can answer `InternalError` for a host** while
  others list fine, and keeps doing so on retry. The cause is one corrupted rule
  on that host: list with `"PageSize": 1` page by page — only the page holding
  that rule fails, and every other rule can be read and compared. An update to
  the corrupted rule answers `ok` with no ID and changes nothing; the fix is
  `DeleteCustomBotConfig {"BotID": <id>, "Host": "<host>"}` (destructive —
  confirm first) and creating it again from the saved request body, then read
  it back. The delete may answer `InternalError` and still succeed — list the
  host to check. **The deleted rule's `BotType` stays reserved**: a create that
  reuses it answers `ok` with no ID and creates nothing, so give the new rule a
  new name (for example a `-v2` suffix).
- **`ListCCRule` needs `Host`.** Read rate limits back one host at a time.

### Writing bot rules safely (mandatory)

BytePlus sometimes stores a bot rule with one condition swapped for one that
was never sent, usually a User-Agent regex for a known bot library
(`python-urllib3`, `raven-python`, …), or with junk that breaks listing. It
happened on about 8% of rules **even when written one at a time, 2 s apart**
(6 of 77 on 2026-12-26). The request bodies were valid; the fault is on
BytePlus's side. A swapped condition can silently loosen a rule (a path or ASN
test replaced by a UA test), so every rule must be checked. So:

1. **Snapshot** every target host's rules (`ListCustomBotConfig`, `PageSize:
   100`) before writing.
2. **One write at a time, at least 2 s apart.** Never parallel, never a tight loop.
3. **After each write, require an `Id` in `Result`** (`null` means nothing was
   stored), then read that host back and compare the rule's `Logic`, `Action`
   and every `(ObjType, Opretar, Property, ValueString)`. On a mismatch,
   **correct it straight away**: `UpdateCustomBotConfig` with the exact body
   you sent plus `"Id"`, wait 2 s, read it back again. Every such fault so far
   was fixed by one update. If it still differs, stop and report it.
4. **Test on one or two rules first** when a payload shape or operator is new.
5. **After the batch, list every host again and diff against the snapshot**:
   the rules you wrote must match what you sent and every other rule must be
   unchanged. Only then call the batch done.

Pacing does not prevent the fault; checking each rule and correcting it does.
Report how many rules needed correcting.

## 5. CDN strategy — block lists only

One `UpdateCdnConfig` per domain, with the **whole** block list in a single
call — a second call replaces the first:

```bash
bpctl call cdn UpdateCdnConfig --body '{
  "Domain": "www.example.com",
  "IpAccessRule": {"Switch": true, "RuleType": "deny", "Ip": ["192.0.2.1/32", "198.51.100.0/24"]}
}'
```

- **`Switch`, `RuleType` and `Ip` are all required.** `RuleType` is `deny` or
  `allow` — not `blacklist` / `whitelist`, which the API rejects. There is no
  `FilterType` or `Filters` field: HelloBP v1 sent those, the API accepted the
  request, and **no rule was applied**.
- **Never `"RuleType": "allow"` from Cloudflare allow rules.** A Cloudflare allow
  rule skips other checks for those visitors; a CDN `allow` list blocks everyone
  else. Report allow entries as not applied and point to the WAF strategy.
- **A domain on a delivery policy** takes its configuration from that policy,
  so `UpdateCdnConfig` may be rejected. Put the rule in the policy instead,
  through a new version: `CreateTemplateVersion` → `UpdateServiceTemplate` with
  `TemplateVersion: "draft"` and the `IpAccessRule` block → read it back →
  `ReleaseTemplate` (execute.md, "Changing a policy that is already live").
- Above roughly 500 entries, warn that BytePlus may cap the list size and try
  one domain first.

## 6. Confirm

```bash
bpctl call waf ListAclRule -p AclType=Block
bpctl call waf ListAclRule -p AclType=Allow
bpctl call cdn DescribeCdnConfig -p Domain=www.example.com     # CDN strategy
```

ACL rules come back under **`Result.Rules`**. For the CDN strategy, the domain's
config must show `IpAccessRule.Switch: true` with your `Ip` list — if it doesn't,
the rule was silently ignored.

Report what was created — groups, rules, the domains they cover — and every
rule that was skipped, with its reason.
