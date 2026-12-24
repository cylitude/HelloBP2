# Stage 6 — WAF IP allow and block rules

Move Cloudflare IP rules to BytePlus. This stage also stands on its own.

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
| target `ip`, `ip_range` or `ip6`, mode `whitelist` (Cloudflare's name for allow) | **Allow** |
| mode `challenge`, `js_challenge`, `managed_challenge` | skip — no WAF ACL equivalent |
| target `country`, mode `block` | not an IP list — CDN `AreaAccessRule` deny (mapping.md, country codes), or WAF `UpdateAreaBlockRule` when the domain is in WAF |
| target `country`, mode `whitelist` | **never** an `AreaAccessRule` allow (that blocks every other country). WAF `CreateAclRule` with `AclType: "Allow"`, `IpAddType: 4`, `IpLocationCountry: ["SG"]` — a WAF Allow skips the other WAF checks, which is Cloudflare's meaning. Codes from `GetAreaBlockInfo` |
| target `asn` | not an IP list — a WAF custom rule (`AccurateGroup`, operator 28 = ASN) |

**Firewall expressions** — migrate a rule only when it is a **pure IP match**:
`ip.src eq <ip>` or `ip.src in {…}` and nothing else.

| Expression | Result |
|---|---|
| pure IP match, action `block` | **Block** |
| pure IP match, action `allow` or `skip` (Cloudflare's replacement for allow) | **Allow** |
| negated (`not ip.src …`, `ip.src ne …`) | skip — as a plain list it would do the opposite |
| IP combined with another field (`… and http.request.uri.path …`) | skip — a bare IP list would broaden the rule; recreate as a WAF custom rule |
| `challenge` actions | skip |
| `ip.src in $named_list` | resolve the list's items (kind `ip`), then treat as a pure IP match. If the list can't be read, skip and say so |
| `ip.src … or <another field>` | skip — each part needs its own rule; report it |

Normalise every value to CIDR: a single IPv4 address becomes `/32`, a single
IPv6 address `/128`. Drop duplicates. **An address that appears in both Block
and Allow is a conflict** — list it and ask the user which wins.

Show the user the counts, the skipped rules with reasons, and the conflicts.
Offer to write `migration/<zone>/block-ips.csv`, `allow-ips.csv` and
`all-ips.csv` (columns `ip, cidr, action, source, note`) for review.

### Zone Lockdown

Each lockdown says "these URLs answer only these IPs". On BytePlus that is two
WAF ACL rules on the same `Url` and hosts: an `Allow` rule for the lockdown's
IPs, then a `Block` rule for everyone else. Both need the domains in WAF. **Never
build it from a CDN `allow` list** — that blocks every other visitor on every
path of the domain.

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
other onboarding API. Billing impact: confirm with the user first.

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
- **Why Approximate:** BytePlus counts per client across all its nodes, where
  Cloudflare counts per data centre (`cf.colo.id`) — BytePlus is stricter; and a
  `not cf.client.bot` exemption has no equivalent, so verified bots are limited
  too. Say both in the report.

Pause about 0.3 seconds between live calls.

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
- **A domain on a delivery policy** (its `ServiceTemplateId` is set in
  `ListCdnDomains`) takes its configuration from that policy, so
  `UpdateCdnConfig` may be rejected. In that case the rule has to go into the
  policy: `DuplicateTemplate`, add the `IpAccessRule` block, lock the copy, and
  move the domain onto it with `UpdateTemplateDomain`.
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
