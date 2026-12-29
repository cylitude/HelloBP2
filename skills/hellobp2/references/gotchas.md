# BytePlus API gotchas

Behaviours that are not in the docs, or that the docs state in a way that
doesn't survive contact with the API. Most of these cost HelloBP v1 a debugging
session each; the commit history is the receipt.

## CDN

**List endpoints default to `PageSize: 10` and truncate silently.** A
`ListCdnDomains` call with no `PageSize` returns 10 rows on an account with 12
domains — no error, no flag. The only tell is `Result.Total`, which reports the
true count alongside the short `Data` array.

**Always pass an explicit `PageSize`, and compare `len(Data)` against `Total`
before reporting a list as complete.** Reporting "you have 10 domains" when the
account has 12 is the easiest wrong answer to give confidently, and it silently
scopes down anything built from that list — a cert deployment, a migration
inventory, a bulk config change.

> **Payload shapes below were checked against BytePlus's official SDK model**
> (`byteplus-sdk-golang/service/cdn/model.go`), its example payloads, and the
> official Terraform provider. HelloBP v1 got several of them wrong; where it
> did, the correction is called out.

**Configuration lives in policies, not on domains.** A domain gets its behaviour
from an attached *service template* (delivery policy) and optionally a *cipher
template* (encryption policy):

```
CreateServiceTemplate → LockTemplate → AddTemplateDomain       (one Domain per call)
CreateCipherTemplate  → LockTemplate → UpdateTemplateDomain    (Domains[], CertId, CipherTemplateId, HTTPSSwitch: on)
```

`LockTemplate` publishes a new template's first version (what the official
Terraform provider does). `ReleaseTemplate` publishes later versions and rolls
back — see "Changing a locked policy in place" below. There is no
`AddCipherDomain` action.

**List templates with `DescribeTemplates`**, filtered by `Type` (`service` or
`cipher`). There is no `ListServiceTemplate` or `ListCipherTemplate` — both
return `404 InvalidActionOrVersion`. Results come back under `Result.Templates`
with `Result.TotalCount`, and each carries `TemplateId`, `Title`, `Status`
(`locked` once published) and the number of bound domains. `DescribeTemplateDomains`
lists the domains on one template.

**A locked policy changes through versions, not in place.** Create a draft
version, update the draft, read it back, release it — "Changing a locked
policy in place" below. `DuplicateTemplate` + re-attach also works but re-binds
every domain, so prefer versions.

**The encryption policy binds together with a certificate.** Official examples
send `CipherTemplateId` alongside `CertId` and `HTTPSSwitch: "on"`. Add domains
with HTTPS off, then bind both at certificate time.

**`AddTemplateDomain.Domain` is one domain; `UpdateTemplateDomain.Domains` is an
array.** Different actions, different field names. v1 sent a comma-joined list
to `AddTemplateDomain`.

**Encryption policy fields nest inside `HTTPS`:**

```json
{"HTTPS": {"HTTP2": true, "OCSP": true, "TlsVersion": ["tlsv1.2", "tlsv1.3"],
           "ForcedRedirect": {"EnableForcedRedirect": true, "StatusCode": "301"},
           "Hsts": {"Switch": true, "Ttl": 31536000, "Subdomain": "include"}},
 "Quic": {"Switch": false}}
```

`HTTP2` and `OCSP` are booleans, `TlsVersion` values are lowercase. v1 sent a
flat shape — `HTTP2.Switch`, `TLSVersions`, `ForceRedirect`, `HSTS.Age`,
`OCSPStapling` — none of which are fields.

**`HttpForcedRedirect` is the opposite of what it sounds like.** It redirects
**HTTPS → HTTP**. "Always use HTTPS" is `HTTPS.ForcedRedirect`.

**HTTP/2 and WebSocket are mutually exclusive.** WebSocket needs an HTTP/1.1
Upgrade; HTTP/2 multiplexing breaks it. Set `HTTPS.HTTP2: false` whenever
WebSocket is on, or connections fail in a way that looks like an origin problem.

**`OriginHost`: leave it out, or send `""`.** Both give "Same as Domain Name" —
BytePlus's own SDK examples send `""`, and `DescribeCdnConfig` returns `""` for
it, so a config read back and resent is safe. Any non-empty value fixes the
origin hostname.

**Access rules need `Switch`, `RuleType` and a list:**

| Block | List field | `RuleType` |
|---|---|---|
| `IpAccessRule` | `Ip` | `deny` or `allow` |
| `UaAccessRule` | `UserAgent` (+ `IgnoreCase`, `AllowEmpty`) | `deny` or `allow` |
| `RefererAccessRule` | `Referers` (+ `AllowEmpty`) | `deny` or `allow` |

```json
{"IpAccessRule": {"Switch": true, "RuleType": "deny", "Ip": ["192.0.2.1", "198.51.100.0/24"]}}
```

This error:

```
InvalidParameter.IpAccessRule.RuleType: Unsupported IP Access Rule type
```

means the `RuleType` **value** is wrong — `blacklist` or `whitelist` instead of
`deny` or `allow`. HelloBP v1 hit it, then renamed the fields to `FilterType` /
`Filters` and dropped `Switch`. Those fields don't exist, so the API accepted the
request and applied **no rule** — a silent failure. After writing any access
rule, confirm it with `DescribeCdnConfig`.

`AllowEmpty` decides whether a request with no header counts as matching the
list. On a `deny` list, `true` blocks every request without a Referer.

**Redirects are `RedirectionRewrite`, not `UrlRedirect`.** `UrlRedirect` isn't a
field. Each `RedirectionAction` matches an **exact** `SourcePath` and sets
`TargetProtocol` (`followclient` / `http` / `https`), `TargetHost`, `TargetPath`
and `RedirectCode` (a string). No wildcards — prefix and pattern redirects belong
in the Rules Engine.

**`OriginRewrite` is an object, not a list:**
`{"Switch": true, "OriginRewriteRule": [{"OriginRewriteAction": {"RewriteType": "rewrite_path", "SourcePath": "^/api/(.*)$", "TargetPath": "/v2/$1"}}]}`.
`SourcePath` is a regex; `TargetPath` uses `$1`, `$2`.

**`AreaAccessRule` uses BytePlus region codes, not ISO country codes.** Fetch the
valid codes rather than assuming `US`/`GB` work everywhere.

**Errors can arrive with HTTP 200.** BytePlus sometimes returns success at the
HTTP layer with the real error in `ResponseMetadata.Error`. Never treat a 2xx as
success without checking. `bpctl` raises on both.

## Certificates

**The list is `CertificateGetInstance` with an empty body.** It returns every
certificate on the account (`count`, `content[]`), whatever `InstanceId` you
pass — including free certificates whose domains were deleted, which the CDN
lists no longer show. Names like `CertificateListInstances`,
`CertificateGetInstances`, `CertificateDescribeInstances` and
`CertificateListInstance` return `404 InvalidActionOrVersion`.

The **CDN** service lists only certificates bound to a domain:

```bash
bpctl call cdn ListCdnCertInfo
bpctl call cdn ListCertInfo        # fallback
```

**`BatchDeployCert` takes `Domain` as a comma-joined string**, not an array, and
caps at 50 domains per call. Batch client-side.

**Certificate errors use numeric codes and Chinese messages**, unlike every
other service, and they arrive with **HTTP 200**. A missing certificate is
`{"Code": 3001, "Message": "未找到指定的证书"}` — "the specified certificate was
not found". Don't match on `Code` as a string, and translate the message before
showing it to the user.

**The Certificate Service reads some parameters from the query string, even on
POST.** `CertificateDeleteInstance` with `instance_id` in the JSON body answers
`3001: 未找到指定的证书` for an instance that `CertificateGetInstance` reads
happily. Send it with `bpctl call ... -q instance_id=<id>` and the same call
locates the instance. When a certificate action insists something is missing,
move the parameter to the query string before doubting the id.

**An expired certificate cannot simply be deleted.** Deletion is refused while
anything references it, and the refusals are layered:

| Attempt | Response |
|---|---|
| `CertificateDeleteInstance` while the cert is on a CDN domain | `3000: 不支持指定的操作` — operation not supported |
| `cdn DeleteCdnCertificate` for the same cert | `InvalidParameter.Certificate.Deployed: … referenced by the domain configuration` |

`CertificateGetInstance`'s `deploy_info` names the binding, e.g.
`trn:CDN::<account>:Domain/www.example.com`. To remove a certificate you must
first change the domain configuration that references it — deploy a replacement
certificate, or turn HTTPS off — then unbind, then delete. **Deploying the
replacement first is the right order anyway**, since it never leaves the domain
without a certificate.

**Free certificates are quota-limited, and the quota is invisible.** Every
`CertificateAddFreeInstance` on an exhausted account fails with
`3000: 免费证书配额不足`, whatever the plan. No quota-query action exists at
version 2021-06-01. Report it as an account limit and stop.

**`plan` is `<brand>_<standard|wildcard>_<dv|ov|ev>`** — `lets_encrypt_standard_dv`
for one hostname, `lets_encrypt_wildcard_dv` for `*.example.com`. A wildcard
`common_name` under a `standard` plan is rejected outright.

**Free DV issuance is a three-step DNS-01 flow**: `CertificateAddFreeInstance`
→ `CertificateGetDcvParam` (returns the TXT record to publish) →
`CertificateGetInstance` (poll; `certificate_exist: 1` means issued).

## WAF

**Authenticating against WAF does not mean the account has WAF.** Provisioning
and signing are unrelated: an account with no WAF deployment still returns
`✓ waf ... authenticated` from `bpctl probe`. Check before doing any WAF work:

```bash
bpctl call waf ListDomain --body '{"Page":1,"PageSize":100,"AccurateQuery":0,"Region":"byteplus-global"}'
```

**`Page`, `PageSize` and `AccurateQuery` are required** (`Page`, not `PageNum`).
`Region` is `byteplus-global` — the only value in BytePlus's reference (checked
2026-12-24) — or whatever the user's WAF console shows. The API version is
`2023-12-25` and it echoes the region back in `ResponseMetadata`.

> **Verified on a live account, 2026-09-18.** With all three parameters set and
> `Region` tried as `ap-southeast-1`, `ap-singapore-1` and `singapore`,
> `ListDomain` returned `Result.Data: null` every time, and `ListAclRule`
> returned `TotalCount: 0`. So an account really can sign against WAF while
> having nothing onboarded. Note the API accepts an unknown `Region` without
> complaint, so an empty result never *proves* the region was right — confirm it
> with the user before concluding WAF is off.

With all three set, an empty `Data` means no domains are onboarded to WAF in that
region, so `CreateAclRule` has nothing to attach to. **Say so and stop.** Confirm
the region with the user, don't retry with different payloads, don't guess enum
values, and never present a dry run as a created rule.

**Two hosts exist.** The docs specify `waf.byteplusapi.com`; HelloBP v1 used
`open.byteplusapi.com` successfully. Both resolve. Run `bpctl probe waf --save`
to determine which one your account signs for, rather than assuming.

**The `CreateAclRule` enums are settled.**

| Field | Value | Evidence |
|---|---|---|
| `AclType` | `Block` or `Allow` — capitalised string | Go SDK enum constants; the API rejects `block` / `deny` |
| `HostAddType` | `3` = a list of domains, sent in `HostList` | official Terraform docs: "HostList — required if HostAddType = 3" |
| `IpAddType` | `2` = IP groups in `IpGroupId`; `3` = IPs in `IpList` | official Terraform docs: "required if IpAddType = 2" / "= 3" |
| `Enable` | integer `1` | Go SDK model: `int32` |

HelloBP v1 used `allow` / `deny` and `1` for both add types — all wrong.
`Name`, `AclType`, `Enable`, `HostAddType`, `IpAddType` and `Url` are required.
The official example uses `"Url": "/"`, which matches **only the home page**;
the whole site is `"/*"`.

`AclType` can also be checked on any account, because `ListAclRule` validates
it:

```bash
bpctl call waf ListAclRule -p AclType=Block   # 200 OK
bpctl call waf ListAclRule -p AclType=block   # 400 InvalidParameter. AclType
```

**`ListAclRule` returns rules under `Result.Rules`**, not `Result.Data`.

**`AccurateGroup` is a real expression engine**, not a formality. It supports 16
match objects, 30 operators (regex, IP-group membership, ASN, geographic, IP
classification), and AND/OR grouping. This is what makes Cloudflare custom
firewall rules translatable rather than reducible to flat IP lists.

Keyed objects need a concrete key: use `request.header.x-api-key`, never
`request.header.*`.

## DNS

**Reads are GET, writes are POST.** GET actions sign an empty body and carry all
parameters in the query string.

**Record types BytePlus does not support**: `HTTPS`, `SVCB`, `DS`, `DNSKEY`,
`TLSA`, `SSHFP`, `LOC`, `NAPTR`, `CERT`, `URI`, `SMIMEA`. `CreateRecord` accepts
`A`, `AAAA`, `CNAME`, `NS`, `MX`, `SRV`, `TXT`, `CAA` (Alias and PTR exist in the
console but are not in the API's `Type` list).

**Priorities go inside `Value`, not `Weight`.** MX is `"10 mail.example.com"`
(priority 1–99 only); SRV is `"priority weight port target"`; CAA is
`0 issue "letsencrypt.org"` with the value quoted. `Weight` is a load-balancing
weight that only applies when the record set has load balancing on, so
`{"Value": "mail.example.com", "Weight": 10}` does not carry the priority.

**TXT values: 255 characters at most, and no `"` or `'`.** Strip Cloudflare's
surrounding quotes. A longer value (most 2048-bit DKIM keys) cannot be hosted —
say so; never truncate it.

This matters most for `HTTPS`/`SVCB`, which are increasingly common — dropping
one silently disables ECH and ALPN hints for that hostname. When migrating,
report unsupported records as failures, never skip them quietly.

**A zone is `ZID`, not a name.** Most record operations take the numeric zone ID
from `ListZones`, not the domain string.

## Cross-cutting

**Whitespace in credentials produces a 401, not a validation error.** Strip
before use; `bpctl` does.

**Clock skew beyond ~5 minutes produces a 401.** Check the system clock before
suspecting the keys.

**The signing region must match the account's home region.** Indonesia,
Philippines, Vietnam, and Taiwan accounts use `ap-southeast-3`.

## Cache conditions take one `ConditionRule`

`Cache[].Condition.ConditionRule` is a list, but BytePlus accepts only one entry:
a second one fails with `InvalidParameter.Cache.Condition.ConditionRule.Length`
("Setting multiple ConditionRules is not supported under a Cache Condition").
Put several values in one rule's `Value`, joined with `;` — `"php;aspx"`.
To match a folder and file types, use one cache rule for each.

## Delivery policy refusals (checked live 2026-12-24)

- `OriginRewrite` can be an allowlisted feature: `OperationDenied.AccessControlDenied.OriginRewrite`.
  Only BytePlus can enable it; retrying changes nothing.
- Every `RedirectionAction` needs `TargetQueryComponents` (`include` or `exclude`, `Value: "*"`).
- `Websocket` on needs `Timeout`, 0–300 seconds.
- `Compression.CompressionRules` takes at most one rule without a `Condition`
  (`InvalidParameter.Compression.CompressionRules.ContentType`).
- `ListCdnDomains` doesn't return the delivery policy. Use `DescribeTemplateDomains`
  → `Result.Domains[].Templates[].TemplateId`.
- Adding a zone's hosts to a new account may not need domain ownership
  verification (it didn't on a test account): `CheckCdnDomain` failing doesn't
  mean `AddTemplateDomain` will. `CheckCdnDomain` takes one `Domain` string; a
  `Domains` array is refused as `InvalidParameter.Domain`. If `AddTemplateDomain`
  asks for verification, ask the user — it needs a DNS record.
- Keep policy `Message` plain. `Migrated from Cloudflare — <zone> (<host>)` is accepted;
  a longer one with `|`, `:` and `/` was refused (`InvalidParameter.TemplateMessage`).
  Put caveats in the report, not the policy.

## Rules Engine and WAF rate-limit refusals (checked live 2026-12-24)

- Rules Engine `regex_match` conditions can be allowlisted
  (`AccessControlDenied.RuleEngine.Regex`) — it is per account and BytePlus
  can enable it on request. Until then, for a "contains" test on a header, UA
  or referer use `equal` with `*` wildcards: `["*session=*"]`. Which features
  an account has changes over time: test with an unattached template before
  planning around a refusal you saw on another account or earlier.
- `cache_time` with `cache_policy: "default"` needs `force_cache`; for "don't
  cache" use `cache_policy: "no_cache"` alone.
- Attaching a rule (`UpdateTemplateDomain` + `RuleTemplateIds`) replaces the
  domain's binding — re-send its service and cipher policy, `CertId` and
  `HTTPSSwitch`, or HTTPS comes off.
- WAF `CreateCCRule` needs `PathThreshold` even though the docs say optional;
  set it equal to `SingleThreshold` for a per-client limit.

## Cache `DefaultPolicy` names read backwards

In `Cache` rules, **`origin_first` = follow the origin, and use `Ttl` when it
sends no cache headers**; **`origin_first_Replenish` = follow the origin, no
fallback** (the console's "replenish" switch is *on* for the first, *off* for
the second). `force_cache` = cache for `Ttl` whatever the origin says;
`default` = cache for `Ttl` unless the origin forbids it; `no_cache`.
`BrowserCache` has only `cache` (send `max-age=Ttl`), `origin_first` (pass the
origin's headers) and `no_cache`.
With `origin_first` the `Ttl` is unused: BytePlus stores `0` once a domain is
attached, whatever was sent. Don't report that as a readback difference.

## More refusals and traps (checked live 2026-12-24)

- **`CertificateGetInstance` returns the certificate's private key** (BytePlus
  generated it). bpctl replaces every private key in its output with
  `[private key removed by bpctl]`, in `--out` files and MCP replies too. Never
  save the raw response another way.
- **Response headers: `Action` is `set` or `delete` only.** `add` (a second
  `Set-Cookie`, say) is refused (`…ResponseHeaderInstances.Action`). Report it
  as manual; `set` would replace the origin's own header.
- **Country codes differ by product.** CDN Rules Engine `client_area` and
  `ConditionalOrigin` `client_ip belong` take 3-letter codes (`SGP`); WAF takes
  2-letter codes (`SG`).
- **zsh `$name:t`, `:h`, `:r`, `:e` are modifiers.** In a loop like
  `for p in $HOST:tpl-…`, zsh reads `$HOST:t` as "tail of $HOST", which mangles
  both the hostname and the ID. Always write `${HOST}:tpl-…`.
- **A 63-character label is accepted** by `AddTemplateDomain` (76-character name).
- A host two levels below a wildcard (`a.b.c.example.com` under
  `*.example.com`) needs its own certificate: `lets_encrypt_standard_dv`, issued
  in about 3 minutes, versus about 18 for a wildcard.

## WAF custom bot rules: always read back (checked live 2026-12-24)

- **A create can return `ok` with `"Result": null` and store nothing.** Only an
  `Id` in `Result` means the rule exists. Seen twice with a custom-header
  condition (`request.header.<name>`, `ObjType` 14) using "not equal". The same
  condition **is** stored by `CreateAclRule` (`Advanced: 1`, `AccurateGroup`) —
  use an access rule for it, with `IpAddType: 3` and `IpList: ["0.0.0.0/0", "::/0"]`
  for all clients, since access rules have no "any IP" option.
- A wrongly stored rule can be put right with `UpdateCustomBotConfig`: the
  create body plus `Id`. Read it back afterwards.
- Creating a bot rule whose `BotType` already exists on that host also answers
  `ok` with `"Result": null` and changes nothing.
- **A stored rule can differ from the one sent** — a condition replaced by one
  that was never sent, or junk that breaks listing. Seen on about 8% of
  rules, including ones written one at a time, 2 s apart. Fix with
  `UpdateCustomBotConfig` (the sent body plus `Id`). Compare every condition after creating, per
  host, and report any mismatch: it can silently loosen a rule. The safe-write
  steps are in the migrate skill's waf.md.
- `CreateVolcWafServicesByBytePlusCDN` answers `InternalError` while the domains
  are still deploying a change. Wait for `FullDeployed`, then retry once.
- `AccessOriginControl: true` on an `Access-Control-Allow-Origin` `set` echoes
  the request's `Origin` when it matches `Value`; a pattern like
  `*.example.com` is accepted.
- `ConditionalOrigin` accepts `{"Object": "filetype", "Operator": "equal",
  "Value": ["m3u8"]}` (extension without the dot).
- **Wildcard CDN domains work end to end**: `AddTemplateDomain` with
  `"*.sub.example.com"`, a `lets_encrypt_wildcard_dv` certificate for the same
  name, WAF onboarding, rate limits and bot rules with that `Host`. Bot rule names
  (`BotType`) were written with `wild` in place of `*`; a `*` there is untested.

## Checked live 2026-12-25 (unattached probe policy)

- **Allowlisted per account** (refused with `AccessControlDenied.<Field>` until
  BytePlus enables them): `OriginRewrite`, `OriginCertCheck`, `RequestBlockRule`
  (block or redirect by query string, IP or header), `CustomizeAccessRule`
  (allow or deny on any header's value, with `AllowEmpty` for a missing header),
  Rules Engine regex conditions. Ask the user to request them; don't retry.
- **`CacheKey` component `Object` is `queryString`**, not the documented
  `querystring` (refused). With `includePart` / `excludePart`, BytePlus sorts the
  kept query parameters, so `excludePart` with an unused name gives
  Cloudflare's "ignore query-string order" while keeping every parameter.
- **Conditional `CompressionRules` need `CompressionFormat: "all"`** (`default`
  is refused with a condition). Rules can be limited by `filetype`,
  `directory` or `path`, and take `MinFileSizeKB` / `MaxFileSizeKB`; only one
  rule may be unconditioned.
- **`UaAccessRule` matching:** an entry without `*` is the whole User-Agent;
  `*` at the start or end matches any characters (not in the middle, never
  `**`). `IgnoreCase: true` is case-insensitive, `false` case-sensitive. The
  default isn't documented, so always send it: `false` reproduces Cloudflare.
- **`OriginResponseHeader` is a list** of `{OriginResponseHeaderAction: …}`.
- **Header actions are `set` and `delete` only** — in the policy and in every
  Rules Engine header action (`append` is in BytePlus's Rules Engine SDK but is
  refused). Adding a second copy of a header needs an Edge Function.
- **Header variables have no country.** Policy and Rules Engine header values
  can use `${client_ip}`, `${uri}`, `${args}`, `${scheme}`, `${http_host}`… only.
- **`OriginIPv6` works only from mainland-China nodes** (BytePlus's reference:
  some overseas nodes can't fetch over IPv6). An IPv6-only origin served
  outside the mainland is a risk to report, not a mapping.
- **Edge Functions, Edge KV and Sparrow reads are GET**; bpctl sends them as
  GET. Their runtime `Request` has method, URL, headers, body, host, path and
  query — no country and no HTTP version.

## Edge Functions (checked 2026-12-25)

- **Forwarding rules may be refused for overseas domains, even in the console**
  (checked 2026-12-25). Creating, uploading, publishing and associating a
  function all succeed, and the console banner names only mainland-China and
  global domains as unsupported. But turning on a forwarding rule for an
  `outside_chinese_mainland` domain failed both ways: the API
  (`UpdateTemplateDomain` + `SparrowSwitch` → `InvalidParameter.Sparrow.Switch.
  ConflictWithServiceRegion`; without `SparrowSwitch` the rules are silently
  dropped) and the console (`UpdateForwardRules`, then `GetForwardRulesTicket`
  shows `ForwardStatus: 300`, "Overseas domain names do not support function
  functions for the time being"). It is an account-side flag: `bpctl call cdn
  DescribeCdnWhitelist` (read-only, undocumented console action) lists
  `OverseaFunction` — `false` means overseas domains can't run functions
  (`SparrowGlobal` is the flag for global domains). Check it before planning
  any function; ask BytePlus support to enable it, and until then report every
  function-only gap as **not possible**.
- The console uses undocumented CDN actions for rules: `UpdateForwardRules`
  (POST), `ListCDNDomainsForwardRules` and `GetForwardRulesTicket` (GET, by
  `FunctionId`). A success response from `UpdateForwardRules` only means
  "submitted"; the ticket holds the real result.
- **Activate first, in the console** (it accepts a service agreement; post-paid,
  2 M requests a month free). Before activation the reads work (`ListFunction`
  answers an empty list) but `CreateFunction` answers `InternalServerError`
  every time and creates nothing. Ask the user to activate; don't retry.
- Flow: `CreateFunction {Name}` → `UpdateSourceCode {FunctionId, SourceCode:
  <base64>}` → `FullPublish {FunctionId}` (1 call/s per function; check
  `GetTicket`) → `FunctionBindDomains {FunctionId, Domains}` → per domain,
  `UpdateTemplateDomain` with `SparrowSwitch: "on"` and `SparrowRules: [{Condition:
  {Connective: "OR", ConditionRule: [{Type: "url", Object:
  "path"|"directory"|"filetype", Operator: "match", Value: "…"}]},
  SparrowAction: {Action: "bypass", IgnoreCase: true, SparrowID: <FunctionId>}}]`.
  `bypass` is the only action and means "hand the request to the function".
  `SparrowSwitch` allows one domain per call. Rules are first-match.
- Runtime: `addEventListener("fetch", …)`. **Not calling `respondWith`** lets
  the request continue to the CDN untouched — use it whenever the function has
  nothing to do. To pass a modified request on, `fetch(url, {…, proxy: "cdn"})`;
  without `proxy: "cdn"` the request goes out over DNS, which during a
  migration still points at Cloudflare.
- `event.info.geo` has `country`, `countryCode`, `province`, `city`, `isp`.
  `countryCode` is `CN` for Hong Kong, Macao and Taiwan — use `province`.
  No latitude, longitude, postcode or timezone.
- Where functions run relative to WAF and CDN access rules is undocumented.
  Until an edge test shows otherwise, route through a function only the
  paths that need it, and prefer functions that answer directly or don't
  call `respondWith`.

## Changing a locked policy in place (checked live 2026-12-26)

No need for a new policy and a re-bind. On a locked delivery policy:
`CreateTemplateVersion {TemplateId}` (makes a draft) → `UpdateServiceTemplate
{TemplateId, TemplateVersion: "draft", <only the modules you change>}` →
`DescribeServiceTemplate {TemplateId, TemplateVersion: "draft"}` to compare →
`ReleaseTemplate {TemplateId, TemplateVersion: "draft"}`. Every bound domain
redeploys (about a minute) and keeps its encryption policy, certificate, HTTPS
and Rules Engine bindings. `LockTemplate` on an already-locked policy is refused
(`Template.Locked`); release is the publish step. The previous version stays as
`stop`: `ReleaseTemplate` with its version number rolls back.
UpdateServiceTemplate overwrites each module you send, so send the module's
complete list (existing entries plus the new ones). Rules Engine templates
work the same way with `UpdateRuleEngineTemplate` (rule-engine.md).

## Feature flags: `DescribeCdnWhitelist` (checked live 2026-12-26)

`bpctl call cdn DescribeCdnWhitelist` (read-only, undocumented, used by the
console) returns `Result.Whitelist: [{Name, Value}]` — about 170 per-account
switches. Read it before planning: a gated field the account lacks refuses the
**whole** policy (`AccessControlDenied.<Field>`). Flags that matter for a
migration:

| Flag | Gates |
|---|---|
| `OriginPathRewrite` | the policy's `OriginRewrite` (most likely — it read `true` once `OriginRewrite` was enabled) |
| `OriginCertCheck` | `OriginCertCheck` (Cloudflare strict SSL) |
| `ConditionalOrigin`, `ConditionalOriginRegex` | `ConditionalOrigin`, and regex conditions in it |
| `CacheKey`, `CacheKeyRegex` | `CacheKey`, and regex in it |
| `OfflineCache` | `OfflineCache` (Always Online) |
| `ServerSentEvent`, `Timeout`, `websocket` | those policy blocks |
| `CustomizeAccessRule` | header-value allow/deny rules |
| `RuleEngine`, `RuleEngineRegex` | the Rules Engine, and its regex conditions |
| `VariableRequestHeader`, `VariableResponseHeader` | header values from variables (`${client_ip}`…) |
| `OverseaFunction` / `SparrowGlobal` | Edge Function forwarding rules on outside-mainland / global domains |

Not every gated field is listed (`RequestBlockRule` was refused without a flag
of that name). A field whose flag is `true` can still be refused — test on an
unattached template. Flags change when BytePlus support enables a feature, so
read them again rather than reusing an old answer.

## WAF modules, vulnerability protection, bot statistics (checked live 2026-12-27)

On a throwaway host put behind WAF with `CreateVolcWafServicesByBytePlusCDN`:

- **Module switches after onboarding** (`ListDomain` fields ending `Enable`):
  `WafEnable` 1, `CcEnable` 1, `WhiteEnable` 1, `BlackIpEnable` 1,
  `WafWhiteReqEnable` 1, `WhiteFieldEnable` 1 — but `CustomBotEnable` 0,
  `BotRepeatEnable` 0, `BotFrequencyEnable` 0, `SystemBotEnable` 0,
  `BlackLctEnable` 0. Creating a rule does **not** switch its module on.
  `UpdateWafServiceControl {Host, <switch>: 0|1}` sets them; read back with
  `ListDomain`.
- **Vulnerability protection** defaults to `RuleMode: "normal"`,
  `Action: "block"`. `UpdateVulnerabilityConfig` needs `AdvanceConfig` with both
  `AutoTraversal` and `FreqScan` objects; `GetVulnerabilityConfig` reads
  `RuleMode` and `Action` back as sent. `FreqScan.Rule.HitRuleCount` reads back
  `null`.
- **`RuleMode: "custom"` starts with every rule off.**
  `UpdateCustomSystemVulRule {Host, SystemRuleSwitch: [{RuleID, CustomSystemRuleSwitch: 1}]}`
  turns rules on one at a time.
- **`ListVulnerabilityRule` needs `Host`** (without it `RuleDetail` is empty for
  every mode) and **ignores `PageSize`**: it returns all ~2,000 rules at once.
- **`CreateVulWhiteField`** returns `Result.Id`; `DeleteVulWhiteField` takes
  `{"ID": …}`. `ListVulWhiteField {Host, Page, PageSize}` lists them.
- **`ListBotAnalyseProtectRule` needs `Region: "byteplus-global"` and
  `BotSpace`** (`"BotRepeat"` or `"BotFrequency"`) in the body — neither is in
  the docs, and the errors name them one at a time. `DeleteBotAnalyseProtectRule`
  takes `{"Id": …}`.
- **JA3** works as a condition (`HttpObj: "request.ja3-hash"`, `ObjType: 23`)
  in custom bot rules, bot statistics rules and CC rules, and as a counting key
  (`JA3HASH`) in CC and bot statistics rules. `byteplus-global` only.
- **`CreateCCRule` `Field`** takes several keys, comma-separated
  (`CLIENTIP,HEADER:X-Api-Key,ARGS:token,JA3HASH`), with an `AccurateGroup`
  condition (ASN, operator 28) beside it — read back exactly as sent.
- **`CreateAclRule` `PermitFeature`** names what an allow skips:
  `vuln_signature` (vulnerability protection), `scan_freqvuln`, `scan_direnum`,
  `httpflood` (rate limits), `user_ua_bot` (custom bot rules), `bot_ua_system`,
  `bot_repeat`, `bot_frequency`, `geo_black`, `blocklist`, `allowlist`, and the
  `api_*` features. Empty skips everything.

## WAF rule order (documented)

An **Allow** (allowlist) ACL match ends all WAF checks for that request: block
ACLs, geo blocks, bot rules and rate limits are skipped. Cloudflare's IP access
rules instead let a more specific rule win (a blocked single IP beats an allowed
range or country). So never migrate an allow range or allow country as-is if a
blocked IP falls inside it: split the range around the blocked IPs (Python
`ipaddress` `address_exclude`), or add an advanced condition to the allow rule
and read it back. A country allow that can't be narrowed would widen access:
leave it Manual for the user to decide.

## Tearing down

Delete in dependency order, and recount after each stage:
Edge Functions (`FunctionUnBindDomains` first, then `DeleteFunction`) → WAF bot rules
(`DeleteCustomBotConfig {BotID, Host}`), rate limits (`DeleteCCRule {ID, Host}`) and access
rules (`DeleteAclRule {AclType, ID}`) → IP groups (`DeleteIpGroup {IpGroupIds}`) → WAF
protection (`DeleteVolcWafService {Host, AccessMode: 6}`) → CDN domains (`StopCdnDomain`,
wait for `offline`, then `DeleteCdnDomain`) → templates (`DeleteTemplate`, only once
unbound — a template stays "bound" for a few seconds after its last domain is
deleted; the runner asks again).

`ListCdnDomains` with a `Domain` filter matches loosely (`shop.example.com` also returns
`old-shop.example.com`): to wait for one domain's status, read `DescribeCdnConfig {Domain}` →
`Result.DomainConfig.Status`.

Free certificates ordered through the Certificate Service (`cert-…` ids) **cannot be deleted
by API**: `DeleteCdnCertificate` refuses them with `DeleteCert.CertId.NotMatchDomain`, and the
service has no delete action. Once their domains are gone they no longer appear in
`ListCdnCertInfo`, but they still exist. Tell the user to delete them in the console's
Certificate Center if needed.
