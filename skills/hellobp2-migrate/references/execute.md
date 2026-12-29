# Stage 3 — Execute, then validate

Creates real resources. **In a migration, don't send these calls yourself:**
each one is a step in `plan/steps.json` ([plan-format.md](plan-format.md) has a
template for every call below), and the single `bpctl migrate apply --live`
runs them after the user's one approval. This page is the source for the
payload shapes and the order.

For a standalone change outside a migration, keep the payload in a file, preview
it, and send it with `--live` once the user agrees:

```bash
bpctl call cdn CreateServiceTemplate --body-file migration/example.com/plan/payloads/003-policy-www.json
```

> **Where these shapes come from.** Every payload below was checked field by
> field against BytePlus's official Go SDK CDN model
> (`byteplus-sdk-golang/service/cdn/model.go`), the SDK's own example payloads,
> the official Terraform provider, and the veCDN API reference, which shares the
> schema. HelloBP v1's payloads disagreed with those sources in several places;
> where they did, the official shape is used here.
>
> **Checked live (2026-12-24):** a policy with `Origin`, `OriginProtocol`,
> `Compression` (`customize`), `Cache`, `BrowserCache`, `Timeout`,
> `ServerSentEvent` and `AreaAccessRule` as shown below was created, read back
> unchanged, and deleted. A cache `Condition` takes **one** `ConditionRule`;
> several values go in its `Value`, joined with `;`.

## Order

```
1. CreateCipherTemplate   → Result.TemplateId  (cipher id)
2. LockTemplate           { TemplateId: cipher id }
   for each policy group (hosts with identical config):
3.   CreateServiceTemplate → Result.TemplateId  (policy id)
4.   LockTemplate          { TemplateId: policy id }
5.   AddTemplateDomain     one call per domain, HTTPS off
   then, only for approved Approximate items:
6. CreateRuleEngineTemplate → Result.TemplateId  (rule id): ONE per domain —
                             an "always" first-level rule whose SubRules are
                             that domain's rules in Cloudflare order, ≤ 10
7. LockTemplate             { TemplateId: rule id }
8. UpdateTemplateDomain     { Domains: [...], RuleTemplateIds: [rule id],
                              plus ServiceTemplateId, CipherTemplateId, CertId,
                              HTTPSSwitch, ServiceRegion as they are now }
```

Steps 6–8 are the **Approximate** items from the plan (mapping.md section 6).
List them in the approval summary, one line each — the Cloudflare rule, the
Rules Engine rule, and what differs — so the user can leave any out. Build the `Rule` string as plain JSON — the shape is in the
`hellobp2` skill's `rule-engine.md`; no package is needed. Step 8 replaces the
domain's whole binding, so re-send everything it already has (checked live).

The encryption policy is **created** here but **bound** to domains in the
certificate stage — BytePlus binds `CipherTemplateId` together with a `CertId`
and `HTTPSSwitch: "on"`.

**Read every template back before locking it** (`DescribeServiceTemplate`,
`DescribeCipherTemplate`, `DescribeRuleEngineTemplate`) and compare it with the
payload: an accepted field can still be dropped. `LockTemplate` publishes a new
template's first version.

### Changing a policy that is already live

Don't create a new policy and move domains. Edit the published one through a
version (checked live on 22 policies):

```
CreateTemplateVersion   {TemplateId}                              → a "draft" version
UpdateServiceTemplate   {TemplateId, TemplateVersion: "draft", <modules to change>}
DescribeServiceTemplate {TemplateId, TemplateVersion: "draft"}    → compare with what you sent
ReleaseTemplate         {TemplateId, TemplateVersion: "draft"}    → bound domains redeploy
```

- `UpdateServiceTemplate` **replaces each module you send** (`ResponseHeader`,
  `Cache`, …) and leaves the others alone. Send the module's whole list: what is
  there now plus your change.
- Compare the draft's other modules with the running version too; nothing else
  should have moved.
- `LockTemplate` on a published policy is refused (`Template.Locked`).
  `ReleaseTemplate` is the publish step.
- Every bound domain redeploys, about a minute, and keeps its encryption
  policy, certificate, HTTPS and Rules Engine bindings. Wait for `online` /
  `FullDeployed`.
- The previous version stays as `stop` (`DescribeTemplateReleaseVersions`);
  `ReleaseTemplate` with its version number rolls back.

## Payloads

### 1. CreateCipherTemplate

Everything TLS-related lives inside one `HTTPS` object:

```json
{
  "Title": "encryption-example-com",
  "Message": "Encryption policy migrated from Cloudflare — example.com",
  "HTTPS": {
    "HTTP2": true,
    "OCSP": true,
    "TlsVersion": ["tlsv1.2", "tlsv1.3"],
    "ForcedRedirect": {"EnableForcedRedirect": true, "StatusCode": "301"},
    "Hsts": {"Switch": true, "Ttl": 31536000, "Subdomain": "include"}
  },
  "Quic": {"Switch": false}
}
```

| Field | Rule |
|---|---|
| `HTTPS.HTTP2` | a **boolean**. `false` whenever the zone has WebSocket on — they're incompatible |
| `HTTPS.TlsVersion` | **lowercase**: `tlsv1.0` … `tlsv1.3`. Every version from Cloudflare's `min_tls_version` up (mapping.md) — never wider than Cloudflare allowed |
| `HTTPS.ForcedRedirect` | HTTP → **HTTPS**. Include only when Cloudflare "Always Use HTTPS" is on. `StatusCode` is a string: `301`, `302`, `303`, `307`, `308` |
| `HTTPS.Hsts` | `Ttl` in seconds; `Subdomain` is `include` or `exclude`. Omit when the zone has no HSTS |
| `HTTPS.OCSP` | a boolean |
| `Quic.Switch` | HTTP/3 — `true` when Cloudflare `http3` is on |

> **Never use `HttpForcedRedirect` for "Always Use HTTPS".** Despite the name, it
> redirects **HTTPS → HTTP**. The HTTP → HTTPS redirect is `HTTPS.ForcedRedirect`.

### 2. LockTemplate

```json
{"TemplateId": "<cipher id>"}
```

### 3. CreateServiceTemplate

```json
{
  "Title": "policy-example-com",
  "Message": "Migrated from Cloudflare — example.com",
  "Origin": [{"OriginAction": {"OriginLines": [
    {"Address": "192.0.2.10", "InstanceType": "ip", "OriginType": "primary",
     "HttpPort": "80", "HttpsPort": "443", "Weight": "100"}
  ]}}],
  "OriginProtocol": "https",
  "IPv6": {"Switch": true},
  "Websocket": {"Switch": true, "Timeout": 100},
  "Compression": {"Switch": true, "CompressionRules": [{"CompressionAction": {
    "CompressionType": ["gzip", "br"], "CompressionFormat": "default", "CompressionTarget": "*"}}]},
  "Cache": [{"CacheAction": {"Action": "cache", "DefaultPolicy": "force_cache", "Ttl": 86400},
    "Condition": {"Connective": "OR", "ConditionRule": [
      {"Object": "directory", "Operator": "match", "Type": "url", "Value": "/static/"}]}}],
  "BrowserCache": [{"CacheAction": {"Action": "cache", "DefaultPolicy": "cache", "Ttl": 3600},
    "Condition": {"Connective": "OR", "ConditionRule": [
      {"Object": "directory", "Operator": "match", "Type": "url", "Value": "/static/"}]}}],
  "ResponseHeader": [{"ResponseHeaderAction": {"ResponseHeaderInstances": [
    {"Action": "set", "Key": "X-Frame-Options", "ValueType": "constant", "Value": "DENY"}]}}],
  "RedirectionRewrite": {"Switch": true, "RedirectionRule": [{"RedirectionAction": {
    "RedirectCode": "301", "SourcePath": "/old-page", "TargetHost": "example.com",
    "TargetPath": "/new-page", "TargetProtocol": "https",
    "TargetQueryComponents": {"Action": "exclude", "Value": "*"}}}]},
  "OriginRewrite": {"Switch": true, "OriginRewriteRule": [{"OriginRewriteAction": {
    "RewriteType": "rewrite_path", "SourcePath": "^/api/(.*)$", "TargetPath": "/v2/$1"}}]},
  "Timeout": {"Switch": true, "TimeoutRules": [{"TimeoutAction": {"HttpTimeout": 125, "TcpTimeout": 2}}]},
  "ServerSentEvent": {"Switch": true},
  "AreaAccessRule": {"Switch": true, "RuleType": "deny", "Area": ["RUS", "PRK"]},
  "IpAccessRule": {"Switch": true, "RuleType": "deny", "Ip": ["192.0.2.1", "198.51.100.0/24"]},
  "UaAccessRule": {"Switch": true, "RuleType": "deny", "UserAgent": ["*badbot*"], "IgnoreCase": false},
  "RefererAccessRule": {"Switch": true, "RuleType": "deny", "Referers": ["spam.example.net"], "AllowEmpty": false}
}
```

**Refusals seen live (2026-12-24)** — each one rejects the whole policy:

| Error | Fix |
|---|---|
| `OperationDenied.AccessControlDenied.OriginRewrite` ("whitelist/beta feature") | The account isn't allowed `OriginRewrite`. Only BytePlus can enable it — tell the user, and don't retry in a loop. If they can't, drop the block and list the rewrites as manual. Other features can be gated the same way |
| `…RedirectionAction.TargetQueryComponents.Empty` | Every redirect needs `TargetQueryComponents`: `{"Action": "include", "Value": "*"}` keeps the query string, `{"Action": "exclude", "Value": "*"}` drops it (Cloudflare `preserve_query_string: false`) |
| `Websocket timeout range 0-300` | `Websocket` needs `Timeout` (seconds, 0–300): Cloudflare's `proxy_read_timeout` (default 100), capped at 300 |
| `InvalidParameter.Compression.CompressionRules.ContentType` | Only **one** compression rule without a `Condition` per policy. Merge content-type rules into it (mapping.md, compression) |
| `InvalidParameter.Cache.Condition.ConditionRule.Length` | One `ConditionRule` per cache rule; join values with `;` |

Include only the blocks the plan calls for. `Cache` and `BrowserCache` come from cache rules,
conditional `CompressionRules` from compression rules (mapping.md, section 4). Set `HttpsPort` / `HttpPort` from
the group's origin port when an origin rule changed it (mapping.md, origin
rules) — as a string.

**Access rules** — `Switch`, `RuleType` and the list are all required:

| Block | List field | `RuleType` |
|---|---|---|
| `IpAccessRule` | `Ip` | `deny` (blocklist) or `allow` (allowlist) |
| `UaAccessRule` | `UserAgent` | `deny` or `allow` |
| `RefererAccessRule` | `Referers` | `deny` or `allow` |

> **HelloBP v1 got this wrong, and its "fix" made rules silently do nothing.** v1
> first sent `"RuleType": "blacklist"`, which the API rejects with
> `Unsupported IP Access Rule type` — `blacklist` isn't a valid value. v1 then
> renamed the fields to `FilterType` / `Filters` and dropped `Switch`. Neither
> field exists, so the request "succeeded" and **no rule was applied**. The valid
> values are `deny` and `allow`.

Each block holds **one** list, so a domain can't carry both a deny and an allow
list for the same block. Cloudflare **allow** rules are never mapped here — see
the mapping stage.

**Redirects** — `RedirectionRewrite` matches an **exact** `SourcePath`. There are
no wildcards or match operators:

| Cloudflare redirect | BytePlus |
|---|---|
| exact path, e.g. `example.com/old-page` | `RedirectionRewrite` rule |
| wildcard or prefix, e.g. `example.com/old/*` | **not** `RedirectionRewrite` — build a Rules Engine policy with a `redirect_request` action (see the `hellobp2` skill's `rule-engine.md`), or report it as manual |

`RedirectCode` is a string (`301`, `302`, `303`, `307`, `308`). `TargetProtocol` is
`followclient`, `http` or `https`. To carry the query string, add
`"TargetQueryComponents": {"Action": "include", "Value": "*"}`.

**Origin rewrites** — `OriginRewrite` is an **object** holding a rule list, not a
list itself. `SourcePath` is a regular expression; `TargetPath` can use `$1`, `$2`
for captured groups. `RewriteType` is `rewrite_path` (path only) or
`rewrite_url` (path and query string).

**OriginHost** — leave it out. Absent, the origin Host header is the domain name,
which is what a Cloudflare migration wants. BytePlus's own SDK examples send
`"OriginHost": ""` for the same result, so an empty string from a
`DescribeCdnConfig` response is safe to send back. Any **non-empty** value
switches to a fixed origin hostname.

For a Workers or Pages placeholder (`cf_worker`), use what the user chose in
the plan — the placeholder address carried 1:1, or the project's
`workers.dev` / `pages.dev` address with `OriginHost` and `OriginSni` (mapping.md,
section 1). Never invent an origin.

### 4. LockTemplate

```json
{"TemplateId": "<policy id>"}
```

### 5. AddTemplateDomain — once per domain

Only the plan's `cdn_domains`. Never add a name from `already_on_byteplus` or a
DNS-only record — re-check against `ListCdnDomains --all` right before the
first live call, and skip (and report) any name that is already there.


```json
{
  "Domain": "example.com",
  "ServiceTemplateId": "<policy id>",
  "ServiceRegion": "outside_chinese_mainland",
  "HTTPSSwitch": "off"
}
```

- **`Domain` is a single domain name.** Make one call per domain. HelloBP v1 sent
  a comma-joined list; BytePlus's SDK model and example both take one name.
- `ServiceRegion`: `outside_chinese_mainland`, `global` or `chinese_mainland`.
  Use `outside_chinese_mainland` unless the user needs mainland China delivery,
  which requires an ICP filing.
- HTTPS stays **off** here. The certificate stage turns it on and binds the
  encryption policy in the same call.

## When a step fails

- A failed create, lock or add **skips the rest of that policy group only**.
  Carry on with the other groups — one bad origin must not block the zone.
- A failed `AddTemplateDomain` for one domain doesn't stop the other domains in
  the group.
- A failed `CreateCipherTemplate` doesn't stop the delivery policies. Report
  that the encryption policy is missing — the certificate stage needs it.
- Report every failure with its `error` and `hint` from bpctl's output.

### What the runner does for you, and what each failure means

`bpctl migrate apply` / `migration_apply` already handle the timing problems
that are no one's fault: a read of something an earlier step just created is
asked again for about two minutes while it becomes visible (a certificate's
validation record, for example); a temporary error on a write that is safe to
repeat (an update, lock or WAF onboarding — never a create) is retried; WAF
onboarding waits until its CDN domains have finished deploying; a wait is
skipped, not left to time out, when a step it relies on failed. The preview
also runs a **preflight** — the Cloudflare token's permissions, domains already
on BytePlus, features switched off for the account, WAF steps without a region
— and a live run refuses to start until it is clean.

The preview also returns `timeline`: the run's parts in order, how long each
usually takes and why (a certificate 12–25 min; WAF onboarding waits for the
CDN domains to deploy, 2–15 min). Tell the user `timeline.say` before asking
for the yes, and during the run say when a slow part starts (`stage` in
status) — otherwise a long wait looks like a hang.

On a plan that already has a live run, the preview adds `resume`: what the
next live run will actually send (`with_retry_failed`: will_retry, will_run,
will_recheck, writes_by_action). Show the user that, not the whole plan.

Every failed or skipped step in `status` comes with a `kind` and a `fix`:

| kind | means | do |
|---|---|---|
| `temporary` | BytePlus had a passing problem, or a wait ran out of time | preview, then apply with `retry_failed` |
| `needs_you` | a permission or account setting only the user can change (a Cloudflare token scope, a BytePlus feature) | tell the user the fix as written, wait, then preview and retry |
| `plan_bug` | BytePlus rejected a field | fix that field in the plan, check, preview, retry |
| `blocked` | it follows an earlier failure | fix the first failure; this one runs on the same retry |
| `made_but_differs` | the change was made but read back differently | **never create it again**; if it means the same thing, `migration_verify` clears it |

## Always manual

Tell the user these need the console, whatever the zone looks like:

- **Signed URL authentication** — Cloudflare doesn't export token-auth config.
  Console → CDN → Domain Management → Access Control.
- **Custom error pages** — Cloudflare doesn't export the HTML. Console → CDN →
  Domain Management → Advanced → Custom Error Pages.

## Validate

Validate from the **account**, not from your own log of what you sent:

```bash
bpctl call cdn ListCdnDomains --all
bpctl call cdn DescribeCdnConfig -p Domain=example.com
```

| Check | Pass when |
|---|---|
| Every plan domain exists | each `cdn_domains` entry appears in the listing |
| Delivery policy attached | `DescribeTemplateDomains` → `Result.Domains[].Templates[].TemplateId` is the id created for its group (`ListCdnDomains` doesn't show it) |
| Deployed | `Status` is `online` and `ConfigStatus` is `FullDeployed` |
| Nothing silently truncated | the listing's `complete` is `true` |
| Rules took effect | `DescribeCdnConfig` shows `IpAccessRule.Switch: true` with the expected `Ip` list — a rule you sent but don't see was ignored |
| Encryption policy created and locked | steps 1–2 succeeded |
| Every group created, locked and added | steps 3–5 succeeded for each domain |
| Policies as sent | every template read back matches its payload (ignore `BrowserCache` `Ttl: 0` under `origin_first`) |
| Rules attached | `DescribeTemplateDomains` lists each domain's rule template with the service and encryption policies |
| Origin known | every `cf_worker` group has the origin the user chose |

The encryption-policy binding is checked in the certificate stage, where it
happens.

Then report, alongside the checklist: any dry-run steps (nothing was created),
which Approximate items were created and which the user declined, every manual
item from the plan's coverage, and every warning. A validation that
passes with manual items outstanding is not a finished migration — say so.
