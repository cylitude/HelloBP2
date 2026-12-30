# BytePlus CDN Rules Engine

A third policy type alongside delivery and encryption policies, created with
`CreateRuleEngineTemplate`. It is the only place in BytePlus CDN where behaviour
can be **conditional**, which makes it the natural target for Cloudflare's
ruleset engine — Transform Rules, Cache Rules, Redirect Rules, Origin Rules, and
header modification.

HelloBP v1 did not use it at all, which is why v1 flattened every Cloudflare rule
into unconditional policy fields and lost the conditions.

## When to use it

Use the **delivery policy** for settings that apply to the whole domain
unconditionally — one origin, one cache TTL, compression on.

Use the **Rules Engine** when behaviour depends on the request: a cache TTL that
differs by path, a header added only for one User-Agent, a redirect for a
specific query string. Reaching for it unconditionally adds a third policy per
domain for no benefit.

## Grammar

A rule is an `if` block: a **condition** tree plus a list of **actions**.

### Conditions

| Object | Matches |
|---|---|
| `always` | Everything — unconditional action |
| `client_ip` | Client IP address |
| `client_area` | Client geographic region |
| `request_header` | A named request header |
| `http_referer` | `Referer` |
| `http_ua` | `User-Agent` |
| `http_origin` | `Origin` |
| `http_method` | `GET`, `POST`, … |
| `protocol` | `http` / `https` |
| `url` | Full URL |
| `path` | Path only |
| `path_and_param` | Path plus query string |
| `query_string` | Query string only |
| `response_header` | A named response header |
| `http_code` | Response status code |
| `request_time` | Time of day / day of week |

Combine with `Connective`: `and` / `or`.

### Operators

`equal`, `not_equal`, `match`, `not_match`, `prefix_match`, `prefix_not_match`,
`suffix_match`, `suffix_not_match`, `exist`, `not_exist`, `regex_match`,
`regex_not_match`, `belong_to`, `not_belong_to`

### Actions

| Action | Effect |
|---|---|
| `deny_access` / `allow_access` | Block or permit |
| `redirect_protocol` | HTTP ↔ HTTPS |
| `redirect_request` | 301/302 to a new URL |
| `request_header` | Modify the request header |
| `response_header` | Modify the client response header |
| `origin_request_header` | Modify the origin request header |
| `origin_response_header` | Modify the origin response header |
| `origin_host` | Override the origin Host |
| `cache_time` | Set edge cache TTL |
| `cache_key` | Set the cache key |
| `compression` | Control compression |
| `video_drag` | Video seeking |
| `origin_range` | Range origin fetch |
| `origin_follow` | Follow origin redirects |
| `origin_tcp_timeout` | TCP connect timeout |
| `origin_http_timeout` | HTTP read timeout |
| `download_speed_limit` | Throttle transfer rate |

Header actions take `set` or `delete`. `append` is in BytePlus's SDK but
refused by the API (checked live) — adding a second copy of a header needs an
Edge Function.

## Mapping from Cloudflare

| Cloudflare | Rules Engine equivalent |
|---|---|
| `http.request.uri.path` | `path` |
| `http.request.full_uri` | `url` |
| `http.request.method` | `http_method` |
| `http.user_agent` | `http_ua` |
| `http.referer` | `http_referer` |
| `ip.src` | `client_ip` |
| `ip.geoip.country` | `client_area` — **3-letter** codes (`SGP`), unlike WAF |
| `http.request.headers[...]` | `request_header` |
| `contains` | for `http_ua`, `http_referer`, `http_origin`, `request_header`: `equal` with `*` wildcards (`["*bot*"]`); `match` is only valid for `client_ip`, `client_area`, `request_time` |
| `matches` (regex) | `regex_match` — needs the account flag `RuleEngineRegex` |
| `starts_with` / `ends_with` | `prefix_match` / `suffix_match` |
| `in {...}` | `belong_to` |
| Redirect Rules | `redirect_request` |
| Transform Rules (headers) | `request_header` / `response_header` |
| Cache Rules (TTL) | `cache_time` |
| Cache Rules (cache key) | `cache_key` |
| Origin Rules — Host header | `origin_host` |
| Origin Rules — port | not here: the delivery policy's `ConditionalOrigin` (migrate skill, mapping.md) |

**No equivalent**, and must be reported rather than approximated: Cloudflare
Workers and Snippets (code — not migrated), rate limiting (use WAF
`CreateCCRule` instead), and bot-score conditions (`cf.bot_management.*`).

## Payload shape

The `Rule` field of `CreateRuleEngineTemplate` is a **JSON string**: build the
object below and `json.dumps` it. That is all BytePlus's `cdn_rule_engine_sdk`
does (its `Rule.encode_to_string()` is `json.dumps(rule.encode())`) — checked
2026-12-24 against `cdn_rule_engine_sdk` 0.0.4 on 12 real rules: byte-identical.
**No package is needed.**

```json
{
  "Desc": "Cache /static/ for 7 days",
  "IfBlock": {
    "Condition": {"IsGroup": false,
                  "Condition": {"Object": "path", "Operator": "prefix_match", "Value": ["/static/"]}},
    "Actions": [{"Action": "cache_time", "Groups": [{"Dimension": "cache_time", "GroupParameters": [
      {"Parameters": [{"Name": "ttl", "Values": ["604800"]},
                      {"Name": "ttl_unit", "Values": ["sec"]},
                      {"Name": "cache_policy", "Values": ["default"]},
                      {"Name": "force_cache", "Values": ["false"]}]}]}]}],
    "SubRules": []
  },
  "ElseBlock": {"Actions": [], "SubRules": []}
}
```

- **A leaf condition** is `{"IsGroup": false, "Condition": {"Object", "Operator", "Value": [...]}}`;
  add `"Name"` for `request_header` / `query_string` / `response_header`
  (the header or parameter name), `"IgnoreCase": true` where it applies.
- **A group** is `{"IsGroup": true, "Connective": "and" | "or", "ConditionGroups": [ …leaves or groups… ]}`
  — nest groups for `a and (b or c)`.
- **An action** is `{"Action": X, "Groups": [{"Dimension": X, "GroupParameters": [{"Parameters": [{"Name", "Values": [strings]}]}]}]}`.
  Every value is a **string**, including numbers and booleans. `cache_key` is
  the one action with several dimensions (`query_string`, `request_path`,
  `request_header`, `cookie`).
- `Desc` is free text; keep `ElseBlock` empty.

Action parameters (from BytePlus's own examples):

| Action | Parameters |
|---|---|
| `redirect_request` | `source_path`, `target_path`, `status_code`, `protocol` (`http`/`https`/`follow_client`), `target_host`, `target_query_action` (`include_all`/`exclude_all`/`include_part`/`exclude_part`), `target_query_values` |
| `request_header`, `response_header`, `origin_request_header`, `origin_response_header` | `action` (`set`/`delete`), `header_name`, `header_value` |
| `cache_time` | `cache_policy` (`default`/`origin_first`/`no_cache`). `default` needs `ttl`, `ttl_unit` (`sec`/`min`/`hour`/`day`) **and `force_cache`** (refused without it); `origin_first` takes `replenish`; `no_cache` takes nothing else — use it for "don't cache", not `ttl: 0`. Optional `set_cookie_no_cache` |
| `cache_key` | per dimension: `query_action` + `query_names`, `source_path` + `target_path`, `header_names`, `cookie_action` + `cookie_names`, each with `ignore_case` |
| `compression` | `methods` (`gzip`, `brotli`), `format` (`default`/`customize`), `content_types`, `min_file_size` + `min_file_size_unit` |
| `deny_access` | `status_code` |
| `redirect_protocol` | `status_code`, `protocol` |
| `origin_tcp_timeout` / `origin_http_timeout` | `connect_timeout` / `read_timeout` + `_unit` |
| `download_speed_limit` | `rate`, `rate_unit`, `after_size`, `after_size_unit` |
| `video_drag`, `origin_range`, `origin_follow` | `switch` |

**What the Rules Engine cannot do** — there is no action for these, so they
are not Rules Engine items: rewriting the origin **path** (use the policy's
`OriginRewrite`, which takes a regex — a Cloudflare `wildcard_replace` such as
`/legacy/*` → `/${1}` is `^/legacy/(.*)$` → `/$1`), changing the origin
**port**, and turning compression **off**.

```bash
bpctl call cdn CreateRuleEngineTemplate --body-file rule.json
# rule.json: {"Project": "default", "Title": "static_cache", "Rule": "<the JSON above, as a string>"}
```

### Checked live (2026-12-24)

- **`regex_match` / `regex_not_match` conditions are allowlisted** (account
  flag `RuleEngineRegex` in `DescribeCdnWhitelist`):
  `OperationDenied.AccessControlDenied.RuleEngine.Regex` ("whitelist/beta
  feature") on an account without it. Even with it, prefer the wildcard form
  below for a plain "contains" test. For `http_ua`, `http_referer`, `http_origin` and `request_header`, use
  **`equal` with `*` at the start and/or end** — `["*session=*"]` is
  "contains `session=`"; several values are OR'd. (`match` is not a valid
  operator for those objects; it is for `client_ip`, `client_area`,
  `request_time`.)
- `redirect_request.source_path` is always a regex (`^/old$`, `^/docs/(.*)$`
  with `$1` in `target_path`) and is **not** gated by that allowlist — accepted
  on an account without `RuleEngine.Regex`. The readback adds
  `append_query: redirect_request_not_set_query`.
- **Cloudflare bulk redirect → `redirect_request`:** `subpath_matching` →
  condition `path prefix_match ["/old"]` + `source_path "^/old(/.*)?$"`;
  `preserve_path_suffix: true` → `target_path "/new$1"`, **false → `"/new"`**
  (every subpath lands on the target itself); `preserve_query_string` →
  `target_query_action include_all` / `exclude_all`; the status code carries over.
- A template not yet locked can be corrected with `UpdateRuleEngineTemplate`
  `{TemplateId, Title, Rule}`; read it back before `LockTemplate`.
- **A locked, attached template changes through a version** (checked live
  2026-12-26), like a delivery policy: `CreateTemplateVersion {TemplateId}` →
  `UpdateRuleEngineTemplate {TemplateId, TemplateVersion: "draft", Title, Rule}`
  → `DescribeRuleEngineTemplate {TemplateId, TemplateVersion: "draft"}` to
  compare → `ReleaseTemplate {TemplateId, TemplateVersion: "draft"}`. The domain
  keeps its binding and redeploys; no new template or re-attach. `Rule` is the
  whole rule, so send every existing sub-rule plus the change.
- **One rule template per domain, rules as sub-rules, at most 10.** A
  template's `Rule` is one first-level rule. To give a domain several rules,
  make the first-level rule `{"Object": "always"}` with no actions and put each
  Cloudflare rule in `IfBlock.SubRules`, **in Cloudflare's order**, which
  BytePlus keeps. Limits seen live 2026-12-24, both enforced only by
  `UpdateTemplateDomain` (the template is created and locked without
  complaint):
  - more than 10 sub-rules under one first-level rule →
    `InvalidParameter.RuleEngine.Rules.SubRuleTotalCount`;
  - 11 rules on a domain, whether as 11 templates or as 7 + 4 sub-rules in two
    templates → `QuotaExceeded.Domain.RuleCount`. One template of 7 was
    accepted. Plan for **at most 10 rules per domain**.
- **Over 10? Merge before you drop.** Redirects that share status code,
  protocol, host and query handling can share one `redirect_request` with a
  regex: `^/old-(05|13)(/.*)?$` → `/new-$1` (no path suffix) or `/new-$1$2`
  (keep the suffix), with condition `path prefix_match ["/old-05","/old-13"]`.
  Only when the targets follow from the capture; otherwise the extras are
  Manual, and the report says which.
- The readback adds defaults (`IgnoreCase: false`, `Stage`, `Phase`, `Module`,
  `Connective` on leaves). Compare ignoring those.
- **In a migration, let `bpctl migrate rules` (`migration_add_to_rules_engine`)
  write these steps**: one template per host, sub-rules added to it, the
  attach step copying the host's HTTPS binding.
- **Attaching**: `CreateRuleEngineTemplate` → `LockTemplate` →
  `UpdateTemplateDomain` with `RuleTemplateIds: [id]` (array). That call
  **replaces the domain's whole binding**: send `ServiceTemplateId`,
  `CipherTemplateId`, `CertId`, `HTTPSSwitch: "on"` and `ServiceRegion` as they
  are now (read them from `DescribeTemplateDomains`), or HTTPS and the policies
  come off. Checked: HTTPS stayed on and all three policies show as attached.
