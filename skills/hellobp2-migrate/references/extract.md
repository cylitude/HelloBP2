# Stage 1 — Extract the Cloudflare zone

**`bpctl migrate extract migration/<zone> --zone <zone>`** (through MCP,
`migration_extract {zone}`) does everything on this page in one run: every
read below, saved to `raw/`, failures sorted per §4, Logpush credentials
stripped per §5, `inventory.json` per the last section, and `coverage.json`.
Use it; don't read the zone call by call. This page is what it reads and why —
for reading one more section by hand (save it under `raw/extra-<name>.json`
and cite it in the report), or to understand an `errors` or `notes` line.

Everything in this stage is a read. Every later stage works from
`migration/<zone>/inventory.json`.

**`coverage.json`** lists each thing in the extract the report must account
for — every ruleset rule (zone and account), page rule, IP / User-Agent /
lockdown rule, proxied host, product in use, managed header, zone setting
changed from Cloudflare's default (minimum TLS, ciphers, Polish, origin read
timeout…) and section that could not be read — with the `ref` to cite in
`cloudflare_refs`. A changed setting with no BytePlus equivalent still needs
an item: `not_migrated`, with the reason.

## 1. Check the token

```bash
bpctl cf get /user/tokens/verify
bpctl cf get /accounts/<account_id>/tokens/verify     # account-scoped tokens
```

`result.status` should be `active`. A 401 or 403 here means the token itself is
wrong — stop and say so, because nothing below will work.

**Verify doesn't list permissions**, and neither does anything else a read-only
token can call. Never state that a token has or lacks a permission (DNS:Edit
included) unless a call actually failed for that reason. Say instead which
permissions the later stages need, and that they will show up as a 403 when
those stages run.

For the whole migration, one token should have **Read** on everything below
plus **DNS:Edit** (certificate validation records) — and no other
Edit. Permissions for a full extraction: **Zone:Read, Zone Settings:Read, DNS:Read,
Page Rules:Read, Firewall Services:Read, Zone WAF:Read, Bot Management:Read,
SSL and Certificates:Read, Email Routing Rules:Read**, plus the account
permissions **Account Filter Lists:Read** and **Account Rulesets:Read** (lists
and Bulk Redirects). Add **DNS:Edit** only for publishing certificate validation
records or cutting DNS over — which a full migration does.

> **Account-owned tokens can't read Page Rules.** Cloudflare answers `1011 Page
> Rules endpoint does not support account owned tokens`. Which verify call
> succeeded above tells you the token's owner. With an account-owned token,
> record Page Rules as **not read** and suggest a user-owned token (My Profile →
> API Tokens) with Page Rules:Read — never treat it as "no page rules".

## 2. Find the zone id

```bash
bpctl cf get /zones -q name=example.com
```

Use `result[0].id` — 32 hex characters.

## 3. Read each section

Read every section **independently**: one permission error must not stop the
rest. Record the failure and carry on.

Cloudflare paginates with `-q per_page=<n> -q page=<n>`. Keep reading while
`result_info.page < result_info.total_pages` — or let `--all` do it.

**Save every section straight to a file; don't copy API data by hand.**

```bash
bpctl cf get /zones/<id>/dns_records --all --out migration/<zone>/raw/dns_records.json
bpctl cf get /zones/<id>/rulesets/phases/http_request_cache_settings/entrypoint \
    --out migration/<zone>/raw/phase-http_request_cache_settings.json
bpctl call cdn ListCdnDomains --all --out migration/<zone>/raw/byteplus_cdn_domains.json
```

Each call prints only a receipt (`saved_to`, `items`, `bytes`). In
`inventory.json`, point each section at its file (`"dns_records":
"raw/dns_records.json"`) instead of pasting the data, and open the files with
Read or Grep when planning. Values copied by hand get mangled, and long ones
(DKIM keys, 255-character TXT records) get dropped.

| Section | Call | Keep |
|---|---|---|
| Zone | `GET /zones/<id>` | id, name, status, plan.name, **account.id**, name_servers, original_name_servers, paused |
| DNS records | `GET /zones/<id>/dns_records` — paginate, `per_page=100` | type, name, content, **data** (SRV, CAA and other structured types), ttl, proxied, priority |
| SSL mode | `GET /zones/<id>/settings/ssl` | `result.value` |
| Zone settings | `GET /zones/<id>/settings -q per_page=200` | build `by_id` as `{id: value}` for every item |
| Page rules | `GET /zones/<id>/pagerules` | as returned — see the account-token note above |
| Legacy firewall rules | `GET /zones/<id>/firewall/rules` | as returned. **Retired by Cloudflare in 2025** — an error saying the API is deprecated or no longer available is a note, not a failure |
| IP access rules | `GET /zones/<id>/firewall/access_rules/rules` — paginate | mode, configuration.target, configuration.value, notes |
| IP access rules — account | `GET /accounts/<account_id>/firewall/access_rules/rules` — paginate | the same; they apply to every zone in the account |
| User-Agent blocking | `GET /zones/<id>/firewall/ua_rules` — paginate | mode, configuration.value, paused, description |
| Zone Lockdown | `GET /zones/<id>/firewall/lockdowns` — paginate | urls, configurations, paused, description |
| Rulesets | `GET /zones/<id>/rulesets` | entries with `kind == "zone"` only |
| Ruleset phases | `GET /zones/<id>/rulesets/phases/<phase>/entrypoint` | the ruleset, keyed by phase |
| Workers routes | `GET /zones/<id>/workers/routes` | pattern, script |
| Load balancers | `GET /zones/<id>/load_balancers` | name, default_pools, fallback_pool, steering_policy, proxied, ttl |
| Custom hostnames | `GET /zones/<id>/custom_hostnames` — paginate | hostname, status, ssl.status |
| Certificate packs | `GET /zones/<id>/ssl/certificate_packs -q status=all` | type, status, hosts, first certificate's issuer and expires_on |
| Uploaded certificates (Business, Enterprise) | `GET /zones/<id>/custom_certificates` — paginate | id, hosts, issuer, expires_on, bundle_method, status. **Never the key** — Cloudflare doesn't return it |
| mTLS client certificates | `GET /zones/<id>/client_certificates -q status=active` and `GET /zones/<id>/certificate_authorities/hostname_associations` | count, the hostnames mTLS applies to, whether the CA is the customer's own (`mtls_certificate_id`) |
| API Shield (Enterprise add-on) | `GET /zones/<id>/api_gateway/configuration` and `GET /zones/<id>/api_gateway/operations -q per_page=1` | auth id characteristics; `result_info.total_count` of saved endpoints |
| Regional Services (Enterprise add-on) | `GET /zones/<id>/addressing/regional_hostnames` | hostname, region_key |
| Universal SSL | `GET /zones/<id>/ssl/universal/settings` | as returned |
| Managed headers | `GET /zones/<id>/managed_headers` | ids of enabled request and response headers |
| Healthchecks | `GET /zones/<id>/healthchecks` | name, address, type, path, interval |
| Waiting rooms | `GET /zones/<id>/waiting_rooms` | name, host, path |
| Bot management | `GET /zones/<id>/bot_management` | fight_mode, enable_js, ai_bots_protection, is_robots_txt_managed, sbfm_* |
| Leaked credential checks | `GET /zones/<id>/leaked-credential-checks` | enabled |
| Authenticated Origin Pulls | `GET /zones/<id>/origin_tls_client_auth/settings` | enabled — **the origin will refuse BytePlus when true** |
| security.txt | `GET /zones/<id>/security-center/securitytxt` | enabled |
| Email Routing | `GET /zones/<id>/email/routing` and `/email/routing/rules` | enabled, status; rule matchers and actions (no addresses needed) |
| DNSSEC | `GET /zones/<id>/dnssec` | status, ds, algorithm |
| Cache Reserve | `GET /zones/<id>/cache/cache_reserve` | value |
| Snippets | `GET /zones/<id>/snippets` | name, enabled |
| Logpush jobs | `GET /zones/<id>/logpush/jobs` | name, dataset, destination **with the query string removed** |
| Page Shield | `GET /zones/<id>/page_shield/settings` | enabled |
| URL normalization | `GET /zones/<id>/url_normalization` | type, scope |
| Spectrum apps | `GET /zones/<id>/spectrum/apps` | protocol, dns.name, origin_port |
| Zaraz | `GET /zones/<id>/zaraz/v1/config` | tool names and enabled flags |
| Access apps | `GET /zones/<id>/access/apps` | name, domain, type |
| Argo | `GET /zones/<id>/argo/smart_routing` and `/argo/tiered_caching` | `result.value` |

### Account-level sections

Use the zone's `account.id`.

| Section | Call | Keep |
|---|---|---|
| Lists | `GET /accounts/<account_id>/rules/lists`, then `GET /accounts/<account_id>/rules/lists/<list_id>/items` for each — paginate with `-q cursor=<result_info.cursors.after>` | name, kind, items. Needed to resolve `$name` in rule expressions |
| Account WAF rulesets (Enterprise) | `GET /accounts/<account_id>/rulesets/phases/<phase>/entrypoint` for `http_request_firewall_custom`, `http_ratelimit` and `http_request_firewall_managed`; for each `execute` rule, `GET /accounts/<account_id>/rulesets/<action_parameters.id>` | the rules, and the `execute` rule's `expression` — it says which zones (`cf.zone.name`) they apply to. Keep only rules that apply to this zone, and map them exactly like the zone's own rules, placed **before** them: in each phase Cloudflare runs the account ruleset first |
| Bulk Redirects | `GET /accounts/<account_id>/rulesets/phases/http_request_redirect/entrypoint` | the rules; then keep the items of each list they reference whose `source_url` host is in this zone |

### Already on BytePlus

One BytePlus read, so the plan doesn't recreate what's already there:

```bash
bpctl call cdn ListCdnDomains --all
```

Keep each domain's name and `Cname` as `byteplus.cdn_domains`.

And the account's feature flags, so the plan doesn't use a field the account
can't have:

```bash
bpctl call cdn DescribeCdnWhitelist
```

Keep `Result.Whitelist` as `byteplus.feature_flags` (`{Name: Value}`).

### Settings the bulk list leaves out

`GET /zones/<id>/settings` does **not** return every setting. Read these one
at a time and add each to `zone_settings.by_id` under its own name:

```bash
bpctl cf get /zones/<id>/settings/nel                       # Network Error Logging
bpctl cf get /zones/<id>/settings/speed_brain
bpctl cf get /zones/<id>/settings/fonts                     # Cloudflare Fonts
bpctl cf get /zones/<id>/settings/origin_max_http_version   # origin HTTP/2
```

Keep `result.value`. A 400 or 404 on one of them means not on this plan —
note it. Skipping these drops four features from the report without a trace.

### Ruleset phases

Read these, each at `/rulesets/phases/<phase>/entrypoint`:

`http_request_dynamic_redirect` · `http_request_transform` ·
`http_response_headers_transform` · `http_request_firewall_custom` ·
`http_request_cache_settings` · `http_request_origin` ·
`http_request_late_transform` · `http_config_settings` · `http_ratelimit` ·
`http_custom_errors` · `http_request_sanitize` ·
`http_response_firewall_managed` · `http_log_custom_fields` ·
`http_response_compression` · `http_request_firewall_managed` · `ddos_l7`

Super Bot Fight Mode and Snippets are **not** read here — Cloudflare answers
`unknown phase` for them at the zone entrypoint. They come from the bot
management and snippets calls above.

> **The path ends in `/entrypoint`.** HelloBP v1 left it off, which makes every
> phase look empty. A **404 on an entrypoint means the phase has no rules** —
> a normal answer, not an error.

## 4. Sort the failures

| Response | Meaning | Record as |
|---|---|---|
| 404 on a ruleset phase | no rules in that phase | note |
| `unknown phase` on a ruleset phase | that phase doesn't exist at zone level | note — never an error |
| 403 or 404 on Argo, or `1015` "not authorized to access this setting" | no Argo subscription (paid) | note — not in use |
| 400, 403 or 404 on an optional product | not in use, or not on this plan | note |
| retired API (legacy firewall rules, `rate_limits`) says deprecated / unavailable | Cloudflare removed it | note |
| `1011` on page rules | account-owned token | error — "not read: needs a user-owned token" |
| anything else | a real failure | error, with the permission that fixes it |

Optional products: Workers routes, waiting rooms, healthchecks, custom
hostnames, certificate packs, universal SSL, load balancers, managed headers,
bot management, DNSSEC, Cache Reserve, snippets, Logpush, Page Shield, Spectrum,
Zaraz, Access, leaked credential checks, security.txt, Email Routing.

Pair each error with its fix: DNS → DNS:Read · SSL mode or settings → Zone
Settings:Read · page rules → Page Rules:Read · rulesets → Zone WAF:Read ·
firewall rules, IP access rules, User-Agent rules, Zone Lockdown → Firewall
Services:Read · bot management → Bot Management:Read · Authenticated Origin
Pulls → SSL and Certificates:Read · Email Routing → Email Routing Rules:Read ·
lists → Account Filter Lists:Read · Bulk Redirects and account WAF rulesets →
Account Rulesets:Read · uploaded certificates and mTLS client certificates →
SSL and Certificates:Read · API Shield → API Gateway:Read · Logpush → Logs:Read.
A 403 on API Shield, Regional Services or account rulesets on a plan without
them is "not in use" (note), not an error.

**Report errors before planning.** A plan built from an inventory that is
missing DNS records or firewall rules is wrong in ways the user cannot see.

## 5. Never keep secrets

Logpush destinations carry credentials in their query string
(`s3://bucket/path?access-key-id=…&secret-access-key=…`). Drop everything from
`?` onward before writing anything to disk or into the conversation.

## Inventory file

Write `inventory.json` with these top-level keys, so the mapping stage can find
what it needs:

`zone` · `dns_records` · `ssl_mode` · `zone_settings` (`{"by_id": {…}}`) ·
`page_rules` · `firewall_rules` · `access_rules` · `ua_rules` · `lockdowns` ·
`rulesets_by_phase` (`{phase: ruleset}`) · `account_lists` · `bulk_redirects` ·
`argo` · `workers_routes` · `load_balancers` · `custom_hostnames` ·
`ssl_certificate_packs` · `ssl_universal` · `managed_headers` · `healthchecks` ·
`waiting_rooms` · `bot_management` · `dnssec` · `cache_reserve` · `snippets` ·
`logpush_jobs` · `page_shield` · `nel` · `spectrum_apps` · `zaraz_tools` ·
`access_apps` · `leaked_credential_checks` · `origin_tls_client_auth` ·
`security_txt` · `email_routing` · `byteplus` (`{"cdn_domains": [...], "feature_flags": {...}}`) ·
`errors` · `notes`

## Rules-only export

When the user only wants the zone's rules (v1's "Download CF Rules"), write a
single JSON document with these sections:

| Section | Source |
|---|---|
| `custom_rules` | `http_request_firewall_custom` phase |
| `firewall_rules` | `GET /zones/<id>/firewall/rules` |
| `rate_limits` | `GET /zones/<id>/rate_limits` — paginate |
| `page_rules` | `GET /zones/<id>/pagerules` |
| `transform_rules` | `http_request_transform`, `http_request_late_transform` and `http_response_headers_transform` phases |
| `ua_rules`, `lockdowns`, `access_rules` | the firewall endpoints above |
| `redirect_rules` | `http_request_dynamic_redirect` phase |
| `managed_rules` | `http_request_firewall_managed` phase |

Put `{"error": "<message>"}` in any section that failed, rather than leaving it
out — a missing key reads as "no rules".
