---
name: hellobp2-migrate
description: >
  Migrate a Cloudflare zone's configuration to BytePlus, 1:1: extract the zone,
  plan what maps to BytePlus CDN delivery and encryption policies, execute and
  validate, issue and deploy certificates, and move security rules to the WAF —
  approximating what has no exact equivalent, and reporting everything that
  cannot carry across. Use when the user wants to move
  a site, zone or workload off Cloudflare, asks what a Cloudflare feature maps to
  on BytePlus, or needs certificates issued or WAF rules migrated.
argument-hint: "[cloudflare zone domain]"
allowed-tools: Bash(bpctl *) Bash(python3 /*scripts/bpctl.py *) Read Grep Glob WebFetch Write(migration/**) Edit(migration/**)
---

# Cloudflare → BytePlus migration

There is no migration program. **You carry out the migration** with two
primitives from the `hellobp2` skill, and this skill is the procedure:

```bash
bpctl cf <method> <path>                  # Cloudflare API v4 — the token never touches the command line
bpctl call <service> <Action>             # any BytePlus API action, correctly signed
bpctl call <service> <ListAction> --all   # every page of a list
```

**Through MCP** (Doubao Work, Claude Desktop, Cursor) the same primitives are
`cloudflare_call {method, path}`, `byteplus_call {service, action, body}` and
`byteplus_call {…, all_pages: true}`; read each stage's reference with
`hellobp_reference {topic: "migrate-extract"}` and so on. Every write there
takes two calls — a preview, then the same call with `confirm_token` — and the
token may only be used after the user explicitly approves that exact request.
Batch approvals per stage are fine (show the whole stage's payloads, get one
yes for that list), but never carry one stage's approval into the next.

Each stage names the calls to make, the payloads to send, and the rules for
deciding what carries across. Load a stage's reference when you reach it.

## Scope: configuration, not DNS

This skill moves a zone's **configuration** — delivery, caching, headers,
redirects, origins, TLS, certificates and security rules — as close to 1:1 as
BytePlus allows. **DNS stays on Cloudflare**, and switching traffic is not part
of it:

- Don't create BytePlus DNS zones or records, and don't plan a nameserver move.
- Don't switch traffic or tell the user which CNAMEs to change. The migration
  ends when the configuration is on BytePlus and validated.
- Cloudflare DNS is still written to for one thing: certificate validation
  records (stage 4).

Run the cutover stage, or move records to BytePlus DNS, only when the user
explicitly asks for that.

## Before you start

1. `bpctl whoami` — BytePlus keys present, Cloudflare token present. If the user
   has several saved Cloudflare tokens, run `bpctl cf-token which <zone>` and use
   that `--cf-profile` on every `bpctl cf` call in this migration (MCP:
   `cloudflare_profiles {zone}`, then `profile` on each `cloudflare_call`). Record
   the profile name — never the token — in `inventory.json`.

   **One token carries the whole migration**, so check it covers every stage
   before you start: **Read** on everything stage 1 reads (extract.md lists
   them) plus **DNS:Edit** — the certificate stage publishes validation records.
   Nothing else needs Edit. A read-only
   token gets through stages 1–2 and then fails at stage 4; say so up front
   rather than there. If the user prefers separate tokens, save them under two
   names and say which stage uses which.
2. `bpctl probe --save` once per BytePlus account.
3. **Read the account's feature flags:** `bpctl call cdn DescribeCdnWhitelist`
   (read-only). Several policy fields, Rules Engine regex and Edge Functions
   are switched on per account; a field the account lacks refuses the **whole**
   policy. Save the flags in `inventory.json` (`byteplus.feature_flags`) and plan
   around every `false` one — the field-to-flag table is in the `hellobp2`
   skill's gotchas ("Feature flags"). Tell the user which flags to ask BytePlus
   for; until then those items are Manual.
4. Create `migration/<zone>/` (with no filesystem, keep these as clearly
   labelled blocks in the conversation instead). Every stage writes its result there —
   `inventory.json`, `plan.json`, `run.json`, `certs.json` — so each step can
   be reviewed, and a stopped migration can be resumed.

Nothing reaches BytePlus or Cloudflare without `--live`. Run every write stage as
a dry run first, show the user the exact payloads, and get a clear yes before
repeating it live.

## Stages

| # | Stage | Touches | Reference |
|---|---|---|---|
| 1 | Extract the zone | Cloudflare — reads only | [extract.md](references/extract.md) |
| 2 | Plan and report coverage | nothing — local files | [mapping.md](references/mapping.md) |
| 3 | Execute, then validate | BytePlus CDN — creates policies and domains | [execute.md](references/execute.md) |
| 4 | Certificates | Certificate Service, CDN, Cloudflare or BytePlus DNS | [ssl.md](references/ssl.md) |
| 5 | DNS cutover — **only when the user asks**; out of scope by default | Cloudflare DNS — moves real traffic | [cutover.md](references/cutover.md) |
| 6 | WAF rules — IP lists, countries, custom rules, rate limits, challenges | Cloudflare firewall, BytePlus WAF or CDN | [waf.md](references/waf.md) |

The default run is stages 1–4 and 6. **A host isn't migrated without its
certificate:** a BytePlus domain with HTTPS off doesn't match a Cloudflare host
that served HTTPS. Stages 4 and 6 also stand alone — run either without a full
migration.

**Stop after stage 2** and walk the user through the coverage report. It is the
last point at which nothing has been created.

## Reporting

Every feature the zone uses goes in exactly one bucket, and you report all four:

- **Auto** — configured by stage 3, exactly as on Cloudflare.
- **Approximate** — no exact BytePlus field, so stage 3 builds the closest
  equivalent (usually a Rules Engine rule). Each one states what differs, and
  is applied only after the user approves that item. An approximation never
  widens access or drops a security restriction — those stay **Manual**. See
  "Approximate" in [mapping.md](references/mapping.md).
- **Manual** — has a BytePlus equivalent, but needs a person or another stage.
- **Unsupported** — Cloudflare-only: Waiting Rooms, Spectrum, Zaraz, Page Shield,
  Cache Reserve, Network Error Logging, Access / Zero Trust, Custom Hostnames,
  DDoS L7 overrides, Snippets, leaked-credential checks, security.txt (an Edge
  Function can serve it where the account allows functions), and DNS
  record types BytePlus cannot host.

Also list what was **already on BytePlus** and every section that could **not
be read** — a section that failed to read is not an empty one.

Put what will break on BytePlus first: Authenticated Origin Pulls on (the
origin refuses BytePlus), Workers placeholders as origins. DNS records, Email
Routing and DNSSEC stay on Cloudflare and are unaffected — list them in one
line, not as work.

A migration that drops the manual and unsupported buckets looks successful and
isn't. **Never tell the user a zone is migrated because API calls succeeded** —
say what was created, what wasn't, and what is still theirs to do.

## Rules that override instinct

Each of these has cost a real debugging session. The stage references repeat
them where they apply.

| Rule | Why |
|---|---|
| **Each domain gets exactly its own Cloudflare config.** Hosts share a delivery policy only when their effective config is identical; any difference → a new policy for that host (no limit on policies) | a policy applies to every domain attached to it, so sharing one adds or drops rules on the others |
| **Delivery policy first; Rules Engine only when no policy field (or separate policy) can express the rule** | the policy is what the user sees and edits in the console, and needs no allowlisted features |
| Only `proxied: true` records become CDN domains; skip records already pointing at BytePlus | DNS-only records were never on Cloudflare's CDN; re-adding a BytePlus hostname loops it into itself |
| Never drop a rule's condition — a condition the policy can't take (it takes host, exact path, directory and file type for most blocks) goes to the Rules Engine or Manual | a "mobile only" redirect becomes a redirect for everyone |
| `TlsVersion` starts at Cloudflare's `min_tls_version` | a wider list is a security downgrade |
| Request-header rules live in `http_request_late_transform` | reading only `http_request_transform` loses them |
| A section that failed to read is **not read**, never "none" — Page Rules need a user-owned token | an account-owned token gets `1011` and the page rules vanish from the report |
| Access rules are `{"Switch": true, "RuleType": "deny", "Ip": [...]}` | `blacklist` is rejected; `FilterType` / `Filters` don't exist and silently apply nothing |
| Never map a Cloudflare **allow** rule to `"RuleType": "allow"` | Cloudflare allow skips checks; a BytePlus allow list blocks everyone else — an outage |
| Encryption policy settings go inside `HTTPS` (`HTTP2` bool, lowercase `TlsVersion`, `ForcedRedirect`) | HelloBP v1's flat shape doesn't match the API |
| "Always use HTTPS" is `HTTPS.ForcedRedirect`, never `HttpForcedRedirect` | `HttpForcedRedirect` redirects HTTPS → HTTP |
| HTTP/2 off whenever WebSocket is on | they are incompatible |
| Redirects use `RedirectionRewrite` with exact paths; wildcards go to the Rules Engine | there is no `UrlRedirect` field |
| `AddTemplateDomain` — one `Domain` per call; `UpdateTemplateDomain` — a `Domains` array | the two actions differ |
| Bind the encryption policy with the certificate (`UpdateTemplateDomain`, HTTPS on) | BytePlus binds `CipherTemplateId` together with `CertId` |
| Publish a **new** policy with `LockTemplate`; change a **published** one with a version: `CreateTemplateVersion` → `UpdateServiceTemplate` on `"draft"` → read the draft back → `ReleaseTemplate` | no new policy and no re-bind needed; every bound domain keeps its certificate, HTTPS and rules, and the old version stays for rollback |
| Check the account's feature flags before planning (`DescribeCdnWhitelist`) | a gated field refuses the whole policy; `OverseaFunction: false` means no Edge Functions on overseas domains, whatever the console banner says |
| A WAF **Allow** rule ends every WAF check — carve blocked IPs out of an allowed range, and never let a country allow cover a blocked IP or ASN | Cloudflare lets the more specific rule win (IP over range over ASN over country); on BytePlus the allow wins outright |
| WAF bot rules: one write at a time, require an `Id`, read every condition back | BytePlus has stored rules with conditions that were never sent, and answered `ok` while storing nothing |
| Read every created object back and compare it with the payload before locking or moving on | an accepted field can be dropped or changed silently |
| Read ruleset phases at `…/phases/<phase>/entrypoint` | without `/entrypoint` every phase looks empty |
| WAF `ListDomain` needs `Page`, `PageSize` and `Region` | without them an empty result means nothing |
| WAF `AclType` is `Block` / `Allow`; `HostAddType: 3`; `IpAddType: 2` or `3` | lowercase and v1's `1` values are wrong |
| Use `--all` on every list | lists stop at 10 rows without saying so |
| `BatchDeployCert` takes `Domain` as a comma string, at most 50 | not an array |
| Records moving to BytePlus DNS carry MX/SRV priority and CAA flags inside `Value` (`"10 mail.example.com"`, `0 issue "letsencrypt.org"`); MX priority 1–99; TXT ≤ 255 chars, no quotes | `Weight` is not a priority; see "Converting a record to BytePlus DNS CreateRecord" in [mapping.md](references/mapping.md) |
| Strip the query string from Logpush destinations | it contains credentials |

Every payload shape in the stage references was checked field by field against
BytePlus's official SDK models, SDK example payloads and Terraform provider.
The live API is still the final word — when it rejects a field, report the error
exactly rather than improvising another shape.

For signing errors, general BytePlus API gotchas and the CDN Rules Engine, see
the `hellobp2` skill's references.
