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
allowed-tools: Bash(bpctl *) Bash(python3 /*scripts/bpctl.py *) Bash(open migration/*) Bash(xdg-open migration/*) Read Grep Glob WebFetch Write(migration/**) Edit(migration/**)
---

# Cloudflare → BytePlus migration

**You** map the zone; **bpctl** runs and reports it. Your primitives, from the
`hellobp2` skill:

```bash
bpctl cf <method> <path>                    # Cloudflare API v4; the token never touches the command line
bpctl call <service> <Action>               # any BytePlus API action, correctly signed (reads)
bpctl migrate apply  migration/<zone>       # preview the plan you wrote; --live runs it
bpctl migrate report migration/<zone>       # report.html + report.md
```

A migration runs **straight through with two checkpoints**: the credentials
are ready, and the user approves the plan once. Don't stop between stages to ask
questions the defaults below already answer.

**Through MCP** (Doubao Work, Claude Desktop, Cursor) the same stages run with
the connector's tools, and the same plan runner does the live work:

| CLI | MCP tool |
|---|---|
| `bpctl cf get …` to read the zone | `cloudflare_call` (GET) |
| writing `inventory.json`, `raw/…`, `plan/…` | `migration_save {zone, path, content}` — one call per file |
| reading them back | `migration_read {zone, path}` (no `path`: list the folder) |
| `bpctl migrate apply migration/<zone>` | `migration_preview {zone}` |
| `… --live`, after the user's yes | `migration_apply {zone, confirm_token}` — starts in the background |
| `bpctl migrate status` | `migration_status {zone}`, about once a minute until `running` is false |
| `bpctl migrate report` | `migration_report {zone}`, then show its `markdown_text` |

Read this skill's references with `hellobp_reference`: `references/<name>.md`
is topic `migrate-<name>` (so `plan-format.md` is `migrate-plan-format`).
Paths are relative to the zone's folder (`plan/steps.json`, `plan/payloads/…`);
`body_file` in a step stays relative to `plan/`. The one approval is the same:
show what `migration_preview` says the plan creates and the report's
not-migrated items, get one explicit yes for the whole plan, then apply. Never
send plan steps one by one with `byteplus_call`. If the preview says writes
aren't enabled, stop after the report: only the person who configured the
connector can allow writes.

## Scope: configuration, not DNS

This skill moves a zone's **configuration** — delivery, caching, headers,
redirects, origins, TLS, certificates and security rules — as close to 1:1 as
BytePlus allows. **DNS stays on Cloudflare**, and switching traffic is not part
of it:

- Don't create BytePlus DNS zones or records, and don't plan a nameserver move.
- Don't switch traffic or tell the user which CNAMEs to change. The migration
  ends when the configuration is on BytePlus and validated.
- Cloudflare DNS is still written to for one thing: certificate validation
  records.

Run the cutover stage, or move records to BytePlus DNS, only when the user
explicitly asks for that.

## Two modes

| Mode | Asked as | Ends |
|---|---|---|
| **migrate** | "migrate example.com", `/hellobp2:migrate` | with everything created, validated and reported |
| **assess** | "assess", "what would migrate", `/hellobp2:assess` | at the report: nothing is created |

## The run

### Checkpoint 1 — credentials

The user names an **account**: the name they gave `bpctl setup`. It means
`--config ~/.hellobp/<account>.json` on every `bpctl call` and `bpctl migrate`,
and `--cf-profile <account>` on every `bpctl cf` (if no Cloudflare profile has
that name, `bpctl cf-token which <zone>` finds the one that can see the zone).

```bash
bpctl setup --check <account> --zone <zone> [--cf-profile <profile>]
```

Read-only. It checks the BytePlus keys and signing, lists the account's feature
flags that are off, shows which zones the Cloudflare token can read and
whether it can edit their DNS, and — with `--zone` — tries every read the
extract needs and lists any it can't do, with the permission to add (report
those areas `not_read`; never treat them as "nothing configured"). **If it isn't ready, stop** and tell the user to
run `bpctl setup <account>` in their own terminal — it asks for the keys there,
hidden. Never ask for a key or token in the chat.

Save its `flags_off` in `inventory.json` (`byteplus.feature_flags`): every
feature gated by a flag that is off is planned as not migrated
(`reason: flag_off`), never sent (the field-to-flag table is in the `hellobp2`
skill's gotchas, "Feature flags").

### Then, without stopping

1. **Extract** the zone: [extract.md](references/extract.md). Reads only →
   `migration/<zone>/inventory.json`.
2. **Plan** every feature: [mapping.md](references/mapping.md), with the stage
   references for payload shapes: [execute.md](references/execute.md) (policies
   and domains), [ssl.md](references/ssl.md) (certificates), [waf.md](references/waf.md)
   (security rules). Write `plan/steps.json`, `plan/payloads/` and
   `plan/report.json` exactly as [plan-format.md](references/plan-format.md)
   describes. Every write goes in `steps.json`; don't send any of them yourself.
3. **Preview**: `bpctl migrate apply migration/<zone> --config …`. It checks the
   plan and dry-runs every write. Fix what it reports and preview again until
   `"ok": true`.
4. **Report**: `bpctl migrate report migration/<zone>`, then open
   `report.html` for the user (`open` on macOS, `xdg-open` on Linux).

These questions have defaults; use them rather than asking:

| Decision | Default |
|---|---|
| Approximate items | included — they never widen access; listed in the approval |
| Which hosts share a policy | identical effective config shares; any difference → its own policy |
| WAF | included when the account has WAF (`ListDomain`); onboarding is billed, so say so in the approval |
| Workers / Pages hosts | not migrated, `out_of_scope`, unless the user named them |
| A name already on BytePlus | skipped and reported, never re-added |
| Edge Functions | only if `OverseaFunction` (or the domain's flag) is on |
| Validation TXT records | left in place; listed in the report as a follow-up |
| DNS cutover | never |

### Checkpoint 2 — one approval

In **assess** mode, stop here: summarize the report and point to `report.html`.

In **migrate** mode, give the user one short summary and ask once:

- how many hosts, policies, certificates and WAF rules will be created, from
  the preview's `plan.by_action`;
- the approximate items, one line each;
- how many items won't migrate, by reason;
- anything billed (WAF onboarding) and the Cloudflare DNS writes (one
  validation record per certificate);
- "Run the migration now?"

### Then, without stopping

5. On a clear yes, run **one** command, in the background (certificate waits take
   about 20 minutes, longer than a tool call may run):

   ```bash
   bpctl migrate apply migration/<zone> --config ~/.hellobp/<account>.json --cf-profile <profile> --live
   ```

   Claude Code shows its approval prompt for it once: that is the approval
   being recorded. Send nothing else live during the run.
6. When it finishes it renders the report itself. If it reports problems, read
   them (`bpctl migrate status migration/<zone>`), fix the plan, preview again,
   and ask the user once more — naming the fixes — before
   `--live --retry-failed`. A stopped or interrupted run resumes with the same
   command; done steps are never sent twice.
7. Open `report.html` and tell the user, in a few lines: hosts live, approximate,
   not migrated and the main reasons, and what is theirs to do.

## Reporting

Every feature the zone uses goes in exactly one item of `report.json`:

- **migrated** — configured exactly as on Cloudflare.
- **approximate** — no exact BytePlus field, so the closest equivalent is built
  (usually a Rules Engine rule). Each states what differs. An approximation
  never widens access or drops a security restriction; those stay not migrated
  (`needs_person`). See "Approximate" in [mapping.md](references/mapping.md).
- **not_migrated**, with a reason:
  - `no_equivalent`: BytePlus has nothing like it;
  - `flag_off`: needs a BytePlus feature switched on (name the `flag`, and add it
    to `account_requests`);
  - `needs_person`: has an equivalent, but needs a person or a console step;
  - `cloudflare_only`: Waiting Rooms, Spectrum, Zaraz, Page Shield, Cache
    Reserve, Network Error Logging, Access / Zero Trust, Custom Hostnames, DDoS
    L7 overrides, Snippets, leaked-credential checks;
  - `out_of_scope`: Workers and Pages, unless the user asked;
  - `not_read`: a section that could not be read — never "none";
  - `already_there`: the name is already on BytePlus, so this run leaves it
    as it is (one item per host or object, saying what is there now).

Put what will break first in what will break first in
`warnings`: Authenticated Origin Pulls on (the origin refuses BytePlus), Workers
placeholders as origins. DNS records, Email Routing and DNSSEC go in one line of
`stays_on_cloudflare`, not as work.

A report that drops the not-migrated items looks successful and isn't. **Never
tell the user a zone is migrated because API calls succeeded** — the report
says what was created, what wasn't, and what is still theirs to do, and it
moves an item whose steps failed live out of "migrated" by itself.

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
