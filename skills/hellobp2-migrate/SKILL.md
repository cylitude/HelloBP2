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

> **Connector first.** If you have the HelloBP connector's tools
> (`hellobp_status`, `migration_extract`, `migration_check`, …), do every stage
> with them — the table under "Through MCP" maps each command below to its
> tool. Then **never run `bpctl` or any other command in a shell** for this
> work, not even to read or preview: the shell skips the operator's controls,
> and on an account locked to the connector it is refused. The `bpctl`
> commands are for agents that have no connector.

**bpctl** reads the zone, checks your plan and runs it; **you** do the one
part that needs judgment — mapping each Cloudflare feature to BytePlus. Your
primitives, from the `hellobp2` skill:

```bash
bpctl migrate extract migration/<zone> --zone <zone>   # read the whole zone (reads only)
bpctl migrate draft   migration/<zone>                 # write the fixed-rule plan; the rest is todo
bpctl migrate policy  migration/<zone> --body-file F   # add a host's own rules to its delivery policy
bpctl migrate rules   migration/<zone> --body-file F   # add rules to a host's Rules Engine template
bpctl migrate check   migration/<zone>                 # what your plan still gets wrong
bpctl migrate apply   migration/<zone>                 # check + preview the plan you wrote; --live runs it
bpctl migrate report  migration/<zone>                 # report.html + report.md
bpctl call <service> <Action>                          # any BytePlus API action, for reads while planning
```

Read the migration folder (`inventory.json`, `raw/…`, `plan/…`) with the Read,
Grep and Glob tools, and write plan files with Write or `bpctl migrate update`
/ `steps` / `policy` / `rules` — not with `cat`, `python3 -c` or `cd … &&` in a shell.
Those aren't pre-approved, so each one stops the run for a permission prompt.

A migration runs **straight through with two checkpoints**: the credentials
are ready, and the user approves the plan once. Don't stop between stages to ask
questions the defaults below already answer.

**Through MCP** (Doubao Work, Claude Desktop, Cursor) the same stages run with
the connector's tools, and the same plan runner does the live work:

| CLI | MCP tool |
|---|---|
| `bpctl migrate extract migration/<zone> --zone <zone>` | `migration_extract {zone}` |
| `bpctl migrate draft migration/<zone>` | `migration_draft {zone}` |
| `bpctl migrate policy migration/<zone> --body-file F` | `migration_add_to_policy {zone, hosts, fields}` |
| `bpctl migrate rules migration/<zone> --body-file F` | `migration_add_to_rules_engine {zone, hosts, rules}` — creates, locks and binds the host's one template the first time |
| reading `inventory.json`, `coverage.json`, `raw/…` | `migration_read {zone, path}` (no `path`: list the folder) |
| deciding items in `plan/report.json` | `migration_update {zone, items: [{ref, status, byteplus, why, steps, …}]}` — a batch at a time |
| `bpctl migrate steps migration/<zone> --body-file F` | `migration_add_steps {zone, steps, replace?}` — up to 40 new steps a call |
| `bpctl migrate hold migration/<zone> --body-file F` | `migration_hold_hosts {zone, hosts, why}` — the user keeps hosts on Cloudflare: takes them out of every step |
| writing another plan file (`plan/payloads/…`) | `migration_save {zone, path, content}` — one call per file; never rewrite `plan/steps.json` whole |
| `bpctl migrate check migration/<zone>` | `migration_check {zone}` |
| `bpctl migrate apply migration/<zone>` | `migration_preview {zone}` |
| `… --live`, after the user's yes | `migration_apply {zone, confirm_token}` — starts in the background |
| `bpctl migrate status` | `migration_status {zone, wait_s: 45}` until `running` is false; show its `digest`, and pass on each problem's `fix` |
| `bpctl migrate verify` | `migration_verify {zone}` — drift check after a live run, reads only |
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
and `--cf-profile <account>` on every `bpctl migrate` and `bpctl cf` (if no Cloudflare profile has
that name, `bpctl cf-token which <zone>` finds the one that can see the zone).

```bash
bpctl setup --check <account> --zone <zone>
```

Read-only. It checks the BytePlus keys and signing, lists the account's feature
flags that are off, shows which zones the Cloudflare token can read and
whether it can edit their DNS, and — with `--zone` — tries every read the
extract needs and lists any it can't do, with the permission to add (report
those areas `not_read`; never treat them as "nothing configured"). **If it isn't ready, stop** and tell the user to
run `bpctl setup <account>` in their own terminal — it asks for the keys there,
hidden. Never ask for a key or token in the chat.

Every feature gated by a flag that is off is planned as not migrated
(`reason: flag_off`), never sent (the field-to-flag table is in the `hellobp2`
skill's gotchas, "Feature flags"). The extract saves the flags as
`byteplus.feature_flags` in `inventory.json`.

### Then, without stopping

1. **Extract** the zone, in one command — never call by call:

   ```bash
   bpctl migrate extract migration/<zone> --zone <zone> --config ~/.hellobp/<account>.json --cf-profile <account>
   ```

   Reads only, about 70 of them. It writes `raw/` (one file per section),
   `inventory.json` (pointing at them, with `errors` and `notes` already
   sorted) and `coverage.json`: **every rule, setting, product and unreadable
   section your report must cite**, each with its `ref`. Don't edit these
   files. [extract.md](references/extract.md) lists what it reads and how it
   sorts failures.

   **Every assessment and migration starts with a fresh extract and a new
   plan.** Never reuse a plan from an earlier run, even one that passes the
   check: it may follow older mapping rules. The extract moves anything already
   in the folder to `archive/<time>/`, and `bpctl migrate check` refuses a plan
   written before the extract or by a different HelloBP version.
2. **Draft**: `bpctl migrate draft migration/<zone>`. It writes the part of
   the plan that follows fixed rules, and decides the items it carries
   (`"decided_by": "draft"`): free certificates and their validation records,
   the encryption policy, **one delivery policy per proxied host** (origin —
   in-zone CNAMEs followed — origin protocol, IPv6, WebSocket, timeout,
   compression, zone-wide cache and nosniff), the domains, HTTPS on, and WAF
   onboarding when the zone has security rules. Pages, Worker (`AAAA 100::`),
   mTLS and Access hosts are held back with the reason. Every rule, product and
   setting that needs judgment is an item with `"status": "todo"`, and a rule's
   item carries `playbook`: where the playbook usually puts that kind of rule,
   and the bucket it usually lands in — start there, and read the topic it
   names for the payload and the exceptions. Change a draft decision only if the
   playbook says otherwise for this zone.
3. **Plan** every item: [mapping.md](references/mapping.md), with the stage
   references for payload shapes: [execute.md](references/execute.md) (policies
   and domains), [ssl.md](references/ssl.md) (certificates), [waf.md](references/waf.md)
   (security rules). Replace each todo with your decision — status, BytePlus
   target, why, the steps that carry it — editing `plan/report.json` directly or
   with `bpctl migrate update migration/<zone> --body-file decisions.json`
   (`{"items": [{"ref": …, "status": …}]}`), a batch at a time. A host-scoped
   rule the delivery policy can express goes into each of its hosts' policies
   with `bpctl migrate policy migration/<zone> --body-file rule.json`
   (`{"hosts": [...], "fields": {"RedirectionRewrite": …}}`) — it returns the
   step ids to cite. A rule only the Rules Engine can express goes into the
   host's one template with `bpctl migrate rules migration/<zone> --body-file
   rules.json` (`{"hosts": [...], "rules": [sub-rule, ...]}`): the first call
   for a host adds the create, lock and bind steps, and the binding repeats the
   host's certificate so HTTPS stays on. **Leave the items the draft decided
   (`decided_by: draft`) as they are** — the redirects and header rules it
   could match exactly, managed headers, and the Cloudflare-only products and
   settings; `check` refuses a Cloudflare-only item changed to migrated. WAF
   rule steps go **after** the drafted steps: add them with `bpctl migrate steps migration/<zone> --body-file
   steps.json` (`{"steps": [...]}`, a batch at a time; `"replace": true`
   changes a step by id), laid out exactly as
   [plan-format.md](references/plan-format.md) describes — never rewrite
   `plan/steps.json` whole. Several items may
   share steps; keep each item's `ref`. Every write goes in `steps.json`; don't
   send any of them yourself.
4. **Check**: `bpctl migrate check migration/<zone>`. It lists, one line each,
   what the plan still gets wrong — items still todo, a coverage unit no report item cites, an
   item with no source or no steps, a WAF allow rule with no Cloudflare skip
   behind it, bot classification switched on, an access rule that wouldn't
   apply. **Fix every error and check again until `"ok": true`.** Don't argue
   with it or work around it: each error is a real gap in the report or a
   change the customer didn't have on Cloudflare.
5. **Preview**: `bpctl migrate apply migration/<zone> --config … --cf-profile …`. It runs the
   check again and dry-runs every write. Fix what it reports and preview again
   until `"ok": true`.
6. **Report**: `bpctl migrate report migration/<zone>`, then open
   `report.html` for the user (`open` on macOS, `xdg-open` on Linux). It
   renders only from a plan that passes the check. **The assessment is that
   report** — never show a report from an earlier run or from `archive/`, and
   never write your own summary in its place. If you can't finish the plan, say
   how many items are still todo. HelloBP moves configuration only: DNS stays on
   Cloudflare, so don't recommend or plan a cutover unless the user asks.

These questions have defaults; use them rather than asking:

| Decision | Default |
|---|---|
| Approximate items | included — they never widen access; listed in the approval |
| Which hosts share a policy | identical effective config shares; any difference → its own policy |
| WAF | included when the account has WAF (`ListDomain`); onboarding is billed, so say so in the approval |
| Workers / Pages hosts | not migrated, `out_of_scope`, unless the user named them |
| A name already on BytePlus | skipped and reported, never re-added |
| Edge Functions | never built: what only code can do is `not_migrated`, `out_of_scope` ("needs custom code") |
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
- how long it will take: the preview's `timeline.say` (a certificate takes
  12–25 minutes and WAF onboarding 2–15, so the run looks idle for a while);
- "Run the migration now?"

### Then, without stopping

7. On a clear yes, run **one** command, in the background (certificate waits take
   about 20 minutes, longer than a tool call may run):

   ```bash
   bpctl migrate apply migration/<zone> --config ~/.hellobp/<account>.json --cf-profile <account> --live
   ```

   Claude Code shows its approval prompt for it once: that is the approval
   being recorded. Send nothing else live during the run. Tell the user they
   can ask for an update at any time ("How is it going?", "Did anything
   fail?") and answer from `bpctl migrate status migration/<zone>`; say when a
   slow part starts (the log's `── <part>: usually …` lines).
8. When it finishes it renders the report itself. If it reports problems, read
   them (`bpctl migrate status migration/<zone>`), fix the plan, preview again,
   and ask the user once more — naming the fixes — before
   `--live --retry-failed`. A stopped or interrupted run resumes with the same
   command; done steps are never sent twice.
9. Open `report.html` and tell the user, in a few lines: hosts configured on BytePlus, approximate,
   not migrated and the main reasons, and what is theirs to do.

## Reporting

Every feature the zone uses goes in exactly one item of `report.json`, and
every unit in `coverage.json` is cited by some item's `cloudflare_refs` — its
`ref`, or the rule's own description. A product that doesn't move at all can
be one `not_migrated` item citing its section (`waiting_rooms`), or a line of
`stays_on_cloudflare` (Email Routing). `bpctl migrate check` holds you to this.

- **migrated** — configured exactly as on Cloudflare.
- **approximate** — no exact BytePlus field, so the closest equivalent is built
  (usually a Rules Engine rule). Each states what differs. An approximation
  never widens access or drops a security restriction; those stay not migrated
  (`needs_person`). See "Approximate" in [mapping.md](references/mapping.md).
- **not_migrated**, with a reason:
  - `no_equivalent`: BytePlus has nothing like it;
  - `flag_off`: needs a BytePlus feature switched on (name the `flag`, and add it
    to `account_requests`);
  - `needs_person`: has an equivalent, but needs a decision only the customer
    can make, or a console step — name it in `why`. **Not** "verify after the
    run": checks to do later go in `notes`, and the item migrates. A proxied
    host always migrates with the origin Cloudflare uses (placeholder and
    documentation addresses included), unless it is held back for mTLS,
    Cloudflare Access, a Worker or Pages project, or the user's choice; settings
    with a direct field (Always Use HTTPS, TLS versions, HTTP/3, Brotli, IPv6,
    SSL mode, WebSockets, HSTS) migrate. A rule held as `needs_person` must
    say what BytePlus can't do ("no verified header-missing condition");
    billing, WAF onboarding and "confirm before going live" are notes, not
    reasons. A rule whose BytePlus alternative isn't exact is `approximate`
    with its steps, never `no_equivalent`. The check refuses a plan that holds these back, or that leaves
    more than a third of its items `needs_person`;
  - `cloudflare_only`: Waiting Rooms, Spectrum, Zaraz, Page Shield, Cache
    Reserve, Network Error Logging, Access / Zero Trust, Custom Hostnames, DDoS
    L7 overrides, Snippets, leaked-credential checks;
  - `out_of_scope`: Workers and Pages, unless the user asked;
  - `not_read`: a section that could not be read — never "none";
  - `already_there`: the name is already on BytePlus, so this run leaves it
    as it is (one item per host or object, saying what is there now).

Put what will break first in `warnings`: Authenticated Origin Pulls on (the origin refuses BytePlus), Workers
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
| Check the account's feature flags before planning (`DescribeCdnWhitelist`) | a gated field refuses the whole policy |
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
