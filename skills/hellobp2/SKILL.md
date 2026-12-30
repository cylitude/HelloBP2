---
name: hellobp2
description: >
  Work with BytePlus CDN, WAF, DNS, GTM (global traffic manager / load
  balancing) and SSL certificates through their OpenAPIs, and migrate workloads
  from Cloudflare to BytePlus. Use when the user wants to inspect or change
  BytePlus CDN domains, delivery/encryption policies, Edge Functions, WAF rules,
  DNS zones or records, GTM pools, or certificates; when they hit a BytePlus API
  signing or authentication error; or when they want to move a Cloudflare zone
  to BytePlus. Also use when the user names bpctl.
argument-hint: "[domain, zone, or task]"
allowed-tools: Bash(bpctl *) Bash(python3 /*scripts/bpctl.py *) Read Grep Glob WebFetch
---

# HelloBP 2.0 — BytePlus CDN, WAF, DNS & GTM

## Two ways in — use whichever this environment has

- **MCP tools** (`hellobp_status`, `byteplus_call`, `byteplus_catalog`,
  `cloudflare_call`, `cloudflare_profiles`, `hellobp_reference`, and
  `migration_save` / `_read` / `_preview` / `_apply` / `_status` / `_report`
  for running a migration plan) — present in Doubao Work, Claude
  Desktop, Cursor and other MCP clients when the HelloBP connector is installed.
  **If you have these tools, use them for everything, and never run `bpctl` or
  any other command in a shell for HelloBP work** — not to read, preview or
  write files. The shell skips the operator's controls; an account locked to
  the connector (`"live_writes": "connector"`) refuses it. Start with
  `hellobp_status`: it says which account is in use and what the connector may
  do. The account and the write policy are set by whoever configured the
  connector — you cannot change them, so never try to work around a refusal.
- **The `bpctl` CLI** — in a shell, as described below.

Both are the same code with the same signing. Everything in this skill applies
to both; where it says `bpctl call cdn X --body '{…}'`, the MCP equivalent is
`byteplus_call {service: "cdn", action: "X", body: {…}}`.

### Writes through MCP take two calls

The first call to a write action returns a dry-run **preview** and, if the
connector allows writes, a `confirm_token`. Then:

1. Show the user the exact request from the preview — service, action, body.
2. Ask for an explicit yes **for that request**. "ok", silence, or approval
   given earlier for something else is not a yes.
3. Only then repeat the call with identical arguments plus `confirm_token`.

Never chain a preview straight into a confirmed call. A preview is not a change:
never report anything as created, changed or migrated from a preview. If the
connector refuses (preview-only, read-only, or destructive actions not allowed),
tell the user that only the person who configured the connector can change it,
and stop.

BytePlus OpenAPIs cannot be called with a plain bearer token. Every request
needs an HMAC-SHA256 signature whose credential scope changes per product, and
a wrong region, a stale clock, or a trailing newline in a key all fail the same
way: `401 SignatureDoesNotMatch`, with no clue which one it was.

`bpctl` — bundled with this skill at `scripts/bpctl.py` — owns that problem so
you never hand-roll a signature. Its signing is verified byte-for-byte against
the official BytePlus SDK.

**If the user asks you to write signing code**, lead with the alternatives that
already work: `bpctl` for calls from a shell, or BytePlus's official SDK
(`pip install byteplus-sdk`; its `SignerV4` is what bpctl is tested against)
inside their own application. Write a signer only if they still need their own, base it on
[references/auth.md](references/auth.md), and tell them to check its output
against `bpctl` before trusting it.

This skill's own files (`references/`, `scripts/`) may sit outside the
session's working folders. Open them with the Read, Grep and Glob tools, not
shell `ls`, `cat` or `grep`, which Claude Code blocks there.

## Run it

Stdlib-only Python 3.9+. Nothing to install.

If the installer has run, `bpctl` is already on `PATH`:

```bash
bpctl --version
```

**Otherwise every command below is written as `scripts/bpctl.py`, relative to
this skill's directory.** Run it as **one plain command with an absolute path**:

```bash
python3 <this skill's directory>/scripts/bpctl.py whoami
```

Your harness usually states the skill's base directory when it loads the skill —
use that. Otherwise the installer's location is `~/.claude/skills/hellobp2`
(expand `~` yourself). Keep each command to that single `python3 /abs/path ...`
form: compound shell (`$(...)`, `;`, `&&`, pipes) is not pre-approved and will
be stopped for a permission prompt.

## Credentials

One named account per customer, set up by the user in their own terminal:
`bpctl setup <account>` asks for the BytePlus keys and the Cloudflare token
(hidden), writes `~/.hellobp/<account>.json` and saves the token as Cloudflare
profile `<account>`. Then pass `--config ~/.hellobp/<account>.json` (and
`--cf-profile <account>` for Cloudflare) on every command, and
`bpctl setup --check <account> --zone <zone>` checks both read-only.

Underneath, credentials resolve per field: explicit flag (`--config`
included) → `BYTEPLUS_*` env var → `~/.byteplus/config` (the file the official
SDK reads) → `./bpctl.json`. Environment variables work for scripts:

```bash
export BYTEPLUS_ACCESS_KEY=...
export BYTEPLUS_SECRET_KEY=...
export BYTEPLUS_REGION=singapore     # optional; singapore is the default
```

Never print, echo, or write these values. `bpctl whoami` shows masked values and
where each came from — use it instead of inspecting the environment yourself.

## Writes are off until you arm them

Reads run against the live account. **Writes are simulated** unless `--live` is
passed. An action is treated as a write unless its name starts with `Describe`,
`List`, `Query`, `Get`, or `Check` — unknown actions are assumed to write.

```bash
python3 scripts/bpctl.py call cdn ListCdnDomains                  # real call
python3 scripts/bpctl.py call cdn AddCdnDomain --body '{...}'     # simulated
python3 scripts/bpctl.py call cdn AddCdnDomain --body '{...}' --live   # real
```

Confirm with the user before the first `--live` call of a session, and state
exactly what will be created or changed. Do not add `--live` to a command just
because a dry run reported `"dry_run": true` — that is the tool working.

### Guardrails you cannot override

- `HELLOBP_READ_ONLY=1`, or `"read_only": true` in an account file, refuses
  every live write — `--live` included. `whoami` shows it. Do not unset it or
  edit the file to get around it; tell the user instead.
- Every live write is recorded in `~/.hellobp/audit.jsonl` with secrets
  redacted. `whoami` shows the path.
- Deletes, stops, disables, unbinds and restores are **destructive**. `bpctl
  catalog` marks them; name them as such when you ask for confirmation.
- **In Claude Code**, the hellobp2 plugin makes every `--live` command wait for
  the user's approval in Claude Code's own prompt. If that prompt is refused,
  the change did not happen: say so, and do not retry it another way.

## First run against a new account

```bash
python3 scripts/bpctl.py probe --save
```

Read-only. It finds the host and signing variant each service accepts, reads
back the real shape of the disputed WAF enum fields, and writes `verified.json`,
which every later command uses. Run it once per account. If a service fails to
authenticate, the probe output names the causes it ruled in or out.

## Finding the right action

`bpctl catalog <service>` lists every documented action — 160 CDN (including
Edge Functions, Edge KV, log delivery, shared config), 49 WAF, 30 DNS, 23 GTM —
each marked `read`, `write` or `destructive`, with its doc URL in `--json`:

```bash
python3 scripts/bpctl.py catalog waf
python3 scripts/bpctl.py catalog cdn --grep KeyValue --json
```

Open the action's doc URL for exact field names before building a payload.

## Calling any action

The generic caller reaches **every** BytePlus CDN, WAF, DNS, GTM and Certificate
action, including ones not listed anywhere in this skill:

```bash
# Payload as JSON
python3 scripts/bpctl.py call waf CreateAclRule --body '{"Name":"block-abuse","AclType":"Block"}'

# Or field by field; values that look like JSON are parsed
python3 scripts/bpctl.py call dns ListRecords -p ZID=12345 -p PageSize=100

# Or from a file, for large payloads
python3 scripts/bpctl.py call cdn UpdateCdnConfig --body-file /tmp/config.json

# Every page of a List action — lists stop at 10 rows without saying so
python3 scripts/bpctl.py call cdn ListCdnDomains --all
```

Output is always JSON on stdout — on success and on failure. Branch on `ok`.
Failures carry `error`, `code`, `status`, `request_id`, and usually a `hint`
naming the next thing to try. HTTP method and API version are chosen for you.

Use `bpctl call` rather than writing your own HTTP client, and rather than
guessing at an action's existence — if you are unsure an action exists, call it
and read the error.

## Cloudflare

`bpctl cf` calls the Cloudflare API v4. There is no signing — Cloudflare takes a
plain bearer token — so this exists for the other guarantees: **the token is
resolved from a file or the environment and never reaches `argv`**, a shell
history, or a transcript, and writes are simulated unless armed.

```bash
export CLOUDFLARE_API_TOKEN=...          # or ~/.cloudflare/config — only when no token is saved by name

bpctl cf get /zones                                   # real
bpctl cf get /zones/<zone_id>/dns_records --all --out migration/example.com/raw/dns_records.json
bpctl cf post /zones/<zone_id>/dns_records \
    --body '{"type":"TXT","name":"_acme-challenge.example.com","content":"...","ttl":60}'
```

**Once the owner has saved any token by name (`bpctl cf-token`), only saved
tokens are used.** A token in the environment, in `~/.cloudflare/config` or in
an account file is ignored, and `whoami` says so.

**Save large reads to a file instead of copying them.** `--all` reads every
page (page numbers or cursors); `--out FILE` writes the result to a file inside
the current folder and prints only a receipt (`saved_to`, `items`, `bytes`).
`bpctl call … --out FILE` does the same for BytePlus (`Result`, or the rows
with `--all`). Never retype API data into a file by hand — values get mangled
and long ones get dropped.

**Never paste the token into a `curl` command.** That is the leak `bpctl cf`
exists to prevent — use it, or tell the user to put the token in the file.

### Several Cloudflare tokens — pick one by name

The owner can save one token per customer under a name. Values go to the macOS
Keychain; only names are visible.

```bash
bpctl cf-token list --check                  # names, which is default, zones each can see
bpctl cf-token which example.com             # which saved token can see this zone
bpctl cf --cf-profile acme get /zones        # use that one
```

**Before working on a zone, find its token with `cf-token which <zone>`** and pass
`--cf-profile` on every `bpctl cf` call for that job. Through MCP, the same is
`cloudflare_profiles {zone}` then `cloudflare_call {profile}`.

`cf-token add | remove | default | lock | unlock` only work for a person at a
terminal; from an agent they are refused. If no saved token can see the zone,
tell the user to run `bpctl cf-token add <name>` themselves — never ask them to
paste a token into the conversation.

The read/write split is the HTTP method: `GET` and `HEAD` are reads, everything
else is a write and needs `--live`. Output is the same envelope as `bpctl call`,
so branch on `ok` either way.

Token scoping, least privilege first:

| Task | Permission |
|---|---|
| Publish DCV validation records | `Zone:DNS:Edit` on the specific zones |
| Read a zone for a migration | Zone Read, Zone Settings Read, Page Rules Read, Firewall Services Read, Zone WAF Read, SSL and Certificates Read, and Read on each rule type the zone uses (Cache, Config, Origin, Transform, Compression, Single Redirect) — a **user** token, or Page Rules can't be read |
| Find what's missing | `bpctl setup --check <account> --zone <zone>` names each permission to add |

Cloudflare reports failure in the envelope's `success` field, **which can be
`false` on an HTTP 200** — the same trap as BytePlus. `bpctl cf` raises on it;
if you ever call the API another way, do not branch on HTTP status alone.

## Services

| Service | Host | Signing name | Version |
|---|---|---|---|
| `cdn` | `cdn.byteplusapi.com` | `CDN` | 2021-03-01 |
| `waf` | `waf.byteplusapi.com` | `waf` | 2023-12-25 |
| `dns` | `dns.byteplusapi.com` | `DNS` | 2018-08-01 |
| `gtm` | `gtm.byteplusapi.com` | `gtm` | 2023-01-01 |
| `certificate` | `open.byteplusapi.com` | `certificate_service` | 2021-06-01 |

`python3 scripts/bpctl.py services` prints this with per-service notes.

## Things that will waste your time if you don't know them

These are load-bearing. Read [references/gotchas.md](references/gotchas.md)
before writing any config payload.

- **CDN delivery config lives in *policies*, not on the domain.** Create a
  service template → lock it → attach domains. To change a locked policy,
  create a draft version, update it, read it back and `ReleaseTemplate` it —
  the domains stay attached (see gotchas).
- **Some fields are switched on per account.** `DescribeCdnWhitelist` lists the
  flags; a field the account lacks refuses the whole policy.
- **List actions stop at 10 rows without saying so.** Use `--all`, or check
  `len(Data)` against `Result.Total`, before calling any list complete.
- **Access rules need `Switch`, `RuleType` and a list.**
  `IpAccessRule: {"Switch": true, "RuleType": "deny", "Ip": [...]}` — likewise
  `UserAgent` for `UaAccessRule` and `Referers` for `RefererAccessRule`.
  `RuleType` is `deny` or `allow`; `blacklist` / `whitelist` are rejected. There
  is no `FilterType` or `Filters` field — a payload using them is accepted and
  applies **nothing**.
- **Encryption policy settings nest inside `HTTPS`.** `HTTPS.HTTP2` and
  `HTTPS.OCSP` are booleans, `HTTPS.TlsVersion` is lowercase (`tlsv1.2`), and
  force-HTTPS is `HTTPS.ForcedRedirect`. `HttpForcedRedirect` does the opposite —
  it redirects HTTPS to HTTP.
- **HTTP/2 must be off when WebSocket is on** — they are incompatible.
- **`AddTemplateDomain` takes one `Domain`; `UpdateTemplateDomain` takes a
  `Domains` array.** Bind `CipherTemplateId` together with `CertId` and
  `HTTPSSwitch: "on"`.
- **Redirects are `RedirectionRewrite`, exact paths only.** There is no
  `UrlRedirect` field. Wildcard or prefix redirects need the Rules Engine.
- **Leave out `OriginHost`** to use the domain name as the origin Host header.
  `""` does the same; any other value fixes the origin hostname.
- **WAF `ListDomain` needs `Page`, `PageSize` and `AccurateQuery`**, plus
  `Region: "byteplus-global"` (the only documented value). No domains means
  nothing is onboarded to WAF: say so and stop — don't retry or guess enum values.
- **WAF `CreateAclRule`:** `AclType` is `Block` or `Allow`; `Enable` is the
  integer `1`; `HostAddType: 3` sends `HostList`; `IpAddType: 2` sends
  `IpGroupId`, `3` sends `IpList`.
- **Never ask for a credential value, and never echo one.** If the user offers
  a token in chat, tell them to put it in a file and name the path instead —
  a pasted secret is in the transcript for good and has to be rotated. Read
  credentials with `--config <file>`, confirm with `whoami` (masked), and never
  put a secret on a command line. See `CREDENTIALS.md`.
- **A named `--config` outranks `~/.byteplus/config`.** With several accounts
  configured, always pass it, and check `whoami`'s bracketed source path before
  any write — otherwise you may be writing to the wrong customer's account.
- **List every certificate with `bpctl call certificate CertificateGetInstance
  --body '{}'`** — it returns the whole account, including certificates no
  domain uses any more. `ListCdnCertInfo` shows only bound ones. Reuse an issued
  certificate that covers the host before ordering a new one.
- **`BatchDeployCert` takes `Domain` as a comma-joined string**, not an array,
  max 50 per call.
- **DNS `CreateRecord` puts priorities inside `Value`.** MX is
  `"10 mail.example.com"` (priority 1–99), SRV is
  `"priority weight port target"`, CAA is `0 issue "letsencrypt.org"` (value
  quoted). `Weight` is load-balancing weight, never a priority. TXT values are at
  most 255 characters with no `"` or `'` — never truncate a longer one; say it
  cannot move as-is. Types: A, AAAA, CNAME, NS, MX, SRV, TXT, CAA.
- **GTM is its own product.** A 403 `AccessDenied` from `ListGtms` means this
  key has no GTM permission or GTM is not activated — say so; it is not a
  signing problem.
- **WAF rules only apply to CDN traffic once the domain is in WAF.**
  `CreateVolcWafServicesByBytePlusCDN {Domains: [...]}` does that; it is a write
  with billing impact.
- **WAF modules have their own switches, and some start off.** After
  onboarding, vulnerability protection, rate limiting and IP lists are on, but
  **custom bot rules (`CustomBotEnable`) and bot statistics rules
  (`BotRepeatEnable`, `BotFrequencyEnable`) are off**: rules created there are
  stored and listed but don't run. Turn the module on with
  `UpdateWafServiceControl {Host, CustomBotEnable: 1}`; check with `ListDomain`.
- **Conditional logic: delivery policy first, Rules Engine when the policy
  can't express it.** Cache, browser-cache, compression and conditional-origin
  rules take path, directory and file-type conditions in the policy itself;
  header, cookie, User-Agent, query and country conditions need the Rules
  Engine. Never flatten a condition into an unconditional field. See
  [references/rule-engine.md](references/rule-engine.md).

## References

| Topic | File |
|---|---|
| Signing, regions, and decoding a 401 | [references/auth.md](references/auth.md) |
| Errors and their actual causes | [references/gotchas.md](references/gotchas.md) |
| CDN Rules Engine conditions and actions | [references/rule-engine.md](references/rule-engine.md) |

When a payload's exact field names are unclear, fetch the official docs rather
than guessing — each service's `doc` URL is in `bpctl services --json`.

## Migrating from Cloudflare

Use the **`hellobp2-migrate`** skill. It is the complete procedure for moving a
zone's configuration 1:1 — extract the zone, plan and report coverage, execute
and validate, certificates, and WAF rules. `bpctl migrate extract` reads the
zone, `bpctl migrate draft` writes the fixed-rule part of the plan and
leaves every rule that needs judgment todo, you decide each one, `bpctl migrate check` holds the plan to coverage
and safety rules, `bpctl migrate apply` runs the whole plan with one approval,
and `bpctl migrate report` draws `report.html`. DNS stays on Cloudflare unless the
user asks otherwise. Its certificate and WAF stages also work on their own,
outside a migration.

Never claim a zone is migrated because some API calls succeeded: say what was
created, what wasn't, and what is left to do.

**Cloudflare features with no BytePlus equivalent**, which must be reported
rather than silently dropped: Waiting Rooms, Spectrum, Zaraz, Page Shield, Cache
Reserve, Network Error Logging, Access/Zero Trust, Custom Hostnames (SSL for
SaaS), DDoS L7 overrides. **BytePlus DNS also does not support** `HTTPS`/`SVCB`,
`DS`/`DNSKEY`, `TLSA`, `SSHFP`, `LOC`, `NAPTR`, `CERT`, `URI`, or `SMIMEA`
records — dropping an `HTTPS` record silently breaks ECH and ALPN hints, so flag
these loudly.
