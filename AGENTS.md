# HelloBP 2.0 — BytePlus CDN, WAF, DNS & Certificates

> Portable agent instructions. This file is the vendor-neutral entry point: any
> coding agent that reads `AGENTS.md` gets the full capability from this file
> alone. Claude Code users get the same content as a skill; the behaviour is
> identical.

## What this gives you

BytePlus OpenAPIs cannot be called with a bearer token. Every request needs an
HMAC-SHA256 signature whose credential scope changes per product. A wrong
region, a clock more than ~5 minutes off UTC, or a trailing newline in a pasted
key all fail identically — `401 SignatureDoesNotMatch` — with no clue which.

`bpctl` owns that problem. Its signing is verified byte-for-byte against the
official BytePlus SDK. **Never hand-roll a BytePlus signature; never write your
own HTTP client for these APIs.**

## Running it

Stdlib-only Python 3.9+. Nothing to install.

If `bpctl` is on `PATH`:

```bash
bpctl --version
```

Otherwise call the script directly — it needs no installation:

```bash
python3 <repo>/skills/hellobp2/scripts/bpctl.py --version
```

Expected: `bpctl 2.5.8`. Resolve the path once and reuse it; your working
directory is usually the user's project, not this repo.

## Credentials

The user sets up one named account per customer in their own terminal:
`bpctl setup <account>` (keys and Cloudflare token, typed hidden). Then pass
`--config ~/.hellobp/<account>.json` and `--cf-profile <account>` on every
command; `bpctl setup --check <account> --zone <zone>` checks both, read-only.
Never ask for a key or token in the chat.

Underneath, resolved in this order, first hit wins per field:

```
explicit flag → BYTEPLUS_* env var → ~/.byteplus/config → ./bpctl.json
```

```bash
export BYTEPLUS_ACCESS_KEY=...
export BYTEPLUS_SECRET_KEY=...
export BYTEPLUS_REGION=singapore   # optional; singapore is the default
```

`~/.byteplus/config` is the same file the official SDK reads, so an
SDK-configured machine works with no extra steps.

**Never print, echo, log, or write these values.** Use `bpctl whoami`, which
masks them and reports where each came from, instead of inspecting the
environment yourself.

## Writes are off until armed

Reads run live. **Writes are simulated unless `--live` is passed.** An action
counts as a read only if its name starts with `Describe`, `List`, `Query`,
`Get`, or `Check` — anything unrecognised is treated as a write, which is the
fail-safe direction.

```bash
bpctl call cdn ListCdnDomains                        # real
bpctl call cdn AddCdnDomain --body '{...}'           # simulated
bpctl call cdn AddCdnDomain --body '{...}' --live    # real
```

Confirm with the user before the first `--live` call of a session and state
exactly what will be created or changed. **Do not add `--live` merely because a
dry run reported `"dry_run": true`** — that is the tool working as designed.

`BPCTL_LIVE=1` also arms writes, but only clearly affirmative values (`1`,
`true`, `yes`, `on`) count.

## First run against a new account

```bash
bpctl probe --save
```

Read-only — every call it makes is a List/Describe/Get. It finds the host and
signing variant each service accepts, reads back the real shape of the disputed
WAF enum fields, and writes `~/.byteplus/verified.json`, which later commands
consult. Run once per account. On failure the output names the causes it ruled
in and out.

> All three WAF enum values are settled: `AclType` is `Block` / `Allow` (the probe
> confirms it on any account), and BytePlus's official Terraform provider
> documents `HostAddType: 3` (domain list) and `IpAddType: 2` (IP groups) or `3`
> (IP list). The probe still reads them back when an ACL rule exists.

## Calling any action

The generic caller reaches **every** BytePlus CDN, WAF, DNS, and Certificate
action, including ones documented nowhere here:

```bash
bpctl call waf CreateAclRule --body '{"Name":"block-abuse","AclType":"Block"}'
bpctl call dns ListRecords -p ZID=12345 -p PageSize=100
bpctl call cdn UpdateCdnConfig --body-file /tmp/config.json
```

Output is always JSON on stdout, on success and on failure. **Branch on `ok`.**
The live payload is under `response`; failures carry `error`, `code`, `status`,
`request_id`, and usually a `hint` naming the next thing to try. HTTP method and
API version are chosen for you.

If unsure whether an action exists, call it and read the error rather than
guessing.

| Flag | Use |
|---|---|
| `--body '{"K":"V"}'` | Full JSON payload |
| `-p Key=Value` | One field, repeatable; JSON-looking values are parsed |
| `--body-file path.json` | Large payloads |
| `--method GET\|POST` | Override the chosen method |
| `--host <host>` | Override the API host |
| `--live` | Actually execute a write |
| `--all` | Read every page of a List action — lists stop at 10 rows otherwise |

## Cloudflare

`bpctl cf` calls the Cloudflare API v4. There is no signing — Cloudflare takes a
plain bearer token — so this exists for the other guarantees: **the token is
resolved from a file or the environment and never reaches `argv`**, a shell
history, or a transcript, and writes are simulated unless armed.

```bash
export CLOUDFLARE_API_TOKEN=...          # or ~/.cloudflare/config as {"api_token": "..."}

bpctl cf get /zones                                   # real
bpctl cf get /zones/<zone_id>/dns_records -q per_page=100
bpctl cf post /zones/<zone_id>/dns_records \
    --body '{"type":"TXT","name":"_acme-challenge.example.com","content":"...","ttl":60}'
```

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
| Read zone config for a migration | `Zone:Read` + `Zone Settings:Read` |
| Read firewall / rate limits | `Zone:Firewall Services:Read` |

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

Aliases: `cert`, `certs`. `bpctl services` prints this with per-service notes.

## Things that will waste your time if you don't know them

Load-bearing. Read `skills/hellobp2/references/gotchas.md` before writing any
config payload.

- **CDN delivery config lives in *policies*, not on the domain.** Create a
  service template → lock it → attach domains. A locked policy is immutable: to
  change it, `DuplicateTemplate`, edit, lock, re-attach.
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
- **WAF `ListDomain` needs `Page`, `PageSize` and `Region`.** Without them it can
  return `"Data": null` whatever the account has. With them, no domains means no
  WAF in that region: say so and stop — don't retry or guess enum values.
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
  --body '{}'`** — the whole account, including certificates no domain uses any
  more. `ListCdnCertInfo` shows only bound ones. Reuse before ordering.
- **`BatchDeployCert` takes `Domain` as a comma-joined string**, not an array,
  max 50 per call.
- **Conditional logic belongs in the Rules Engine**, not in flat policy fields.

## Reference files

Bundled alongside this file:

| Topic | Path |
|---|---|
| Signing, regions, decoding a 401 | `skills/hellobp2/references/auth.md` |
| Errors and their actual causes | `skills/hellobp2/references/gotchas.md` |
| CDN Rules Engine grammar | `skills/hellobp2/references/rule-engine.md` |
| Migration — order, reporting, overriding rules | `skills/hellobp2-migrate/SKILL.md` |
| Stage 1: extract the Cloudflare zone | `skills/hellobp2-migrate/references/extract.md` |
| Stage 2: plan and coverage | `skills/hellobp2-migrate/references/mapping.md` |
| Stage 3: execute and validate | `skills/hellobp2-migrate/references/execute.md` |
| Stage 4: certificates | `skills/hellobp2-migrate/references/ssl.md` |
| Stage 5: DNS cutover — only when the user explicitly asks | `skills/hellobp2-migrate/references/cutover.md` |
| Stage 6: WAF IP rules | `skills/hellobp2-migrate/references/waf.md` |
| The plan files `bpctl migrate` runs | `skills/hellobp2-migrate/references/plan-format.md` |

When a payload's exact field names are unclear, fetch the official docs rather
than guessing — each service's `doc` URL is in `bpctl services --json`.

## Migrating from Cloudflare

When the user asks to migrate a zone (*"Use HelloBP to migrate example.com to
BytePlus with account acme"*), follow `skills/hellobp2-migrate/SKILL.md`, "The
run". In short — two checkpoints, and no questions in between that its defaults
answer:

1. `bpctl setup --check <account>` — if it isn't ready, the user runs
   `bpctl setup <account>` in their own terminal. Never ask for keys in chat.
2. `bpctl migrate extract migration/<zone> --zone <zone> --config ~/.hellobp/<account>.json`
   (add `--cf-profile <name>` when several Cloudflare tokens are saved) — reads
   the whole zone into `inventory.json`, `raw/` and `coverage.json`. Don't read
   the zone yourself with `bpctl cf`, and never edit these files. Always start
   here, even when the folder already holds a plan or a report: the extract
   moves everything earlier to `archive/`, and you write a new plan. Never read
   or reuse anything in `archive/`.
3. `bpctl migrate draft migration/<zone>` — writes the fixed-rule part of the
   plan (certificates, encryption policy, one delivery policy per host, domains,
   HTTPS, WAF onboarding) and decides the items it carries; every rule that needs
   judgment is a `"status": "todo"` item in `plan/report.json`. Put a host's own
   rules into its policy with `bpctl migrate policy migration/<zone> --body-file
   rule.json` (`{"hosts": [...], "fields": {...}}`).
   Decide every item (status, BytePlus target, why, steps), editing the file or
   with `bpctl migrate update migration/<zone> --body-file decisions.json`, and
   add Rules Engine and WAF steps with `bpctl migrate steps migration/<zone>
   --body-file steps.json` (`{"steps": [...]}`, a batch at a time —
   when the user keeps a host on Cloudflare, `bpctl migrate hold migration/<zone>
   --body-file hold.json` (`{"hosts": [...], "why": "..."}`) takes it out of every step —
   `skills/hellobp2-migrate/references/plan-format.md`). Migrate what the
   playbook maps, with its steps: every proxied host (placeholder origins
   included) and every setting with a direct BytePlus field. `needs_person` is
   only for a decision the customer must make — on a rule, say what BytePlus
   can't do; billing, WAF onboarding and checks for later go in `notes`.
4. `bpctl migrate check migration/<zone>` — fix every error (items still todo
   included) and check again until `"ok": true`. Every unit in `coverage.json`
   must be cited.
5. `bpctl migrate apply migration/<zone> --config ~/.hellobp/<account>.json` —
   checks again, previews every write; fix until `"ok": true`.
6. `bpctl migrate report migration/<zone>` → `report.html`, `report.md`. It
   renders only from a plan that passes the check, and **that report is the
   assessment**: never show an earlier one or write your own summary instead.
7. One summary, one question: "Run the migration now?" Include how long it will
   take: the preview's `timeline.say` (certificates 12–25 min each, WAF
   onboarding 2–15 min while the domains deploy).
8. On yes, one command: the same `bpctl migrate apply … --live`, in the
   background. Tell the user they can ask for progress at any time, and answer
   with `bpctl migrate status migration/<zone>`. It runs the
   whole plan with readbacks and resumes if interrupted; it writes the final
   report itself. Later, `bpctl migrate verify migration/<zone>` checks for drift.
9. If anything failed: `bpctl migrate status migration/<zone>` gives each
   failed step a `kind` and a `fix` (temporary, needs_you, plan_bug, blocked,
   made_but_differs). Do what the fix says, preview again, ask again, then
   `--live --retry-failed`. Never re-create a `made_but_differs` step: run
   `verify`, which marks it done when what's stored means the same thing.

Never send a migration's writes one by one with `bpctl call --live`: they
belong in the plan. For an assessment, stop after step 6.

If HelloBP's connector tools (`migration_extract`, `migration_check`, …) are
available in this app, use them instead of the shell: same steps, same files.

**Do not claim a Cloudflare zone has been migrated on the basis of a few
successful API calls.** Say what was created and what was not.

Cloudflare features with **no BytePlus equivalent**, which must be reported
rather than silently dropped: Waiting Rooms, Spectrum, Zaraz, Page Shield, Cache
Reserve, Network Error Logging, Access / Zero Trust, Custom Hostnames (SSL for
SaaS), DDoS L7 overrides.

**BytePlus DNS does not support** `HTTPS`, `SVCB`, `DS`, `DNSKEY`, `TLSA`,
`SSHFP`, `LOC`, `NAPTR`, `CERT`, `URI`, or `SMIMEA` records. `HTTPS`/`SVCB`
matters most — dropping one silently disables ECH and ALPN hints. Flag these
loudly before cutover.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `401 SignatureDoesNotMatch` | Wrong region; clock >5 min off UTC; whitespace in a pasted key; wrong host. Run `bpctl probe` — it distinguishes them. |
| `401 InvalidAccessKey` | Key not recognised. Confirm it is active and that both halves are from the same pair. |
| `403` | Signature accepted; the **account** lacks permission. Check the key's policy. |
| `404 InvalidActionOrVersion` | No such action at that version. Check spelling against the product docs. |
| `WriteBlocked` | The process (`HELLOBP_READ_ONLY`) or the account file (`"read_only": true`) is read-only. Tell the user; never unset it yourself. |
| `403 AccessDenied` on `gtm` | Signing worked; the key has no GTM permission or GTM is not activated. |
| Indonesia / Philippines / Vietnam / Taiwan account | Use `BYTEPLUS_REGION=ap-southeast-3`. |
