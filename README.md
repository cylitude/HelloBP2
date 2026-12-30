# HelloBP 2.0

**Cloudflare-to-BytePlus migration, run by an AI agent: one command moves a
website's configuration, and an honest report shows what moved, what changed,
and what couldn't.**

HelloBP is an agent skill for **BytePlus CDN, WAF, DNS, GTM and certificates**.
Loaded into Claude Code — or Codex, Cursor, Doubao Work, or any agent that reads
`AGENTS.md` — it lets the agent read a Cloudflare zone, map every feature to
BytePlus, build it, check it, and produce a report the customer can read. The
same skill handles day-to-day BytePlus operations: "which domains are missing a
certificate?", "block these IPs on the WAF".

```text
/hellobp2:migrate example.com acme
```

## Quick start

1. **Install** — in a terminal:
   ```bash
   git clone https://github.com/cylitude/HelloBP2.git ~/HelloBP2 && ~/HelloBP2/install.sh
   ```
2. **Add the customer's keys** — in your own terminal (they're typed hidden, never into a chat):
   ```bash
   bpctl setup acme
   ```
   BytePlus Access Key + Secret Key (an IAM user's, not the main account's), and a
   Cloudflare token that can **read the zone and edit its DNS** (for certificate
   validation): see [security best practices](CREDENTIALS.md#2-create-the-credentials). Then check them:
   `bpctl setup --check acme --zone example.com`.
3. **Connect the agent.**
   - **Claude Code:** start a new session; the installer added the plugin.
   - **Doubao Work, Claude Desktop or any MCP app:** `bpctl setup --connector acme`
     prints the connector's fields to paste ([DOUBAO.md](DOUBAO.md) walks through
     Doubao's form). Include the last parameter, `--allow-live`, if the agent is to
     migrate: without it the connector only previews. In Doubao, also run
     `bpctl setup --lock-cli acme`, so changes can only go through the connector.
   - **Codex, Cursor and other terminal agents:** [step 3B](#b--agents-with-a-terminal).
4. **Migrate** — send the agent the prompts in the
   **[migration guide](MIGRATION-GUIDE.md#2-the-whole-migration-in-four-messages)**:
   check, assess, migrate, report. One approval for the whole run; the report
   shows what moved, what's approximate and what didn't, and why.

A zone of about 10 hosts usually takes **20–50 minutes**, most of it waiting: a free certificate
takes 12–25 minutes to be issued, and WAF waits 2–15 minutes for the domains to
deploy. The run says which part it's in, and you can ask the agent *"How is it
going?"* at any time.

New to this? Read **[MIGRATION-GUIDE.md](MIGRATION-GUIDE.md)** first: what to
prepare, what you'll see, and what to do if a step fails. What isn't supported
(DNS hosting, cutover, Workers and Pages code, Edge Functions, Cloudflare-only
products) is listed under
**[what HelloBP doesn't migrate](#what-hellobp-doesnt-migrate)**.

---

## Who it's for

- **Partners and solution engineers** moving customers from Cloudflare to
  BytePlus. Each migration follows the same tested procedure and ends with a
  report that can go straight to the customer, so the result doesn't depend on
  who ran it.
- **Customer platform and DevOps teams** migrating their own sites. No BytePlus
  API expertise is needed: the agent knows the APIs, and every change waits for
  the team's approval.

## Why HelloBP

| Moving a zone by hand | With HelloBP |
|---|---|
| Dozens of Cloudflare settings and rules, read one screen at a time | The agent reads the whole zone through the Cloudflare API |
| Working out what each feature is called on BytePlus, and guessing when it isn't 1:1 | A mapping guide built from live testing: the exact BytePlus field for each feature, and what to do when there isn't one |
| Hundreds of console clicks: policies, domains, certificates, rules, WAF | One plan, previewed in full, run with **one approval** |
| Hoping nothing was mistyped | Every policy, Rules Engine rule and WAF rule is **read back** and compared with what was sent |
| A spreadsheet of "done?" | `report.html`: **migrated**, **approximate** (and how it differs), **not migrated** (and why, and what to do) |
| Signing BytePlus API requests by hand | Built-in signing, checked byte-for-byte against BytePlus's official SDK |

## Architecture

HelloBP has three layers. **Skills** hold the knowledge, **`bpctl`** does the
work, and the **operator** holds the keys and the approvals. The agent sits on
top and does the one thing that needs judgement: mapping Cloudflare features
to BytePlus.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="HelloBP architecture: three agent routes drive one bpctl engine (knowledge, engine, guard, local state) that calls the Cloudflare and BytePlus APIs" src="docs/images/architecture-light.svg" width="100%">
</picture>

| Layer | What it is | Why it's there |
|---|---|---|
| **Agent routes** | Claude Code loads the plugin; terminal agents read `AGENTS.md` and run `bpctl`; MCP apps start `bpctl mcp` as a connector and serve the skills through `hellobp_reference` | One tool, whichever agent the team already uses |
| **Skills** | Markdown playbooks: the BytePlus API rules learned from live testing, and the Cloudflare → BytePlus mapping | The judgement lives here, so the agent doesn't have to guess |
| **Engine** | `bpctl`: extract, check, preview, apply, verify, report. The CLI and the MCP connector call the same code | The mechanical parts are code, so every agent gets the same result |
| **Guard** | Signing, the write policy (preview by default, read-only and connector-only locks, `--allow-destructive`), the audit log, and stripping of secrets and private keys from all output | Safety doesn't depend on the agent behaving |
| **Local state** | Account files and Keychain tokens in `~/.hellobp`; one folder per zone holding everything the migration read, planned, sent and found | Nothing leaves the machine except the API calls; a stopped run resumes from its folder |

### Who does what in a migration

```mermaid
sequenceDiagram
    autonumber
    actor OP as Operator
    participant AG as Agent
    participant BP as bpctl
    participant CF as Cloudflare
    participant BY as BytePlus

    OP->>BP: bpctl setup — keys and token, typed hidden
    OP->>AG: migrate example.com with account acme
    AG->>BP: setup check, read-only
    BP->>CF: permission and read checks
    BP->>BY: signing and feature-switch checks
    AG->>BP: migrate extract
    BP->>CF: about 70 reads
    BP-->>AG: inventory.json
    Note over AG: maps every feature, writes<br/>plan/steps.json and plan/report.json
    loop until clean
        AG->>BP: migrate check
        BP-->>AG: what is missing or widened
    end
    AG->>BP: migrate apply (preview)
    BP-->>OP: every change, the time it takes,<br/>DNS records it adds, the report
    OP->>AG: approve, once
    AG->>BP: migrate apply, live
    BP->>BY: policies, domains, certificates,<br/>Rules Engine, WAF
    BP->>CF: certificate validation TXT records
    BP->>BY: read every object back
    AG->>BP: migrate verify, report
    BP-->>OP: report.html — migrated, approximate, not migrated and why
```

The agent never sees a key, never builds an HTTP request and never sends a
change itself: it writes a plan, and `bpctl` runs exactly the plan the operator
approved. Everything a migration produces stays in its folder:

| `migration/<zone>/` | Written by | Holds |
|---|---|---|
| `inventory.json`, `raw/` | `extract` | everything read from Cloudflare, and the BytePlus account's state |
| `coverage.json` | `extract` | every Cloudflare item the report must account for; `check` holds the plan to it |
| `plan/steps.json`, `plan/payloads/` | the agent, starting from `migrate draft` | every BytePlus and Cloudflare change, in order |
| `plan/report.json` | the agent | each feature: migrated, approximate or not migrated, and why |
| `run/` | the runner | each step's request, response and read-back; `state.json` for resuming |
| `report.html`, `report.md` | `report` | the customer-ready results |

## How a migration runs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/migration-flow-dark.svg">
  <img alt="How a migration runs: ready, extract, map, check, preview, approve once, apply, report" src="docs/images/migration-flow-light.svg" width="100%">
</picture>

There are two checkpoints and nothing in between:

1. **Ready?** HelloBP checks the BytePlus keys, the account's feature switches,
   and every Cloudflare read the migration needs, and names the token
   permission to add if one is missing.
2. **Go?** It shows the preview and the report of what *would* happen. One
   approval runs everything; a stopped run resumes where it left off.

DNS stays on Cloudflare and no traffic moves: HelloBP migrates configuration,
and the customer decides when to switch.

**The same result whichever agent runs it.** The mechanical parts are code:
reading the zone (`bpctl migrate extract`, about 70 reads) and checking the plan
(`bpctl migrate check`). The checker refuses a plan that leaves out any
Cloudflare rule, setting or product, names no source for an item, adds a WAF
allow rule Cloudflare didn't have, or switches on bot classification, and it
lists exactly what to fix. The agent only does the mapping, and keeps fixing
until the check is clean, so a weaker model can't silently drop config.

### Model choice matters, to a point

The code makes the migration **safe** with any model. The model still shapes
how **good** the mapping is.

| Fixed in code, whatever the model | Still depends on the model |
|---|---|
| Reading the whole zone, the same ~70 reads every time | Picking the closest BytePlus field for the features left to it |
| Deciding every feature with a fixed mapping before the model starts: hosts and their policies, TLS, certificates, redirects and header rules with a plain host or path scope, managed headers, and every Cloudflare-only product and setting | Telling a 1:1 match from an approximation, and saying how it differs |
| Refusing a plan that leaves out a rule, setting or product, gives up on a redirect, or reports a Cloudflare-only product as migrated | Rebuilding a rule's logic: regex, header and country conditions, rule order |
| Refusing a WAF allow rule or bot switch Cloudflare didn't have, and a Rules Engine binding that would turn HTTPS off | Keeping a host's rules in its delivery policy, using the Rules Engine only when needed |
| Running only the plan that was previewed, reading every object back | How many check-and-fix rounds it takes, so time and cost |

The checker sees **whether** every feature is accounted for and whether a
payload is well formed. It can't see whether a well-formed rule means the same
thing as the Cloudflare one. A smaller model is more likely to give up on a
feature that could have been approximated, to approximate it less faithfully,
or to need more rounds before the check is clean.

**In HelloBP's own tests** (a synthetic Enterprise zone with 77 graded
features, read-only):

| Model and HelloBP version | Left out of the report | As expected | Partly right | Different |
|---|---|---|---|---|
| Claude Haiku, 2.6.0 | 0 | 69 | 6 | 2 |
| Claude Opus, 2.5.x (two runs: CLI and connector) | 0 | 63–67 | 10–13 | 0–1 |
| Claude Haiku, 2.5.9 | 1 | 67 | 6 | 3 |
| Claude Haiku, before the checker caught changed settings | 13 | 55 | 9 | 0 |

"Partly right" means one part of a feature (one host, say) got a different
status. Each row below the first shows a gap that moved into code. Haiku left
13 features out until changed zone settings had to be reported. In 2.5.9 it
gave up on two redirects the Rules Engine carries, reported Regional Services
as migrated and migrated a host Cloudflare opens only to client certificates.
From 2.6.0 the draft decides all of those, the same way for every model.

Haiku's two remaining differences are judgement calls:
- **The office IP allow:** it held this back because it couldn't tell whether
  the address sits inside a challenged ASN.
- **Minimum TLS:** reported not migrated, because the zone's CAA records stop
  BytePlus issuing a certificate.

**Recommendation:** run the assessment and the plan with the strongest model
the agent offers (for example Claude Opus or Sonnet, or the top model in Doubao
Work, Codex or Cursor). A smaller model is fine for `status`, `report`, `verify`
and `teardown`, which are mostly code. Whatever the model, read the report's
**Approximate** and **Not migrated** sections before approving. If many items
say "needs a person", run the assessment again with a stronger model before
handing it to one.

## What the customer gets

`migration/example.com/report.html`, plus the same report in `report.md` for a
ticket or Lark. An example (numbers illustrative):

```text
example.com → BytePlus account acme

  48 migrated 1:1    9 approximate    7 not migrated    0 failed

Migrated      HTTPS redirect · HSTS · TLS 1.2+ · HTTP/3 · cache rules
              compression · origin rules · security headers · redirects
              IP and country blocks …
Approximate   Managed challenge → JS challenge
              Wildcard redirects → Rules Engine
Not migrated  Security level: needs a person (closest: WAF bot protection)
              Lower-case redirect: needs custom code, not migrated
              Waiting Room: Cloudflare-only
```

Each item names the Cloudflare rule or setting it came from, so it can be traced
back.

## Where Cloudflare features land

HelloBP follows one rule: **use the domain's delivery policy whenever BytePlus
has a field for the feature, the Rules Engine only when it doesn't, and report
everything else.** Hosts with the same configuration share a policy; any
difference gets its own.

```mermaid
flowchart TB
    F["Each Cloudflare setting or rule"] --> Q1{"Is there a policy<br/>field for it?"}
    Q1 -- yes --> P["Delivery or encryption policy<br/>one per distinct host config"]
    Q1 -- no --> Q2{"Is it a<br/>security rule?"}
    Q2 -- yes --> W["WAF<br/>access, bot and rate-limit rules"]
    Q2 -- no --> Q3{"Can the Rules<br/>Engine express it?"}
    Q3 -- yes --> RE["Rules Engine"]
    Q3 -- no --> REP[["In the report:<br/>not migrated, and why"]]
```

| Cloudflare | Lands on BytePlus as |
|---|---|
| Minimum TLS, HSTS, HTTP/3, Always Use HTTPS | encryption policy |
| SSL mode (origin protocol), cache rules, browser TTL, Brotli, origin rules, header rules, exact redirects | delivery policy |
| Wildcard or conditional redirects, header rules with conditions | Rules Engine |
| WAF custom rules, rate limits, IP / country / ASN / User-Agent rules | WAF (plain blocks: the policy's access rules) |
| Managed challenge | WAF JS challenge — *approximate* |
| Dynamic headers (`Vary` append, a second `Set-Cookie`, visitor country), security.txt | reported as not migrated: they'd need custom code, and HelloBP doesn't build Edge Functions |
| Waiting Room, Zaraz, Page Shield, Workers code, … | reported, never silently dropped — see [what HelloBP doesn't migrate](#what-hellobp-doesnt-migrate) |

Free certificates are ordered and validated automatically, with one validation
TXT record per certificate in Cloudflare DNS. The report lists the records the
run added, so they can be deleted once the certificates are issued. An existing
certificate that already covers the host is reused instead.

## What HelloBP doesn't migrate

HelloBP copies a zone's **configuration**. Everything below is outside that, or
has nothing to land on at BytePlus. None of it is dropped silently: each item
the zone uses appears in the report as **not migrated**, with the reason and
what the customer can do.

**Out of scope by design**

| Not migrated | What happens instead |
|---|---|
| **DNS hosting**: records, nameservers, DNSSEC | DNS stays on Cloudflare. The only DNS change is one validation TXT record per free certificate, listed in the report so it can be deleted afterwards |
| **Moving traffic** (the cutover) | No traffic-carrying record is changed. The customer switches each host when they're ready, after testing the BytePlus edge |
| **Code**: Workers, Pages projects, Snippets | Not ported. Their hosts stay on Cloudflare (a host whose origin is a Worker or a Pages project is held back) |
| **Anything that would need custom code** on BytePlus: appending a header (a second `Set-Cookie`, a `Vary` append), echoing a request header (CORS `Origin`), `lower()` or other transforms in a redirect target, visitor-country headers, security.txt | HelloBP doesn't build BytePlus Edge Functions. Reported as "needs custom code" |
| **Email Routing** | Keeps working on Cloudflare, since MX records stay there |

**Cloudflare-only: no BytePlus equivalent**

- **Products:** Waiting Rooms, Spectrum, Zaraz, Page Shield, Cache Reserve,
  Tiered Cache, Access / Zero Trust, Custom Hostnames (SSL for SaaS), DDoS L7
  overrides, Regional Services / Data Localization, Network Error Logging,
  leaked-credential checks.
- **Rule conditions:** Bot Management scores, JA4, JS detections and threat
  score (`cf.bot_management.*`, `cf.threat_score`), verified-bot exemptions,
  complexity-based rate limits.
- **Zone settings:** Rocket Loader, Automatic HTTPS Rewrites, Email
  Obfuscation, Opportunistic Encryption, 0-RTT, Early Hints, Polish, Mirage,
  Speed Brain, Fonts, Zstandard, serve-stale, cache deception armor, and the
  choice of cipher suites (BytePlus sets TLS versions only).

**Needs a person** — BytePlus has an equivalent, but HelloBP can't carry it on
its own:

| Item | Why, and what to do |
|---|---|
| Certificates uploaded to Cloudflare | Cloudflare never returns the private key. The host gets a free certificate; the customer can upload their own to BytePlus |
| mTLS with Cloudflare-issued client certificates; hosts behind Cloudflare Access | Held back: migrating them would remove the protection. mTLS can move only with the customer's own CA |
| Bot Fight Mode, security level, Browser Integrity Check | No 1:1. BytePlus WAF bot protection is the nearest; a person decides |
| Load balancers, health checks | BytePlus GTM is a separate product, set up separately |
| API Shield, custom error pages, Logpush jobs | Set up in the BytePlus console: API protection, error pages (Cloudflare doesn't export the HTML), real-time log delivery |
| Features BytePlus switches on per account (origin path rewrite, conditional origins, regex rules, …) | Listed in the report as "needs a BytePlus feature switched on"; ask BytePlus, then migrate again |
| IPv6-only origins | Outside the Chinese mainland, BytePlus fetches origins over IPv4 only, so the host needs an IPv4 origin |

The full list, rule by rule, is in the
[mapping playbook](skills/hellobp2-migrate/references/mapping.md), and the
assessment (`/hellobp2:assess`, or the *Assess a zone* prompt) shows exactly
which of these a given zone uses, before anything is created.

## Safe by default

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/safety-dark.svg">
  <img alt="Safe by default: read-only locks, route-specific approval gates for the CLI and the MCP connector, exact-plan and delete opt-in, then signed and logged" src="docs/images/safety-light.svg" width="100%">
</picture>

- **Every write is a preview** until `--live` is passed. Unknown actions are
  treated as writes.
- **In Claude Code, every `--live` waits for the operator's approval**: the
  plugin's hook puts it behind Claude Code's own permission prompt. A migration
  is one such command, and the prompt says how many changes it makes.
- `--live` refuses a plan that wasn't previewed exactly as it is; deleting
  anything also needs `--allow-destructive`.
- **Credentials never reach the chat or a command line.** The operator types
  them once in `bpctl setup`, and they stay on that machine (on macOS,
  Cloudflare tokens go in the Keychain). Each customer gets its own named account.
- **Least privilege, locked at rest.** Use a BytePlus IAM user limited to CDN,
  WAF and Certificate Center, and a Cloudflare user token for one zone. Keep
  the account locked between migrations. The steps, command by command, are in
  **[CREDENTIALS.md](CREDENTIALS.md)**.

## Set up — any agent

Four steps. Steps 1 and 2 are the same everywhere; step 3 depends on the agent.
Every block below can be copied as is, if HelloBP is cloned to `~/HelloBP2`.

> **Requirements:** Python 3.9+ and nothing else. Tested on macOS; Linux should
> work the same way, and on Windows use WSL.

### 1. Install `bpctl` — in a terminal

```bash
git clone https://github.com/cylitude/HelloBP2.git ~/HelloBP2
~/HelloBP2/install.sh
```

From the zip instead: `unzip HelloBP2-<version>.zip -d ~ && ~/HelloBP2/install.sh`.

Check it worked (if the installer warned that `~/.local/bin` isn't on the PATH,
run the line it printed first):

```bash
bpctl --version
```

**To update later:**

```bash
git -C ~/HelloBP2 pull && ~/HelloBP2/install.sh
```

(From the zip: unzip the new one over it, then run `~/HelloBP2/install.sh`.)
Re-running the installer moves Claude Code to the new plugin version; then start
a new Claude Code session. **MCP apps: restart the connector** (in Doubao Work,
turn it off and on). Until then it refuses work and says so, so an old
version never runs against new instructions.

### 2. Add an account — in a terminal

One short name per customer. This asks for the BytePlus Access Key ID and Secret
Access Key and a Cloudflare API token, typed hidden, so it has to run in the
operator's own terminal, never in an agent's chat:

```bash
bpctl setup acme
```

Then check the keys and the token's permissions for the zone to migrate:

```bash
bpctl setup --check acme --zone example.com
```

- **BytePlus keys:** BytePlus console → account name → API Access Keys.
- **Cloudflare token:** a **user token** (My Profile → API Tokens) for the
  zones to migrate, with Zone Read, Zone Settings Read, DNS Edit, Page Rules
  Read, Firewall Services Read, Zone WAF Read, SSL and Certificates Read, and
  Read on the rule types the zone uses (Cache, Config, Origin, Transform,
  Compression, Single Redirect Rules). DNS Edit is only used for certificate
  validation records. The check names anything missing.

### 3. Connect the agent

| The agent is… | Use | What it gets |
|---|---|---|
| **Claude Code** | **A** — nothing more to do | the plugin: both skills, slash commands, an approval prompt on every live change |
| **Codex, Cursor, GitHub Copilot, Windsurf, Cline, Gemini CLI**, or any agent that can run terminal commands | **B** | the instructions file, and `bpctl` from its terminal |
| **Doubao Work, Claude Desktop**, or any other app that takes MCP servers | **C** | HelloBP's tools over MCP, under a write policy the operator sets |

#### A — Claude Code

The installer already added the plugin. Start a **new** Claude Code session
(plugins load at start-up) and run the commands in step 4.

#### B — agents with a terminal

Most agents read an `AGENTS.md` in the folder they're opened in; Gemini CLI
reads `GEMINI.md`. Make a working folder, add both, and open the agent there:

```bash
mkdir -p ~/hellobp-work && cd ~/hellobp-work && ~/HelloBP2/install.sh --scope project --agent agents,gemini
```

Migration files are written into this folder (`migration/<zone>/`). Codex can
also have it in every folder, through its global instructions file
(`~/.codex/AGENTS.md`):

```bash
~/HelloBP2/install.sh --agent codex
```

If an agent doesn't pick the file up, paste this as the first message:

```text
Read ~/HelloBP2/AGENTS.md and follow it for everything to do with BytePlus or Cloudflare. Use bpctl for every call; never write your own signing code.
```

#### C — MCP apps

Add HelloBP as a **local (STDIO) MCP server**. Apps start it without the
terminal's PATH or `~`, so every path must be absolute. This prints the exact
config, with your paths filled in (`bpctl setup` also prints it when it
finishes):

```bash
bpctl setup --connector acme          # the fields, one per line, for forms like Doubao Work's
bpctl setup --connector acme --json   # the same as an mcpServers entry, for config files
```

| App | Where it goes |
|---|---|
| Doubao Work | 插件 → 新建自定义连接器, transport STDIO — step by step in [DOUBAO.md](DOUBAO.md) |
| Claude Desktop | Settings → Developer → Edit Config (`claude_desktop_config.json`), under `mcpServers` |
| Gemini CLI | `~/.gemini/settings.json`, under `mcpServers` |
| Codex | `~/.codex/config.toml`, as `[mcp_servers.hellobp2]` with `command = "…"` and `args = [ … ]` |
| Anything else | its MCP settings, as a STDIO server with the same command and arguments |

The connector is **preview-only** unless the operator adds `--allow-live` to its
arguments: every change comes back as a preview, and a confirmed write still
needs the operator's yes for that exact request. [DOUBAO.md](DOUBAO.md) has the
full policy table.

No skill upload is needed: the connector gives the agent HelloBP's
instructions itself. In apps where the agent also has a shell (Doubao Work
does), lock the account to the connector so changes can only go through it:
`bpctl setup --lock-cli acme`.

### 4. Run a migration

With a connector (Doubao Work, Claude Desktop, …), use the prompts in the
**[migration guide](MIGRATION-GUIDE.md#the-connector-prompts)**: they name the
connector and its tools, which keeps the agent from installing another skill,
opening the BytePlus console or using a shell. `bpctl setup --connector acme`
prints them too. Elsewhere, the same requests work in every agent, and Claude
Code also has them as slash commands.

| Step | Any agent — paste this | Claude Code |
|---|---|---|
| Check the account | *Use HelloBP to check account acme is ready to migrate example.com.* | `/hellobp2:setup acme` |
| Assess — creates nothing | *Use HelloBP to assess example.com for BytePlus account acme. Don't change anything.* | `/hellobp2:assess example.com acme` |
| Migrate | *Use HelloBP to migrate example.com to BytePlus with account acme.* | `/hellobp2:migrate example.com acme` |

Both end with `migration/example.com/report.html`: what migrated, what's
approximate, what didn't and why. (With a connector, the folder is
`~/hellobp-work/migration/example.com/`; the report gives its full path.) What
to check before approving, what a failed step means and how to resume:
[MIGRATION-GUIDE.md](MIGRATION-GUIDE.md).

**Removing a migration** — to delete everything it created on BytePlus, use
`/hellobp2:teardown example.com acme` in Claude Code, or ask a terminal agent to
tear it down. It works from the migration's own records, so nothing else on the
account is touched, and shows the full list before one approval. It runs through
the CLI: an account locked to a connector needs `bpctl setup --unlock-cli acme`
first, and `--lock-cli` again after. Certificates from BytePlus's Certificate
Service can't be deleted by API; delete them in the console if needed.

### How live changes are protected

| Route | Before anything changes on BytePlus |
|---|---|
| A — Claude Code | Claude Code asks the operator for every `--live` command, through the plugin's hook |
| B — terminal agents | `bpctl` only previews unless the agent adds `--live`; HelloBP's own prompt is Claude Code only, so keep the agent's "ask before running commands" setting on |
| C — MCP | preview-only unless the operator allows writes; then each write needs a confirmation for that exact request, and a migration one confirmation for the whole previewed plan |

On any route, an account can be locked to reads only: add `"read_only": true`
to `~/.hellobp/acme.json`, or set `HELLOBP_READ_ONLY=1`. Unlock it for the
migration window.

## Commands

| Claude Code | What it does |
|---|---|
| `/hellobp2:setup acme` | checks an account is ready, and which Cloudflare permissions are missing |
| `/hellobp2:assess example.com acme` | the full plan and report, without changing anything |
| `/hellobp2:migrate example.com acme` | plan, preview, one approval, run, verify, report |
| `/hellobp2:status example.com` | where a migration got to, and how to resume a stopped run |
| `/hellobp2:report example.com` | rebuilds and opens the report |
| `/hellobp2:verify example.com acme` | checks whether anything on BytePlus has drifted since (read-only) |
| `/hellobp2:edge-test example.com acme` | requests each host from BytePlus directly and compares with Cloudflare |
| `/hellobp2:teardown example.com acme` | removes everything the migration created (asks once, with the list) |

The agent also takes plain requests:

> "What CDN domains are on this BytePlus account?" · "Which domains are missing
> a certificate?" · "Block these IP ranges on the WAF." · "What does Cloudflare's
> rate limiting map to on BytePlus?"

Without an agent, the same works from a terminal:

```bash
bpctl call cdn ListCdnDomains --all          # any BytePlus action
bpctl cf get /zones                          # Cloudflare, same output shape
bpctl migrate apply migration/example.com --config ~/.hellobp/acme.json          # preview
bpctl migrate apply migration/example.com --config ~/.hellobp/acme.json --live   # run
bpctl migrate report migration/example.com
```

## What's in it

| | |
|---|---|
| **BytePlus APIs** | Signing for CDN, WAF, DNS, GTM and Certificates, verified byte-for-byte against the official SDK. `bpctl call` reaches every action; `bpctl catalog` lists 267, each marked read / write / destructive |
| **Cloudflare API** | `bpctl cf`, with the token kept off the command line and out of transcripts; one named token per customer |
| **Migration** | `bpctl migrate extract` (the zone, read in code) and `check` (coverage and safety rules); playbooks for mapping, plan, execute, certificates and WAF; `bpctl migrate apply / status / verify / report` |
| **Report** | `report.html` + `report.md`: migrated, approximate, not migrated with the reason, and the BytePlus features to request |
| **Agents** | Claude Code plugin with 8 slash commands; `AGENTS.md` for any other agent; `bpctl mcp` for MCP clients (see `DOUBAO.md`) |
| **Guardrails** | Preview by default, approval hook, read-only switch, two-step confirmed writes over MCP, audit log |
| **Tests** | 303, including signature parity with the official SDK for all five services |

**Scope.** HelloBP migrates **configuration**, 1:1 wherever BytePlus allows it.
DNS stays on Cloudflare, and traffic only moves when the customer changes it.
Code (Workers, Pages, Snippets) isn't ported and no Edge Functions are built;
features with no BytePlus equivalent are reported, never silently dropped. The
full list: [what HelloBP doesn't migrate](#what-hellobp-doesnt-migrate).

## Learn more

- **[MIGRATION-GUIDE.md](MIGRATION-GUIDE.md)**: running a migration, start to finish, and what to do when a step fails
- **[DOUBAO.md](DOUBAO.md)**: HelloBP in Doubao Work, connector form field by field
- **[GETTING-STARTED.md](GETTING-STARTED.md)**: the full manual
- **[CREDENTIALS.md](CREDENTIALS.md)**: security best practices: least-privilege keys and tokens, where they're kept, locking an account between migrations, several customers, retiring an account, and what to do if one leaks
- **[TESTING.md](TESTING.md)**: how it was tested, live
- **[AGENTS.md](AGENTS.md)**: the instructions any agent reads

<details>
<summary><b>Installer options</b></summary>

```bash
./install.sh --list        # what it would detect, changes nothing
./install.sh --dry-run     # every action it would take, changes nothing
./install.sh --uninstall   # remove everything it installed
```

`bpctl`, the agent instruction files and MCP connectors run straight from **the
clone the installer was run from**. Claude Code is the exception: it keeps a
copy of the plugin for each version, so after a `git pull` re-run
`./install.sh`. With more than one checkout, the links point at whichever one
was installed last; check with `ls -l $(command -v bpctl)` and re-run
`./install.sh` from the right one.

</details>

<details>
<summary><b>Claude Code details</b></summary>

`./install.sh` installs HelloBP as a plugin. By hand, from this folder:

```bash
claude plugin marketplace add "$PWD"
```
```bash
claude plugin install hellobp2@hellobp-marketplace
```

The plugin holds two skills — `hellobp2` (BytePlus) and `hellobp2-migrate`
(Cloudflare → BytePlus), which load when a request needs them — the slash
commands, and the approval hook ([hooks/live_gate.py](hooks/live_gate.py)).
Before every shell command the hook checks for `bpctl … --live`, or an attempt
to switch off read-only mode or widen the write flags, and makes Claude Code
ask the operator. It only ever asks; it never approves or blocks anything
itself.

After an update (`git pull`, then `./install.sh`), start a new Claude Code session. While a skill runs, its
reads and previews don't prompt; allowing `Bash(bpctl *)` in Claude Code's
permissions stops prompts on later messages too, and `--live` still asks.

</details>

<details>
<summary><b>Layout</b></summary>

```
HelloBP2/
├── install.sh                 agent-agnostic installer
├── AGENTS.md                  portable instructions — any agent
├── .claude-plugin/            Claude Code plugin + marketplace manifests
├── commands/                  slash commands — /hellobp2:migrate and friends
├── hooks/                     approval hook — --live always asks
├── skills/
│   ├── hellobp2/              BytePlus: SKILL.md, references/, scripts/bpctl
│   └── hellobp2-migrate/      Cloudflare → BytePlus playbooks — no code
└── tests/                     303 tests, incl. signature parity with the SDK
```

</details>

<details>
<summary><b>Running the tests</b></summary>

```bash
python3 -m venv .venv
.venv/bin/pip install byteplus-sdk pycryptodome pytz pytest
.venv/bin/python -m pytest tests/ -q
```

The parity tests compare `bpctl`'s `Authorization` header with
`byteplus_sdk.auth.SignerV4` for the same inputs and a frozen clock; without the
SDK they skip.

</details>

HelloBP 2.0 succeeds HelloBP v1.6, a web app that was clicked through by hand.
This version has no server and no UI: the operator talks to an agent, and the
agent drives the APIs.
