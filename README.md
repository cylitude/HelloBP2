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

## How a migration runs

```mermaid
flowchart TB
    CF[("Cloudflare zone<br/>DNS, settings, rules, WAF")]
    subgraph PLAN["Plan — nothing is changed"]
        direction LR
        E["1 · Extract<br/>read the whole zone"] --> P["2 · Plan<br/>map every feature"] --> V["3 · Preview<br/>every change, dry run"]
    end
    A{{"Operator approves — once"}}
    subgraph RUN["Run"]
        direction LR
        X["4 · Apply<br/>policies, domains, certificates,<br/>Rules Engine, WAF"] --> C["5 · Verify<br/>read back policies and rules"] --> R[["report.html<br/>report.md"]]
    end
    BP[("BytePlus account")]
    CF --> PLAN --> A --> RUN --> BP
```

There are two checkpoints and nothing in between:

1. **Ready?** HelloBP checks the BytePlus keys, the account's feature switches,
   and every Cloudflare read the migration needs, and names the token
   permission to add if one is missing.
2. **Go?** It shows the preview and the report of what *would* happen. One
   approval runs everything; a stopped run resumes where it left off.

DNS stays on Cloudflare and no traffic moves: HelloBP migrates configuration,
and the customer decides when to switch.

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
              Lower-case redirect: ask BytePlus to switch on OverseaFunction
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
    Q3 -- no --> Q4{"Can an Edge<br/>Function do it?"}
    Q4 -- yes --> EF["Edge Function<br/>if the account has them"]
    Q4 -- no --> REP[["In the report:<br/>not migrated, and why"]]
```

| Cloudflare | Lands on BytePlus as |
|---|---|
| Minimum TLS, HSTS, HTTP/3, Always Use HTTPS | encryption policy |
| SSL mode (origin protocol), cache rules, browser TTL, Brotli, origin rules, header rules, exact redirects | delivery policy |
| Wildcard or conditional redirects, header rules with conditions | Rules Engine |
| WAF custom rules, rate limits, IP / country / ASN / User-Agent rules | WAF (plain blocks: the policy's access rules) |
| Managed challenge | WAF JS challenge — *approximate* |
| Dynamic headers (`Vary`, `Set-Cookie`, visitor country) | Edge Function, if the account has the feature |
| Waiting Room, Zaraz, Page Shield, Workers code | reported, never silently dropped |

Free certificates are ordered and validated automatically, with one validation
TXT record per certificate in Cloudflare DNS; the report lists those records so
they can be removed afterwards. An existing certificate that already covers the
host is reused instead.

## Architecture

```mermaid
flowchart TB
    U(["Partner engineer<br/>or customer team"]) --> AG
    subgraph AG["AI coding agent"]
        direction LR
        CC["Claude Code<br/>plugin + slash commands"]
        OT["Codex · Cursor · Copilot<br/>Gemini CLI · via AGENTS.md"]
        MCP["Doubao Work · Claude Desktop<br/>via MCP"]
        CC ~~~ OT ~~~ MCP
    end
    subgraph SK["HelloBP skills — the knowledge"]
        direction LR
        S1["hellobp2<br/>BytePlus APIs, gotchas,<br/>267-action catalog"]
        S2["hellobp2-migrate<br/>extract · mapping · plan<br/>certificates · WAF"]
        S1 ~~~ S2
    end
    subgraph CLI["bpctl — the hands"]
        direction LR
        SG["Request signing<br/>checked against the SDK"]
        GD["Guardrails<br/>preview by default<br/>read-only switch · audit log"]
        MG["migrate<br/>apply · verify · report"]
        SG ~~~ GD ~~~ MG
    end
    subgraph APIS["APIs"]
        direction LR
        BPA[("BytePlus<br/>CDN · WAF · DNS<br/>GTM · Certificates")]
        CFA[("Cloudflare API v4<br/>reads + DNS validation")]
        BPA ~~~ CFA
    end
    AG --> SK --> CLI -- "reads, previews, and<br/>approved writes" --> APIS
```

- **The skills hold the knowledge**: how each BytePlus API really behaves, and
  how every Cloudflare feature maps. The agent does the thinking and writes a
  plan.
- **`bpctl` does the work**: signing, guardrails, and a runner that executes the
  plan the same way every time, reads each object back, and draws the report.

## Safe by default

```mermaid
flowchart LR
    W["A change"] --> D{"--live?"}
    D -- no --> SIM["Preview only<br/>nothing sent"]
    D -- yes --> H{{"Claude Code asks<br/>the operator"}}
    H -- approve --> RUN["Sent to BytePlus"]
    H -- decline --> NO["Not sent"]
    RUN --> LOG[("Audit log<br/>secrets redacted")]
```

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

## Quick start

These are terminal commands, run in a shell rather than in the agent's chat.

**1. Install** (Python 3.9+, nothing else):

```bash
git clone https://github.com/cylitude/HelloBP2.git
cd HelloBP2
./install.sh
```

The installer puts `bpctl` on the PATH and sets up the agents it finds. Claude
Code gets the `hellobp2` plugin (both skills, the slash commands and the
approval hook); Codex, Cursor, Windsurf, Copilot, Cline and Gemini CLI get an
instructions file; any other agent reads `AGENTS.md`.

**2. Add the customer's keys.** This runs in the operator's own terminal,
because it asks for the secrets directly:

```bash
bpctl setup acme
```

It asks for the BytePlus Access Key ID and Secret Access Key (BytePlus console →
account name → API Access Keys) and a Cloudflare API token, all typed hidden.
The token should be a **user token** (My Profile → API Tokens) for the zones to
migrate, with: Zone Read, Zone Settings Read, DNS Edit, Page Rules Read,
Firewall Services Read, Zone WAF Read, SSL and Certificates Read, and Read on
the rule types the zone uses (Cache, Config, Origin, Transform, Compression,
Single Redirect Rules). DNS Edit is only used for certificate validation
records. `/hellobp2:setup` names any permission that is missing.

**3. Migrate.** In a new Claude Code session:

```text
/hellobp2:assess  example.com acme     # what would migrate — creates nothing
/hellobp2:migrate example.com acme     # the whole migration, one approval
```

With other agents: *"Use HelloBP to migrate example.com to BytePlus with account acme."*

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
| **Migration** | Playbooks for extract, mapping, plan, execute, certificates and WAF; `bpctl migrate apply / status / verify / report` |
| **Report** | `report.html` + `report.md`: migrated, approximate, not migrated with the reason, and the BytePlus features to request |
| **Agents** | Claude Code plugin with 8 slash commands; `AGENTS.md` for any other agent; `bpctl mcp` for MCP clients (see `DOUBAO.md`) |
| **Guardrails** | Preview by default, approval hook, read-only switch, two-step confirmed writes over MCP, audit log |
| **Tests** | 209, including signature parity with the official SDK for all five services |

**Scope.** HelloBP migrates **configuration**, 1:1 wherever BytePlus allows it.
DNS stays on Cloudflare, and traffic only moves when the customer changes it.
Cloudflare Workers and Pages code isn't ported; features with no BytePlus
equivalent are reported, never silently dropped.

## Learn more

- **[GETTING-STARTED.md](GETTING-STARTED.md)**: the full manual
- **[CREDENTIALS.md](CREDENTIALS.md)**: working across several customers, and handing credentials to an agent safely
- **[TESTING.md](TESTING.md)**: how it was tested, live
- **[AGENTS.md](AGENTS.md)**: the instructions any agent reads

<details>
<summary><b>Installer options</b></summary>

```bash
./install.sh --list        # what it would detect, changes nothing
./install.sh --dry-run     # every action it would take, changes nothing
./install.sh --uninstall   # remove everything it installed
```

Everything the installer creates links back to **the clone it was run from**,
so `git pull` in that clone is the only update step. With more than one
checkout, the links point at whichever one was installed last; check with
`ls -l $(command -v bpctl)` and re-run `./install.sh` from the right one.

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

After a `git pull`, start a new Claude Code session. While a skill runs, its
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
└── tests/                     209 tests, incl. signature parity with the SDK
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
