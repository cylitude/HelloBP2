# HelloBP 2.0

An **agent-agnostic** toolkit for working with **BytePlus CDN, WAF, DNS, and
certificates** through their OpenAPIs, and for migrating workloads from
Cloudflare.

Works with Claude Code, Codex, Cursor, Windsurf, Copilot, Cline, Gemini CLI —
or any agent that reads `AGENTS.md`. The core is a plain CLI, so it also works
with no agent at all.

HelloBP 2.0 is the successor to HelloBP v1.6, which was a Flask web app you
clicked through. This one has no server and no UI — you talk to your agent, and
it drives the APIs.

## Setup

**These are terminal commands.** Run them in a shell, not in your agent's chat
window — your agent cannot clone a repo it has not got yet.

### 1. Get it and install

```bash
git clone https://github.com/cyruswong-sudo/HelloBP2.git
cd HelloBP2
./install.sh
```

Needs Python 3.9+ and nothing else. The installer puts `bpctl` on your PATH and
sets up whichever agents it finds. **Claude Code gets the `hellobp2` plugin**
(both skills, plus a hook that makes every real change wait for your approval;
see [Claude Code](#claude-code)). Codex, Cursor, Windsurf, Copilot, Cline and
Gemini CLI get an instructions file. Anything else reads `AGENTS.md`, which is
self-contained and always installed.

Expected output ends with `Next — three steps:`.

### 2. Save and check your keys — `bpctl setup`

```bash
bpctl setup acme
```

Run it **in your own terminal** (an agent can't: it asks you directly). Name the
account anything — the customer's name is easiest. It asks for:

1. the **BytePlus** Access Key ID and Secret Access Key (console → your name →
   API Access Keys), typed hidden;
2. a **Cloudflare** API token (My Profile → API Tokens, a user token: account
   tokens can't read Page Rules) with, for the zones to migrate: Zone Read, Zone
   Settings Read, DNS Edit, Page Rules Read, Firewall Services Read, Zone WAF
   Read. DNS Edit is only used to publish certificate validation records.

It saves them on this machine only (BytePlus keys in `~/.hellobp/acme.json`,
readable only by you; the Cloudflare token in the macOS Keychain, or a private
file elsewhere), then checks
both, read-only: BytePlus signing, which BytePlus features are switched off on
the account, and which Cloudflare zones the token can migrate. Run it again any
time; it keeps what already works.

### 3. Migrate

Restart your agent once after installing, then in Claude Code:

```text
/hellobp2:assess  example.com acme     # what would migrate — creates nothing
/hellobp2:migrate example.com acme     # the whole migration
```

`migrate` runs straight through: it reads the Cloudflare zone, plans every
feature, previews every change, and opens the report. Then it asks **once** —
"Run the migration now?" — and on yes runs the whole plan (policies, domains,
certificates, Rules Engine, WAF) with one approval prompt, checking every object
it creates. It ends with `migration/example.com/report.html`:

- **Migrated** — exactly as on Cloudflare;
- **Approximate** — the closest BytePlus equivalent, and what differs;
- **Not migrated** — grouped by why: no BytePlus equivalent, a BytePlus feature
  that needs switching on (and which one to ask for), needs a person,
  Cloudflare-only, failed (with the error).

`report.md` beside it is the same report in Markdown, for Lark or a ticket.
DNS stays on Cloudflare: no traffic moves.

Other agents: *"Use HelloBP to migrate example.com to BytePlus with account acme."*

### More commands

| Claude Code | What it does |
|---|---|
| `/hellobp2:setup acme` | check an account is ready (you type secrets only in `bpctl setup`) |
| `/hellobp2:status example.com` | where a migration got to; a stopped run resumes where it left off |
| `/hellobp2:report example.com` | rebuild and open the report |
| `/hellobp2:verify example.com acme` | has anything on BytePlus drifted from what was migrated? (read-only) |
| `/hellobp2:edge-test example.com acme` | request each host from BytePlus directly and compare with Cloudflare |
| `/hellobp2:teardown example.com acme` | remove everything the migration created (asks once, with the list) |

The same in a terminal, no agent needed:

```bash
bpctl migrate apply  migration/example.com --config ~/.hellobp/acme.json          # preview
bpctl migrate apply  migration/example.com --config ~/.hellobp/acme.json --live   # run
bpctl migrate status migration/example.com
bpctl migrate verify migration/example.com --config ~/.hellobp/acme.json
bpctl migrate report migration/example.com
```

## Everything else — just ask

> "What CDN domains do I have on BytePlus?"
>
> "Which of my domains are missing a certificate?"
>
> "Block these IP ranges on the WAF."
>
> "What does Cloudflare's rate limiting map to on BytePlus?"

Or drive it yourself — everything the agent can do, you can:

```bash
bpctl call cdn ListCdnDomains
bpctl call dns ListZones -p PageSize=10
bpctl cf get /zones                      # Cloudflare, same output shape
```

`bpctl cf` calls the Cloudflare API v4 with a bearer token from
`$CLOUDFLARE_API_TOKEN` or `~/.cloudflare/config`. It exists so the token never
reaches a shell history or an agent transcript, and so writes are simulated
until you pass `--live`.

Full manual: **[GETTING-STARTED.md](GETTING-STARTED.md)**. Test plan:
**[TESTING.md](TESTING.md)**. Working across several accounts, or handing
credentials to an agent: **[CREDENTIALS.md](CREDENTIALS.md)**.

## Installer options

```bash
./install.sh --list        # what it would detect, changes nothing
./install.sh --dry-run     # every action it would take, changes nothing
./install.sh --uninstall   # remove everything it installed
```

Everything it creates symlinks back to **the clone you ran it from**, so
`git pull` in that clone is the only update step.

> If you keep more than one checkout, the symlinks keep pointing at whichever
> one you last installed from — edits to the other copy will appear to do
> nothing. `./install.sh --list` does not show this; check with
> `ls -l $(command -v bpctl)`, and re-run `./install.sh` from the clone you
> actually want.

## What's in it

| | |
|---|---|
| ✅ | Request signing for all five BytePlus services (CDN, WAF, DNS, GTM, Certificate), verified byte-for-byte against the official SDK |
| ✅ | `bpctl call` — every CDN, WAF, DNS, GTM and Certificate action; `--all` reads every page |
| ✅ | `bpctl cf` — the Cloudflare API, with the token kept off the command line |
| ✅ | Dry-run by default for every write, structured JSON errors, `bpctl probe` verification |
| ✅ | **Migration playbooks** — 1:1 configuration migration: extract, plan, execute, validate, certificates, WAF rules (DNS stays on Cloudflare; cutover only on request) |
| ✅ | `bpctl setup` — one guided pass for a customer's keys and token, checked before anything runs |
| ✅ | `bpctl migrate apply / status / verify / report` — runs the agent's plan with one approval: readbacks, BytePlus fault repair, certificate waits, resume; then `report.html` + `report.md` |
| ✅ | Slash commands: `/hellobp2:setup`, `assess`, `migrate`, `status`, `report`, `verify`, `edge-test`, `teardown` |
| ✅ | `bpctl catalog` — 267 actions (documented, plus the official SDK's), each marked read / write / destructive |
| ✅ | `bpctl mcp` — the same tools as an MCP server, for Doubao Work, Claude Desktop, Cursor. See `DOUBAO.md` |
| ✅ | Guardrails: read-only kill switch, two-step confirmed writes over MCP, audit log of every live write |

Everything v1's web UI did, your agent now does by following the playbooks in
`skills/hellobp2-migrate/`. The agent does the thinking — reading the zone and
mapping every feature — and writes a plan; `bpctl migrate` only runs that plan
and draws the report, the same way every time.

## Safety model

Reads run against the live account. Writes are **simulated** unless `--live` is
passed. An action counts as a read only if its name starts with `Describe`,
`List`, `Query`, `Get`, or `Check` — anything unrecognised is treated as a write.

```bash
bpctl call cdn AddCdnDomain --body '{...}'          # simulated
bpctl call cdn AddCdnDomain --body '{...}' --live   # real
```

In Claude Code, the plugin's approval hook also puts every `--live` command
behind Claude Code's permission prompt, so an agent cannot make a real change
without your click. A migration is one such command (`bpctl migrate apply …
--live`), and its prompt says how many changes the plan makes. `--live` refuses
a plan that hasn't been previewed exactly as it is, and a plan that deletes
anything also needs `--allow-destructive`.

## Layout

```
HelloBP2/
├── install.sh                 agent-agnostic installer
├── AGENTS.md                  portable instructions — any agent
├── .claude-plugin/            Claude Code plugin + marketplace manifests
├── commands/                  Claude Code slash commands — /hellobp2:migrate and friends
├── hooks/                     Claude Code approval hook — --live always asks
├── skills/
│   ├── hellobp2/              the skill — self-contained
│   │   ├── SKILL.md
│   │   ├── references/        auth · gotchas · rule-engine · actions/ (API catalogs)
│   │   └── scripts/
│   │       ├── bpctl.py       entry point
│   │       └── bpctl/         signer · services · config · client · cloudflare · cftokens
│   │                          · guard · probe · mcp · migrate · report · cli
│   └── hellobp2-migrate/      the migration procedure — no code
│       ├── SKILL.md           stage order, reporting, overriding rules
│       └── references/        extract · mapping · plan-format · execute · ssl · cutover · waf
└── tests/                     203 tests, incl. signature parity with the SDK
```

## Tests

```bash
python3 -m pytest tests/ -q
```

The parity tests compare `bpctl`'s `Authorization` header against
`byteplus_sdk.auth.SignerV4` for the same inputs and a frozen clock. They skip
automatically when the SDK is absent; to run them:

```bash
python3 -m venv .venv
.venv/bin/pip install byteplus-sdk pycryptodome pytz pytest
.venv/bin/python -m pytest tests/ -q
```

## Claude Code

`./install.sh` installs HelloBP into Claude Code as a plugin. By hand, from this
folder, that is:

```bash
claude plugin marketplace add "$PWD"
```
```bash
claude plugin install hellobp2@hellobp-marketplace
```

The plugin holds:

- **Two skills** — `hellobp2` (BytePlus CDN, WAF, DNS, GTM, certificates) and
  `hellobp2-migrate` (Cloudflare → BytePlus). They load on their own when a
  request needs them; you can also type `/hellobp2` or `/hellobp2-migrate`.
- **An approval hook** ([hooks/live_gate.py](hooks/live_gate.py)). Before every
  shell command, it checks for `bpctl … --live`, or an attempt to switch off
  read-only mode or widen the write flags. For those, Claude Code shows its
  permission prompt and waits for you, even where the skill pre-approves
  `bpctl`. The hook only ever asks: it never approves or blocks anything itself.

**After a `git pull` or an edit,** start a new Claude Code session. Installed
from a local folder, the plugin is read straight from this checkout
(`claude plugin list` shows `Read from: <this folder>`), so there is nothing to
update.

**What prompts you'll see:** while a skill is running, its `bpctl` reads and
previews run without asking. On a later message in the same conversation,
Claude Code asks once per command again, which is its normal behaviour. To stop
that, allow `Bash(bpctl *)` in your Claude Code permissions; `--live` commands
still ask, because the hook runs before your permission rules.

Older installs linked the skills into `~/.claude/skills/` instead. Those links
have no approval hook, and they make every skill appear twice; `./install.sh`
removes them when it installs the plugin.
