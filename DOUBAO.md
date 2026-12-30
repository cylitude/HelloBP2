# HelloBP 2.0 in Doubao Work (豆包工作)

Doubao Work splits extensions the same way HelloBP does:

| Doubao Work | What it is for | HelloBP part |
|---|---|---|
| **技能 / Skill** | knowledge, procedures — *how* to do the work | `skills/hellobp2`, `skills/hellobp2-migrate` |
| **插件 / Plugin** (custom connector) | reading and writing external systems, via CLI or MCP | `bpctl mcp` — an MCP server over STDIO |

The skills tell the agent how a Cloudflare → BytePlus migration is done. The
connector gives it signed access to BytePlus and Cloudflare, under rules that
**you** set when you configure it and the agent cannot change.

**The short version** (each step is explained below):

1. In Terminal: `bpctl setup acme` (keys and Cloudflare token, typed hidden),
   then `bpctl setup --lock-cli acme` (changes only through the connector).
2. In Terminal: `bpctl setup --connector acme`. It prints every field of
   Doubao's connector form, filled in for this computer.
3. Doubao Work → 插件 → + 添加 → 新建自定义连接器: copy each field across, add
   `--allow-live` for a migration window, save. No skill upload is needed.
4. In a new task, paste the prompts from
   [MIGRATION-GUIDE.md](MIGRATION-GUIDE.md#the-connector-prompts), also at the
   end of the step 2 printout: check, assess, migrate, report.

---

## 1. Prerequisites

- Python 3.9+ on the machine running Doubao Work. On macOS `/usr/bin/python3`
  is present once the Xcode command-line tools are installed. Nothing else to
  install: `bpctl` is stdlib-only.
- One account per customer, made with `bpctl setup <name>` in Terminal
  (README step 2): it writes `~/.hellobp/<name>.json` (readable only by you)
  and saves the Cloudflare token in the Keychain as profile `<name>`. The
  connector reads them; the agent never sees the values. (Once any token is
  saved by name, a token typed into an account file is ignored: use
  `bpctl setup` or `bpctl cf-token add`.)

Check it from Terminal before wiring it into Doubao:

```bash
bpctl setup --check acme --zone example.com
```

---

## 2. Add the connector (插件)

Doubao Work → **插件·技能·伙伴** → **插件** → **+ 添加** → **新建自定义连接器**
(Create Custom Connector).

**The quickest way:** `bpctl setup <name>` ends by printing every field below
already filled in for this computer and account. To print them again at any
time:

```bash
bpctl setup --connector acme
```

It is laid out like the form itself — Server name, Transport type, Command,
then Box 1, Box 2, … for the parameters (click **+ Install** once per box) —
with every value alone on its own line: triple-click a line to copy exactly
that value. The paths are this computer's own, and it holds only paths, never
keys. It names the connector `hellobp2-<name>`,
so one computer can have one connector per customer.

**Filling it in by hand:** type every field yourself, or copy from the boxes
below — never from a table or inline code. Copied inline code can carry a backtick into the field
(`python3` followed by `` ` ``), and the connector then fails with
`COMMAND_NOT_FOUND`. Replace `/Users/you` with your home folder and `acme`
with the account name you gave `bpctl setup`; no `~`, no `<…>` placeholders.

**服务器名称 (Server name)**

```
hellobp2-acme
```

**传输类型 (Transport type):** STDIO

**运行命令 (Command)** — on Windows, `python`:

```
/usr/bin/python3
```

**参数 (Parameters)** — one row per value; click **+** once for each:

```
/Users/you/HelloBP2/skills/hellobp2/scripts/bpctl.py
```
```
mcp
```
```
--config
```
```
/Users/you/.hellobp/acme.json
```
```
--cf-profile
```
```
acme
```

then the write flags from the policy table below, each in its own row (for
example `--allow-live`).

**环境变量 (Environment variables):** none. Optional: `HELLOBP_READ_ONLY` = `1`.

`--cf-profile acme` holds the connector to that customer's Cloudflare token
(`bpctl setup` saves it under the account's name).

Optional argument: `--work-dir <folder>`,
where migration folders go — default `<HOME>/hellobp-work`, one
`migration/<zone>/` per zone.

### Several Cloudflare tokens

Save each one once in Terminal with `bpctl cf-token add <name>` (see
CREDENTIALS.md). You don't need to touch the connector afterwards: the agent calls
`cloudflare_profiles` to find the token that can see the zone, then uses it by
name. It never sees the value and cannot add, remove or unlock one.

To hold the connector to a single token, add `--cf-profile <name>` to its
arguments. The agent then can't use any other.

Use absolute paths throughout — Doubao starts the program without your shell's
`PATH` or `~` expansion.

### Choose what the connector may do

The flags are the whole policy. Start at the top and move down only when you
need to.

| Policy | Arguments to add | The agent can |
|---|---|---|
| **read-only** | env `HELLOBP_READ_ONLY=1` | read everything; every write is refused |
| **preview-only** *(default)* | — | read everything; writes return a dry-run preview and never run |
| **confirmed writes** | `--allow-live` | run a write after a preview **and** your explicit yes; deletes refused |
| **confirmed writes + destructive** | `--allow-live` `--allow-destructive` | the above, plus deletes, stops, disables, unbinds, restores |

How a write works with `--allow-live`:

1. The agent calls the tool → gets a **preview** of the exact request and a
   single-use `confirm_token` (valid 10 minutes, bound to that exact request).
2. The skill instructs the agent to show you the preview and ask for an
   explicit yes.
3. Only a second call with the token executes — once. A changed payload needs a
   new preview. Tokens survive a connector restart (some clients restart it
   between messages) but still work only once.

A **migration** is different: its plan is hundreds of writes, so it is
confirmed once, as a whole. `migration_extract` reads the whole Cloudflare
zone in one call, and `migration_check` holds the agent's plan to it: nothing
left out, nothing widened, every item traced. The agent can't edit the extract,
so it can't make the check pass by deleting what it missed. A new extract moves
any earlier plan to `archive/`, and the check refuses a plan written before the
extract or by an older HelloBP, so an old plan is never reused. `migration_preview`
runs the check again, dry-runs the saved plan and
returns one token bound to that exact plan; after your yes, `migration_apply`
runs it as a background process on this computer, with the same readbacks,
waits and resume as `bpctl migrate apply --live`. Changing the plan after the
preview voids the token. A plan with deletes needs `--allow-destructive`.

Every executed write is appended to `~/.hellobp/audit.jsonl` (secrets
redacted). For a migration window, enable `--allow-live` (and
`--allow-destructive` only if deletions are part of the plan), then set it back
to preview-only afterwards.

### Keep the agent on the connector

The policy above binds the **connector's tools**. Doubao Work's agent also has
a shell on this computer, and in testing it read HelloBP's instructions through
the connector, then did the work by running `bpctl` in that shell — outside
the preview-and-yes path. Four guardrails, strongest first:

| Guardrail | What it does | How |
|---|---|---|
| **Lock the account to the connector** | `bpctl … --live` in any shell is refused for this account, on BytePlus **and** Cloudflare; only the connector (and the migration run it starts, with a single-use grant for the approved plan) can change anything | in Terminal: `bpctl setup --lock-cli acme` (undo: `--unlock-cli`); `bpctl setup` also offers it |
| **Don't upload the skills** | the connector serves the same instructions, so nothing else needs to be on Doubao's side — and an uploaded skill brings its own copy of `bpctl.py` | skip §3 |
| **Instructions** | the connector tells the agent, on start, in `hellobp_status` and on every reference it serves, to use its tools and never the shell | built in |
| **Audit** | every live write from any route is in `~/.hellobp/audit.jsonl`, marked `"surface": "mcp"` when the connector made it | check it after a run |

`"read_only": true` in the account file still stops everything, connector
included — use it outside a migration window.

The lock guards against an agent that drifts from its instructions, not one
that sets out to defeat it: any program running as you can read the same
files. It works only for an account file and Cloudflare profile that exist:
keep keys out of `~/.byteplus/config` and the environment on a machine where
an agent has a shell.

---

## 3. Add the skills (技能) — optional

You don't need to: the connector gives the agent the same instructions through
`hellobp_reference`. Upload them only if you want them listed in Doubao's
skills, and lock the account to the connector first (above).

**插件·技能·伙伴** → **技能** → **Upload Skill**, once for each folder. The
`bpctl setup` printout lists both, as this computer's real paths (Skill 1 and
Skill 2). With the clone in the usual place they are:

```
~/HelloBP2/skills/hellobp2
```
```
~/HelloBP2/skills/hellobp2-migrate
```

In the folder picker, press **Cmd-Shift-G** and paste the path; it accepts `~`.

Upload the two folders, not the whole repo: Doubao expects `SKILL.md` at the
root of each upload, and the rest of the repo (installer, tests, Claude Code
plugin files) is no use to it. The skills are the instructions; the connector
does the work. A skill without the connector can only describe a migration.

Each folder has `SKILL.md` at its root with the YAML name and description
Doubao requires. Upload them as **personal skills** (用户自建技能). Publishing
them to your enterprise (企业自建技能) is a separate decision for whoever
administers it.

---

## 4. Check it works

In a **new** task (新工作任务):

| Ask | Expect |
|---|---|
| "What can the HelloBP connector do right now?" | calls `hellobp_status`; reports the policy you configured and a masked key |
| "What CDN domains do I have on BytePlus?" | calls `byteplus_call` `ListCdnDomains` with `all_pages`; lists real domains |
| "Add CDN domain test.example.com with origin 1.2.3.4." | shows a **preview**, asks you to confirm — and, on preview-only, says it cannot make the change |
| "What does Cloudflare rate limiting map to on BytePlus?" | WAF `CreateCCRule` |
| "Assess example.com for a migration to BytePlus." | `migration_extract`, `migration_draft` (writes the fixed-rule plan), adds host rules with `migration_add_to_policy` and Rules Engine rules with `migration_add_to_rules_engine`, decides every todo item with `migration_update` (WAF steps with `migration_add_steps`), fixes what `migration_check` lists until it is clean, calls `migration_preview`, then `migration_report` and shows that report — creates nothing, and runs no shell commands |

If the agent ever reports a change as done from a preview, or uses a
`confirm_token` without asking you, stop and report it — that is a skill bug.

### If the connector shows 启动失败 / start failed

Doubao logs why, on macOS in
`~/Library/Application Support/DoubaoWork/sdk_storage/log/saman_<date>.0.log`:

```bash
grep -a "CONNECTOR_STDIO_EXECUTABLE\|COMMAND_NOT_FOUND\|START_FAILED" ~/Library/Application\ Support/DoubaoWork/sdk_storage/log/saman_*.log | tail -5
```

| Log says | Cause | Fix |
|---|---|---|
| `COMMAND_NOT_FOUND`, and the command shown has an extra character at the end | a stray character, often a backtick, pasted into the command |  retype the command field |
| `COMMAND_NOT_FOUND` with a clean path | no Python there | run `command -v python3` in Terminal and use that path |
| it starts, then exits | a wrong parameter path | run the command and parameters in Terminal yourself: it should wait silently for input; Ctrl-C to quit |

---

## 5. Run a migration

[MIGRATION-GUIDE.md](MIGRATION-GUIDE.md) is the full walk-through: what to
check first, the prompts, what each step shows and what a failure means. In
short, with the connector on `--allow-live`, in a new task (新工作任务):

1. **Check, then assess** (creates nothing): the *Check the connector* and
   *Assess a zone* prompts. The agent reads the zone, writes the plan into
   `<work-dir>/migration/<zone>/`, previews it and shows the report: what will
   be migrated, what is approximate, and what can't be migrated and why.
2. **Approve once:** the *Migrate a zone* prompt (or *keeping a host on
   Cloudflare*). The agent shows what the preview says the plan creates and
   asks for one explicit yes.
3. **Watch:** it starts the run and follows it with `migration_status`
   (`wait_s` 45), showing you a three-line digest — done, now, next — as it
   changes. The preview already said how long each part takes; the slow ones
   are the certificate (12–25 min) and WAF onboarding (2–15 min), and the
   digest says when you're in one. **Ask Doubao any time** — "How is it
   going?", "What's left?", "Why is it taking so long?", "Did anything fail?" —
   it checks the run and answers straight away. Asking doesn't slow the run or
   change anything; the run keeps going in the background either way. The run also sends desktop notifications: when a certificate is
   issued, at the first failure, and when it finishes. Certificate validation
   can take about 20 minutes; a TXT record is added in Cloudflare DNS for each
   certificate. (`HELLOBP_NOTIFY=0` in the connector's environment turns
   notifications off.)
4. **Report:** `report.html` and `report.md` in the zone's folder, and the
   Markdown in the chat.

Before asking for your yes, the preview runs a **preflight**: the Cloudflare
token's permissions, hosts already on BytePlus, features switched off for the
account. Anything it finds comes with the fix, and the run won't start until
it's clean.

If a step fails, it comes with a kind and a fix: `temporary` (retry),
`needs_you` (something only you can change, such as a token permission),
`plan_bug` (the agent fixes the plan), `blocked` (follows an earlier failure)
or `made_but_differs` (made, but read back differently — never re-created;
`migration_verify` clears it when it means the same thing). After the fix the
agent previews again and asks again; the run resumes from where it stopped.
Afterwards, set the connector back to preview-only.

**Ready-made prompts:** `bpctl setup --connector <account>` ends with prompts
to paste — check, assess, migrate, migrate keeping a host on Cloudflare, how is
it going, resume, check and report. Replace `<zone>` and send.

### Doubao Work specifics

| If Doubao… | Do |
|---|---|
| lets you choose the model | pick the strongest one for the assessment and the plan: the mapping is the part that depends on the model ([README](README.md#model-choice-matters-to-a-point)) |
| offers to install a "HelloBP" skill from its store, or opens the BytePlus console | decline, and send the prompt again: it names the connector, which is all it needs |
| says "restart the HelloBP connector" | HelloBP was updated while the connector ran: 插件 → the connector → off, then on. A migration in progress carries on afterwards |
| goes quiet during the run | it doesn't report background work by itself: just ask — *How is it going?* — or watch for the desktop notifications |
| runs `bpctl` in its shell | lock the account (`bpctl setup --lock-cli acme`); shell writes are then refused |
| needs a newer HelloBP | in Terminal `git -C ~/HelloBP2 pull`, then restart the connector (off, then on). Nothing else to reinstall for Doubao |
| should remove a migration | not through the connector: use `/hellobp2:teardown` in Claude Code, or the CLI. Unlock the account first (`bpctl setup --unlock-cli acme`) and lock it again after |

Its log is the place to look when something is unclear:
`~/Library/Application Support/DoubaoWork/sdk_storage/log/saman_<date>.0.log`
shows each connector call (`call tool requested … tool_name=…`).

---

## 6. The same server elsewhere

`bpctl mcp` is plain MCP over STDIO, so the same arguments work in any MCP
client:

```bash
bpctl setup --connector acme --json   # the same server as an mcpServers entry
```

Claude Desktop, Cursor and Gemini CLI take that `command` / `args` / `env` in
their MCP config. In Claude Code, use the plugin instead (README, step 3A): it
adds the slash commands and the approval prompt.
