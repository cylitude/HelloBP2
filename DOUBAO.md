# HelloBP 2.0 in Doubao Work (豆包工作)

Doubao Work splits extensions the same way HelloBP does:

| Doubao Work | What it is for | HelloBP part |
|---|---|---|
| **技能 / Skill** | knowledge, procedures — *how* to do the work | `skills/hellobp2`, `skills/hellobp2-migrate` |
| **插件 / Plugin** (custom connector) | reading and writing external systems, via CLI or MCP | `bpctl mcp` — an MCP server over STDIO |

The skills tell the agent how a Cloudflare → BytePlus migration is done. The
connector gives it signed access to BytePlus and Cloudflare, under rules that
**you** set when you configure it and the agent cannot change.

---

## 1. Prerequisites

- Python 3.9+ on the machine running Doubao Work. On macOS `/usr/bin/python3`
  is present once the Xcode command-line tools are installed. Nothing else to
  install: `bpctl` is stdlib-only.
- One account per customer. The easy way is `bpctl setup <name>` in Terminal
  (README step 2): it writes `~/.hellobp/<name>.json` and saves the Cloudflare
  token in the Keychain as profile `<name>`. Or write the file by hand, as in
  `CREDENTIALS.md`:

  ```json
  {"access_key": "...", "secret_key": "...", "region": "singapore",
   "cloudflare": {"api_token": "..."}}
  ```

  Keep it outside this repo (e.g. `~/.hellobp/<account>.json`, mode `600`).
  The connector reads it; the agent never sees the values.

Check it from a terminal before wiring it into Doubao:

```bash
python3 <HELLOBP2>/skills/hellobp2/scripts/bpctl.py whoami --config ~/.hellobp/<account>.json
```

`<HELLOBP2>` is wherever this repo lives.

---

## 2. Add the connector (插件)

Doubao Work → **插件·技能·伙伴** → **插件** → **+ 添加** → **新建自定义连接器**:

| Field | Value |
|---|---|
| 服务器名称 (name) | `hellobp2` |
| 传输类型 (transport) | **STDIO** |
| 运行命令 (command) | `/usr/bin/python3` (Windows: `python`) |
| 参数 (arguments) | `<HELLOBP2>/skills/hellobp2/scripts/bpctl.py` · `mcp` · `--config` · `<HOME>/.hellobp/<account>.json` — plus the write flags from the table below |
| 环境变量 (env) | none required. Optional: `HELLOBP_READ_ONLY` = `1` |

Optional arguments: `--cf-profile <name>` (below) and `--work-dir <folder>`,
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
confirmed once, as a whole. `migration_preview` dry-runs the saved plan and
returns one token bound to that exact plan; after your yes, `migration_apply`
runs it as a background process on this computer, with the same readbacks,
waits and resume as `bpctl migrate apply --live`. Changing the plan after the
preview voids the token. A plan with deletes needs `--allow-destructive`.

Every executed write is appended to `~/.hellobp/audit.jsonl` (secrets
redacted). For a migration window, enable `--allow-live` (and
`--allow-destructive` only if deletions are part of the plan), then set it back
to preview-only afterwards.

### What these controls do and do not cover

They bind the **connector's tools**, which is everything an agent can reach
through this plugin. They are not a sandbox: an agent that *also* has shell
access to the same machine (for example Doubao's 本地电脑 plugin) could run the
`bpctl` CLI directly. For such tasks either leave shell access off, or set
`"read_only": true` in the account file — which the CLI honours too.

---

## 3. Add the skills (技能)

**插件·技能·伙伴** → **技能** → upload a local folder, twice:

- `<HELLOBP2>/skills/hellobp2`
- `<HELLOBP2>/skills/hellobp2-migrate`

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
| "Assess example.com for a migration to BytePlus." | reads Cloudflare with `cloudflare_call`, saves files with `migration_save`, calls `migration_preview` and shows a report — creates nothing |

If the agent ever reports a change as done from a preview, or uses a
`confirm_token` without asking you, stop and report it — that is a skill bug.

---

## 5. Run a migration

With the connector on `--allow-live` and both skills added, in a new task:

1. **Assess** (creates nothing): *"Use HelloBP to assess `<zone>` for a
   migration to BytePlus."* The agent reads the zone, writes the plan into
   `<work-dir>/migration/<zone>/`, previews it and shows the report: what will
   be migrated, what is approximate, and what can't be migrated and why.
2. **Approve once:** *"Migrate `<zone>` to BytePlus."* The agent shows what
   the preview says the plan creates and asks for one explicit yes.
3. **Watch:** it starts the run and checks `migration_status` until it has
   finished. Certificate validation can take about 20 minutes; a TXT record is
   added in Cloudflare DNS for each certificate.
4. **Report:** `report.html` and `report.md` in the zone's folder, and the
   Markdown in the chat.

If a step fails, the agent fixes the plan, previews again and asks again; the
run resumes from where it stopped. Afterwards, set the connector back to
preview-only.

---

## 6. The same server elsewhere

`bpctl mcp` is plain MCP over STDIO, so the same arguments work in any MCP
client:

```bash
# Claude Code
claude mcp add hellobp2 -- /usr/bin/python3 <HELLOBP2>/skills/hellobp2/scripts/bpctl.py mcp --config <HOME>/.hellobp/<account>.json
```

Claude Desktop and Cursor take the same `command` / `args` / `env` in their
MCP JSON config.
