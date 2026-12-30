# HelloBP — security best practices

How to set up, use and retire the BytePlus keys and Cloudflare tokens that a
migration needs, so an AI agent can do the work without ever holding a secret.
It applies to every route: Claude Code, Doubao Work and other MCP apps, and
terminal agents.

Every command below runs in **your own terminal** unless it says otherwise.
The ones that handle secrets or change a lock refuse to run from an agent. That
is deliberate: only a person at a keyboard can add a key or loosen a control.

Throughout, the account is `acme` and the zone is `example.com`.

---

## The five rules

1. **Never paste a key or token into a chat.** Type it into `bpctl setup` or
   `bpctl cf-token add`, which hide what you type. A pasted secret is in the
   transcript for good, and has to be revoked.
2. **Give each credential the least it needs.** BytePlus: an IAM user limited
   to the products a migration touches, never the main account. Cloudflare: a
   user token for one zone, with read permissions and DNS edit only.
3. **One named account per customer**, and name it on every command
   (`--config ~/.hellobp/acme.json --cf-profile acme`).
4. **Keep the account locked when you aren't migrating**, and unlock it only for
   the migration window.
5. **Retire what you no longer need**: delete your copy *and* revoke it at the
   provider. Deleting the copy alone doesn't stop a leaked key.

---

## 1. What HelloBP keeps on your computer

| What | Where | Protected by |
|---|---|---|
| BytePlus Access Key and Secret Key | `~/.hellobp/<account>.json` | a file only your user can read (mode `600`); **not encrypted** |
| Cloudflare API token | macOS: the login **Keychain**, service `hellobp-cloudflare`, account `<name>`. Linux: `~/.hellobp/cloudflare-tokens.json` (mode `600`) | macOS: encrypted, unlocked while you're logged in. Linux: file permissions |
| The names of saved Cloudflare tokens, and their locks | `~/.hellobp/cloudflare-profiles.json` | names and settings only, no values |
| Every live change, from any route | `~/.hellobp/audit.jsonl` | secrets redacted |
| The connector's confirmation key | `~/.hellobp/.mcp-confirm.key` | signs the one-time approvals; no access to BytePlus or Cloudflare |
| Migration folders | `migration/<zone>/` (connector: `~/hellobp-work/migration/<zone>/`) | the customer's configuration, no secrets. Treat it as customer data |

Nothing is sent anywhere except the provider's own API: BytePlus keys only sign
requests to `*.byteplusapi.com`, and the Cloudflare token goes only to
`api.cloudflare.com`. Neither ever reaches an agent, a chat or a command line.
`bpctl whoami --config ~/.hellobp/acme.json` shows them masked.

**What this doesn't protect against:** a program already running as your user
can read the same files, and the Keychain item without a prompt. HelloBP's
locks stop an agent that drifts from its instructions, not malware. Keep the
credentials narrow (rule 2) so that a stolen copy can do little.

---

## 2. Create the credentials

### BytePlus: an IAM user, not the main account

The main account's keys can do everything on the account, billing included. In
the BytePlus console, under **Identity and Access Management**:

1. Create an IAM user for HelloBP, with programmatic access only (no console
   password).
2. Attach only the system policies for the products a migration uses: CDN
   (for example `CDNFullAccess`), WAF and Certificate Center. Add DNS or GTM
   only if you'll use them. Check the console's policy list for the exact names.
3. Create its access key. An IAM user's key has exactly that user's
   permissions, and a user can have at most two keys, which makes rotation
   easy: create the new one, switch, then disable and delete the old one.

### Cloudflare: one user token per zone

At **dash.cloudflare.com → My Profile → API Tokens → Create Token → Custom
token**:

| Setting | Value |
|---|---|
| Type | a **user** token (My Profile), not an account token: account tokens can't read Page Rules |
| Permissions, all **Zone** | Zone Read, Zone Settings Read, DNS **Edit**, Page Rules Read, Firewall Services Read, Zone WAF Read, SSL and Certificates Read, and Read on each rule type the zone uses (Cache, Config, Origin, Transform, Compression, Single Redirect Rules) |
| Zone Resources | Include → Specific zone → the zone you're migrating |
| Client IP Address Filtering | your office or home IP, if it's fixed |
| TTL | an end date after the migration window |

DNS Edit is the only write permission. HelloBP uses it to add one validation
TXT record per free certificate. Between migrations you can set it back to
Read in Cloudflare: the token's value doesn't change, so nothing on your
computer needs updating.

A token for *loading test data* or cleaning it up needs Edit on the rule types
too. Make that a separate, short-lived token, and delete it when you're done.

---

## 3. Save them: `bpctl setup`

```bash
bpctl setup acme
```

It asks for the BytePlus Access Key and Secret Key and the Cloudflare token,
hidden, and never writes them to your shell history. It then:

- writes `~/.hellobp/acme.json` (mode `600`);
- saves the Cloudflare token as profile `acme` (in the Keychain on macOS);
- checks everything read-only: BytePlus signing, the account's feature
  switches, and which zones the token can read and whether it can edit their
  DNS.

Check again at any time, including which permissions a zone still needs (an
agent may run this one):

```bash
bpctl setup --check acme --zone example.com
```

Don't put keys in environment variables (`export BYTEPLUS_…`) or
`~/.byteplus/config` on a computer where an agent has a shell. Those are a
default account that every command uses when it isn't told otherwise, and
that the locks below don't cover.

---

## 4. Lock the account

| Lock | Command | Effect |
|---|---|---|
| **CLI locked to the connector** | `bpctl setup --lock-cli acme` (undo: `--unlock-cli`) | `bpctl … --live` in any shell is refused for this account, on BytePlus and Cloudflare. Only the connector, after your yes, can change anything. Use it whenever the agent's app also has a shell (Doubao Work does) |
| **Cloudflare token read-only** | `bpctl cf-token lock acme` (undo: `bpctl cf-token unlock acme`) | HelloBP refuses every Cloudflare write with this token, the certificate validation records included |
| **Whole account read-only** | add `"read_only": true` to `~/.hellobp/acme.json` (remove it to undo) | every live write is refused, connector included |
| **Connector preview-only** | remove `--allow-live` from the connector's parameters, then restart it | the agent can read and preview, never change anything |

`bpctl whoami --config ~/.hellobp/acme.json` shows the account's locks
(read-only, connector-only), `bpctl cf-token list` marks a token that is
locked read-only, and the connector's `hellobp_status` shows what the connector
may do.

### The resting state, between migrations

- the CLI is locked to the connector (if you use one);
- the Cloudflare token is locked read-only (`bpctl cf-token lock acme`), or set
  to DNS **Read** in Cloudflare;
- the connector has no `--allow-live`, or the account is `"read_only": true`.

---

## 5. A migration window

**Before**, in your terminal:

```bash
bpctl setup --check acme --zone example.com
```

```bash
bpctl cf-token unlock acme
```

Then allow writes: add `--allow-live` to the connector and restart it, or, in
Claude Code, nothing more (every `--live` command waits for your approval in
Claude Code's own prompt). Remove `"read_only": true` if you set it.

**During:** approve once, after reading what the preview says it will create,
bill and add to DNS. Don't approve anything you didn't ask for. The agent never
needs a key, so a request for one is a reason to stop.

**After**, in your terminal:

```bash
bpctl cf-token lock acme
```

```bash
bpctl setup --lock-cli acme
```

Then remove `--allow-live` from the connector (and restart it), delete the
certificate validation TXT records the report lists, and look at what ran:

```bash
tail -n 20 ~/.hellobp/audit.jsonl
```

Each line is one live change: when, which account, which action, and which
route made it (`"surface": "mcp"` for the connector).

---

## 6. Several customers

One account and one token per customer, each under its own name:

```bash
bpctl setup acme
```

```bash
bpctl setup globex
```

```bash
bpctl cf-token list --check
```

The last one shows each saved token and the zones it can see. Every command
names its customer (`--config ~/.hellobp/globex.json --cf-profile globex`), and
each connector is held to one customer (`hellobp2-globex`, with `--config` and
`--cf-profile` for that customer). Check the account `whoami` shows before
approving a change.

---

## 7. Retire an account

When the work for a customer is finished:

```bash
bpctl cf-token remove acme
```

```bash
rm ~/.hellobp/acme.json
```

Then, at the providers, which is the step that actually counts:

- **Cloudflare:** My Profile → API Tokens → the token's **⋯** → Delete.
- **BytePlus:** IAM → the user → its access key → disable, then delete (or
  delete the IAM user).

Remove that customer's connector from your MCP app too. Keep or delete the
migration folder per your agreement with the customer: it holds their
configuration.

Look for copies you may have forgotten: `ls ~/.hellobp/`, an old
`~/.byteplus/config` (or a backup of it), and any account file holding the same
keys as another.

---

## 8. If a key or token leaks

A secret has leaked if it was pasted into a chat, committed to git, put in a
ticket, shown in a screenshot or sent over IM.

1. **Revoke it first**, at the provider. Investigate afterwards.
2. Create a replacement and save it: `bpctl setup acme` (or
   `bpctl cf-token add acme` for the Cloudflare token alone).
3. Check `~/.hellobp/audit.jsonl` and the provider's own logs for changes you
   didn't make.
4. Tell whoever owns the account.

Chat transcripts keep pasted text in plain form (Claude Code:
`~/.claude/projects/…/*.jsonl`; Doubao Work keeps its own). Deleting them
reduces exposure, but only revoking the secret fixes a leak.

---

## Quick reference

| Task | Command | Who runs it |
|---|---|---|
| Save an account (keys and token) | `bpctl setup acme` | you |
| Check an account and a zone's permissions | `bpctl setup --check acme --zone example.com` | you or the agent |
| Show the account in use, masked | `bpctl whoami --config ~/.hellobp/acme.json` | you or the agent |
| List saved Cloudflare tokens | `bpctl cf-token list --check` | you or the agent |
| Add or replace a Cloudflare token | `bpctl cf-token add acme` | you |
| Lock / unlock Cloudflare writes | `bpctl cf-token lock acme` / `bpctl cf-token unlock acme` | you |
| Lock / unlock the CLI to the connector | `bpctl setup --lock-cli acme` / `bpctl setup --unlock-cli acme` | you |
| Print the connector's fields (no secrets) | `bpctl setup --connector acme` | you |
| See what changed | `tail -n 20 ~/.hellobp/audit.jsonl` | you |
| Retire an account | `bpctl cf-token remove acme`, `rm ~/.hellobp/acme.json`, then revoke at both providers | you |

**Rule of thumb:** tell the agent the account's *name*, never its secrets.
