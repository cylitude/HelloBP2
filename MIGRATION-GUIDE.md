# Migrating a zone with HelloBP — the operator's guide

For whoever runs a Cloudflare → BytePlus migration: a partner doing it for a
customer, or the customer themselves. It covers what to prepare, the few
messages to send the agent, what you'll see at each step, and what to do when
something stops. Setup (installing, keys, connecting the agent) is in the
[README](README.md#set-up--any-agent); Doubao Work's connector form is in
[DOUBAO.md](DOUBAO.md).

Throughout, the zone is `example.com`, the account is `acme` and the connector
is `hellobp2-acme`: use your own names.

> **HelloBP copies configuration, not traffic.** Origins stay where they are,
> Cloudflare stays authoritative for DNS, and no record that carries traffic is
> changed. The only DNS change a migration makes is a TXT record per free
> certificate, to prove the domain is yours. Moving traffic (the cutover) is a
> separate decision, made after you've tested the BytePlus edge.

---

## 1. Before you start — 10 minutes that save an afternoon

Each item below stopped a real migration once. `bpctl setup --check acme --zone
example.com` checks the first two for you.

| Check | Why | How |
|---|---|---|
| **The Cloudflare token can edit DNS** for the zone, not just read it | each free certificate is validated with a TXT record; a read-only token fails at that step with `Authentication error (10000)` | the token needs **Zone → DNS → Edit**, plus the Read permissions in the README. Edit the token in Cloudflare (My Profile → API Tokens); its value doesn't change |
| **The BytePlus keys work** | everything else depends on them | `bpctl setup --check acme` |
| **The BytePlus account has the features the zone needs** | some delivery-policy fields (origin path rewrite, conditional origins, …) are switched on per account by BytePlus | the preview lists any that are off; ask BytePlus to enable them, or accept them as not migrated |
| **No host is already on BytePlus** from an earlier attempt | a domain can only be added once | the preview lists them; remove leftovers with teardown, or keep them out of the plan |
| **You know which hosts stay on Cloudflare**, and why | some protections have no BytePlus equivalent (mTLS, Cloudflare Access, a block on a missing header); migrating such a host would weaken it | the assessment names them; tell the agent to keep them out (§3) |
| **WAF billing is understood** | putting a domain behind BytePlus WAF is billed | the preview lists the WAF onboarding step |
| **The connector may make changes** (MCP apps only) | a preview-only connector can assess but never migrate | add `--allow-live` for the migration window; remove it afterwards |
| **The agent uses a strong model** for the assessment and plan | the checker keeps any model from dropping or widening config, but how faithfully each feature is mapped depends on the model ([README](README.md#model-choice-matters-to-a-point)) | pick the strongest model the agent offers; read the report's Approximate and Not migrated sections before approving |

---

## 2. The whole migration in four messages

With the connector (Doubao Work, Claude Desktop, any MCP app), paste these.
`bpctl setup --connector acme` prints the same prompts with your connector's
name filled in. Replace `<zone>` and send.

| Step | Message | Claude Code | Terminal agents (Codex, Cursor, …) |
|---|---|---|---|
| 1. Check | **Check the connector** below | `/hellobp2:setup acme` | *Use HelloBP to check account acme is ready to migrate example.com.* |
| 2. Assess | **Assess a zone** | `/hellobp2:assess example.com acme` | *Use HelloBP to assess example.com for BytePlus account acme. Don't change anything.* |
| 3. Migrate | **Migrate a zone**, or **Migrate, keeping a host on Cloudflare** | `/hellobp2:migrate example.com acme` | *Use HelloBP to migrate example.com to BytePlus with account acme.* |
| 4. Finish | **Check and report** | `/hellobp2:verify example.com acme` then `/hellobp2:report example.com` | *Use HelloBP to verify the example.com migration and show me the report.* |

Two more for when you need them: **How is it going?** and **Resume after a
failure**.

### The connector prompts

<!-- prompts:start — generated from bpctl's `connector_prompts`; a test keeps them identical -->

**Check the connector**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Call hellobp_status and tell me which BytePlus account and Cloudflare token it uses and whether it may make changes.
```

**Assess a zone (changes nothing)**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Start with hellobp_status. Assess <zone> for a migration to BytePlus without changing anything: migration_extract, migration_draft, decide every item from the playbook, migration_check until it is clean, then migration_preview, then migration_report. Show me the report.
```

**Migrate a zone**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Start with hellobp_status. Migrate <zone>'s configuration to BytePlus: migration_extract, migration_draft, decide every item from the playbook, migration_check until it is clean, then migration_preview. Origins stay where they are and DNS stays on Cloudflare: no cutover. Fix anything the preview's preflight lists. Show me what it will create, what may be billed (WAF), any DNS validation records it will add and how long each part will take, and ask me once before migration_apply. Then follow the run with migration_status (wait_s 45), show me its digest as it changes — tell me when a slow part (certificates, WAF) starts and how long it usually takes — and finish with migration_verify and migration_report. When it starts, remind me I can ask you for an update at any time.
```

**Migrate, keeping a host on Cloudflare**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Start with hellobp_status. Migrate <zone>'s configuration to BytePlus, but keep <host> on Cloudflare because <reason>: migration_extract, migration_draft, decide every item from the playbook, migration_check until it is clean, then migration_preview, taking <host> out with migration_hold_hosts before the check. Origins stay where they are and DNS stays on Cloudflare: no cutover. Fix anything the preview's preflight lists. Show me what it will create, what may be billed (WAF), any DNS validation records it will add and how long each part will take, and ask me once before migration_apply. Then follow the run with migration_status (wait_s 45), show me its digest as it changes — tell me when a slow part (certificates, WAF) starts and how long it usually takes — and finish with migration_verify and migration_report. When it starts, remind me I can ask you for an update at any time.
```

**How is it going?**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). How is the <zone> migration going? Call migration_status now (wait_s 0) and show me its digest: which part it's in, how long that usually takes, and what's left. For each failed step, tell me its fix in plain words.
```

**Resume after a failure**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Resume the <zone> migration. Don't re-extract or redraft. For each failed step in migration_status, tell me its fix in plain words and do the part that's yours; never create a made_but_differs step again (migration_verify clears it if it matches). Then migration_check and migration_preview, show me what will run, and after my yes migration_apply with retry_failed: true.
```

**Check and report**

```text
Use only the hellobp2-acme connector's tools (no shell, no other skill, no console). Run migration_verify for <zone>, then migration_report. Show me the report and any drift, and keep planned exclusions apart from failures. Don't change anything.
```

<!-- prompts:end -->

Why they're worded like this: each one names the connector and its tools, so
the agent doesn't go looking for a skill to install, open the BytePlus console
or run commands in a shell, which agents did in testing when asked loosely.
Starting with `hellobp_status` shows you which account and token are in use
before anything else happens.

---

## 3. What you'll see at each step

**Check** — the account (masked), the Cloudflare token in use, and whether the
connector may make changes. If it says preview-only, the assessment works but
the migration can't.

**Assess** — takes a few minutes and creates nothing. The agent reads the whole
zone in one call, writes a plan, and checks it until nothing is left out. You
get a report with four groups:

| Group | Means |
|---|---|
| **Migrated** | BytePlus will do the same thing |
| **Approximate** | the closest BytePlus equivalent, with what differs written next to it. Rules in BytePlus's Rules Engine stay here until they've been tested at the edge |
| **Not migrated** | no equivalent, out of scope (Workers, Pages, DNS hosting) or kept on Cloudflare by your choice — each with the reason |
| **Already on BytePlus** | nothing to do |

Read the not-migrated list and decide whether any host should stay on
Cloudflare. If one should, use the **keeping a host on Cloudflare** prompt: the
host is then taken out of every step, including shared ones like WAF
onboarding, and the report says it stayed by your choice.

**Migrate** — the agent builds and previews the plan, and the preview runs a
**preflight**: the Cloudflare token's permissions, hosts already on BytePlus,
account features that are off, WAF steps without a region. Anything it finds
comes with the fix, and the run won't start until it's clean. Then you get
**one** question. Before you answer yes, be able to say:

1. What will be created, and what will be billed? (domains, policies,
   certificates, WAF onboarding)
2. Which hosts are *not* being created, and why?
3. Which DNS records will be added? (one TXT per certificate)
4. Is anything approximate that matters to this customer?

**While it runs** — the CDN part is quick; the waiting isn't. The preview
(and the assessment report) gives this plan's own estimate, part by part.
Typically:

| Part | Usually | Why |
|---|---|---|
| Certificates: ordered, validation records added | under a minute | |
| CDN setup — policies and domains | 1–2 min | about 1–2 s per step |
| **Certificates: waiting to be issued** | **12–25 min** each | the certificate authority checks the TXT record; nothing to do but wait |
| HTTPS, Rules Engine | under a minute each | |
| **WAF onboarding** | **2–15 min** | it waits until the CDN domains have finished deploying their new settings; sent earlier, BytePlus refuses it |
| WAF rules | 2–5 min | about 3 s per rule: paced, and each one read back |

So a zone of about 10 hosts usually takes 20–50 minutes, and for most of it
the run looks idle. **It isn't stuck.** The run says which part it's in and how
long that usually takes; your computer shows a notification when a slow part
starts, when a certificate is issued, at the first failure, and when the run
ends (`HELLOBP_NOTIFY=0` turns them off). The agent shows a three-line digest —
done, now (with the part and its usual time), next. Only if a part runs well
past its usual time is something wrong: the run times out on its own and the
failure says what to do.

**Ask the agent any time.** The run carries on in the background on your
computer, whatever you do in the chat, so you can ask as often as you like and
get an answer straight away:

| Ask | You get |
|---|---|
| *How is it going?* | steps done, the part it's in, how long that usually takes |
| *What's left?* | the parts still to run, and roughly how long |
| *Why is it taking so long?* | which wait it's in (a certificate, WAF onboarding) and its usual time |
| *Did anything fail?* | each failed step, what kind of failure it is and its fix |
| *What has been created so far?* | the steps done, by kind: policies, domains, certificates, WAF rules |

Asking doesn't slow the run down or change anything. (**How is it going?**
above is the same question with the tool spelled out, for an agent that
doesn't pick it up.)

**Finish** — `report.html` and `report.md` in the zone's folder
(`<work-dir>/migration/<zone>/`), and the report in the chat. **"Migrated" means
configured on BytePlus**, not that traffic has moved.

---

## 4. If something fails

The run never stops the whole zone for one bad step: it carries on with
everything that doesn't depend on it, and saves every finished step, so a
resume picks up where it left off. Every failure comes with a **kind** and a
**fix**:

| Kind | Means | You |
|---|---|---|
| `temporary` | BytePlus had a passing problem, or a wait ran out of time | send **Resume** |
| `needs_you` | something only you can change: a token permission, a BytePlus account feature | do what the fix says, then send **Resume** |
| `plan_bug` | BytePlus rejected a field in the plan | send **Resume**; the agent fixes that field first |
| `blocked` | it follows an earlier failure | nothing; it runs again once that one is fixed |
| `made_but_differs` | the change was made, but BytePlus stored it in another form | send **Check and report**: if it means the same thing, verify clears it. It is never created a second time |

Three rules keep a resume clean, and the Resume prompt already says them:

- **Never re-extract or redraft a migration that has started.** The plan and its
  run belong together; HelloBP refuses to re-extract a folder with a live run.
- **Never create a step's object a second time** to make a failure go away:
  check what's on BytePlus first. Verify does this for you.
- **A changed plan needs a new preview and a new yes.**

On a resume, the preview still dry-runs the whole plan, but it also says what
the next run will **actually send**: how many steps are done and won't be sent
again, which failed steps run again, which steps run for the first time, and
which are only read again. Approve that, not the whole plan's count.

If you update HelloBP mid-migration, the run can still be finished: the check
warns that the plan came from the older version and lets it continue.

---

## 5. Lessons from real migrations

What went wrong in testing, and what happens now. Most of these HelloBP now
handles itself; the rest is one action for you.

| You see | What happened | Now |
|---|---|---|
| The agent offers to install a "HelloBP" skill from its store, or opens the BytePlus console sign-in | it looked for HelloBP by name instead of using the connector it already has | decline; send the **connector prompts** above, which name the connector |
| The agent runs `bpctl` or `curl` in a shell | some agents have a shell as well as the connector, and drift to it | lock the account to the connector: `bpctl setup --lock-cli acme` (in Terminal). Shell writes are then refused |
| "Restart the HelloBP connector" | HelloBP was updated while the connector was running | restart it in the app (off, then on) |
| The certificate's validation record "not found" (3001) right after ordering | BytePlus takes a moment to show a new order | HelloBP asks again for about two minutes |
| Cloudflare `Authentication error (10000)` on the TXT record | the token could read DNS but not edit it | the preflight catches it before the run: add **Zone → DNS → Edit** to the token |
| A redirect rejected with `TargetQueryComponents.Empty` | BytePlus needs every redirect to say what happens to the query string | the plan check requires it |
| WAF onboarding `InternalError`, then many WAF rules `Auth Invalid` | onboarding was sent while the domains were still deploying, and the rules depended on it | onboarding waits until every domain is deployed |
| A single-IP WAF rule reported as failed, though it's correct | BytePlus stores a one-address list as a single `ClientIp` | read-back treats the two as the same; verify clears older flags |
| A run that wouldn't stop | the app's process ignored the stop signal | a run stops normally; finished steps are kept |
| The agent stops replying during the run | the app doesn't report on background work by itself | notifications, and the **How is it going?** prompt |
| A host you'd decided to keep on Cloudflare was still in shared steps | marking its item alone left it in WAF onboarding and shared rules | **keeping a host on Cloudflare** prompt (`migration_hold_hosts`) takes it out everywhere |
| An earlier assessment's report shown as if new | an old plan was reused | every assessment starts from a fresh extract; old plans move to `archive/` and are never reused |

---

## 6. After the migration

1. **Test the BytePlus edge before any cutover**: request each host from
   BytePlus directly and compare with Cloudflare (`/hellobp2:edge-test` in Claude
   Code). Run it off any VPN or corporate network that reroutes to Cloudflare.
   Check first what the report marks approximate: redirects and their query
   strings, cache bypass for sessions and checkout, the scope of WAF exceptions.
2. **Delete the certificate validation TXT records** (`_acme-challenge.<zone>`)
   once the certificates are issued; each one's comment says so. Delete them in
   Cloudflare's dashboard (DNS → Records), or ask the agent (a connector needs
   `--allow-destructive` for deletes).
3. **Set the connector back to preview-only**: remove `--allow-live`.
4. **Lock the account again and revoke tokens you no longer need**, in Cloudflare and BytePlus: [CREDENTIALS.md](CREDENTIALS.md) §5 and §7.
5. **Later:** **Check and report** again shows anything changed on BytePlus
   since the run (drift). To remove everything the migration created:
   `/hellobp2:teardown example.com acme` in Claude Code, which asks once, with
   the full list. Teardown runs through the CLI, so an account locked to the
   connector needs `bpctl setup --unlock-cli acme` first (and `--lock-cli`
   after). Certificates stay: delete them in the BytePlus console if needed.
