---
description: See what would migrate from a Cloudflare zone to BytePlus, and what wouldn't and why — creates nothing
argument-hint: "<zone> <account>"
---

Assess with the **hellobp2-migrate** skill, in **assess** mode. Arguments:
`$ARGUMENTS` — the Cloudflare zone, then the HelloBP account name. Pass
`--config ~/.hellobp/<account>.json --cf-profile <account>` to every
`bpctl migrate` and `bpctl call`.

Run checkpoint 1, extract (`bpctl migrate extract`), draft (`bpctl migrate
draft`), decide every item, check (`bpctl migrate check`, until clean) and
preview exactly as for a migration, then
`bpctl migrate report migration/<zone>` and stop. Nothing is created on
BytePlus or Cloudflare: never pass `--live`.

Show the report (`report.html` in `migration/<zone>/`) — the one just rendered,
never an earlier one or anything in `archive/` — and summarize it in a few lines: hosts in scope, what will migrate 1:1, what is approximate, what
won't migrate and why, and which BytePlus feature flags to ask for. End by
saying that `/hellobp2:migrate <zone> <account>` runs it: it reads the zone
again and keeps this plan only if nothing on Cloudflare or BytePlus has changed.
