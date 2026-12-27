---
description: Remove everything a HelloBP migration created on BytePlus (destructive; asks once, with the full list)
argument-hint: "<zone> <account>"
---

`$ARGUMENTS` is the zone and the HelloBP account. Remove **only** what this
migration created — the ids in `migration/<zone>/run/` — never anything else on
the account.

1. Build `migration/<zone>/teardown/plan/steps.json` in the order the
   `hellobp2` skill's gotchas give under "Tearing down" (Edge Functions, WAF
   rules, IP groups, WAF domains, stop then delete CDN domains, then
   templates), using the ids from the live run's results. Add a `wait` step
   for each stopped domain to reach `offline` before its delete. Write a
   `report.json` listing what will be removed.
2. Preview: `bpctl migrate apply migration/<zone>/teardown --allow-destructive`.
3. Show the user the exact list (counts per type, and the domain names) and say
   that it is permanent. Certificates from the Certificate Service can't be
   deleted by API: say they stay, and where to delete them in the console.
4. Only on a clear yes, run it with `--allow-destructive --live`, then report
   what was removed and what was left.
