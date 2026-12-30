---
description: Remove everything a HelloBP migration created on BytePlus (destructive; asks once, with the full list)
argument-hint: "<zone> <account>"
---

`$ARGUMENTS` is the zone and the HelloBP account. Remove **only** what this
migration created — the ids in `migration/<zone>/run/` — never anything else on
the account. Pass `--config ~/.hellobp/<account>.json --cf-profile <account>`
to every `bpctl` command. If bpctl says the account is locked to the connector,
stop and tell the user to run `bpctl setup --unlock-cli <account>` in their own
terminal, and `bpctl setup --lock-cli <account>` again afterwards.

1. Build `migration/<zone>/teardown/plan/steps.json` in the order the
   `hellobp2` skill's gotchas give under "Tearing down" (WAF
   rules, IP groups, WAF domains, stop then delete CDN domains, then
   templates), using the ids from the live run's results. Add a `wait` step
   for each stopped domain to reach `offline` before its delete, polling
   `DescribeCdnConfig {Domain}` → `Result.DomainConfig.Status` (not
   `ListCdnDomains`, which matches names loosely). Write a `report.json`
   listing what will be removed.
2. Preview: `bpctl migrate apply migration/<zone>/teardown --allow-destructive`.
3. Show the user the exact list (counts per type, and the domain names) and say
   that it is permanent. Certificates from the Certificate Service can't be
   deleted by API: say they stay, and where to delete them in the console.
4. Only on a clear yes, run it with `--allow-destructive --live`, then report
   what was removed and what was left.
5. The certificate validation TXT records the migration added in Cloudflare
   (listed in `report.md` under "DNS records added in Cloudflare") are not part
   of this. Offer to delete them separately, each with its own yes
   (`bpctl cf delete /zones/<zone id>/dns_records/<record id> --cf-profile <account> --live`).
