---
description: Request each migrated host from BytePlus directly and compare with Cloudflare (run it off any network that reroutes to Cloudflare)
argument-hint: "<zone> <account>"
---

`$ARGUMENTS` is the zone and the HelloBP account. For each host in
`migration/<zone>/plan/report.json` whose result is live:

1. Find its BytePlus CNAME (`bpctl call cdn ListCdnDomains --all --config …`)
   and one IP for it (`dig +short <cname>`). **Check the IP is really
   BytePlus's** before using it: `bpctl call cdn DescribeIPInfo --body
   '{"IP":"<ip>"}' --config …` must return `"CdnIp": true`. Some networks
   answer BytePlus names with their own addresses; if every IP comes back
   `false`, say the network is rerouting, and ask the user for a known edge IP
   (one `DescribeIPInfo` confirms) or to run the test from another network.
2. Request the host through BytePlus without touching DNS:
   `curl -sS -o /dev/null -D - --resolve <host>:443:<ip> https://<host>/` and
   the same over port 80, plus the paths the report names (redirects, blocked
   paths, cached files).
3. Compare with Cloudflare (`curl -sS -o /dev/null -D - https://<host>/`):
   status code, `Location`, cache and security headers.

Report a short table per host: matches, differs (and how), or failed (and the
error). If an answer through a confirmed BytePlus IP still has a `cf-ray`
header, the network is intercepting the connection itself: ask the user to run
it from another network. Reads only — change nothing.
