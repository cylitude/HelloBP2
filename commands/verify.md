---
description: Check that what a migration created on BytePlus still matches what was sent (read-only drift check)
argument-hint: "<zone> <account>"
---

`$ARGUMENTS` is the zone and the HelloBP account. Run, read-only:

```bash
bpctl migrate verify migration/<zone> --config ~/.hellobp/<account>.json
```

It re-reads every object the live run created and compares it with what was
sent. Report: how many objects were checked, every one that drifted (with its
differences — usually a change made in the console since), and any that could
not be read. Change nothing; offer to plan a fix if something drifted.
