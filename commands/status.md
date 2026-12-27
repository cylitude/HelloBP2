---
description: Where a HelloBP migration got to — done, failed and remaining steps
argument-hint: "<zone>"
---

Run `bpctl migrate status migration/$ARGUMENTS` (read-only) and tell the user,
in a few lines, how many steps are done, failed or skipped, and why the failed
ones failed (quote the error and request id). If the plan changed since the
run (`plan_changed_since_run`), say so.

If the run stopped part-way, explain that the same `bpctl migrate apply … --live`
command resumes it without resending finished steps, and offer to fix the
failed steps first. Don't re-run anything live without the user's yes.
