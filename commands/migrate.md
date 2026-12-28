---
description: Migrate a Cloudflare zone's configuration to BytePlus in one run, with one approval, and publish the results report
argument-hint: "<zone> <account>"
---

Migrate with the **hellobp2-migrate** skill, in **migrate** mode. Arguments:
`$ARGUMENTS` — the Cloudflare zone, then the HelloBP account name (from
`bpctl setup`). If either is missing, ask for it once, then don't stop again
until the approval.

Follow the skill's "The run" section exactly:

1. Checkpoint 1: `bpctl setup --check <account> --zone <zone>`; if it isn't
   ready, stop and tell the user to run `bpctl setup <account>` in their
   terminal. If it lists areas it can't read, tell the user which permission
   to add and that those areas will be reported "not read" — then carry on.
2. Extract with `bpctl migrate extract migration/<zone> --zone <zone>`. If it
   says the plan is kept (nothing changed since an assessment), go straight to
   the check. Otherwise draft (`bpctl migrate draft migration/<zone>`), decide
   every item and write `plan/steps.json` and `plan/payloads/`, run
   `bpctl migrate check migration/<zone>` and fix what it lists until it is
   clean, preview with `bpctl migrate apply migration/<zone>`, render the assessment
   with `bpctl migrate report migration/<zone>` — without asking questions the
   skill's defaults answer.
3. Checkpoint 2: one short summary and one question: "Run the migration now?"
4. On yes: one `bpctl migrate apply migration/<zone> --config … --live`, in the
   background. Nothing else live.
5. Finish with `report.html` and a few lines: live, approximate, not migrated
   and why, and what is left for the user.
