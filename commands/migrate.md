---
description: Migrate a Cloudflare zone's configuration to BytePlus in one run, with one approval, and publish the results report
argument-hint: "<zone> <account>"
---

Migrate with the **hellobp2-migrate** skill, in **migrate** mode. Arguments:
`$ARGUMENTS` — the Cloudflare zone, then the HelloBP account name (from
`bpctl setup`). If either is missing, ask for it once, then don't stop again
until the approval. Every `bpctl migrate` and `bpctl call` below takes
`--config ~/.hellobp/<account>.json --cf-profile <account>`, so the right
customer's keys and token are used even when several are saved.

Follow the skill's "The run" section exactly:

1. Checkpoint 1: `bpctl setup --check <account> --zone <zone>`; if it isn't
   ready, stop and tell the user to run `bpctl setup <account>` in their
   terminal. If it lists areas it can't read, tell the user which permission
   to add and that those areas will be reported "not read" — then carry on.
2. Extract with `bpctl migrate extract migration/<zone> --zone <zone> --config … --cf-profile …`. If it
   says the plan is kept (nothing changed since an assessment), go straight to
   the check. Otherwise draft (`bpctl migrate draft migration/<zone>`), decide
   every item and write `plan/steps.json` and `plan/payloads/`, run
   `bpctl migrate check migration/<zone>` and fix what it lists until it is
   clean, preview with `bpctl migrate apply migration/<zone> --config … --cf-profile …`, render the assessment
   with `bpctl migrate report migration/<zone>` — without asking questions the
   skill's defaults answer.
3. Checkpoint 2: one short summary and one question: "Run the migration now?"
   The summary includes how long it will take: the preview's `timeline.say`
   (a certificate 12–25 min, WAF onboarding 2–15 min while the domains deploy).
4. On yes: one `bpctl migrate apply migration/<zone> --config … --cf-profile … --live`, in the
   background. Nothing else live. Tell the user they can ask for an update at
   any time ("How is it going?", "What's left?", "Did anything fail?") and
   answer with `bpctl migrate status migration/<zone>`. While it runs, tell the user when a slow part
   starts (the log's `── <part>: usually …` lines), so a long wait doesn't look
   like a hang.
5. Finish with `report.html` and a few lines: configured on BytePlus, approximate, not migrated
   and why, and what is left for the user.
