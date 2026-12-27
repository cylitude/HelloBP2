---
description: Get a customer's BytePlus keys and Cloudflare token ready for HelloBP (checks them; you type the secrets in your own terminal)
argument-hint: "<account name>"
---

Get HelloBP ready for account `$ARGUMENTS`.

1. If an account name was given, run the read-only check:
   `bpctl setup --check $ARGUMENTS` (add `--cf-profile <name>` if the user said
   their Cloudflare token is saved under another name, and `--zone <zone>` if
   they named the zone they'll migrate: it then lists any Cloudflare area the
   token can't read, with the permission to add).
2. If it reports ready, say so in two lines: BytePlus signing works, which
   feature flags are off, and which Cloudflare zones the token can migrate.
   Then suggest `/hellobp2:assess <zone> <account>` or `/hellobp2:migrate <zone> <account>`.
3. If it isn't ready, or no name was given, tell the user to run this in
   their own terminal (it asks for the keys there, hidden):

   ```bash
   bpctl setup <account name>
   ```

   Never ask for a key or token in the chat, and never run `bpctl setup`
   without `--check` yourself: it needs the user at a terminal.
