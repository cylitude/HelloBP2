# The plan files: `steps.json` and `report.json`

A migration ends planning by writing two files into `migration/<zone>/plan/`:

| File | What it is | Read by |
|---|---|---|
| `steps.json` | every BytePlus and Cloudflare write, in order, with how to check it | `bpctl migrate apply` |
| `report.json` | every Cloudflare feature the zone uses, its bucket, and why | `bpctl migrate report` |
| `payloads/NNN-….json` | the large request bodies `steps.json` points at | both |

You write these; bpctl runs and renders them. **Don't send a migration's writes
with `bpctl call --live` one by one** — that is one approval prompt per call.
Put them in `steps.json`, and the single `bpctl migrate apply <dir> --live` is
the one approval for the whole zone.

`bpctl migrate apply <dir>` (no `--live`) first runs `bpctl migrate check`
(coverage against `coverage.json`, sources, steps, and the safety rules — any
error stops it), then previews every write: it catches unknown services, reads where writes were meant, references to
steps that don't exist yet, and payload files that don't parse. `--live`
refuses a plan that hasn't been previewed exactly as it is now.

## `steps.json`

```json
{
  "format": "hellobp-plan/1",
  "zone": "example.com",
  "cloudflare": {"zone_id": "<zone id>", "profile": "<saved token name>"},
  "steps": [ … ]
}
```

Every step has an `id` (unique, string: `"001"`, `"072-dcv"`), a `what` (one
plain line, shown in the progress log and the report), a `stage` (`policies`,
`domains`, `certificates`, `https`, `rules`, `waf`, `cleanup`), and `hosts` when
it is about particular hosts. Then one of three kinds:

| `kind` | Fields | Notes |
|---|---|---|
| `byteplus` (default) | `service`, `action`, `body` or `body_file`, optional `query`, `region` | `region: "byteplus-global"` on every WAF step |
| `cloudflare` | `method`, `path`, `body` or `body_file` | `path` may use `{{zone_id}}` |
| `wait` | `poll` (a read), `until`, optional `fail_if`, `timeout_s` (3600), `interval_s` (60) | polls until `until` holds |

Optional on any step:

| Field | Meaning |
|---|---|
| `readback` | a read to run after the write, and compare: see below |
| `repair` | what to send when the readback differs (WAF bot rules) |
| `pace_s` | seconds to wait after the step (WAF writes: `2`) |

`body_file` is relative to `plan/` and must stay inside the migration folder.

### Placeholders

`{{NNN.path}}` is replaced with a value from step NNN's response, by dotted
path; list items are numbers: `{{072-dcv.Result.domains_to_be_validated.0.value}}`.
A string that is **only** a placeholder keeps the value's type, so
`"IpGroupId": ["{{129.Result.IpGroupId}}"]` sends an integer. `{{zone}}` and
`{{zone_id}}` come from the plan header.

A step may only use steps listed **before** it. A readback or repair may also
use its own step's result (`{{175.Result.Id}}`, the id it just created).

### What happens on failure

- A failed step is recorded with its error and request id; every later step
  that uses its result is **skipped** (a failed policy skips its lock and its
  domains), and everything else carries on.
- Writes are never retried after an ambiguous error: a create that timed out
  may have worked. Reads retry on throttling and internal errors.
- A live run saves progress in `run/state.json`. Running the same command again
  **resumes**: done steps are not sent again. `--retry-failed` re-runs failed
  and skipped steps after you fix the cause; `--only 012,013` runs just those.

### Readbacks

```json
"readback": {
  "service": "cdn", "action": "DescribeServiceTemplate",
  "body": {"TemplateId": "{{003.Result.TemplateId}}"},
  "select": {"path": "Data", "match": {"Id": "{{003.Result.Id}}"}},
  "expect": "sent",
  "ignore": ["Host"]
}
```

The answer's `Result` is compared with what was sent (`expect: "sent"`, the
default) or with an explicit `expect` object. **Containment, not equality:**
every field sent must come back with the same value; extra fields and default
values are fine; list items may come back in any order; JSON held in strings
(the Rules Engine `Rule`) is compared parsed. `select` picks one item out of a
list (`path` relative to `Result`; `*` walks every item: `Data.*.RuleGroup.*.Rules`).
`ignore` names fields the list doesn't echo back.

A mismatch fails the step, unless it has a `repair`, which is sent (the original
body plus `extra`) and read back again, up to twice.

## Step templates

Copy these. Every readback below was checked against real BytePlus answers.

### Encryption policy

```json
{"id": "001", "stage": "policies", "what": "Create the encryption policy",
 "service": "cdn", "action": "CreateCipherTemplate", "body_file": "payloads/001-cipher.json",
 "readback": {"service": "cdn", "action": "DescribeCipherTemplate",
              "body": {"TemplateId": "{{001.Result.TemplateId}}"}}},
{"id": "002", "stage": "policies", "what": "Lock the encryption policy",
 "service": "cdn", "action": "LockTemplate", "body": {"TemplateId": "{{001.Result.TemplateId}}"}}
```

### One delivery policy and its domains

```json
{"id": "003", "stage": "policies", "what": "Create the delivery policy for www", "hosts": ["www.example.com"],
 "service": "cdn", "action": "CreateServiceTemplate", "body_file": "payloads/003-policy-www.json",
 "readback": {"service": "cdn", "action": "DescribeServiceTemplate",
              "body": {"TemplateId": "{{003.Result.TemplateId}}"}}},
{"id": "004", "stage": "policies", "what": "Lock it", "service": "cdn", "action": "LockTemplate",
 "body": {"TemplateId": "{{003.Result.TemplateId}}"}},
{"id": "005", "stage": "domains", "what": "Add www.example.com", "hosts": ["www.example.com"],
 "service": "cdn", "action": "AddTemplateDomain",
 "body": {"Domain": "www.example.com", "ServiceTemplateId": "{{003.Result.TemplateId}}",
          "ServiceRegion": "outside_chinese_mainland", "HTTPSSwitch": "off"}}
```

### A certificate, validated through Cloudflare DNS

```json
{"id": "072", "stage": "certificates", "what": "Order *.example.com",
 "service": "certificate", "action": "CertificateAddFreeInstance", "body_file": "payloads/072-cert.json"},
{"id": "072-dcv", "stage": "certificates", "what": "Get its validation record",
 "service": "certificate", "action": "CertificateGetDcvParam", "query": {"instance_id": "{{072.Result}}"}},
{"id": "075", "stage": "certificates", "what": "Publish the validation record in Cloudflare",
 "kind": "cloudflare", "method": "POST", "path": "/zones/{{zone_id}}/dns_records",
 "body": {"type": "TXT", "name": "{{072-dcv.Result.domains_to_be_validated.0.validation_domain}}",
          "content": "{{072-dcv.Result.domains_to_be_validated.0.value}}", "ttl": 60,
          "comment": "BytePlus certificate validation (HelloBP); safe to delete once issued"}},
{"id": "075-wait", "stage": "certificates", "what": "Wait for *.example.com to be issued", "kind": "wait",
 "poll": {"service": "certificate", "action": "CertificateGetInstance", "query": {"instance_id": "{{072.Result}}"}},
 "until": {"path": "Result.content.0.order_status", "equals": 300},
 "timeout_s": 3600, "interval_s": 60}
```

Put the orders and their records **before** the policies, and the waits
**after** them: certificates issue while the policies are built (a wildcard
takes about 20 minutes). One validation record per name in
`domains_to_be_validated` — a certificate for several names needs one step per
index (`.0.`, `.1.`, …).

### HTTPS on: bind the certificate and the encryption policy

```json
{"id": "078", "stage": "https", "what": "HTTPS on for www", "hosts": ["www.example.com"],
 "service": "cdn", "action": "UpdateTemplateDomain",
 "body": {"Domains": ["www.example.com"], "ServiceTemplateId": "{{003.Result.TemplateId}}",
          "CipherTemplateId": "{{001.Result.TemplateId}}", "CertId": "{{072.Result}}",
          "HTTPSSwitch": "on", "ServiceRegion": "outside_chinese_mainland"}}
```

After the wait steps. This call replaces the domain's whole binding, so the
Rules Engine binding comes **after** it and repeats every id.

### Rules Engine (one template per domain, only when a policy field can't do it)

Use `bpctl migrate rules` / `migration_add_to_rules_engine` rather than writing
these steps: it writes exactly this, adds to the host's template if it already
has one (at most 10 rules), and copies the host's HTTPS binding into the attach
step. `check` refuses a second Rules Engine binding for the same host and a
binding that would turn HTTPS off.

```json
{"id": "101", "stage": "rules", "what": "Create the Rules Engine rules for www", "hosts": ["www.example.com"],
 "service": "cdn", "action": "CreateRuleEngineTemplate", "body_file": "payloads/101-rules-www.json",
 "readback": {"service": "cdn", "action": "DescribeRuleEngineTemplate",
              "body": {"TemplateId": "{{101.Result.TemplateId}}"}}},
{"id": "102", "stage": "rules", "what": "Lock them", "service": "cdn", "action": "LockTemplate",
 "body": {"TemplateId": "{{101.Result.TemplateId}}"}},
{"id": "103", "stage": "rules", "what": "Attach them to www", "hosts": ["www.example.com"],
 "service": "cdn", "action": "UpdateTemplateDomain",
 "body": {"Domains": ["www.example.com"], "ServiceTemplateId": "{{003.Result.TemplateId}}",
          "CipherTemplateId": "{{001.Result.TemplateId}}", "CertId": "{{072.Result}}",
          "RuleTemplateIds": ["{{101.Result.TemplateId}}"],
          "HTTPSSwitch": "on", "ServiceRegion": "outside_chinese_mainland"}}
```

### WAF

Every WAF step has `"region": "byteplus-global"` and `"pace_s": 2`.

```json
{"id": "128", "stage": "waf", "what": "Put the CDN domains behind WAF", "region": "byteplus-global",
 "service": "waf", "action": "CreateVolcWafServicesByBytePlusCDN", "body_file": "payloads/128-waf-onboard.json"},
{"id": "129", "stage": "waf", "what": "IP group cfblock1", "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "AddIpGroup", "body": {"Name": "cfblock1", "AddType": "List", "IpList": ["192.0.2.0/24"]},
 "readback": {"service": "waf", "action": "ListAllIpGroups", "region": "byteplus-global",
              "body": {"Page": 1, "PageSize": 100},
              "select": {"path": "IpGroupList", "match": {"IpGroupId": "{{129.Result.IpGroupId}}"}},
              "expect": {"Name": "cfblock1", "IpCount": 1}}},
{"id": "132", "stage": "waf", "what": "Block the listed IPs", "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "CreateAclRule", "body_file": "payloads/132-acl-block.json",
 "readback": {"service": "waf", "action": "ListAclRule", "region": "byteplus-global",
              "body": {"AclType": "Block", "Page": 1, "PageSize": 100},
              "select": {"path": "Rules", "match": {"ID": "{{132.Result.Id}}"}}, "ignore": ["AclType"]}},
{"id": "175", "stage": "waf", "what": "Bot rule: challenge /login on www", "hosts": ["www.example.com"],
 "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "CreateCustomBotConfig", "body_file": "payloads/175-bot-www-login.json",
 "readback": {"service": "waf", "action": "ListCustomBotConfig", "region": "byteplus-global",
              "body": {"Host": "www.example.com", "Page": 1, "PageSize": 100},
              "select": {"path": "Data", "match": {"Id": "{{175.Result.Id}}"}}, "ignore": ["Host"]},
 "repair": {"service": "waf", "action": "UpdateCustomBotConfig", "region": "byteplus-global",
            "extra": {"Id": "{{175.Result.Id}}"}}},
{"id": "215", "stage": "waf", "what": "Rate limit /login on www", "hosts": ["www.example.com"],
 "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "CreateCCRule", "body_file": "payloads/215-cc-www-login.json",
 "readback": {"service": "waf", "action": "ListCCRule", "region": "byteplus-global",
              "body": {"Host": "www.example.com", "Page": 1, "PageSize": 100},
              "select": {"path": "Data.*.RuleGroup.*.Rules", "match": {"Id": "{{215.Result.Id}}"}}}},
{"id": "230", "stage": "waf", "what": "Managed rules on www: normal, block", "hosts": ["www.example.com"],
 "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "UpdateVulnerabilityConfig",
 "body": {"Host": "www.example.com", "RuleMode": "normal", "Action": "block",
          "AdvanceConfig": {"AutoTraversal": {"Enable": false}, "FreqScan": {"Enable": false}}},
 "readback": {"service": "waf", "action": "GetVulnerabilityConfig", "region": "byteplus-global",
              "body": {"Host": "www.example.com"}, "expect": {"RuleMode": "normal", "Action": "block"}}},
{"id": "231", "stage": "waf", "what": "Switch on www's WAF modules", "hosts": ["www.example.com"],
 "region": "byteplus-global", "pace_s": 2,
 "service": "waf", "action": "UpdateWafServiceControl",
 "body": {"Host": "www.example.com", "WafEnable": 1, "CustomBotEnable": 1},
 "readback": {"service": "waf", "action": "ListDomain", "region": "byteplus-global",
              "body": {"Domain": "www.example.com", "Page": 1, "PageSize": 5, "Region": "byteplus-global"},
              "select": {"path": "Data", "match": {"Domain": "www.example.com"}},
              "expect": {"WafEnable": 1, "CustomBotEnable": 1}}}
```

Put each host's `UpdateWafServiceControl` **after** its WAF rules: it turns on
exactly the modules that host has rules in (waf.md, "Switch on the modules").
`CustomBotEnable` starts off, so without this step the host's bot and challenge
rules are stored but don't run.

`expect` for an IP group is its name and the number of entries you sent:
`ListAllIpGroups` returns a count, not the list. **Every bot rule gets the
`repair`** — BytePlus stores about 8% of them with a condition swapped
(waf.md, "Writing bot rules safely"); the readback catches it and the repair
fixes it.

### Cleanup: remove the validation records

```json
{"id": "300", "stage": "cleanup", "what": "Delete the *.example.com validation record",
 "kind": "cloudflare", "method": "DELETE", "path": "/zones/{{zone_id}}/dns_records/{{075.result.id}}"}
```

A `DELETE` is destructive, so a plan with cleanup steps needs
`--allow-destructive`. Leave cleanup out of the migration plan and offer it as a
follow-up `cleanup/` plan, or list the records in the report for the user.
Never delete a record this migration didn't create.

## `report.json`

`bpctl migrate draft` (`migration_draft`) writes the fixed-rule part of
`steps.json` and `payloads/` (certificates, encryption policy, one delivery
policy per host, domains, HTTPS, WAF onboarding — step ids `c01`, `enc`,
`p-<host>`, `d-<host>`, `h-<host>`, `waf-on`) and decides the items they
carry. It also decides, the same way for every model: redirects whose scope is
only a host and/or one path test (an exact path into the policy's
`RedirectionRewrite`; a whole host, prefix or wildcard into the host's Rules
Engine template, `r-<host>`), zone-wide and per-host header rules that set a
fixed value or remove a header, the managed transforms with a fixed mapping,
and Cloudflare-only products and settings (not migrated, with the reason). Add
a host-scoped rule to its hosts' policies with `bpctl migrate policy`
(`migration_add_to_policy`), a Rules Engine rule with `bpctl migrate rules`
(`migration_add_to_rules_engine`, which keeps one template per host and its
binding), and WAF steps after the drafted ones. It also starts this file for you: one item
per unit in `coverage.json` and per switched-on setting, each with
`"status": "todo"` and a `ref`. Replace every todo with your decision, keeping
the `ref` — by editing the file or with `bpctl migrate update` /
`migration_update`, which accept exactly the item fields below. You may merge
several units into one item (list every ref in `cloudflare_refs`) or split one
into several. `check` refuses the plan while any item is still todo.

```json
{
  "format": "hellobp-report/1",
  "zone": "example.com",
  "source": "Cloudflare zone example.com (Free plan)",
  "target": "BytePlus account acme",
  "warnings": ["Authenticated Origin Pulls is on: the origin will refuse BytePlus until it allows it"],
  "hosts": [
    {"host": "www.example.com", "origin": "203.0.113.10", "policy": "policy-www", "steps": ["003", "005", "078"]}
  ],
  "items": [
    {"feature": "Always Use HTTPS", "hosts": ["all"], "status": "migrated",
     "cloudflare": "on", "byteplus": "HTTPS.ForcedRedirect 301", "steps": ["001"],
     "cloudflare_refs": ["always_use_https"]},
    {"feature": "Managed challenge on /login", "hosts": ["www.example.com"], "status": "approximate",
     "byteplus": "WAF bot rule, JS challenge", "differs": "JS challenge instead of a managed challenge; verified bots are not exempt",
     "steps": ["175"]},
    {"feature": "Vary: Origin on CORS responses", "hosts": ["api.example.com"], "status": "not_migrated",
     "reason": "out_of_scope",
     "why": "BytePlus header actions only set or delete; appending Vary needs custom code (an Edge Function), which HelloBP doesn't migrate",
     "action": "write an Edge Function yourself if this matters"},
    {"feature": "Origin path rewrite /api → /v2", "hosts": ["api.example.com"], "status": "not_migrated",
     "reason": "flag_off", "flag": "OriginPathRewrite",
     "why": "the account doesn't have OriginPathRewrite", "action": "ask BytePlus to switch on OriginPathRewrite"},
    {"feature": "Waiting Room", "status": "not_migrated", "reason": "cloudflare_only",
     "why": "no BytePlus product", "action": "none"}
  ],
  "account_requests": [{"flag": "OriginPathRewrite", "unlocks": "origin path rewrites on api.example.com"}],
  "stays_on_cloudflare": ["DNS (120 records)", "Email Routing", "DNSSEC"]
}
```

| Field | Rule |
|---|---|
| `status` | `migrated` (1:1), `approximate`, or `not_migrated` |
| `reason` | for `not_migrated`: `no_equivalent`, `flag_off` (with `flag`), `needs_person`, `cloudflare_only`, `out_of_scope`, `not_read`, `already_there` |
| `steps` | the step ids that carry this item. **Always fill it** for migrated and approximate items — except a migrated item that needs no BytePlus change at all (a rule switching off a feature BytePlus doesn't have), which says `"byteplus": "nothing to set — …"`: if any of them fails live, the report moves the item to *Not migrated — failed* with the error |
| `hosts` | `["all"]`, or the host names |
| `cloudflare_refs` | what this item came from on Cloudflare, so a customer can trace every rule: the `ref` from `coverage.json` (a rule's id), or the rule's own `description`, the setting name (`min_tls_version`), the list or record name. Fill it for every item; together the items must cite every unit in `coverage.json` |
| `why`, `action` | plain words for the customer: why it didn't move, and what to do about it |

One item per feature **per distinct outcome**: "HSTS on all hosts" is one item;
a rule that carried on three hosts and failed on a fourth is two. Every feature
from the coverage list (mapping.md) goes in exactly one item, including every
section that could not be read (`not_read`, never left out).

`bpctl migrate report <dir>` writes `report.html` and `report.md` from these.
Before a live run the page is an assessment ("will migrate"); after it, it shows
what actually happened.
