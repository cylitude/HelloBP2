# Stage 4 — Certificates

Issue free DV certificates, validate them through DNS, and deploy them to CDN
domains. This stage also stands on its own: use it whenever the user needs
certificates, migration or not.

Two API facts shape everything here:

- **List every certificate with `CertificateGetInstance {}`** — the empty body
  returns the account's whole list, including certificates no domain uses any
  more. `CertificateList*` names don't exist (404).
- **`BatchDeployCert` takes `Domain` as a comma-joined string**, 50 names at
  most per call — not an array.

## 1. Know what already exists

```bash
bpctl call certificate CertificateGetInstance --body '{}'
bpctl call cdn ListCdnCertInfo --all --page-size 100
```

`CertificateGetInstance` **with an empty body (`{}`) lists every certificate on
the account** — including free ones whose domains were deleted, which
`ListCdnCertInfo` no longer shows (checked live 2026-12-27; it ignores an
`InstanceId` and always returns the full list). Per item: `id` (the `cert-…`
`CertId` to bind), `common_name`, `applicable_domains` (comma-wrapped, e.g.
`",*.example.com,"`), `certificate_not_after`, `order_status` (`300` = issued),
`certificate_revoked`, `deleted`, `disabled`.

**Before ordering, reuse.** If an issued certificate (`order_status` 300, not
revoked, deleted or disabled) covers the host — an exact name, or a `*.` name
one level above it — and expires more than 30 days from now, bind its `id`
instead of ordering: a new order costs free quota and a validation record. Say
which certificate was reused and when it expires. `ListCdnCertInfo` below shows
only certificates bound to a domain.

`PageSize` above 100 is rejected. For each certificate, report `CertId`, name
(`Desc` or `CertName`), `ExpireTime` and `Status`. `ExpireTime` is epoch
seconds; flag every certificate that has **expired** or expires within 30 days.

To see where one certificate is deployed:

```bash
bpctl call cdn ListCdnCertInfo -p CertId=<cert_id>
```

`ConfiguredDomain` is a comma-separated string of the domains it's bound to.

And which domains still need one:

```bash
bpctl call cdn ListCdnDomains --all
```

A domain with `HTTPS: false` serves plain HTTP. A domain whose certificate has
expired is **worse off**: it still advertises HTTPS, so browsers show a full
warning page instead of falling back quietly.

## 2. Decide what to order

A certificate covers a hostname when its name matches exactly, or when it is a
wildcard one label up: `*.example.com` covers `www.example.com` but **not**
`example.com` and **not** `a.b.example.com`.

One wildcard often replaces many single-name certificates — one order, one
validation, one renewal to track. Suggest it when several hostnames share a
parent domain.

### Check CAA before ordering

CAA records say which certificate authorities may issue for a name. If they
don't allow Let's Encrypt, validation fails **after** the order has used a free
certificate from the quota.

```bash
bpctl cf get /zones/<zone_id>/dns_records -q type=CAA        # DNS on Cloudflare
dig +short CAA <name>                                       # DNS elsewhere
```

For each hostname, find the **closest** name with CAA records: the hostname
itself, then each parent up to the zone apex. The first name that has any CAA
records is the set that applies.

| Situation | Can order |
|---|---|
| no CAA records on the hostname or any parent | yes |
| standard certificate: an `issue` record with value `letsencrypt.org` | yes |
| wildcard: an `issuewild` record for `letsencrypt.org` — or, when there are no `issuewild` records at all, an `issue` record for it | yes |
| anything else | **no** — stop and tell the user |

To unblock it, the user adds `0 issue "letsencrypt.org"` (and `0 issuewild
"letsencrypt.org"` for a wildcard) at that name. That is a DNS write: show it,
get their yes, then publish it the same way as the validation record in
section 5.

**In a migration plan, a host that can't get a certificate can't use its
encryption policy either:** BytePlus binds the policy only together with a
certificate. So don't report the host's TLS settings (minimum version, TLS 1.3,
Always Use HTTPS, HSTS) as migrated just because the policy was built — report
them `not_migrated` (`needs_person`) with the certificate as the reason, and
what unblocks it (an uploaded certificate, or the CAA record above).

## 3. Request

`plan` is `<brand>_<standard|wildcard>_<dv|ov|ev>`. For a free certificate the
brand is `lets_encrypt`:

| Certificate | `plan` |
|---|---|
| one hostname | `lets_encrypt_standard_dv` |
| wildcard, e.g. `*.example.com` | `lets_encrypt_wildcard_dv` |

Sending a wildcard `common_name` with a `standard` plan fails with
`3000: 单域名证书实例不能申请泛域名` — "a single-domain instance cannot request a
wildcard". Both plan values are verified live.

```bash
bpctl call certificate CertificateAddFreeInstance --body '{
  "plan": "lets_encrypt_wildcard_dv",
  "ssl": {
    "common_name": "*.example.com",
    "order_validation_type": "dns_txt",
    "san": ["*.example.com"],
    "certificate": {"csr": "", "private_key": "", "key_type": "rsa"}
  }
}'
```

`Result` is the certificate instance id. For one hostname, use
`lets_encrypt_standard_dv` with that name in `common_name` and `san`.

> **Free certificates come from a quota, and it runs out.** An account with none
> left rejects every order — any plan, any hostname — with
> `3000: 免费证书配额不足` ("insufficient free certificate quota"). There is no
> quota API at version 2021-06-01: `GetQuotaDetail`, `CertificateGetQuotaDetail`
> and `CertificateGetQuota` all return 404, so the only way to learn the quota is
> to order and read the error. Verified live, 2026-09-18.
>
> When you hit it, **stop and tell the user** — this is an account limit, not a
> payload bug, and no amount of retrying changes it. Their options are to free
> quota in the BytePlus console, buy a certificate, or upload one they already
> hold. Expired instances may still occupy quota.

## 4. Get the validation record

```bash
bpctl call certificate CertificateGetDcvParam -p instance_id=<cert_id>
```

`Result.domains_to_be_validated[]` holds `validation_domain` (where the TXT
record goes) and `value` (its content).

## 5. Publish it

**DNS on Cloudflare** — needs a token with DNS:Edit:

```bash
bpctl cf post /zones/<zone_id>/dns_records \
  --body '{"type":"TXT","name":"<validation_domain>","content":"<value>","ttl":60}'
```

Cloudflare error code **81057** or **81058** means the record already exists —
treat it as success. Record the new record's `result.id` in
`migration/<zone>/certs.json`; section 6 deletes it afterwards.

**DNS on BytePlus DNS** — find the zone's numeric `ZID`, then create the record.
`Host` is the validation name **relative to the zone**:

```bash
bpctl call dns ListZones --all
bpctl call dns CreateRecord --body '{"ZID": <zid>, "Host": "_acme-challenge.www", "Type": "TXT", "Value": "<value>", "TTL": 600, "Line": "default"}'
```

Record the returned `RecordID` in `certs.json`.

**DNS anywhere else** — give the user the exact name and value to add at their
provider, then wait for them to confirm.

If the domain has **no working DNS delegation at all**, stop: it can't be
validated, and it can't serve traffic either. Tell the user.

## 6. Wait for issuance

```bash
bpctl call certificate CertificateGetInstance -p instance_id=<cert_id>
```

Issued when `Result.content[0].certificate_exist` is `1`, or its `status` is
`issued` / `active`. Check every 30–60 seconds. A single-name certificate has
taken about 3 minutes, a wildcard about 20. After about 30 minutes report it as
pending rather than looping forever. Other stages don't have to wait: create
and attach the policies meanwhile, and bind the certificate (section 7) once it
is issued.

### Remove the validation records

Once issued, the `_acme-challenge` TXT records have done their job — a renewal
gets a new value. In a migration they are left in place and listed in the
report as a follow-up; delete them only when the user asks, and only the ones
**this migration created** (the `result.id` of its Cloudflare steps; never a
record that existed before). As a plan, that is a `cleanup/` folder with
`DELETE` steps run with `--allow-destructive` (plan-format.md); by hand:

```bash
bpctl cf delete /zones/<zone_id>/dns_records/<record_id>             # Cloudflare
bpctl call dns DeleteRecord --body '{"RecordID": "<record_id>"}'     # BytePlus DNS
```

A record that was already there (81057/81058) wasn't created by you — leave it
and mention it. If the user declines, list the records left behind.

## Bringing an existing certificate instead

Free DV certificates are re-issued, not moved. Use the certificate the customer
already has when they need it — an OV/EV or paid certificate, or a CA they're
required to use.

- **Cloudflare's own edge certificates can't be moved.** Universal SSL and
  Advanced certificates are Cloudflare's; their private keys are never
  released. Those hostnames always get a new certificate.
- **A certificate the customer uploaded to Cloudflare** can be moved only from
  the customer's own copy of the certificate and private key — Cloudflare never
  returns an uploaded key.

The simplest route is the BytePlus console: Certificate Center → upload. Then
continue at section 7 with the new `CertId` from `ListCdnCertInfo`.

Through the API, the official SDK's shape is:

```json
{"Certificate": {"Certificate": "<PEM chain>", "PrivateKey": "<PEM key>"},
 "CertInfo": {"Desc": "migrated from Cloudflare"},
 "Source": "volc_cert_center"}
```

sent as `bpctl call cdn AddCdnCertificate --body-file <file>`. **The private key
must never enter the conversation.** Ask for the paths of the PEM files, build
the body file with a command that reads them without printing anything, send
it, then delete the file. If the API rejects the shape, report the error and
point the user to the console rather than trying others.

Check the certificate covers every hostname (section 2) and doesn't expire within
30 days before deploying it.

## 7. Deploy

Deploy only to domains the certificate covers and that aren't already bound to
it. Which call depends on how the domain is managed.

### Domains on a delivery policy — including every migrated domain

Bind the certificate, the encryption policy and HTTPS in one call. Domains that
share a delivery policy, encryption policy and certificate can go together:

```bash
bpctl call cdn UpdateTemplateDomain --body '{
  "Domains": ["www.example.com", "api.example.com"],
  "ServiceTemplateId": "<policy id>",
  "CipherTemplateId": "<cipher id>",
  "CertId": "<cert_id>",
  "HTTPSSwitch": "on",
  "ServiceRegion": "outside_chinese_mainland"
}'
```

- **`Domains` is an array**, and plural. `AddTemplateDomain` takes a single
  `Domain` string; `UpdateTemplateDomain` does not.
- Send `ServiceTemplateId` and `ServiceRegion` with the domain's current values
  — read them from `bpctl call cdn ListCdnDomains --all` rather than assuming.
- This is where the encryption policy from stage 3 gets bound. A migrated domain
  without this call serves plain HTTP with no TLS settings at all.
- **The call replaces the domain's whole binding.** If the domain already has a
  Rules Engine template, send its `RuleTemplateIds` too, or the rules come off.
  Read the current binding from `DescribeTemplateDomains` first.
- Wait for the domain to be `online` / `FullDeployed` before binding; a
  domain still deploying a change can refuse it.

### Domains that only need a certificate

For a domain that already has HTTPS on and just needs a new or renewed
certificate, deploy in batches of up to 50:

```bash
bpctl call cdn BatchDeployCert --body '{
  "CertId": "<cert_id>",
  "Domain": "www.example.com,api.example.com,static.example.com"
}'
```

`Domain` here **is** a comma-joined string, not an array. Per-domain results may
come back in `Result.DeployResult` (or `DomainResults`, `Results`): a `Status` or
`Code` of `0` / `"success"` is success; anything else carries a message. When
there's no per-domain breakdown, the call succeeded for the whole batch.

### Confirm

From the account, not from the deploy response:

```bash
bpctl call cdn ListCdnCertInfo -p CertId=<cert_id>
bpctl call cdn DescribeCdnConfig -p Domain=www.example.com
```

`ConfiguredDomain` should list every domain you deployed to, and each domain's
config should show `HTTPS.Switch: true` with the TLS settings from the encryption
policy.

## Renewal

Free DV certificates last **90 days** and nothing here renews them. Tell the
user the expiry date and that a renewal has to be scheduled — a batch of
certificates ordered together will all expire in the same week.
