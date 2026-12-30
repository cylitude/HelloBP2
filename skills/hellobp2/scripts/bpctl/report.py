"""
report.py — the migration results page, rendered the same way every time.

Inputs, both inside the migration folder:

* ``plan/report.json`` — written by the agent at the end of planning: every
  Cloudflare feature the zone uses, which bucket it falls in, and why;
* ``run/state.json`` — written by ``bpctl migrate apply --live``: what actually
  happened to each step.

The two are merged so the page shows the truth, not the plan: an item planned
as migrated whose steps failed is shown under **Not migrated — failed**, with
the error. Before a live run the page is an assessment ("will migrate").

Outputs: ``report.html`` (self-contained, no network, opens in any browser)
and ``report.md`` (for pasting into Lark, Slack, a ticket). Stdlib only.
"""

from __future__ import annotations

import html
import json
import time
from pathlib import Path

REPORT_FORMAT = "hellobp-report/1"

MIGRATED, APPROX, NOT = "migrated", "approximate", "not_migrated"
# A host whose every step is done: its configuration is on BytePlus. Not
# "live": HelloBP never moves traffic, so visitors still reach Cloudflare
# until DNS is pointed at BytePlus.
CONFIGURED = "configured"
AFTER_RUN = ("Configured on BytePlus by the migration run. Traffic hasn't moved: visitors reach "
             "Cloudflare until DNS is pointed at BytePlus")
# Not a status the agent writes: not_migrated items with reason
# "already_there" are counted and shown on their own, since nothing is missing.
ALREADY = "already_there"

# Why something did not move. The agent picks one per item.
REASONS = {
    "no_equivalent": "BytePlus has no equivalent",
    "flag_off": "Needs a BytePlus feature switched on",
    "needs_person": "Needs a person",
    "cloudflare_only": "Cloudflare-only product",
    "out_of_scope": "Out of scope",
    "not_read": "Could not be read from Cloudflare",
    "already_there": "Already on BytePlus — left as it is",
    "failed": "Failed on BytePlus",
    "not_run": "Not run yet",
}


class ReportError(ValueError):
    pass


def load(root: Path) -> tuple:
    path = root / "plan" / "report.json"
    if not path.exists():
        raise ReportError(f"no {path}. The agent writes it at the end of planning.")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReportError(f"{path} is not valid JSON: {exc}") from exc
    if report.get("format") != REPORT_FORMAT:
        raise ReportError(f"{path}: expected \"format\": \"{REPORT_FORMAT}\"")
    state_path = root / "run" / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else None
    return report, state


def _results(root: Path, state: dict | None) -> dict:
    """What each step created: the ids BytePlus returned."""
    created = {}
    if not state:
        return created
    for sid, rec in (state.get("steps") or {}).items():
        if rec.get("status") != "done":
            continue
        path = root / "run" / f"{sid}.json"
        if not path.exists():
            continue
        try:
            body = (json.loads(path.read_text(encoding="utf-8")).get("response") or {})
        except json.JSONDecodeError:
            continue
        result = body.get("Result") if isinstance(body.get("Result"), (dict, str, int)) else body.get("result")
        ids = {}
        if isinstance(result, dict):
            for key in ("TemplateId", "CertId", "Id", "IpGroupId", "RuleId", "FunctionId", "InstanceId", "id"):
                if key in result:
                    ids[key] = result[key]
        elif isinstance(result, (str, int)) and str(result):
            ids["Result"] = result
        if ids:
            created[sid] = ids
    return created


def merge(report: dict, state: dict | None) -> dict:
    """The report as it stands after the run (or before it, for an assessment)."""
    steps = (state or {}).get("steps") or {}
    live = bool(state and state.get("live"))
    items = []
    for item in report.get("items") or []:
        item = dict(item)
        refs = [str(s) for s in item.get("steps") or []]
        if item.get("status") in (MIGRATED, APPROX) and refs:
            recs = [steps.get(s) for s in refs]
            bad = [r for r in recs if r and r.get("status") in ("failed", "skipped")]
            if bad:
                item["planned_status"] = item["status"]
                item.update(status=NOT, reason="failed",
                            why="; ".join(f"step {r['id']}: {r.get('error', r['status'])}" for r in bad[:3]))
            elif live and any(r is None for r in recs):
                item["planned_status"] = item["status"]
                item.update(status=NOT, reason="not_run", why="these steps have not run yet")
        if item.get("status", NOT) == NOT and item.get("reason") == ALREADY:
            item["status"] = ALREADY
        items.append(item)

    hosts = []
    for host in report.get("hosts") or []:
        host = dict(host)
        recs = [steps.get(str(s)) for s in host.get("steps") or []]
        if not live:
            host["result"] = "planned"
        elif any(r and r.get("status") in ("failed", "skipped") for r in recs):
            host["result"] = "failed"
            host["errors"] = [f"step {r['id']}: {r.get('error')}" for r in recs
                              if r and r.get("status") in ("failed", "skipped")][:3]
        elif all(r and r.get("status") == "done" for r in recs):
            host["result"] = CONFIGURED
        else:
            host["result"] = "incomplete"
        hosts.append(host)

    counts = {MIGRATED: 0, APPROX: 0, NOT: 0, ALREADY: 0}
    for item in items:
        counts[item.get("status", NOT)] = counts.get(item.get("status", NOT), 0) + 1
    problems = [r for r in steps.values() if r.get("status") in ("failed", "skipped")]
    return {**report, "items": items, "hosts": hosts, "counts": counts, "live": live,
            "problems": problems, "repaired": [r["id"] for r in steps.values() if r.get("readback") == "repaired"],
            "rendered": time.strftime("%Y-%m-%d %H:%M")}


# ── Markdown ─────────────────────────────────────────────────────────────────

def _cell(text) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def _hosts_text(item) -> str:
    hosts = item.get("hosts") or []
    if not hosts:
        return ""
    if hosts == ["all"] or hosts == ["*"]:
        return "all hosts"
    return ", ".join(hosts[:6]) + (f" +{len(hosts) - 6}" if len(hosts) > 6 else "")


def to_markdown(m: dict) -> str:
    verb = "Migrated" if m["live"] else "Will migrate"
    lines = [f"# {m.get('zone', '')}: Cloudflare → BytePlus",
             "",
             f"{m.get('source', 'Cloudflare')} → {m.get('target', 'BytePlus')}. "
             + (AFTER_RUN + "." if m["live"] else "Assessment: nothing has been created yet."),
             f"Rendered {m['rendered']}." + (f" {m['provenance']}." if m.get("provenance") else ""),
             "",
             f"| {verb} | Approximate | Not migrated | Already on BytePlus |",
             "|---|---|---|---|",
             f"| {m['counts'][MIGRATED]} | {m['counts'][APPROX]} | {m['counts'][NOT]} | {m['counts'][ALREADY]} |",
             ""]
    if m.get("warnings"):
        lines += ["## Check first", ""] + [f"- {w}" for w in m["warnings"]] + [""]
    t = m.get("timeline")
    if t and t.get("phases"):
        lines += ["## How long the migration will take", "", t["say"], "",
                  "| Part | Steps | Usually | Why it can take a while |", "|---|---|---|---|"]
        lines += [f"| {_cell(p['phase'])} | {p['steps']} | {_cell(p['usually'])} | "
                  f"{_cell('; '.join(p['slow_because']))} |" for p in t["phases"]]
        lines.append("")
    if m.get("dns_added"):
        lines += ["## DNS records added in Cloudflare", "",
                  ("Added for certificate validation. Once the certificates are issued they are no longer "
                   "needed: delete them in Cloudflare DNS." if m["live"] else
                   "The run will add these for certificate validation; they can be deleted once the "
                   "certificates are issued."), ""]
        lines += [f"- {_cell(d['type'])} `{d['name']}`" for d in m["dns_added"]] + [""]
    if m.get("hosts"):
        lines += ["## Hosts", "", "| Host | Origin | Policy | Result |", "|---|---|---|---|"]
        for h in m["hosts"]:
            lines.append(f"| {_cell(h.get('host'))} | {_cell(h.get('origin'))} | {_cell(h.get('policy'))} | "
                         f"{_cell(h['result'])}{' — ' + _cell('; '.join(h['errors'])) if h.get('errors') else ''} |")
        lines.append("")
    sections = [(MIGRATED, verb, ("Feature", "Hosts", "Cloudflare", "BytePlus")),
                (APPROX, "Approximate — closest equivalent", ("Feature", "Hosts", "BytePlus", "What differs")),
                (NOT, "Not migrated", ("Feature", "Hosts", "Why", "What to do")),
                (ALREADY, "Already on BytePlus — left as it is", ("Feature", "Hosts", "What is there now", "What to do"))]
    for status, title, cols in sections:
        rows = [i for i in m["items"] if i.get("status") == status]
        if not rows:
            continue
        lines += [f"## {title} ({len(rows)})", "", "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
        for i in rows:
            if status == MIGRATED:
                vals = (i.get("feature"), _hosts_text(i), i.get("cloudflare"), i.get("byteplus"))
            elif status == APPROX:
                vals = (i.get("feature"), _hosts_text(i), i.get("byteplus"), i.get("differs") or i.get("why"))
            elif status == ALREADY:
                vals = (i.get("feature"), _hosts_text(i), i.get("why"), i.get("action"))
            else:
                why = REASONS.get(i.get("reason"), i.get("reason") or "")
                if i.get("flag"):
                    why += f" (`{i['flag']}`)"
                vals = (i.get("feature"), _hosts_text(i), f"{why}: {i.get('why', '')}".strip(": "), i.get("action"))
            lines.append("| " + " | ".join(_cell(v) for v in vals) + " |")
        lines.append("")
    if m.get("account_requests"):
        lines += ["## Ask BytePlus to switch on", ""]
        lines += [f"- `{r.get('flag')}`: {r.get('unlocks', '')}" for r in m["account_requests"]] + [""]
    if m.get("stays_on_cloudflare"):
        lines += ["## Stays on Cloudflare (unaffected)", "", "- " + "; ".join(m["stays_on_cloudflare"]), ""]
    if m["live"] and m.get("repaired"):
        lines += [f"BytePlus stored {len(m['repaired'])} item(s) differently from what was sent; each was "
                  "corrected and read back.", ""]
    return "\n".join(lines).rstrip() + "\n"


# ── HTML ─────────────────────────────────────────────────────────────────────

CSS = """
:root{--bg:#fff;--fg:#1a1a1a;--muted:#5f6368;--line:#e3e3e3;--card:#f7f7f8;
--ok:#137333;--okbg:#e6f4ea;--warn:#8a5a00;--warnbg:#fef3d6;--bad:#b3261e;--badbg:#fce8e6;--accent:#1a5fd6}
@media (prefers-color-scheme:dark){:root{--bg:#141414;--fg:#e8e8e8;--muted:#a0a0a0;--line:#2e2e2e;--card:#1e1e1e;
--ok:#81c995;--okbg:#1d3324;--warn:#f2c46b;--warnbg:#3a2f14;--bad:#f28b82;--badbg:#3c1f1d;--accent:#8ab4f8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1120px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px}
h3{font-size:14px;margin:22px 0 4px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.refs{font-size:11.5px;color:var(--muted);font-family:ui-monospace,Menlo,monospace}
.sub{color:var(--muted);margin:0 0 20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:30px;line-height:1.1}.card span{color:var(--muted)}
.card.ok b{color:var(--ok)}.card.warn b{color:var(--warn)}.card.bad b{color:var(--bad)}
.note{background:var(--warnbg);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin:12px 0}
.note li{margin:2px 0}
table{width:100%;border-collapse:collapse;margin:8px 0 4px;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:13px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.p-configured,.p-migrated{background:var(--okbg);color:var(--ok)}.p-approximate,.p-incomplete,.p-planned{background:var(--warnbg);color:var(--warn)}
.p-failed,.p-not_migrated{background:var(--badbg);color:var(--bad)}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--card);padding:1px 5px;border-radius:4px}
.muted{color:var(--muted)}.err{color:var(--bad);font-size:13px}
#q{width:100%;max-width:360px;padding:8px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
.bar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:24px 0 0}
details summary{cursor:pointer;color:var(--accent)}
footer{margin-top:48px;color:var(--muted);font-size:13px}
"""

JS = """
const q=document.getElementById('q');
q&&q.addEventListener('input',()=>{const t=q.value.toLowerCase();
document.querySelectorAll('tbody tr').forEach(r=>{r.style.display=r.textContent.toLowerCase().includes(t)?'':'none'});});
"""


def _feat(i: dict) -> str:
    """Feature name, with the Cloudflare items it came from underneath."""
    refs = ", ".join(str(r) for r in (i.get("cloudflare_refs") or []) if r)
    return f"<b>{_e(i.get('feature'))}</b>" + (f'<br><span class="refs">{_e(refs)}</span>' if refs else "")


def _e(text) -> str:
    return html.escape(str(text if text is not None else ""))


def _pill(kind: str, label: str | None = None) -> str:
    return f'<span class="pill p-{_e(kind)}">{_e(label or kind.replace("_", " "))}</span>'


def _table(cols, rows) -> str:
    head = "".join(f"<th>{_e(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def to_html(m: dict, created: dict | None = None) -> str:
    verb = "Migrated" if m["live"] else "Will migrate"
    c = m["counts"]
    hosts_live = sum(1 for h in m.get("hosts") or [] if h["result"] == CONFIGURED)
    parts = [f"<h1>{_e(m.get('zone'))}: Cloudflare → BytePlus</h1>",
             f"<p class='sub'>{_e(m.get('source', 'Cloudflare'))} → {_e(m.get('target', 'BytePlus'))}. "
             + (AFTER_RUN if m["live"] else "Assessment — nothing has been created yet")
             + f" · rendered {_e(m['rendered'])}"
             + (f" · {_e(m['provenance'])}" if m.get("provenance") else "") + "</p>",
             "<div class='cards'>"]
    if m.get("hosts"):
        label = "hosts configured on BytePlus" if m["live"] else "hosts in scope"
        value = f"{hosts_live}/{len(m['hosts'])}" if m["live"] else str(len(m["hosts"]))
        parts.append(f"<div class='card ok'><b>{value}</b><span>{label}</span></div>")
    parts += [f"<div class='card ok'><b>{c[MIGRATED]}</b><span>{verb.lower()} 1:1</span></div>",
              f"<div class='card warn'><b>{c[APPROX]}</b><span>approximate</span></div>",
              f"<div class='card bad'><b>{c[NOT]}</b><span>not migrated</span></div>"]
    if c[ALREADY]:
        parts.append(f"<div class='card'><b>{c[ALREADY]}</b><span>already on BytePlus</span></div>")
    parts.append("</div>")
    if m.get("warnings"):
        parts.append("<div class='note'><b>Check first</b><ul>"
                     + "".join(f"<li>{_e(w)}</li>" for w in m["warnings"]) + "</ul></div>")
    t = m.get("timeline")
    if t and t.get("phases"):
        parts.append("<h2>How long the migration will take</h2>"
                     f"<div class='note'>{_e(t['say'])}</div>"
                     + _table(("Part", "Steps", "Usually", "Why it can take a while"),
                              [(_e(p["phase"]), str(p["steps"]), _e(p["usually"]), _e("; ".join(p["slow_because"])))
                               for p in t["phases"]]))
    if m.get("dns_added"):
        parts.append("<h2>DNS records added in Cloudflare</h2><div class='note'>"
                     + _e("Added for certificate validation. Once the certificates are issued they are no "
                          "longer needed: delete them in Cloudflare DNS." if m["live"] else
                          "The run will add these for certificate validation; they can be deleted once the "
                          "certificates are issued.")
                     + "<ul>" + "".join(f"<li>{_e(d['type'])} <code>{_e(d['name'])}</code></li>"
                                        for d in m["dns_added"]) + "</ul></div>")
    parts.append("<div class='bar'><input id='q' placeholder='Filter by host or feature…'></div>")

    if m.get("hosts"):
        rows = []
        for h in m["hosts"]:
            err = "".join(f"<div class='err'>{_e(x)}</div>" for x in h.get("errors") or [])
            rows.append((f"<code>{_e(h.get('host'))}</code>", _e(h.get("origin")), _e(h.get("policy")),
                         _pill(h["result"]) + err))
        parts += ["<h2>Hosts</h2>", _table(("Host", "Origin", "Policy", "Result"), rows)]

    def item_rows(status):
        return [i for i in m["items"] if i.get("status") == status]

    rows = [(_feat(i), _e(_hosts_text(i)), _e(i.get("cloudflare")), _e(i.get("byteplus")))
            for i in item_rows(MIGRATED)]
    if rows:
        parts += [f"<h2>{verb} ({len(rows)})</h2>", _table(("Feature", "Hosts", "On Cloudflare", "On BytePlus"), rows)]
    rows = [(_feat(i), _e(_hosts_text(i)), _e(i.get("byteplus")), _e(i.get("differs") or i.get("why")))
            for i in item_rows(APPROX)]
    if rows:
        parts += [f"<h2>Approximate ({len(rows)})</h2><p class='muted'>No exact BytePlus field, so the closest "
                  "equivalent was built. None of these widens access.</p>",
                  _table(("Feature", "Hosts", "Built on BytePlus", "What differs"), rows)]
    not_rows = item_rows(NOT)
    if not_rows:
        parts.append(f"<h2>Not migrated ({len(not_rows)})</h2>")
        order = list(REASONS)
        for reason in sorted({i.get("reason") or "" for i in not_rows}, key=lambda r: order.index(r) if r in order else 99):
            group = [i for i in not_rows if (i.get("reason") or "") == reason]
            rows = [(_feat(i) + (f"<div class='muted'>flag <code>{_e(i['flag'])}</code></div>" if i.get("flag") else ""),
                     _e(_hosts_text(i)), _e(i.get("why")), _e(i.get("action")))
                    for i in group]
            parts += [f"<h3>{_e(REASONS.get(reason, reason or 'Other'))} ({len(group)})</h3>",
                      _table(("Feature", "Hosts", "Why", "What to do"), rows)]
    rows = [(_feat(i), _e(_hosts_text(i)), _e(i.get("why")), _e(i.get("action")))
            for i in item_rows(ALREADY)]
    if rows:
        parts += [f"<h2>Already on BytePlus ({len(rows)})</h2><p class='muted'>These names already exist on the "
                  "BytePlus account, so this run leaves them as they are. <code>/hellobp2:verify</code> compares "
                  "them with a previous migration.</p>",
                  _table(("Feature", "Hosts", "What is there now", "What to do"), rows)]
    if m.get("account_requests"):
        parts.append("<h2>Ask BytePlus to switch on</h2>" + _table(
            ("Feature flag", "What it unlocks"),
            [(f"<code>{_e(r.get('flag'))}</code>", _e(r.get("unlocks"))) for r in m["account_requests"]]))
    if m.get("stays_on_cloudflare"):
        parts.append("<h2>Stays on Cloudflare</h2><p>" + _e("; ".join(m["stays_on_cloudflare"]))
                     + ". Unaffected by this migration.</p>")
    if created:
        rows = [(f"<code>{_e(sid)}</code>", _e(next((r.get('what') for r in m.get('_steps', []) if r.get('id') == sid), "")),
                 "".join(f"<code>{_e(k)}={_e(v)}</code> " for k, v in ids.items())) for sid, ids in sorted(created.items())]
        parts.append(f"<h2>Created on BytePlus</h2><details><summary>{len(rows)} objects, with their ids</summary>"
                     + _table(("Step", "What", "Ids"), rows) + "</details>")
    if m["live"] and m.get("repaired"):
        parts.append(f"<p class='muted'>BytePlus stored {len(m['repaired'])} item(s) differently from what was sent; "
                     "each was corrected and read back.</p>")
    parts.append("<footer>Generated by HelloBP 2 (bpctl migrate report). Everything on this page was read from "
                 "the plan and the run logs in this folder; nothing was fetched to draw it.</footer>")
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{_e(m.get('zone'))} — migration report</title><style>{CSS}</style></head>"
            f"<body><main>{''.join(parts)}</main><script>{JS}</script></body></html>\n")


def untraced(report: dict) -> list:
    """Items a customer can't trace back to Cloudflare: no cloudflare_refs."""
    return [i.get("feature") or "(no feature)" for i in report.get("items") or []
            if not i.get("cloudflare_refs")]


def _provenance(root: Path) -> str:
    try:
        inv = json.loads((root / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not inv.get("extracted_at"):
        return ""
    return f"Cloudflare read {inv['extracted_at']} · HelloBP {inv.get('hellobp_version', '?')}"


def dns_added(plan: dict, state: dict | None, root: Path | None = None) -> list:
    """DNS records the plan adds in Cloudflare (certificate validation): what to
    remove once the certificates are issued. After a run, only those it made."""
    done = {sid for sid, r in ((state or {}).get("steps") or {}).items() if r.get("status") == "done"} \
        if state and state.get("live") else None
    out = []
    for step in plan.get("steps") or []:
        body = step.get("body") if isinstance(step.get("body"), dict) else {}
        if step.get("kind") == "cloudflare" and str(step.get("method", "")).upper() == "POST" \
                and str(step.get("path", "")).rstrip("/").endswith("dns_records") \
                and (done is None or str(step.get("id")) in done):
            name = str(body.get("name") or "")
            if "{{" in name or not name:
                name = "(named by the certificate order at run time)"
                try:                                   # after a run: the record Cloudflare made
                    sent = json.loads((root / "run" / f"{step.get('id')}.json").read_text(encoding="utf-8"))
                    name = ((sent.get("response") or {}).get("result") or {}).get("name") or name
                except (OSError, ValueError, TypeError, AttributeError):
                    pass
            out.append({"type": body.get("type", "TXT"), "name": name, "step": str(step.get("id"))})
    return out


def render(root: Path) -> dict:
    """Render the report — only from a plan that passes the check.

    Without a live run, a plan that fails the check has no valid report: any
    report.html/report.md left in the folder is removed, so an old one can't be
    shown in its place. After a live run the report is still rendered (it is
    the record of what happened), with the check's errors at the top.
    """
    from .check import check as run_check
    report, state = load(root)
    checked = run_check(root)
    live_run = bool(state and state.get("live"))
    if not checked["ok"] and not live_run:
        for name in ("report.html", "report.md"):
            (root / name).unlink(missing_ok=True)
        raise ReportError("the plan does not pass the check, so there is no valid report yet — fix these, "
                          "then check again and render: " + " | ".join(checked["errors"][:5]))
    merged = merge(report, state)
    merged["provenance"] = _provenance(root)
    if not checked["ok"]:
        merged["warnings"] = [f"The plan no longer passes the check: {e}" for e in checked["errors"][:5]] \
            + list(merged.get("warnings") or [])
    merged["_steps"] = list(((state or {}).get("steps") or {}).values())
    from . import migrate as migrate_mod
    try:
        plan = migrate_mod.load_plan(root)
    except migrate_mod.PlanError:
        plan = None
    if plan and not live_run:
        # An assessment: say how long the migration run will take, part by part.
        merged["timeline"] = migrate_mod.timeline(plan)
    if plan:
        merged["dns_added"] = dns_added(plan, state, root)
    created = _results(root, state)
    html_path, md_path = root / "report.html", root / "report.md"
    html_path.write_text(to_html(merged, created), encoding="utf-8")
    md_path.write_text(to_markdown(merged), encoding="utf-8")
    result = {"ok": True, "html": str(html_path), "markdown": str(md_path), "live": merged["live"],
              "counts": merged["counts"], "hosts": len(merged.get("hosts") or []),
              "failed_steps": len(merged["problems"])}
    missing = untraced(report)
    if missing:
        result["untraced_items"] = missing
        result["warning"] = (f"{len(missing)} report item(s) have no cloudflare_refs, so the customer "
                             "can't trace them to a Cloudflare rule or setting; fill them in plan/report.json")
    return result
