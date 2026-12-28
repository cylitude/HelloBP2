"""
draft.py — start the plan for the agent, then let it fill the plan in, a batch at a time.

`bpctl migrate draft` / `migration_draft` writes ``plan/report.json`` with one
item per coverage unit (every rule, host, product and unreadable section the
extract found) plus one per Cloudflare setting that is switched on.

The part of the plan that follows fixed rules is written here, by
``scaffold.build``: certificates, the encryption policy, one delivery policy per
proxied host with its origin and the zone-wide settings, the domains, HTTPS and
WAF onboarding — with the report items those steps carry already decided.

Everything that needs judgment stays ``"status": "todo"`` for the agent: each
rule, product and setting without a fixed field. `update_items` merges its
decisions in by ``ref``, and `scaffold.add_to_policy` adds a host's own rules to
its delivery policy, so the agent never rewrites whole files and can't leave an
item out — `check` refuses a plan with any item still todo.
"""

from __future__ import annotations

import json
from pathlib import Path

TODO = "todo"
# Item fields plan-format.md documents and report.py renders. cloudflare_refs may only grow.
FIELDS = {"feature", "status", "reason", "byteplus", "cloudflare", "why", "steps", "hosts", "differs",
          "flag", "unlocks", "notes"}


class DraftError(ValueError):
    pass


def _inventory(root: Path) -> dict:
    try:
        return json.loads((root / "inventory.json").read_text(encoding="utf-8"))
    except OSError as exc:
        raise DraftError("no inventory.json: extract the zone first (bpctl migrate extract / "
                         "migration_extract)") from exc


def draft(root: Path) -> dict:
    """Write the plan skeleton. Refuses to overwrite a plan the agent has started."""
    from .check import SETTINGS, _settings, _truthy, coverage_units, stale_plan

    inv = _inventory(root)
    report_path, steps_path = root / "plan" / "report.json", root / "plan" / "steps.json"
    if report_path.exists():
        raise DraftError("plan/report.json already exists. Fill it in with migration_update / "
                         "`bpctl migrate update`, or extract again to start over.")
    stale = [e for e in stale_plan(root) if "different HelloBP" in e]
    if stale:
        raise DraftError(stale[0])

    from . import scaffold

    zone = (inv.get("zone") or {}).get("name") or root.name
    settings = _settings(root, inv)
    units = coverage_units(root)
    built = scaffold.build(root, inv, zone, settings, units)
    items = []
    for unit in units:
        item = {"ref": unit["ref"], "feature": unit["summary"], "status": TODO,
                "cloudflare_refs": [unit["ref"]], "byteplus": "", "why": "", "steps": []}
        if unit["kind"] == "host":
            item["hosts"] = [unit["ref"]]
        items.append(item)
    for name, value in settings.items():
        if name in SETTINGS and _truthy(value):
            items.append({"ref": name, "feature": f"Zone setting {name} = {json.dumps(value)}",
                          "status": TODO, "cloudflare_refs": [name], "byteplus": "", "why": "", "steps": []})
    for item in items:
        decided = built["decisions"].get(item["ref"])
        if decided:
            item.update(decided)
            item["decided_by"] = "draft"
    known = {i["ref"] for i in items}
    for extra in built["extra_items"]:
        if extra["ref"] not in known:
            items.append(dict(extra, decided_by="draft"))

    (root / "plan" / "payloads").mkdir(parents=True, exist_ok=True)
    for rel, body in built["payloads"].items():
        (root / "plan" / rel).write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path.write_text(json.dumps({
        "format": "hellobp-report/1", "zone": zone, "source": "Cloudflare", "target": "BytePlus",
        "drafted_by": "bpctl migrate draft", "hosts": built["hosts"], "stays_on_cloudflare": [],
        "items": items,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    steps_path.write_text(json.dumps({
        "format": "hellobp-plan/1", "zone": zone,
        "cloudflare": {"zone_id": (inv.get("zone") or {}).get("id")}, "steps": built["steps"],
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    todo = [i for i in items if i["status"] == TODO]
    return {"ok": True, "zone": zone, "items": len(items), "decided": len(items) - len(todo),
            "todo": len(todo), "steps": len(built["steps"]),
            "files": ["plan/report.json", "plan/steps.json", *[f"plan/{p}" for p in built["payloads"]]],
            "hosts": [h["host"] for h in built["hosts"]], "held_hosts": built["held"],
            "already_on_byteplus": built["already"], "certificates": built["certificates"],
            "no_certificate": built["blocked"], "waf": built["waf"],
            "next": ("Already written and decided (decided_by: draft): certificates, the encryption policy, "
                     "one delivery policy per host with its origin and the zone-wide settings, the domains, "
                     "HTTPS" + (" and WAF onboarding" if built["waf"] else "") + ". Now decide each todo item: "
                     "read topic migrate-mapping for it; put a host-scoped rule into that host's delivery "
                     "policy with migration_add_to_policy (it returns the step ids to cite); add Rules Engine "
                     "and WAF rule steps after the existing ones with migration_save; then migration_update "
                     "the item as migrated or approximate with those steps. not_migrated is only for what "
                     "BytePlus can't do, and needs_person only for a decision the customer must make."),
            "first_todo": [{"ref": i["ref"], "feature": i["feature"]} for i in todo[:15]]}


def update_items(root: Path, updates: list, *, hosts=None, stays_on_cloudflare=None) -> dict:
    """Merge the agent's decisions into plan/report.json, matched by ref."""
    if not isinstance(updates, list):
        raise DraftError("items must be a list of {ref, status, ...}")
    path = root / "plan" / "report.json"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DraftError("no plan/report.json: run migration_draft / `bpctl migrate draft` first") from exc
    by_ref = {}
    for item in report.get("items") or []:
        for ref in [item.get("ref"), *(item.get("cloudflare_refs") or [])]:
            if ref:
                by_ref.setdefault(str(ref), item)
    updated, unknown, refused = [], [], []
    for change in updates:
        if not isinstance(change, dict) or not change.get("ref"):
            refused.append("an update without a ref")
            continue
        item = by_ref.get(str(change["ref"]))
        if item is None:
            unknown.append(str(change["ref"]))
            continue
        bad = sorted(set(change) - FIELDS - {"ref", "cloudflare_refs"})
        if bad:
            refused.append(f"{change['ref']}: unknown field(s) {', '.join(bad)}")
            continue
        for key in FIELDS & set(change):
            item[key] = change[key]
        for ref in change.get("cloudflare_refs") or []:
            if ref not in item["cloudflare_refs"]:
                item["cloudflare_refs"].append(ref)
        updated.append(str(change["ref"]))
    if hosts is not None:
        report["hosts"] = hosts
    if stays_on_cloudflare is not None:
        report["stays_on_cloudflare"] = stays_on_cloudflare
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    todo = [{"ref": i.get("ref"), "feature": i.get("feature")}
            for i in report.get("items") or [] if i.get("status") == TODO]
    return {"ok": not refused, "updated": len(updated), "unknown_refs": unknown, "refused": refused,
            "todo_left": len(todo), "next_todo": todo[:15]}
