"""
draft.py — start the plan for the agent, then let it fill the plan in, a batch at a time.

`bpctl migrate draft` / `migration_draft` writes ``plan/report.json`` with one
item per coverage unit (every rule, host, product and unreadable section the
extract found) plus one per Cloudflare setting that is switched on, each with
``"status": "todo"``. ``plan/steps.json`` starts empty.

The mapping stays with the agent: for each item it decides the bucket, the
BytePlus target and the steps that carry it. `update_items` merges those
decisions in by ``ref``, so the agent never has to rewrite the whole report and
cannot leave an item out — `check` refuses a plan with any item still todo.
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

    zone = (inv.get("zone") or {}).get("name") or root.name
    items = []
    for unit in coverage_units(root):
        item = {"ref": unit["ref"], "feature": unit["summary"], "status": TODO,
                "cloudflare_refs": [unit["ref"]], "byteplus": "", "why": "", "steps": []}
        if unit["kind"] == "host":
            item["hosts"] = [unit["ref"]]
        items.append(item)
    for name, value in _settings(root, inv).items():
        if name in SETTINGS and _truthy(value):
            items.append({"ref": name, "feature": f"Zone setting {name} = {json.dumps(value)}",
                          "status": TODO, "cloudflare_refs": [name], "byteplus": "", "why": "", "steps": []})

    (root / "plan").mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps({
        "format": "hellobp-report/1", "zone": zone, "source": "Cloudflare", "target": "BytePlus",
        "drafted_by": "bpctl migrate draft", "hosts": [], "stays_on_cloudflare": [], "items": items,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if not steps_path.exists():
        steps_path.write_text(json.dumps({
            "format": "hellobp-plan/1", "zone": zone,
            "cloudflare": {"zone_id": (inv.get("zone") or {}).get("id")}, "steps": [],
        }, indent=1) + "\n", encoding="utf-8")
    return {"ok": True, "zone": zone, "items": len(items), "todo": len(items),
            "files": ["plan/report.json", "plan/steps.json"],
            "refs": [i["ref"] for i in items],
            "first_todo": [{"ref": i["ref"], "feature": i["feature"]} for i in items[:15]]}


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
