"""
migrate.py — run an approved migration plan in one go.

The agent does the thinking: it reads Cloudflare, maps every feature, and
writes a plan — an ordered list of steps in ``<dir>/plan/steps.json``. This
module only *runs* that list, the same way every time:

* ``bpctl migrate apply <dir>``          preview every step, change nothing
* ``bpctl migrate apply <dir> --live``   run the previewed plan for real
* ``bpctl migrate status <dir>``         where a run got to

Why code and not the agent: a zone is hundreds of calls. Run by an agent, each
live call is its own approval prompt; run here, the one ``--live`` command is
the one approval, and the readbacks, retries, waits and resume behave
identically on every run.

What it will not do, by design:

* run a plan that has not been previewed unchanged (``--live`` checks the
  preview's plan hash);
* run deletes, stops or unbinds unless ``--allow-destructive`` is passed;
* get around a read-only lock — every call goes through the guarded clients,
  so the read-only switch, the dry-run gate and the audit log all still apply.

Stdlib only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
import time
from pathlib import Path

from . import guard
from .client import BytePlusError, is_write_action
from .cloudflare import CloudflareError, is_write_method
from .services import resolve

PLAN_FORMAT = "hellobp-plan/1"
PLACEHOLDER = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
WHOLE = re.compile(r"^\{\{\s*([^{}]+?)\s*\}\}$")

# Errors worth retrying on a *read*. Writes are never retried after an
# ambiguous failure: a Create that timed out may have succeeded.
RETRY_CODES = re.compile(r"(?i)internal|unavailable|throttl|limitexceeded|toomany|timeout|busy")
READ_RETRIES = 3

DONE, FAILED, SKIPPED, PREVIEWED = "done", "failed", "skipped", "previewed"


class PlanError(ValueError):
    """The plan cannot be run as written. Nothing was sent."""


# ── loading and checking the plan ────────────────────────────────────────────

def plan_path(root: Path) -> Path:
    return root / "plan" / "steps.json"


def load_plan(root: Path) -> dict:
    path = plan_path(root)
    if not path.exists():
        raise PlanError(f"no plan at {path}. The agent writes it at the end of planning.")
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PlanError(f"{path} is not valid JSON: {exc}") from exc
    if plan.get("format") != PLAN_FORMAT:
        raise PlanError(f"{path}: expected \"format\": \"{PLAN_FORMAT}\"")
    steps = plan.get("steps")
    # An empty plan is valid: everything may already be on BytePlus, and an
    # assessment of that still needs a preview and a report.
    if not isinstance(steps, list):
        raise PlanError(f"{path}: \"steps\" must be a list")
    for step in steps:
        _load_bodies(root, step)
    check_plan(plan)
    return plan


def _load_bodies(root: Path, step: dict) -> None:
    """Inline every body_file so the plan hash covers the payloads too."""
    for holder in (step, step.get("readback") or {}, step.get("poll") or {}, step.get("repair") or {}):
        ref = holder.pop("body_file", None) if isinstance(holder, dict) else None
        if ref is None:
            continue
        path = (root / "plan" / ref).resolve()
        if root.resolve() not in path.parents:
            raise PlanError(f"step {step.get('id')}: body_file {ref!r} is outside the migration folder")
        if not path.exists():
            raise PlanError(f"step {step.get('id')}: body_file {ref!r} not found")
        try:
            holder["body"] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PlanError(f"step {step.get('id')}: {ref} is not valid JSON: {exc}") from exc
        holder["_body_file"] = ref


def check_plan(plan: dict) -> None:
    seen = set()
    for step in plan["steps"]:
        sid = str(step.get("id") or "")
        if not sid:
            raise PlanError("every step needs an \"id\"")
        if sid in seen:
            raise PlanError(f"step id {sid!r} is used twice")
        kind = step.get("kind", "byteplus")
        if kind == "byteplus":
            _check_bp(step, step)
        elif kind == "cloudflare":
            if not step.get("method") or not step.get("path"):
                raise PlanError(f"step {sid}: a cloudflare step needs \"method\" and \"path\"")
        elif kind == "wait":
            poll = step.get("poll")
            if not isinstance(poll, dict) or not isinstance(step.get("until"), dict):
                raise PlanError(f"step {sid}: a wait step needs \"poll\" and \"until\"")
            if "cloudflare" not in poll:
                _check_bp(step, poll, read_only=True)
        else:
            raise PlanError(f"step {sid}: unknown kind {kind!r} (byteplus, cloudflare or wait)")
        if step.get("readback"):
            _check_bp(step, step["readback"], read_only=True)
        if step.get("repair"):
            _check_bp(step, step["repair"])
        for ref in references(step):
            if ref not in seen and ref not in BUILTINS:
                raise PlanError(f"step {sid} uses {{{{{ref}...}}}}, but no earlier step has id {ref!r}")
        seen.add(sid)


def _check_bp(step: dict, holder: dict, *, read_only: bool = False) -> None:
    sid = step.get("id")
    try:
        spec = resolve(holder.get("service") or "")
    except KeyError as exc:
        raise PlanError(f"step {sid}: {str(exc).strip(chr(39))}") from exc
    if not holder.get("action"):
        raise PlanError(f"step {sid}: missing \"action\"")
    if read_only and is_write_action(holder["action"], spec):
        raise PlanError(f"step {sid}: {holder['action']} is a write; readbacks and waits must be reads")


BUILTINS = {"zone", "zone_id"}


def references(step: dict) -> set:
    """Ids of the earlier steps this step's placeholders read from. A
    readback or repair may also read the step's own result (the id it just
    created); that is not a dependency."""
    text = json.dumps({k: v for k, v in step.items() if k not in ("id", "what")})
    return {m.group(1).split(".", 1)[0] for m in PLACEHOLDER.finditer(text)} - {"sent", str(step.get("id"))}


def plan_digest(plan: dict) -> str:
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def is_destructive_step(step: dict) -> bool:
    kind = step.get("kind", "byteplus")
    if kind == "byteplus":
        return guard.is_destructive(step.get("action", ""))
    if kind == "cloudflare":
        return guard.is_destructive_method(step.get("method", ""))
    return False


def is_write_step(step: dict) -> bool:
    kind = step.get("kind", "byteplus")
    if kind == "byteplus":
        return is_write_action(step["action"], resolve(step["service"]))
    if kind == "cloudflare":
        return is_write_method(step["method"])
    return False


# ── placeholders ─────────────────────────────────────────────────────────────

class Unresolved(LookupError):
    pass


def dig(value, path: str):
    for part in [p for p in path.split(".") if p]:
        if isinstance(value, list):
            try:
                value = value[int(part)]
            except (ValueError, IndexError) as exc:
                raise Unresolved(path) from exc
        elif isinstance(value, dict) and part in value:
            value = value[part]
        else:
            raise Unresolved(path)
    return value


def substitute(obj, lookup):
    """Fill {{id.path}} placeholders. A string that is exactly one placeholder
    takes the referenced value's own type (an IpGroupId stays an integer)."""
    if isinstance(obj, dict):
        out = {k: substitute(v, lookup) for k, v in obj.items()}
        # BytePlus WAF condition values are always strings: an IP group id
        # placed whole into ValueString must stay a string ("6926"), or the
        # API answers "decode error".
        if out.get("ValueString") is not None and not isinstance(out["ValueString"], str):
            out["ValueString"] = str(out["ValueString"])
        return out
    if isinstance(obj, list):
        return [substitute(v, lookup) for v in obj]
    if isinstance(obj, str):
        whole = WHOLE.match(obj)
        if whole:
            return lookup(whole.group(1))
        return PLACEHOLDER.sub(lambda m: str(lookup(m.group(1))), obj)
    return obj


# ── readback comparison ──────────────────────────────────────────────────────

def _maybe_json(value):
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _empty(value) -> bool:
    return value is None or value == "" or value == [] or value == {}


def mismatches(sent, got, *, ignore=(), path="") -> list:
    """Where ``got`` fails to contain ``sent``. BytePlus adds defaults and
    reorders lists on readback, so this is containment, not equality: every
    field sent must come back with the same value; list items may come back in
    any order; extra fields are fine; JSON held in strings is compared parsed."""
    sent, got = _maybe_json(sent), _maybe_json(got)
    if isinstance(sent, dict):
        if not isinstance(got, dict):
            return [f"{path or '.'}: expected an object, got {type(got).__name__}"]
        out = []
        for key, value in sent.items():
            if key in ignore:
                continue
            here = f"{path}.{key}" if path else key
            if key not in got:
                if not _empty(value):
                    out.append(f"{here}: missing")
                continue
            out += mismatches(value, got[key], ignore=ignore, path=here)
        return out
    if isinstance(sent, list):
        if not isinstance(got, list):
            return [f"{path}: expected a list"]
        pool = list(got)
        out = []
        for i, item in enumerate(sent):
            hit = next((j for j, cand in enumerate(pool) if not mismatches(item, cand, ignore=ignore)), None)
            if hit is None:
                out.append(f"{path}[{i}]: {json.dumps(item, ensure_ascii=False)[:120]} not found")
            else:
                pool.pop(hit)
        return out
    if sent == got or str(sent) == str(got):
        return []
    if isinstance(sent, bool) or isinstance(got, bool):
        if str(sent).lower() == str(got).lower():
            return []
    return [f"{path}: sent {json.dumps(sent, ensure_ascii=False)[:80]}, got {json.dumps(got, ensure_ascii=False)[:80]}"]


def dig_all(value, path: str) -> list:
    """Like dig, but a ``*`` part walks every item of a list:
    ``Data.*.RuleGroup.*.Rules`` gathers the rules of every group."""
    nodes = [value]
    for part in [p for p in path.split(".") if p]:
        nxt = []
        for node in nodes:
            if part == "*":
                if isinstance(node, list):
                    nxt.extend(node)
            else:
                try:
                    nxt.append(dig(node, part))
                except Unresolved:
                    pass
        nodes = nxt
    out = []
    for node in nodes:
        out.extend(node if isinstance(node, list) else [node])
    return out


def select(value, spec: dict | None):
    """Pick the one item a readback is about out of a list response."""
    if not spec:
        return value
    path = spec.get("path", "")
    items = dig_all(value, path) if "*" in path else dig(value, path)
    match = spec.get("match") or {}
    if not isinstance(items, list):
        raise Unresolved(spec.get("path", ""))
    for item in items:
        if all(_has(item, k) and str(dig(item, k)) == str(v) for k, v in match.items()):
            return item
    raise Unresolved(f"no item in {spec.get('path')} matching {match}")


def _has(item, key) -> bool:
    try:
        dig(item, key)
        return True
    except Unresolved:
        return False


# ── the runner ───────────────────────────────────────────────────────────────

class Runner:
    """Runs a loaded plan against the guarded BytePlus and Cloudflare clients."""

    def __init__(self, root: Path, plan: dict, *, bp_client, cf_client=None, live: bool = False,
                 log=None, sleep=time.sleep, now=time.time, bp_for_region=None):
        self.root = root
        self.plan = plan
        self.bp = bp_client
        # WAF signs with its own region (byteplus-global); a step names it.
        self.bp_for_region = bp_for_region
        self._regional: dict = {}
        self.cf = cf_client
        self.live = live
        self.log = log or (lambda line: print(line, file=sys.stderr, flush=True))
        self.sleep = sleep
        self.now = now
        self.run_dir = root / ("run" if live else "preview")
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.run_dir / "state.json"
        # A preview always starts over; a live run resumes where it stopped.
        self.state = self._load_state() if live else {"steps": {}}
        self.results: dict = {}
        self.builtins = {
            "zone": plan.get("zone"),
            "zone_id": (plan.get("cloudflare") or {}).get("zone_id"),
        }

    def live_results(self, run_dir: Path) -> None:
        """Read results and state from the live run (for verify) without
        writing anything into it."""
        self.run_dir = run_dir
        self.state_file = run_dir / "state.json"
        self.state = self._load_state()
        self.results = {}
        self._readonly = True

    # state

    def _load_state(self) -> dict:
        if self.state_file.exists():
            try:
                return json.loads(self.state_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        return {"steps": {}}

    def _save_state(self) -> None:
        self.state_file.write_text(json.dumps(self.state, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    def _result_file(self, sid: str) -> Path:
        return self.run_dir / f"{sid}.json"

    def _store(self, sid: str, envelope: dict) -> None:
        self.results[sid] = envelope
        self._result_file(sid).write_text(
            json.dumps(guard.strip_private_keys(envelope), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    def _result(self, sid: str):
        if sid not in self.results and self._result_file(sid).exists():
            self.results[sid] = json.loads(self._result_file(sid).read_text(encoding="utf-8"))
        return self.results.get(sid)

    # placeholders

    def lookup(self, expr: str):
        head, _, rest = expr.partition(".")
        if head in self.builtins and not rest:
            value = self.builtins[head]
            if value is None:
                raise Unresolved(expr)
            return value
        envelope = self._result(head)
        if envelope is None or envelope.get("dry_run"):
            raise Unresolved(expr)
        return dig(envelope.get("response"), rest)

    def resolve(self, obj):
        try:
            return substitute(copy.deepcopy(obj), self.lookup), None
        except Unresolved as exc:
            if self.live or getattr(self, "_readonly", False):
                raise
            # In a preview the earlier writes did not happen, so their ids do
            # not exist yet. Show where the value will come from instead.
            return substitute(copy.deepcopy(obj), lambda e: f"<from {e}>"), str(exc)

    # calls

    def _client_for(self, holder: dict):
        region = holder.get("region")
        if not region or self.bp_for_region is None:
            return self.bp
        if region not in self._regional:
            self._regional[region] = self.bp_for_region(region)
        return self._regional[region]

    def _bp_call(self, holder: dict, body: dict, *, read: bool) -> dict:
        attempts = READ_RETRIES if read else 0
        query, _ = self.resolve(holder.get("query")) if holder.get("query") else (None, None)
        client = self._client_for(holder)
        while True:
            try:
                response = client.call(holder["service"], holder["action"], body,
                                       query=query, method=holder.get("http_method"))
                return response.to_dict()
            except BytePlusError as exc:
                if attempts > 0 and RETRY_CODES.search(f"{exc.code} {exc}"):
                    attempts -= 1
                    self.sleep(5 * (READ_RETRIES - attempts))
                    continue
                raise

    def _cf_call(self, method: str, path: str, body) -> dict:
        if self.cf is None:
            raise PlanError("this plan has Cloudflare steps but no Cloudflare token is available")
        return self.cf.call(method, path, body=body).to_dict()

    def _send(self, step: dict, body):
        kind = step.get("kind", "byteplus")
        if kind == "byteplus":
            return self._bp_call(step, body, read=not is_write_step(step))
        path, _ = self.resolve(step["path"])
        return self._cf_call(step["method"], path, body)

    # one step

    def run_step(self, step: dict) -> dict:
        sid = str(step["id"])
        kind = step.get("kind", "byteplus")
        record = {"id": sid, "what": step.get("what"), "stage": step.get("stage"), "at": int(self.now())}

        if kind == "wait":
            return self._wait(step, record)

        body, unresolved = self.resolve(step.get("body") or {})
        if not unresolved:
            # The query string and a Cloudflare path can depend on earlier
            # results too.
            unresolved = self.resolve({"q": step.get("query"), "p": step.get("path")})[1]
        if unresolved:
            record["unresolved"] = unresolved
            if not is_write_step(step):
                # A read whose inputs come from earlier writes can only run live.
                record.update(status=PREVIEWED, note="runs with --live, once the steps it reads from exist")
                return record
        envelope = self._send(step, body)
        self._store(sid, envelope)
        if envelope.get("dry_run"):
            record.update(status=PREVIEWED)
            return record
        record.update(status=DONE, request_id=_request_id(envelope))
        if step.get("readback") and self.live:
            record.update(self._verify(step, body))
        return record

    def _readback(self, spec: dict):
        body, _ = self.resolve(spec.get("body") or {})
        got = self._bp_call(spec, body, read=True)["response"] or {}
        # Paths in "select" and "at" are relative to Result, where BytePlus
        # puts every answer.
        got = got.get("Result", got) if isinstance(got, dict) else got
        got = select(got, self.resolve(spec.get("select"))[0] if spec.get("select") else None)
        if spec.get("at"):
            got = dig(got, spec["at"])
        return got

    def _verify(self, step: dict, sent: dict) -> dict:
        spec = step["readback"]
        self.sleep(float(spec.get("delay_s", 1)))
        expect = sent if spec.get("expect", "sent") == "sent" else self.resolve(spec["expect"])[0]
        ignore = tuple(spec.get("ignore") or ())
        try:
            diff = mismatches(expect, self._readback(spec), ignore=ignore)
        except Unresolved as exc:
            return {"readback": "unreadable", "readback_error": str(exc)}
        repairs = 0
        while diff and step.get("repair") and repairs < int(step["repair"].get("attempts", 2)):
            repairs += 1
            fix = step["repair"]
            fix_body = copy.deepcopy(sent) if fix.get("body", "sent") == "sent" else self.resolve(fix["body"])[0]
            fix_body.update(self.resolve(fix.get("extra") or {})[0])
            self._bp_call(fix, fix_body, read=False)
            self.sleep(float(fix.get("delay_s", 2)))
            diff = mismatches(expect, self._readback(spec), ignore=ignore)
        if not diff:
            return {"readback": "repaired" if repairs else "match", "repairs": repairs}
        return {"status": FAILED, "readback": "mismatch", "repairs": repairs,
                "error": "stored differently from what was sent: " + "; ".join(diff[:5])}

    def _wait(self, step: dict, record: dict) -> dict:
        if not self.live:
            record.update(status=PREVIEWED, note="waits run only with --live")
            return record
        poll, until = step["poll"], step["until"]
        timeout = float(step.get("timeout_s", 3600))
        interval = float(step.get("interval_s", 60))
        started = self.now()
        while True:
            if "cloudflare" in poll:
                cf = poll["cloudflare"]
                path, _ = self.resolve(cf["path"])
                envelope = self._cf_call("GET", path, None)
            else:
                body, _ = self.resolve(poll.get("body") or {})
                envelope = self._bp_call(poll, body, read=True)
            self._store(str(step["id"]), envelope)
            value = None
            try:
                value = dig(envelope.get("response"), until["path"])
            except Unresolved:
                pass
            if _satisfied(value, until):
                record.update(status=DONE, waited_s=int(self.now() - started), value=value)
                return record
            fail = step.get("fail_if")
            if fail and _satisfied(value, fail):
                record.update(status=FAILED, error=f"{until['path']} is {value!r}, which means it failed")
                return record
            if self.now() - started >= timeout:
                record.update(status=FAILED, error=f"still {value!r} after {int(timeout)}s")
                return record
            self.log(f"      waiting: {until['path']} is {value!r}; next check in {int(interval)}s")
            self.sleep(interval)

    # the whole plan

    def run(self, *, only=None, retry_failed: bool = False) -> dict:
        steps = self.plan["steps"]
        status = self.state.setdefault("steps", {})
        self.state.update(plan_sha256=plan_digest(self.plan), live=self.live,
                          zone=self.plan.get("zone"), started=self.state.get("started") or int(self.now()))
        broken: set = set()
        total = len(steps)
        for n, step in enumerate(steps, 1):
            sid = str(step["id"])
            prior = status.get(sid, {})
            if only and sid not in only:
                continue
            if prior.get("status") == DONE and self.live:
                continue
            if prior.get("status") in (FAILED, SKIPPED) and self.live and not retry_failed and not only:
                broken.add(sid)
                continue
            needs = references(step) - BUILTINS
            blocked = sorted(needs & broken)
            if blocked:
                status[sid] = {"id": sid, "what": step.get("what"), "stage": step.get("stage"),
                               "status": SKIPPED, "error": f"depends on step {', '.join(blocked)}, which did not complete"}
                broken.add(sid)
                self.log(f"{n:>4}/{total} {sid:<6} SKIPPED  {step.get('what', '')}")
                self._save_state()
                continue
            try:
                record = self.run_step(step)
            except (BytePlusError, CloudflareError) as exc:
                record = {"id": sid, "what": step.get("what"), "stage": step.get("stage"), "status": FAILED,
                          "error": str(exc).split("\n")[0], "code": getattr(exc, "code", None),
                          "request_id": getattr(exc, "request_id", None)}
            except Unresolved as exc:
                record = {"id": sid, "what": step.get("what"), "stage": step.get("stage"), "status": FAILED,
                          "error": f"a value it needs is missing from an earlier result: {exc}"}
            status[sid] = record
            if record["status"] in (FAILED, SKIPPED):
                broken.add(sid)
            mark = {DONE: "ok", PREVIEWED: "preview", FAILED: "FAILED", SKIPPED: "SKIPPED"}[record["status"]]
            extra = record.get("error") or (record.get("readback") if record.get("readback") not in (None, "match") else "")
            self.log(f"{n:>4}/{total} {sid:<6} {mark:<8} {step.get('what', '')}" + (f"  — {extra}" if extra else ""))
            self._save_state()
            if self.live and step.get("pace_s"):
                self.sleep(float(step["pace_s"]))
        self.state["finished"] = int(self.now())
        self._save_state()
        return summarize(self.plan, self.state, live=self.live)


def verify(runner: "Runner") -> dict:
    """Re-run the readback of every done step of the live run, and report any
    object on BytePlus that no longer matches what was sent. Reads only."""
    steps = runner.state.get("steps") or {}
    checked, drift, unreadable = 0, [], []
    for step in runner.plan["steps"]:
        sid = str(step["id"])
        if not step.get("readback") or steps.get(sid, {}).get("status") != DONE:
            continue
        sent, _ = runner.resolve(step.get("body") or {})
        spec = step["readback"]
        expect = sent if spec.get("expect", "sent") == "sent" else runner.resolve(spec["expect"])[0]
        try:
            diff = mismatches(expect, runner._readback(spec), ignore=tuple(spec.get("ignore") or ()))
        except (Unresolved, BytePlusError) as exc:
            unreadable.append({"id": sid, "what": step.get("what"), "error": str(exc).split("\n")[0]})
            continue
        checked += 1
        if diff:
            drift.append({"id": sid, "what": step.get("what"), "differences": diff[:5]})
        runner.log(f"  {sid:<8} {'DRIFT' if diff else 'ok':<6} {step.get('what', '')}")
    return {"ok": not drift and not unreadable, "zone": runner.plan.get("zone"), "checked": checked,
            "drift": drift, "unreadable": unreadable}


def _satisfied(value, cond: dict) -> bool:
    if "equals" in cond:
        return str(value) == str(cond["equals"])
    if "in" in cond:
        return str(value) in {str(v) for v in cond["in"]}
    if "exists" in cond:
        return (value is not None) == bool(cond["exists"])
    return False


def _request_id(envelope: dict):
    body = envelope.get("response") or {}
    return (body.get("ResponseMetadata") or {}).get("RequestId")


def summarize(plan: dict, state: dict, *, live: bool) -> dict:
    steps = state.get("steps", {})
    counts = {}
    for step in plan["steps"]:
        s = steps.get(str(step["id"]), {}).get("status", "not run")
        counts[s] = counts.get(s, 0) + 1
    problems = [{k: v for k, v in r.items() if k in ("id", "what", "status", "error", "code", "request_id")}
                for r in steps.values() if r.get("status") in (FAILED, SKIPPED)]
    repaired = [r["id"] for r in steps.values() if r.get("readback") == "repaired"]
    return {"ok": not problems, "live": live, "zone": plan.get("zone"), "steps": len(plan["steps"]),
            "counts": counts, "problems": problems, "repaired": repaired}


def preview_summary(plan: dict) -> dict:
    """What a plan will do, by service and action — shown before --live."""
    writes, by_action, destructive, waits = 0, {}, [], 0
    for step in plan["steps"]:
        kind = step.get("kind", "byteplus")
        if kind == "wait":
            waits += 1
            continue
        if not is_write_step(step):
            continue
        writes += 1
        name = f"{step['service']}:{step['action']}" if kind == "byteplus" else f"cloudflare:{step['method'].upper()}"
        by_action[name] = by_action.get(name, 0) + 1
        if is_destructive_step(step):
            destructive.append(str(step["id"]))
    return {"writes": writes, "by_action": dict(sorted(by_action.items())), "waits": waits,
            "destructive_steps": destructive}
