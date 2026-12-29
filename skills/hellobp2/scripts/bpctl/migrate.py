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
import ipaddress
import json
import os
import re
import shutil
import subprocess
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
# A read about something a step just created can briefly answer "not found"
# (BytePlus is eventually consistent): ask again for about two minutes.
NOT_FOUND = re.compile(r"(?i)not ?found|not ?exist|does ?n[o']?t exist|no such|未找到|不存在")
FRESH_READ_RETRIES = 6
# Writes that are safe to send twice: the second one changes nothing. Only
# these are retried after a temporary error; a Create could make two.
IDEMPOTENT_WRITE = re.compile(r"^(Update|Lock|Set|Enable|Disable|Bind|Modify|Switch)|ByBytePlusCDN$")
WRITE_RETRIES = 2
WRITE_RETRY_WAIT_S = 30
# A template stays "bound" for a few seconds after its last domain is deleted
# or moved. The refusal means nothing was done, so asking again is safe.
STILL_BOUND = re.compile(r"(?i)Template\.Bound|is bound to the domain")
UNBIND_RETRIES = 6
UNBIND_RETRY_WAIT_S = 15
# Actions that need every CDN domain they name to have finished deploying.
AWAIT_DEPLOYED_ACTIONS = {"CreateVolcWafServicesByBytePlusCDN"}
DEPLOY_WAIT_S = 900
DEPLOY_POLL_S = 20

# How long each part of a run usually takes, so the user knows before saying
# yes and while it runs that a quiet stretch is a wait, not a hang. Measured on
# live runs: CDN policies and domains ~1–2 s a step; a free certificate ~17 min
# from its TXT record to issued; WAF onboarding waits for the CDN domains to
# finish deploying after HTTPS (minutes); WAF rules ~3 s each (pace + read-back).
PHASES = {"certificates": "Certificates", "policies": "CDN setup", "domains": "CDN setup",
          "https": "HTTPS", "rules": "Rules Engine", "waf": "WAF", "dns": "Cloudflare DNS"}
CERT_WAIT_S = (12 * 60, 25 * 60)
DEPLOY_WAIT_RANGE_S = (2 * 60, DEPLOY_WAIT_S)
SLOW_PHASE_S = 5 * 60          # announce a phase that can take longer than this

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
    """Ids of the earlier steps this step depends on: those its placeholders
    read from, plus any listed in "after". A readback or repair may also read
    the step's own result (the id it just created); that is not a dependency."""
    text = json.dumps({k: v for k, v in step.items() if k not in ("id", "what", "after")})
    refs = {m.group(1).split(".", 1)[0] for m in PLACEHOLDER.finditer(text)}
    refs |= {str(a) for a in (step.get("after") or []) if isinstance(a, (str, int))}
    return refs - {"sent", str(step.get("id"))}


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


def _as_network(value):
    """An IP address or CIDR as a network, so 192.0.2.1 and 192.0.2.1/32 compare equal."""
    if not isinstance(value, str) or not 2 < len(value) < 50 or not any(c in value for c in ".:"):
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def stored_form(sent, got):
    """BytePlus sometimes stores what it was sent in another shape that means
    the same thing. Rewrite ``got`` into the shape that was sent where the two
    are equivalent, so a readback doesn't report a difference that isn't one.

    * WAF access rules: a one-entry ``IpList`` (``IpAddType`` 3) is stored as
      ``IpAddType`` 1 with the address in ``ClientIp`` — a single IP, not all IPs.
    """
    if isinstance(sent, dict) and isinstance(got, dict):
        ips = sent.get("IpList")
        if (str(sent.get("IpAddType")) == "3" and isinstance(ips, list) and len(ips) == 1
                and str(got.get("IpAddType")) == "1" and isinstance(got.get("ClientIp"), str)
                and _as_network(got["ClientIp"]) is not None and not got.get("IpList")):
            got = {**got, "IpAddType": sent["IpAddType"], "IpList": [got["ClientIp"]]}
    return got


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
    net = _as_network(sent)
    if net is not None and net == _as_network(got):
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
                 log=None, sleep=time.sleep, now=time.time, bp_for_region=None, notify=None):
        self.root = root
        # notify(title, message): desktop notifications on a live run (None = off).
        self.notify = notify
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

    def _bp_call(self, holder: dict, body: dict, *, read: bool, fresh: bool = False) -> dict:
        attempts = READ_RETRIES if read else 0
        missing = FRESH_READ_RETRIES if (read and fresh and self.live) else 0
        query, _ = self.resolve(holder.get("query")) if holder.get("query") else (None, None)
        client = self._client_for(holder)
        while True:
            try:
                response = client.call(holder["service"], holder["action"], body,
                                       query=query, method=holder.get("http_method"))
                return response.to_dict()
            except BytePlusError as exc:
                text = f"{exc.code} {exc}"
                if attempts > 0 and RETRY_CODES.search(text):
                    attempts -= 1
                    self.sleep(5 * (READ_RETRIES - attempts))
                    continue
                if missing > 0 and NOT_FOUND.search(text):
                    # Reading something an earlier step just created: it can
                    # take a moment to become visible.
                    missing -= 1
                    wait = 5 * (FRESH_READ_RETRIES - missing)
                    self.log(f"      not visible yet ({exc.code or 'not found'}); asking again in {wait}s")
                    self.sleep(wait)
                    continue
                raise

    def _cf_call(self, method: str, path: str, body) -> dict:
        if self.cf is None:
            raise PlanError("this plan has Cloudflare steps but no Cloudflare token is available")
        return self.cf.call(method, path, body=body).to_dict()

    def _send(self, step: dict, body):
        kind = step.get("kind", "byteplus")
        if kind == "byteplus":
            return self._bp_call(step, body, read=not is_write_step(step),
                                 fresh=bool(references(step) - BUILTINS))
        path, _ = self.resolve(step["path"])
        return self._cf_call(step["method"], path, body)

    def _send_retrying(self, step: dict, body):
        """Send, retrying a temporary BytePlus error only for writes that are
        safe to repeat (updates, locks, WAF onboarding) — never a Create."""
        tries = WRITE_RETRIES if (self.live and step.get("kind", "byteplus") == "byteplus"
                                  and is_write_step(step)
                                  and IDEMPOTENT_WRITE.search(str(step.get("action", "")))) else 0
        unbinding = UNBIND_RETRIES if (self.live and step.get("action") == "DeleteTemplate") else 0
        while True:
            try:
                return self._send(step, body)
            except BytePlusError as exc:
                if unbinding > 0 and STILL_BOUND.search(f"{exc.code} {exc}"):
                    unbinding -= 1
                    self.log(f"      the template is still bound (BytePlus releases it a few seconds after its "
                             f"domains go); trying again in {UNBIND_RETRY_WAIT_S}s")
                    self.sleep(UNBIND_RETRY_WAIT_S)
                    continue
                if tries > 0 and RETRY_CODES.search(f"{exc.code} {exc}"):
                    tries -= 1
                    self.log(f"      {exc.code or 'error'}: likely temporary; trying again in {WRITE_RETRY_WAIT_S}s")
                    self.sleep(WRITE_RETRY_WAIT_S)
                    continue
                raise

    def _await_deployed(self, step: dict, body) -> None:
        """Before an action that needs its CDN domains deployed (WAF
        onboarding), wait until BytePlus reports each one fully deployed."""
        if not self.live or not isinstance(body, dict):
            return
        if not step.get("await_deployed") and step.get("action") not in AWAIT_DEPLOYED_ACTIONS:
            return
        names = body.get("Domains") if isinstance(body.get("Domains"), list) else [body.get("Domain")]
        want = {str(d).lower() for d in names or [] if d}
        if not want:
            return
        from .client import list_all
        started = self.now()
        while True:
            try:
                items = list_all(self.bp, "cdn", "ListCdnDomains").get("items") or []
            except Exception as exc:  # status is a courtesy: never block the run on it
                self.log(f"      couldn't read CDN deploy status ({str(exc)[:80]}); going ahead")
                return
            pending = sorted(str(d.get("Domain")) for d in items
                             if str(d.get("Domain", "")).lower() in want
                             and (d.get("ConfigStatus") not in (None, "", "FullDeployed")
                                  or str(d.get("Status", "")).lower() in ("configuring", "deploying")))
            if not pending:
                return
            if self.now() - started >= DEPLOY_WAIT_S:
                self.log(f"      still deploying after {DEPLOY_WAIT_S}s: {', '.join(pending)}; going ahead")
                return
            self.log(f"      waiting for {len(pending)} domain(s) to finish deploying "
                     f"({int(self.now() - started) // 60} min so far, usually a few, up to {DEPLOY_WAIT_S // 60}): "
                     f"{', '.join(pending[:4])}"
                     + ("…" if len(pending) > 4 else ""))
            self.sleep(DEPLOY_POLL_S)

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
        self._await_deployed(step, body)
        envelope = self._send_retrying(step, body)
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
        got = self._bp_call(spec, body, read=True, fresh=True)["response"] or {}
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
            diff = mismatches(expect, stored_form(expect, self._readback(spec)), ignore=ignore)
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
            diff = mismatches(expect, stored_form(expect, self._readback(spec)), ignore=ignore)
        if not diff:
            return {"readback": "repaired" if repairs else "match", "repairs": repairs}
        return {"status": FAILED, "readback": "mismatch", "repairs": repairs,
                "error": "stored differently from what was sent: " + "; ".join(diff[:5])}

    def readback_diff(self, step: dict) -> list:
        """Read the object a done step made and list how it differs from what
        was sent. Raises Unresolved or BytePlusError if it can't be read."""
        sent, _ = self.resolve(step.get("body") or {})
        spec = step["readback"]
        expect = sent if spec.get("expect", "sent") == "sent" else self.resolve(spec["expect"])[0]
        return mismatches(expect, stored_form(expect, self._readback(spec)),
                          ignore=tuple(spec.get("ignore") or ()))

    def _recheck(self, step: dict, prior: dict) -> dict:
        """A step whose change was made but read back differently: read it
        again instead of sending it again (a second Create would duplicate)."""
        record = dict(prior)
        record["at"] = int(self.now())
        try:
            diff = self.readback_diff(step)
        except (Unresolved, BytePlusError) as exc:
            record.update(error=f"made, but it can't be read back: {str(exc).splitlines()[0]}")
            return record
        if diff:
            record.update(error="stored differently from what was sent: " + "; ".join(diff[:5]))
            return record
        record.update(status=DONE, readback="match", rechecked=True)
        record.pop("error", None)
        return record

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
            waited = int(self.now() - started)
            lo, hi, why = step_estimate(step)
            self.log(f"      waiting ({waited // 60} min so far, usually {fmt_duration(lo, hi)}): "
                     f"{until['path']} is {value!r}; next check in {int(interval)}s")
            self.sleep(interval)

    # the whole plan

    def run(self, *, only=None, retry_failed: bool = False) -> dict:
        steps = self.plan["steps"]
        status = self.state.setdefault("steps", {})
        self.state.update(plan_sha256=plan_digest(self.plan), live=self.live,
                          zone=self.plan.get("zone"), started=self.state.get("started") or int(self.now()))
        broken: set = set()
        total = len(steps)
        plan_time = timeline(self.plan, self.state if self.live else None)
        part_of = {sid: p for p in plan_time["parts"] for sid in p["ids"]}
        current_part = None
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
            if step.get("kind") == "wait":
                # A wait also depends on every earlier step that builds on what
                # it waits for (a certificate's validation record): if one of
                # those failed, waiting can't succeed.
                for earlier in steps[:n - 1]:
                    if references(earlier) & (needs | {sid}) - BUILTINS:
                        needs.add(str(earlier["id"]))
            blocked = sorted(needs & broken)
            if blocked:
                status[sid] = {"id": sid, "what": step.get("what"), "stage": step.get("stage"),
                               "status": SKIPPED, "error": f"depends on step {', '.join(blocked)}, which did not complete"}
                broken.add(sid)
                self.log(f"{n:>4}/{total} {sid:<6} SKIPPED  {step.get('what', '')}")
                self._save_state()
                continue
            part = part_of.get(sid) or {"phase": phase_of(step)}
            if part.get("index") != (current_part or {}).get("index") or current_part is None:
                current_part = part
                self._enter_phase(part, len(plan_time["parts"]))
            try:
                if self.live and prior.get("status") == FAILED and prior.get("readback") == "mismatch" \
                        and step.get("readback"):
                    record = self._recheck(step, prior)
                else:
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
            if self.live and self.notify:
                if record["status"] == FAILED and not self.state.get("notified_failure"):
                    self.state["notified_failure"] = True
                    self._notify(f"step {sid} failed: {str(record.get('error') or '')[:90]}")
                elif record["status"] == DONE and step.get("kind") == "wait":
                    self._notify(f"{step.get('what') or sid}: done")
            mark = {DONE: "ok", PREVIEWED: "preview", FAILED: "FAILED", SKIPPED: "SKIPPED"}[record["status"]]
            extra = record.get("error") or (record.get("readback") if record.get("readback") not in (None, "match") else "")
            self.log(f"{n:>4}/{total} {sid:<6} {mark:<8} {step.get('what', '')}" + (f"  — {extra}" if extra else ""))
            self._save_state()
            if self.live and step.get("pace_s"):
                self.sleep(float(step["pace_s"]))
        self.state["finished"] = int(self.now())
        self.state.pop("notified_failure", None)
        self.state.pop("stage", None)
        self._save_state()
        result = summarize(self.plan, self.state, live=self.live)
        if self.live and self.notify:
            counts = result["counts"]
            self._notify(f"run finished: {counts.get(DONE, 0)} of {result['steps']} steps done"
                         + (f", {len(result['problems'])} need attention" if result["problems"] else ""))
        return result

    def _enter_phase(self, ph: dict, of: int) -> None:
        """Say which part of the run is starting and how long it usually takes."""
        usually = ph.get("usually") or ""
        why = "; ".join(ph.get("slow_because") or [])
        self.log(f"── {ph['phase']}" + (f" (part {ph['index']} of {of})" if ph.get("index") else "")
                 + (f": usually {usually}" if usually else "") + (f" — {why}" if why else ""))
        self.state["stage"] = {"phase": ph["phase"], "index": ph.get("index"), "of": of, "usually": usually,
                               "slow_because": ph.get("slow_because") or [], "started": int(self.now())}
        self._save_state()
        if self.live and self.notify and ph.get("hi", 0) >= SLOW_PHASE_S:
            self._notify(f"{ph['phase']} started — usually {usually}. It may look idle; it isn't stuck.")

    def _notify(self, message: str) -> None:
        try:
            self.notify(f"HelloBP · {self.plan.get('zone')}", message)
        except Exception:
            pass


def verify(runner: "Runner") -> dict:
    """Re-run the readback of every done step of the live run, and report any
    object on BytePlus that no longer matches what was sent. Reads BytePlus
    only. A step whose change was made but first read back differently is
    checked too: if it now matches, it is marked done in the run's record
    (``cleared``) — the only thing verify ever writes, and only locally."""
    steps = runner.state.get("steps") or {}
    checked, drift, unreadable, cleared = 0, [], [], []
    for step in runner.plan["steps"]:
        sid = str(step["id"])
        record = steps.get(sid, {})
        made_but_differs = record.get("status") == FAILED and record.get("readback") == "mismatch"
        if not step.get("readback") or (record.get("status") != DONE and not made_but_differs):
            continue
        try:
            diff = runner.readback_diff(step)
        except (Unresolved, BytePlusError) as exc:
            unreadable.append({"id": sid, "what": step.get("what"), "error": str(exc).split("\n")[0]})
            continue
        checked += 1
        if diff:
            drift.append({"id": sid, "what": step.get("what"), "differences": diff[:5]})
        elif made_but_differs:
            record.update(status=DONE, readback="match", rechecked=True)
            record.pop("error", None)
            cleared.append(sid)
        runner.log(f"  {sid:<8} {'DRIFT' if diff else ('CLEARED' if sid in cleared else 'ok'):<7} "
                   f"{step.get('what', '')}")
    if cleared:
        runner._save_state()
    return {"ok": not drift and not unreadable, "zone": runner.plan.get("zone"), "checked": checked,
            "drift": drift, "unreadable": unreadable, "cleared": cleared}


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


RETRY_HINT = ("migration_preview, then migration_apply with retry_failed: true "
              "(CLI: `bpctl migrate apply <dir>`, then the same with `--live --retry-failed`)")
CF_PERMISSIONS = {"dns_records": "Zone → DNS → Edit", "settings": "Zone → Zone Settings → Edit",
                  "rulesets": "Zone → Zone WAF → Edit", "pagerules": "Zone → Page Rules → Edit",
                  "firewall": "Zone → Firewall Services → Edit", "ssl": "Zone → SSL and Certificates → Edit",
                  "custom_certificates": "Zone → SSL and Certificates → Edit"}


def cf_segment(path) -> str:
    """The resource a Cloudflare zone path acts on: /zones/<id>/dns_records → dns_records."""
    m = re.search(r"/zones/[^/]+/([A-Za-z_]+)", str(path or ""))
    return m.group(1) if m else ""


def cf_permission_fix(segment: str) -> str:
    perm = CF_PERMISSIONS.get(segment, f"edit permission for {segment or 'this resource'}")
    return (f"The Cloudflare token isn't allowed to make this change. In Cloudflare, go to My Profile → "
            f"API Tokens, edit the token and add {perm} for this zone (the token value stays the same).")


def classify(record: dict, step: dict | None = None) -> dict:
    """What kind of failure this is and what fixes it, in words any agent can
    pass on: temporary, needs_you, plan_bug, blocked, made_but_differs, unknown."""
    err, code = str(record.get("error") or ""), str(record.get("code") or "")
    text = f"{code} {err}"
    step = step or {}
    if record.get("status") == SKIPPED:
        m = re.search(r"depends on step (.+?), which", err)
        return {"kind": "blocked", "fix": f"Fix step {m.group(1) if m else 'it depends on'} first; this one "
                                          "runs again on the same retry."}
    if record.get("readback") == "mismatch":
        return {"kind": "made_but_differs",
                "fix": "The change was made, but BytePlus read it back differently. Don't create it again "
                       "(that would make a second one). Compare the difference with what was meant: if "
                       "it's the same thing in another form, migration_verify clears it once the "
                       "read-back matches; otherwise fix it with an Update call."}
    if step.get("kind") == "cloudflare" or err.lower().startswith("cloudflare"):
        if re.search(r"(?i)authenticat|10000|9109|unauthori[sz]ed|forbidden|permission|\b403\b", text):
            return {"kind": "needs_you", "fix": cf_permission_fix(cf_segment(step.get("path") or err))
                    + f" Then {RETRY_HINT}."}
    if re.search(r"(?i)resource not defined|not ?found|not ?exist|未找到|不存在", text):
        return {"kind": "blocked",
                "fix": "What this step acts on doesn't exist on BytePlus (yet). Usually an earlier step "
                       "failed (for example a host that isn't in WAF): fix the first failed step, then "
                       f"{RETRY_HINT}."}
    if re.search(r"(?i)accessdenied|notauthori[sz]ed|operationdenied|forbidden|whitelist|"
                 r"not (enabled|activated|opened)|not open", text):
        rid = record.get("request_id")
        return {"kind": "needs_you",
                "fix": "BytePlus refused this for the account: it may need a feature switched on. Ask "
                       f"BytePlus support{(', quoting request ' + rid) if rid else ''}, then {RETRY_HINT}."}
    if re.search(r"(?i)invalidparameter|invalid ?param|invalidargument|missingparameter|"
                 r"missing from an earlier result|validation", text):
        field = re.search(r"InvalidParameter\.([\w.]+)", text)
        return {"kind": "plan_bug",
                "fix": f"BytePlus rejected the request{(' at ' + field.group(1)) if field else ''}. Fix that "
                       "in the plan (migration_add_to_policy, or migration_add_steps with replace), run "
                       f"migration_check, then {RETRY_HINT}."}
    if step.get("kind") == "wait" and err.startswith("still "):
        return {"kind": "temporary",
                "fix": "It didn't finish in time. For a certificate, check that its validation record is "
                       f"in DNS; then {RETRY_HINT}."}
    if RETRY_CODES.search(text):
        return {"kind": "temporary", "fix": f"Likely temporary on BytePlus's side. {RETRY_HINT}."}
    return {"kind": "unknown", "fix": f"Read the error: if it names a field, fix the plan; otherwise {RETRY_HINT}."}


def summarize(plan: dict, state: dict, *, live: bool) -> dict:
    steps = state.get("steps", {})
    by_id = {str(s["id"]): s for s in plan["steps"]}
    counts = {}
    for step in plan["steps"]:
        s = steps.get(str(step["id"]), {}).get("status", "not run")
        counts[s] = counts.get(s, 0) + 1
    problems = [{**{k: v for k, v in r.items() if k in ("id", "what", "status", "error", "code", "request_id")},
                 **classify(r, by_id.get(str(r.get("id"))))}
                for r in steps.values() if r.get("status") in (FAILED, SKIPPED)]
    repaired = [r["id"] for r in steps.values() if r.get("readback") == "repaired"]
    return {"ok": not problems, "live": live, "zone": plan.get("zone"), "steps": len(plan["steps"]),
            "counts": counts, "problems": problems, "repaired": repaired}


def notify(title: str, message: str) -> None:
    """A desktop notification (macOS or Linux); silent where neither exists.
    HELLOBP_NOTIFY=0 turns it off."""
    if os.environ.get("HELLOBP_NOTIFY", "1").strip().lower() in ("0", "off", "false", "no"):
        return
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            script = f"display notification {json.dumps(message)} with title {json.dumps(title)}"
            subprocess.run(["osascript", "-e", script], timeout=5, capture_output=True, check=False)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", title, message], timeout=5, capture_output=True, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def preflight(plan: dict, *, bp, cf=None, root: Path | None = None) -> dict:
    """Before approval: what would stop the plan that can be seen now. Reads only.

    * the Cloudflare token can make the plan's Cloudflare changes;
    * no CDN domain the plan adds is already on BytePlus;
    * no delivery-policy field the plan sets is switched off for the account;
    * every WAF step names its region.
    Steps already done in a live run are left out. Whatever can't be read is a note."""
    from .client import list_all
    problems, notes = [], []
    done = set()
    if root is not None:
        try:
            state = json.loads((root / "run" / "state.json").read_text(encoding="utf-8"))
            done = {sid for sid, r in (state.get("steps") or {}).items() if r.get("status") == DONE}
        except (OSError, ValueError):
            pass
    pending = [s for s in plan["steps"] if str(s.get("id")) not in done]

    cf_writes = [s for s in pending if s.get("kind") == "cloudflare" and is_write_method(str(s.get("method", "")))]
    zone_id = (plan.get("cloudflare") or {}).get("zone_id")
    if cf_writes:
        perms = None
        if cf is not None and zone_id:
            try:
                result = (cf.call("GET", f"/zones/{zone_id}").to_dict().get("response") or {}).get("result") or {}
                perms = result.get("permissions")
            except Exception as exc:
                notes.append(f"couldn't read the Cloudflare token's permissions ({str(exc)[:80]})")
        if isinstance(perms, list):
            seen = set()
            for s in cf_writes:
                seg = cf_segment(s.get("path"))
                if not seg or seg in seen:
                    continue
                seen.add(seg)
                known = any(str(p).startswith(f"#{seg}:") for p in perms)
                if (known or seg == "dns_records") and f"#{seg}:edit" not in perms:
                    problems.append({"id": str(s.get("id")), "kind": "needs_you",
                                     "error": f"the Cloudflare token can't edit {seg}",
                                     "fix": cf_permission_fix(seg) + " Then preview again."})
        elif not notes:
            notes.append("the Cloudflare token's permissions couldn't be confirmed; its first change will show it")

    adds = [s for s in pending if s.get("service") == "cdn" and s.get("action") in ("AddTemplateDomain", "AddCdnDomain")]
    if adds:
        try:
            existing = {str(d.get("Domain", "")).lower()
                        for d in list_all(bp, "cdn", "ListCdnDomains").get("items") or []}
            for s in adds:
                name = str((s.get("body") or {}).get("Domain", "")).lower()
                if name and name in existing:
                    problems.append({"id": str(s.get("id")), "kind": "needs_you",
                                     "error": f"{name} is already on BytePlus, and this run didn't add it",
                                     "fix": f"If {name} should stay as it is, take it out of the plan "
                                            "(migration_hold_hosts); if it's left over from an earlier "
                                            "attempt, remove it on BytePlus first (teardown). Then preview again."})
        except Exception as exc:
            notes.append(f"couldn't list the account's CDN domains ({str(exc)[:80]})")

    policies = [s for s in pending if s.get("service") == "cdn"
                and s.get("action") in ("CreateServiceTemplate", "UpdateServiceTemplate")]
    if policies:
        try:
            result = (bp.call("cdn", "DescribeCdnWhitelist", {}).body or {}).get("Result") or {}
            flags = {f.get("Name"): f.get("Value") for f in result.get("Whitelist") or [] if isinstance(f, dict)}
            off = {k for k, v in flags.items() if str(v).strip().lower() in ("false", "0", "off")}
            def sets(body, name):          # "HTTPS.TlsVersion" → body["HTTPS"]["TlsVersion"]
                node = body
                for part in name.split("."):
                    if not isinstance(node, dict) or part not in node:
                        return False
                    node = node[part]
                return not _empty(node)
            seen = set()
            for s in policies:
                for key in sorted(off):
                    if sets(s.get("body") or {}, key) and key not in seen:
                        seen.add(key)
                        problems.append({"id": str(s.get("id")), "kind": "needs_you",
                                         "error": f"{key} is switched off for this BytePlus account",
                                         "fix": f"Ask BytePlus to enable {key} for the account, or take {key} "
                                                "out of the policy and report that setting as not migrated. "
                                                "Then preview again."})
        except Exception as exc:
            notes.append(f"couldn't read the account's feature flags ({str(exc)[:80]})")

    for s in pending:
        if s.get("service") == "waf" and not s.get("region"):
            problems.append({"id": str(s.get("id")), "kind": "plan_bug",
                             "error": "a WAF step without a region",
                             "fix": "Add \"region\": \"byteplus-global\" to the step (and its readback), "
                                    "with migration_add_steps replace. Then preview again."})
    return {"ok": not problems, "problems": problems, "notes": notes}


def resume_scope(plan: dict, state: dict | None) -> dict | None:
    """When this plan already has a live run: what the next live run would
    actually do, step by step, the same way ``Runner.run`` decides it. The
    preview dry-runs the whole plan, so without this it looks as if everything
    will be sent again. None when there is no live run yet."""
    if not state or not state.get("live"):
        return None
    records = state.get("steps") or {}
    status = {sid: r.get("status") for sid, r in records.items()}
    steps = plan["steps"]

    def scope(retry_failed: bool) -> dict:
        done, run, retry, recheck, held, by_action = [], [], [], [], [], {}
        broken = set()
        for n, step in enumerate(steps):
            sid = str(step["id"])
            prior = status.get(sid)
            needs = references(step) - BUILTINS
            if step.get("kind") == "wait":
                for earlier in steps[:n]:
                    if references(earlier) & (needs | {sid}) - BUILTINS:
                        needs.add(str(earlier["id"]))
            if prior == DONE:
                done.append(sid)
                continue
            if prior in (FAILED, SKIPPED) and not retry_failed:
                broken.add(sid)
                held.append(sid)
                continue
            if needs & broken:
                broken.add(sid)
                held.append(sid)
                continue
            if prior == FAILED and records[sid].get("readback") == "mismatch" and step.get("readback"):
                recheck.append(sid)       # read again, never sent again
                continue
            (retry if prior in (FAILED, SKIPPED) else run).append(sid)
            if is_write_step(step):
                kind = step.get("kind", "byteplus")
                name = f"{step['service']}:{step['action']}" if kind == "byteplus" \
                    else f"cloudflare:{str(step.get('method', '')).upper()}"
                by_action[name] = by_action.get(name, 0) + 1
        return {"kept_done": len(done), "will_retry": retry, "will_recheck": recheck, "will_run": run,
                "held_back": held, "writes_by_action": dict(sorted(by_action.items()))}

    plain, with_retry = scope(False), scope(True)
    failed = [sid for sid, s in status.items() if s in (FAILED, SKIPPED)]
    if not failed and not plain["will_run"]:
        text = f"All {plain['kept_done']} steps are already done: a live run would send nothing."
    else:
        r = with_retry
        text = (f"{r['kept_done']} of {len(steps)} steps are already done and won't be sent again. "
                + (f"With retry_failed, {len(r['will_retry'])} failed or skipped step(s) run again "
                   f"({', '.join(r['will_retry'][:8])}{'…' if len(r['will_retry']) > 8 else ''})" if r["will_retry"] else "")
                + (", and " if r["will_retry"] and r["will_run"] else "")
                + (f"{len(r['will_run'])} step(s) that haven't run yet run for the first time" if r["will_run"] else "")
                + "." + (f" {len(r['will_recheck'])} step(s) made but read back differently are only read "
                         f"again ({', '.join(r['will_recheck'][:8])}), never sent again." if r["will_recheck"] else "")
                + (f" Without retry_failed, {len(plain['held_back'])} step(s) stay held back."
                         if failed else ""))
    return {"summary": text, "failed_or_skipped": failed, "with_retry_failed": with_retry, "without": plain}


def phase_of(step: dict) -> str:
    """The part of the run a step belongs to, in words a user knows."""
    stage = str(step.get("stage") or "").lower()
    if stage in PHASES:
        return PHASES[stage]
    if stage:
        return stage.replace("-", " ").replace("_", " ").capitalize()
    if step.get("kind") == "cloudflare":
        return "Cloudflare DNS"
    service = str(step.get("service") or (step.get("poll") or {}).get("service") or "")
    return {"waf": "WAF", "certificate": "Certificates", "dns": "BytePlus DNS"}.get(service, "CDN setup")


def step_estimate(step: dict) -> tuple:
    """(shortest, longest) seconds a step usually takes, and why it may be slow."""
    if step.get("kind") == "wait":
        poll = step.get("poll") or {}
        if "certificate" in f"{poll.get('service')} {poll.get('action')}".lower():
            return CERT_WAIT_S[0], CERT_WAIT_S[1], "a free certificate takes 12–25 minutes to be issued once its validation record is in DNS"
        timeout = float(step.get("timeout_s", 3600))
        return float(step.get("interval_s", 60)), timeout, f"waits up to {int(timeout // 60)} minutes"
    base = 1.5 + float(step.get("pace_s") or 0) + (1 if step.get("readback") else 0)
    if step.get("await_deployed") or step.get("action") in AWAIT_DEPLOYED_ACTIONS:
        return (base + DEPLOY_WAIT_RANGE_S[0], base + DEPLOY_WAIT_RANGE_S[1],
                "it first waits for the CDN domains to finish deploying their new settings (a few minutes, up to 15)")
    return base, base * 2, ""


def fmt_duration(lo: float, hi: float) -> str:
    if hi < 60:
        return "under a minute"
    lo_m, hi_m = max(1, round(lo / 60)), max(1, round(hi / 60))
    return f"about {hi_m} min" if lo_m == hi_m else f"{lo_m}–{hi_m} min"


def _awaits_deploy(step: dict) -> bool:
    return bool(step.get("await_deployed") or step.get("action") in AWAIT_DEPLOYED_ACTIONS)


REMOVE_VERBS = ("Delete", "Stop", "Unbind", "Disable", "Remove", "Function" + "UnBind")


def _removes(step: dict) -> bool:
    return str(step.get("action") or "").startswith(REMOVE_VERBS)


def _part_name(phase: str, steps: list) -> str:
    """A part's name says what it does, so the same phase twice reads naturally."""
    writes = [s for s in steps if s.get("kind") != "wait"]
    if writes and all(_removes(s) for s in writes):
        return "Removing " + {"CDN setup": "CDN domains, policies and templates", "WAF": "WAF rules and protection",
                              "Certificates": "certificates"}.get(phase, phase)
    if steps and all(s.get("kind") == "wait" for s in steps) and \
            "certificate" not in str((steps[0].get("poll") or {}).get("service") or "").lower():
        return ("CDN domains" if phase == "CDN setup" else phase) + ": waiting for BytePlus to finish"
    if phase == "Certificates":
        return ("Certificates: waiting to be issued" if all(s.get("kind") == "wait" for s in steps)
                else "Certificates: ordered, validation records added")
    if phase == "WAF":
        return "WAF onboarding" if all(_awaits_deploy(s) for s in steps) else "WAF rules"
    return phase


def timeline(plan: dict, state: dict | None = None) -> dict:
    """How long the run will take, part by part in the order it runs, for the
    steps still to run. A part is a stretch of consecutive steps of one kind."""
    done = set()
    if state and state.get("live"):
        done = {sid for sid, r in (state.get("steps") or {}).items() if r.get("status") == DONE}
    parts, chunk = [], []
    for step in plan["steps"]:
        if str(step.get("id")) in done:
            continue
        # A waiting step (a certificate, WAF onboarding) is its own part, so
        # its wait is named and announced rather than hidden among quick steps.
        key = (phase_of(step), step.get("kind") == "wait" or _awaits_deploy(step))
        if chunk and chunk[-1][0] != key:
            parts.append(chunk)
            chunk = []
        chunk.append((key, step))
    if chunk:
        parts.append(chunk)
    items = []
    for i, chunk in enumerate(parts, 1):
        steps = [s for _, s in chunk]
        lo = hi = 0.0
        why: list = []
        waits_on = {}                        # consecutive waits on one action progress together
        for s in steps:
            a, b, w = step_estimate(s)
            if s.get("kind") == "wait":
                poll = s.get("poll") or {}
                key = f"{poll.get('service')}:{poll.get('action')}"
                if "certificate" not in key.lower():
                    pa, pb = waits_on.get(key, (0.0, 0.0))
                    waits_on[key] = (max(pa, a), max(pb, b))
                    continue
            lo, hi = lo + a, hi + b
            if w and w not in why:
                why.append(w)
        for key, (a, b) in waits_on.items():
            lo, hi = lo + a, hi + b
            why.append(f"waits up to {int(b // 60)} minutes for BytePlus to finish (the steps before it run in parallel)")
        items.append({"index": i, "phase": _part_name(chunk[0][0][0], steps), "steps": len(steps),
                      "first": str(steps[0]["id"]), "ids": [str(s["id"]) for s in steps],
                      "lo": int(lo), "hi": int(hi), "usually": fmt_duration(lo, hi), "slow_because": why})
    lo, hi = sum(p["lo"] for p in items), sum(p["hi"] for p in items)
    slow = [p for p in items if p["hi"] >= SLOW_PHASE_S]
    if not items:
        say = "Nothing left to run."
    else:
        say = (f"The run has {len(items)} parts and usually takes {fmt_duration(lo, hi)} in all. "
               + ("Most of it is waiting: " + "; ".join(
                   f"{p['phase']}, {p['usually']} ({' — '.join(p['slow_because'])})" for p in slow)
                  + ". During a wait the run can look idle for many minutes: it isn't stuck, and a "
                    "notification says when each wait starts and when the run ends." if slow else
                  "Nothing in it waits for long."))
    return {"parts": items, "phases": items, "total": fmt_duration(lo, hi), "lo": int(lo), "hi": int(hi),
            "say": say}


def digest(summary: dict) -> list:
    """Three lines an agent can show the user as they are: done, now, next."""
    counts, total = summary.get("counts") or {}, summary.get("steps") or 0
    done, failed = counts.get("done", 0), counts.get("failed", 0) + counts.get("skipped", 0)
    lines = [f"Done: {done} of {total} steps" + (f", {failed} need attention" if failed else "")]
    latest = [l.strip() for l in summary.get("latest") or [] if l.strip()]
    if summary.get("running"):
        stage = summary.get("stage") or {}
        where = ""
        if stage:
            where = (f"{stage['phase']}" + (f" (part {stage['index']} of {stage['of']})" if stage.get("index") else "")
                     + f", {stage.get('elapsed_min', 0)} min in" + (f", usually {stage['usually']}" if stage.get("usually") else "")
                     + (" — a wait, not stuck" if stage.get("slow_because") else "") + ": ")
        lines.append("Now: " + where + (latest[-1].strip()[:160] if latest else "starting"))
    else:
        lines.append("Now: the run has finished" if summary.get("steps") else "Now: not running")
    problems = summary.get("problems") or []
    first = next((p for p in problems if p.get("kind") == "needs_you"), None) or (problems[0] if problems else None)
    if first:
        lines.append(f"Next: step {first.get('id')} ({first.get('kind')}): {first.get('fix', '')}"[:400])
    elif not summary.get("running"):
        lines.append("Next: migration_report")
    return lines


def with_stage(summary: dict, state: dict, now: float, *, running: bool) -> dict:
    """Add the part of the run in progress, and the digest an agent shows the user."""
    summary["running"] = bool(running)
    stage = state.get("stage") if running else None
    if stage:
        summary["stage"] = dict(stage, elapsed_min=int((now - stage.get("started", now)) // 60))
    summary["digest"] = digest(summary)
    return summary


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
