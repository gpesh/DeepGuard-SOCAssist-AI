"""
DeepGuard - HITL mitigation approval gate (T0723 escalation, human-in-the-loop)

* At L3/L4 DeepGuard PROPOSES simulated mitigations; it never executes them on its own.
* State is replayed from the hash-chained audit log (single source of truth). If the
  chain does not verify, every decision and execution is refused (fail closed).
* A decision must be the analyst's verbatim message: "APPROVE <action-id>" / "DENY <action-id>".
* execute() runs only for an APPROVED, unexpired, not-yet-executed proposal whose decision
  is bound to the proposal's audit-entry hash. Every refused attempt is logged.
* All actions are SIMULATED: nothing touches a firewall, IdP or ticketing system.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import re
import secrets
from pathlib import Path
from typing import Optional

from deepguard import audit

TTL_HOURS = 24
ACTION_TYPES = {"BLOCK_IP": "BLK", "SUSPEND_AUTH": "SUSP", "OPEN_TICKET": "TKT"}
ID_RE = re.compile(r"^ACT-[0-9A-F]{8}-(?:BLK|SUSP|TKT)-[0-9A-F]{4}$")
MSG_RE = re.compile(r"^\s*(APPROVE|DENY)\s+(ACT-[0-9A-F]{8}-(?:BLK|SUSP|TKT)-[0-9A-F]{4})\s*$")
PROPOSER = "DeepGuard-mitigation-gate"
APPROVER = "human-analyst (chat message relayed verbatim)"


class GateError(RuntimeError):
    pass


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@contextlib.contextmanager
def _lock(log: Path):
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log.parent / ".mitigation.lock", "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _entries(log: Path):
    if not log.exists():
        return
    with log.open("rb") as fh:
        for line in fh:
            yield json.loads(line)


def state(log: Path) -> dict:
    """Replay mitigation events -> {action_id: record}."""
    acts: dict = {}
    for e in _entries(log):
        t, d = e["event_type"], e["details"]
        aid = d.get("action_id")
        if t == "mitigation_proposed":
            acts[aid] = {"proposal": d, "proposal_entry_hash": e["entry_hash"], "proposed_utc": e["ts_utc"],
                         "status": "pending", "executed": False, "decision": None,
                         "execution": None, "blocked_attempts": 0}
        elif aid in acts:
            a = acts[aid]
            if t == "mitigation_decision" and a["status"] == "pending":
                a["status"] = "approved" if d["decision"] == "APPROVE" else "denied"
                a["decision"] = {**d, "ts_utc": e["ts_utc"]}
            elif t == "mitigation_executed":
                a["executed"], a["execution"] = True, {**d, "ts_utc": e["ts_utc"]}
            elif t == "mitigation_blocked":
                a["blocked_attempts"] += 1
    now = _now()
    for a in acts.values():
        if a["status"] == "pending" and dt.datetime.fromisoformat(a["proposal"]["expires_utc"]) < now:
            a["status"] = "expired"
    return acts


def _require_chain(log: Path):
    if log.exists():
        ok, msg = audit.verify(log)
        if not ok:
            raise GateError(f"audit log integrity failure ({msg}); all mitigation actions refused")


def propose(case: dict, log: Path) -> tuple[list, list]:
    """case: case_id, clip_id, risk_level, ticket_id, claimed_employee, source_ip, ip_class,
    voip_source_ip, voip_ip_class (voip_source_ip preferred for BLOCK_IP)."""
    if case["risk_level"] < 3:
        return [], []
    short = (case.get("clip_id") or case["case_id"])[-8:]
    if not re.fullmatch(r"[0-9A-F]{8}", short):
        short = secrets.token_hex(4).upper()
    plan, skipped = [], []
    plan.append(("OPEN_TICKET", f"SOC incident for help-desk ticket {case.get('ticket_id') or 'UNKNOWN'}",
                 "risk level requires SOC review"))
    if case.get("claimed_employee"):
        plan.append(("SUSPEND_AUTH", f"account of claimed employee '{case['claimed_employee']}'",
                     "hold authentication until analyst decision"))
    else:
        skipped.append("SUSPEND_AUTH: claimed employee missing/invalid; analyst must identify account")
    if case.get("voip_source_ip"):                       # preferred: validated VoIP source IP
        bip, bcls, label = case["voip_source_ip"], case.get("voip_ip_class"), "voip_source_ip"
    else:
        bip, bcls, label = case.get("source_ip"), case.get("ip_class"), "source_ip"
    if bip and bcls in ("global", "documentation"):
        plan.append(("BLOCK_IP", f"{bip}/32 (24 h) [{label}]", "source of high-risk authentication call"))
    elif bip:
        skipped.append(f"BLOCK_IP: {label} {bip} is internal/reserved; not auto-proposed")
    else:
        skipped.append("BLOCK_IP: source IP missing or malformed")
    out = []
    with _lock(log):
        _require_chain(log)
        for kind, target, why in plan:
            aid = f"ACT-{short}-{ACTION_TYPES[kind]}-{secrets.token_hex(2).upper()}"
            d = {"action_id": aid, "action_type": kind, "target": target, "reason": why,
                 "case_id": case["case_id"], "clip_id": case.get("clip_id"),
                 "risk_level": case["risk_level"], "simulated": True,
                 "expires_utc": (_now() + dt.timedelta(hours=TTL_HOURS)).isoformat(timespec="seconds"),
                 "requires": f"analyst reply 'APPROVE {aid}' or 'DENY {aid}'"}
            audit.append("mitigation_proposed", PROPOSER, d, log)
            out.append(d)
    return out, skipped


def decide(message: str, log: Path) -> dict:
    m = MSG_RE.match(message or "")
    if not m:
        raise GateError("message must be exactly 'APPROVE <action-id>' or 'DENY <action-id>'")
    verdict, aid = m.groups()
    with _lock(log):
        _require_chain(log)
        acts = state(log)
        if aid not in acts:
            raise GateError(f"unknown action id {aid}")
        a = acts[aid]
        if a["status"] != "pending":
            raise GateError(f"{aid} is {a['status']}; decisions are final")
        audit.append("mitigation_decision", APPROVER,
                     {"action_id": aid, "decision": verdict, "message": f"{verdict} {aid}",
                      "proposal_entry_hash": a["proposal_entry_hash"]}, log)
        if verdict == "APPROVE":
            return _execute_locked(aid, log, requested_by="approval")
        return {"action_id": aid, "status": "denied", "executed": False}


def execute(action_id: str, log: Path, requested_by: str = "manual") -> dict:
    with _lock(log):
        return _execute_locked(action_id, log, requested_by)


def _execute_locked(aid: str, log: Path, requested_by: str) -> dict:
    def refuse(why):
        if log.exists() and audit.verify(log)[0]:
            audit.append("mitigation_blocked", PROPOSER,
                         {"action_id": aid if ID_RE.match(aid or "") else "invalid-id",
                          "reason": why, "requested_by": requested_by[:40]}, log)
        raise GateError(why)

    try:
        _require_chain(log)
    except GateError as e:
        raise GateError(str(e)) from None
    acts = state(log)
    a = acts.get(aid)
    if a is None:
        refuse("unknown action id")
    if a["status"] != "approved":
        refuse(f"not approved (status: {a['status']}); human approval required")
    if a["decision"].get("proposal_entry_hash") != a["proposal_entry_hash"]:
        refuse("approval not bound to this proposal")
    if a["executed"]:
        refuse("already executed (single use)")
    p = a["proposal"]
    result = {"BLOCK_IP": f"SIMULATED: firewall deny rule for {p['target']}",
              "SUSPEND_AUTH": f"SIMULATED: authentication suspended for {p['target']}",
              "OPEN_TICKET": f"SIMULATED: SOC incident INC-{_now():%Y%m%d}-{aid[-4:]} opened"}[p["action_type"]]
    audit.append("mitigation_executed", PROPOSER,
                 {"action_id": aid, "simulated": True, "result": result,
                  "approved_by_entry": a["decision"].get("message")}, log)
    return {"action_id": aid, "status": "approved", "executed": True, "result": result}
