"""
DeepGuard - Phase 1 blind run (neutral clip IDs only; no class/gender inputs).

Reads <dir>/context.csv, runs the full pipeline on every clip, writes results.csv,
and appends per-clip risk decisions + one run summary to the audit log.

usage: python scripts/run_phase1.py --dir /workspace/phase1_test --out /mnt/session/outputs/phase1
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import re
import sys
from pathlib import Path

from deepguard import audit, risk
from deepguard.context import AuthContext, ContextError
from deepguard.pipeline import Pipeline

ID_RE = re.compile(r"^DG-[0-9A-F]{8}$")
# Exact allow-list mapping from help-desk wording to AuthContext values (no fuzzy coercion).
REQ_MAP = {"password reset": "password_reset", "mfa reset": "mfa_reset",
           "privileged access": "privileged_access", "payment change": "payment_change",
           "general": "general"}
BOOL_MAP = {"yes": True, "no": False}
COLUMNS = ["clip_id", "audio_sha256", "duration_s", "request_type", "claimed_role", "privileged_request",
           "context_valid", "class", "class_provisional", "voice_result", "spoof_softmax", "spoof_score", "threshold_mode",
           "transcript_status", "intent_result", "intent_rules_result", "llm_status",
           "persuasion_weight", "persuasion_cues", "risk_level", "risk_name", "action",
           "hold_authentication", "rules_fired", "fail_closed", "provisional", "unscored_seconds",
           "t_validation_ms", "t_preprocessing_ms", "t_detection_ms", "t_transcription_ms",
           "t_intent_ms", "t_risk_ms", "t_total_to_classification_ms", "t_alert_ms"]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def safe_cell(v) -> str:
    """Neutralise spreadsheet formula injection."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?\d+(\.\d+)?", s) else s


def parse_context(row: dict):
    try:
        return AuthContext.parse({
            "request_type": REQ_MAP[row["request_type"].strip().lower()],
            "claimed_role": row["claimed_role"].strip().lower(),
            "privileged_request": BOOL_MAP[row["privileged_request"].strip().lower()],
            "ticket_id": row["clip_id"]}), ""
    except (KeyError, ContextError, AttributeError) as e:
        return None, f"{type(e).__name__}: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()

    rows = list(csv.DictReader(io.StringIO((a.dir / "context.csv").read_text(encoding="utf-8"))))
    if not rows or set(rows[0]) != {"clip_id", "filename", "request_type", "claimed_role", "privileged_request"}:
        sys.exit("context.csv: unexpected columns")
    for r in rows:
        if not ID_RE.match(r["clip_id"]) or r["filename"] != r["clip_id"] + ".wav":
            sys.exit(f"context.csv: bad clip id / filename {r['clip_id']!r}")
    if len({r["clip_id"] for r in rows}) != len(rows):
        sys.exit("context.csv: duplicate clip ids")
    rows.sort(key=lambda r: r["clip_id"])

    pipe = Pipeline()
    print(f"startup {pipe.startup_ms:.0f} ms (warm-up {pipe.warmup_ms})")
    out_rows = []
    for r in rows:
        ctx, ctx_err = parse_context(r)
        res = pipe.run(a.dir / r["filename"], ctx, request_id=r["clip_id"])
        d, s = res.decision, res.stage_ms
        out_rows.append({
            "clip_id": r["clip_id"], "audio_sha256": d.voice.get("audio_sha256"),
            "duration_s": d.coverage.get("audio_duration_s"),
            "request_type": r["request_type"], "claimed_role": r["claimed_role"],
            "privileged_request": r["privileged_request"],
            "context_valid": "yes" if ctx else f"no ({ctx_err})",
            "class": d.four_class.get("class_id"), "class_provisional": d.four_class.get("provisional"),
            "voice_result": d.voice_band, "spoof_softmax": d.voice.get("spoof_softmax"),
            "spoof_score": d.voice.get("spoof_score"), "threshold_mode": d.engine["thresholds_mode"],
            "transcript_status": res.transcript_status, "intent_result": d.intent_label,
            "intent_rules_result": d.intent.get("rules_label"), "llm_status": d.intent.get("llm_status"),
            "persuasion_weight": d.intent.get("persuasion_weight"),
            "persuasion_cues": ";".join(res.cue_labels) or "none",
            "risk_level": d.level, "risk_name": d.level_name, "action": d.action,
            "hold_authentication": d.hold_authentication, "rules_fired": ";".join(d.rules_fired) or "none",
            "fail_closed": d.fail_closed, "provisional": d.provisional,
            "unscored_seconds": d.coverage.get("unscored_seconds"),
            "t_validation_ms": s.get("validation"), "t_preprocessing_ms": s.get("preprocessing"),
            "t_detection_ms": s.get("detection"), "t_transcription_ms": s.get("transcription"),
            "t_intent_ms": s.get("intent"), "t_risk_ms": s.get("risk_scoring"),
            "t_total_to_classification_ms": s.get("classification_total"), "t_alert_ms": s.get("alert")})
        print(f"{r['clip_id']}  L{d.level}  voice={d.voice_band:<11} intent={d.intent_label:<11} "
              f"{s.get('classification_total'):>7.1f} ms")
    pipe.close()

    a.out.mkdir(parents=True, exist_ok=True)
    out = a.out / "results.csv"
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        for o in out_rows:
            w.writerow({k: safe_cell(v) for k, v in o.items()})
    digest = sha256(out)
    totals = [o["t_total_to_classification_ms"] for o in out_rows]
    audit.append("test_run", "SOCAssist-AI", {
        "test_phase": "phase1_blind", "n_clips": len(out_rows),
        "input_files_sha256": {p.name: sha256(p) for p in sorted(a.dir.iterdir())},
        "results_csv_sha256": digest, "results_written_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "risk_engine": {"version": risk.ENGINE_VERSION, "ruleset_sha256": risk.RULESET_SHA256},
        "thresholds": "placeholder_softmax (uncalibrated, provisional)", "intent_mode": "rules-only (LLM held)",
        "level_counts": {f"L{n}": sum(o["risk_level"] == n for o in out_rows) for n in (1, 2, 3, 4)},
        "max_time_to_classification_ms": max(totals), "startup_ms": pipe.startup_ms,
        "blinding": "clip IDs + help-desk context only; no class/gender/answer key accessed"})
    print(f"results.csv sha256 {digest}")


if __name__ == "__main__":
    main()
