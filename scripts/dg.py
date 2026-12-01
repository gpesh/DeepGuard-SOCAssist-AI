"""
DeepGuard demo CLI.

  dg.py run --alert ALERT.json --audio CLIP.wav     full pipeline + mitigation proposals
  dg.py decide "APPROVE ACT-XXXXXXXX-TKT-XXXX"      analyst decision (verbatim message)
  dg.py execute ACT-...                             attempt execution (gate-checked)
  dg.py status                                      mitigation states
  dg.py dashboard                                   rebuild dashboard.html

Environment (defaults in brackets):
  DEEPGUARD_AUDIT_LOG [/workspace/audit/audit_log.jsonl]
  DEEPGUARD_STATE_DIR [/workspace/deepguard_demo]   intake copies + case records
  DEEPGUARD_DASHBOARD [/mnt/session/outputs/phase1/dashboard.html]
  DEEPGUARD_RESULTS   [/mnt/session/outputs/phase1/results.csv]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))      # build_dashboard
from deepguard import audit, ipintel, mitigation                # noqa: E402
import csv  # noqa: E402
import io  # noqa: E402
from deepguard.alerts import AlertError, parse_alert, parse_alert_bytes  # noqa: E402
import re  # noqa: E402

LOG = Path(os.environ.get("DEEPGUARD_AUDIT_LOG", "/workspace/audit/audit_log.jsonl"))
STATE = Path(os.environ.get("DEEPGUARD_STATE_DIR", "/workspace/deepguard_demo"))
DASH = Path(os.environ.get("DEEPGUARD_DASHBOARD", "/mnt/session/outputs/phase1/dashboard.html"))
RESULTS = Path(os.environ.get("DEEPGUARD_RESULTS", "/mnt/session/outputs/phase1/results.csv"))
MAX_AUDIO = 10 * 1024 * 1024


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def rebuild_dashboard():
    import build_dashboard
    build_dashboard.build(RESULTS, DASH, cases_dir=STATE / "cases", audit_log=LOG)


def intake(src: Path, dest_dir: Path, max_bytes: int) -> Path:
    if not src.is_file() or src.is_symlink():
        raise SystemExit(f"not a regular file: {src}")
    if src.stat().st_size > max_bytes:
        raise SystemExit(f"file too large: {src.name}")
    dst = dest_dir / src.name
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o440)
    return dst


def cmd_run(a):
    t_up = dt.datetime.now(dt.timezone.utc)
    run_id = f"{t_up:%Y%m%dT%H%M%S}-{secrets.token_hex(2)}"
    d = STATE / "intake" / run_id
    d.mkdir(parents=True, mode=0o750)
    audio_p = intake(Path(a.audio), d, MAX_AUDIO)
    if a.alert:
        alert_p = intake(Path(a.alert), d, 64 * 1024)
        try:
            al = parse_alert(alert_p)
        except AlertError as e:
            audit.append("alert_rejected", "DeepGuard-intake",
                         {"run_id": run_id, "alert_sha256": sha256(alert_p), "reason": str(e)}, LOG)
            raise SystemExit(f"ALERT REJECTED: {e}")
    elif a.context_csv and (row := csv_row(Path(a.context_csv), audio_p.stem)) is not None:
        al = parse_alert_bytes(json.dumps(row).encode())
        al.issues.insert(0, "context from CSV row (fields not in the CSV are reported missing)")
    else:                                    # no context supplied -> context missing -> fail closed
        al = parse_alert_bytes(b"{}")
        al.issues.insert(0, "no context CSV row or alert JSON provided; context missing")
    stem = audio_p.stem
    case_id = al.clip_id or (stem if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", stem) else f"DG-{secrets.token_hex(4).upper()}")
    audit.append("alert_intake", "DeepGuard-intake",
                 {"run_id": run_id, "case_id": case_id, "audio_file": audio_p.name,
                  "audio_sha256": sha256(audio_p), "alert": al.safe_dict()}, LOG)

    from deepguard.alerts import classify_ip
    import ipaddress
    vip = al.fields.get("voip_source_ip")
    ip_check = None
    if al.voip_ip_status == "malformed":
        ip_check = lambda: ipintel.IPReputation(None, "malformed", detail="voip_source_ip malformed")  # noqa: E731
    elif al.voip_ip_status in ("ok", "private"):
        client = ipintel.client_from_env(cache_file=STATE / "ipintel_cache.json")
        ip_check = lambda: client.check(vip)  # noqa: E731
    from deepguard.pipeline import Pipeline
    pipe = Pipeline(audit_path=LOG)
    res = pipe.run(audio_p, al.context, request_id=case_id, expected_sha256=al.fields.get("audio_sha256"),
                   ip_check=ip_check)
    pipe.close()
    dec = res.decision
    f = al.fields
    props, skipped = mitigation.propose(
        {"case_id": case_id, "clip_id": al.clip_id, "risk_level": dec.level, "ticket_id": f.get("ticket_id"),
         "claimed_employee": f.get("claimed_employee"), "source_ip": f.get("source_ip"),
         "ip_class": al.ip_class, "voip_source_ip": vip,
         "voip_ip_class": classify_ip(ipaddress.ip_address(vip)) if vip else None}, LOG)
    case = {"run_id": run_id, "case_id": case_id, "received_utc": t_up.isoformat(timespec="seconds"),
            "alert": al.safe_dict(), "audio_sha256": dec.voice.get("audio_sha256"),
            "risk_level": dec.level, "risk_name": dec.level_name, "action": dec.action,
            "voice_band": dec.voice_band, "spoof_softmax": dec.voice.get("spoof_softmax"),
            "intent_label": dec.intent_label, "cue_labels": res.cue_labels,
            "rules_fired": dec.rules_fired, "fail_closed": dec.fail_closed, "provisional": dec.provisional,
            "four_class": dec.four_class, "spoof_score": dec.voice.get("spoof_score"),
            "stage_ms": res.stage_ms, "startup_ms": pipe.startup_ms, "ip_reputation": dec.enrichment,
            "mitigations": [p["action_id"] for p in props], "mitigations_skipped": skipped}
    (STATE / "cases").mkdir(parents=True, exist_ok=True, mode=0o750)
    (STATE / "cases" / f"{run_id}_{case_id}.json").write_text(json.dumps(case, indent=1))
    rebuild_dashboard()

    print(f"CASE {case_id}  ->  L{dec.level} {dec.level_name}  ({dec.action})")
    print(f"  voice={dec.voice_band} (softmax {dec.voice.get('spoof_softmax')})  intent={dec.intent_label}"
          f"  cues={','.join(res.cue_labels) or 'none'}")
    print(f"  class: {dec.four_class.get('label')}")
    print(f"  rules fired: {','.join(dec.rules_fired) or 'none'}   fail_closed={dec.fail_closed}")
    print(f"  time to classification {res.stage_ms['classification_total']/1000:.2f} s"
          f"  (model startup {pipe.startup_ms/1000:.1f} s, not on the per-call path)")
    print(f"  alert issues: {len(al.issues)}" + "".join(f"\n    - {i}" for i in al.issues))
    ioc = al.iocs
    print(f"  IoCs: ipv4={[i['ip'] for i in ioc['ipv4']]} invalid_ipv4={ioc['invalid_ipv4']} "
          f"emails={ioc['emails']} phones={ioc['phones']}")
    r = dec.enrichment
    if r:
        print(f"  IP reputation (voip_source_ip {r.get('ip') or '-'}): {r['status']}" +
              (f" score={r['abuse_confidence_score']} tor={r['is_tor']} cc={r['country_code']} "
               f"usage={r['usage_type']} reports={r['total_reports']}{' (cached)' if r.get('cached') else ''}"
               if r["status"] == "checked" else f" ({r.get('detail')})"))
    for s in skipped:
        print(f"  not proposed: {s}")
    for p in props:
        print(f"  PROPOSED {p['action_id']}  {p['action_type']:<12} {p['target']}")
    if props:
        print("  Nothing runs until the analyst replies 'APPROVE <action-id>' or 'DENY <action-id>'.")


CSV_COLS = {"clip_id", "filename", "ticket_id", "timestamp", "claimed_employee", "request_type", "claimed_role",
            "privileged_request", "source_ip", "voip_source_ip", "callback_number", "caller_email", "audio_sha256"}


def csv_row(path: Path, stem: str):
    """Row whose filename (without extension) or clip_id equals the audio file stem."""
    raw = path.read_bytes()
    if len(raw) > 1_000_000:
        raise SystemExit("context CSV too large")
    for r in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))):
        names = {Path((r.get("filename") or "").strip()).stem, (r.get("clip_id") or "").strip()}
        if stem in names:
            out = {k: (v.strip() if isinstance(v, str) else v) for k, v in r.items()
                   if k in CSV_COLS and k != "filename" and v not in (None, "")}
            out.setdefault("ticket_id", out.get("clip_id") or stem)
            return out
    return None


def cmd_key(a):
    try:
        print(f"AbuseIPDB key installed (0600). Loaded key ends with: {ipintel.install_key()}")
    except ipintel.KeyError_ as e:
        raise SystemExit(f"KEY NOT LOADED: {e}")


def cmd_ipcheck(a):
    c = ipintel.client_from_env(cache_file=STATE / "ipintel_cache.json")
    print(json.dumps(c.check(a.ip).to_dict(), indent=1))


def case_summary(c: dict, acts: dict) -> dict:
    """DG_JSON case entry built ONLY from the stored case record (no free-text invention)."""
    fc = c.get("four_class") or {}
    sm, sc = c.get("spoof_softmax"), c.get("spoof_score")
    return {"clip_id": c["case_id"], "class": fc.get("label", "unknown"), "voice_result": c["voice_band"],
            "voice_score": f"softmax {sm} (score {sc})" if sc is not None else f"softmax {sm}",
            "intent": c["intent_label"], "cues": c["cue_labels"], "risk_level": f"L{c['risk_level']}",
            "action": c["action"], "time_s": round(c["stage_ms"]["classification_total"] / 1000, 2),
            "issues": c["alert"]["issues"] + [f"rule {r}" for r in c["rules_fired"]],
            "proposals": [{"action_id": aid, "description": f"{acts[aid]['proposal']['action_type']}: "
                           f"{acts[aid]['proposal']['target']} (simulated)", "status": acts[aid]["status"]}
                          for aid in c.get("mitigations", []) if aid in acts]}


def cmd_summary(a):
    """Print <DG_JSON> for the latest case record of each clip in a batch folder (or --clips)."""
    clips = set(a.clips.split(",")) if a.clips else {p.stem for p in Path(a.batch_dir).iterdir()
                                                       if p.suffix.lower() in (".wav", ".flac")}
    latest = {}
    for p in sorted((STATE / "cases").glob("*.json")):
        c = json.loads(p.read_text())
        if c["case_id"] in clips:
            latest[c["case_id"]] = c                       # files sort by run_id -> last wins
    acts = mitigation.state(LOG)
    print("<DG_JSON>\n" + json.dumps({"cases": [case_summary(latest[k], acts) for k in sorted(latest)]})
          + "\n</DG_JSON>")


def cmd_benchmark(a):
    from deepguard import benchmark
    out = Path(a.out) if a.out else Path("/workspace/benchmarks") / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        r = benchmark.run(Path(a.input), out, LOG, stress=a.stress, ip_mode=a.ip_mode,
                          cache_file=STATE / "ipintel_cache.json")
    except benchmark.BenchmarkRefused as e:
        audit.append("benchmark_refused", "DeepGuard-benchmark", {"input": Path(a.input).name, "reason": str(e)[:300]}, LOG)
        raise
    print(f"benchmark: {r['clips']} clips -> {r['rows']} rows (stress={a.stress}, ip={a.ip_mode})")
    for i in r["ignored"][:10]:
        print(f"  ignored: {i}")
    print(f"predictions: {r['predictions']}\nLOCKED sha256 {r['sha256']} (lock.json + main audit log)")


def cmd_score(a):
    from deepguard import scoring
    pred = Path(a.predictions)
    r = scoring.score(pred, Path(a.key), a.key_sha256, LOG, Path(a.out) if a.out else pred.parent / "score",
                      summaries=a.summary)
    m = json.loads((Path(r["out_dir"]) / "metrics.json").read_text())
    for t in ("voice_origin", "intent", "escalation", "four_class"):
        d = m["tasks"][t]["all"]
        print(f"  {t:<13} acc={d['accuracy']}" + (f" P={d['precision']} R={d['recall']} FPR={d['FPR']} FNR={d['FNR']}"
                                                   if t != "four_class" else f" macroP={d['precision_macro']} macroR={d['recall_macro']}"))
    print(f"  ioc overall F1={m['ioc']['overall']['F1']}  hallucination={m['hallucination'].get('overall_field_mismatch_rate', 'n/a')}")
    print(f"report: {r['out_dir']}/BENCHMARK_RESULTS.md  metrics sha256 {r['metrics_sha256']}")


def cmd_export(a):
    from deepguard import export
    try:
        key = ipintel.load_key()
    except ipintel.KeyError_:
        key = None
    try:
        rebuild_dashboard()
    except Exception:
        pass
    r = export.build(Path(a.out), key=key)
    del key
    if not r["ok"]:
        print("EXPORT REFUSED - secret/audio scan findings (values not shown):")
        for f, why in r["findings"][:50]:
            print(f"  {f}: {why}")
        raise SystemExit(1)
    audit.append("export_built", "DeepGuard-export", {k: r[k] for k in ("zip", "sha256", "bytes", "files")}, LOG)
    print(f"export: {r['zip']}\n  sha256 {r['sha256']}\n  {r['bytes']} bytes, {r['files']} files; secret scan clean")


def cmd_decide(a):
    try:
        r = mitigation.decide(a.message, LOG)
    except mitigation.GateError as e:
        raise SystemExit(f"REFUSED: {e}")
    rebuild_dashboard()
    print(f"{r['action_id']}: {r['status'].upper()}" + (f" -> {r['result']}" if r.get("executed") else ""))


def cmd_execute(a):
    try:
        r = mitigation.execute(a.action_id, LOG, requested_by="cli execute")
    except mitigation.GateError as e:
        rebuild_dashboard()
        raise SystemExit(f"BLOCKED: {e}")
    print(r)


def cmd_status(a):
    for aid, s in mitigation.state(LOG).items():
        print(f"{aid}  {s['proposal']['action_type']:<12} {s['status']:<9} executed={s['executed']} "
              f"blocked_attempts={s['blocked_attempts']}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--alert"); r.add_argument("--context-csv"); r.add_argument("--audio", required=True)
    dd = sub.add_parser("decide"); dd.add_argument("message")
    e = sub.add_parser("execute"); e.add_argument("action_id")
    sub.add_parser("status"); sub.add_parser("dashboard"); sub.add_parser("ipintel-key")
    bm = sub.add_parser("benchmark"); bm.add_argument("--input", required=True); bm.add_argument("--out")
    bm.add_argument("--stress", action="store_true"); bm.add_argument("--ip-mode", choices=["live", "mock", "off"], default="live")
    sc = sub.add_parser("score"); sc.add_argument("--predictions", required=True); sc.add_argument("--key", required=True)
    sc.add_argument("--key-sha256", required=True); sc.add_argument("--summary", nargs="*"); sc.add_argument("--out")
    ex = sub.add_parser("export"); ex.add_argument("--out", default="/mnt/session/outputs/DeepGuard_SOCAssist_workspace.zip")
    sm = sub.add_parser("summary"); g = sm.add_mutually_exclusive_group(required=True)
    g.add_argument("--batch-dir"); g.add_argument("--clips")
    ic = sub.add_parser("ipintel-check"); ic.add_argument("ip")
    a = ap.parse_args()
    {"run": cmd_run, "decide": cmd_decide, "ipintel-key": cmd_key, "ipintel-check": cmd_ipcheck, "summary": cmd_summary, "benchmark": cmd_benchmark, "score": cmd_score, "export": cmd_export, "execute": cmd_execute, "status": cmd_status,
     "dashboard": lambda _: (rebuild_dashboard(), print(f"dashboard: {DASH}"))}[a.cmd](a)


if __name__ == "__main__":
    main()
