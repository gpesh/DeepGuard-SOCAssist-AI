"""
DeepGuard - static analyst dashboard from results.csv (T0723 case view, T0956 alerting).

Single self-contained HTML file: no JavaScript, no external resources, strict CSP,
every value HTML-escaped. Shows cue LABELS only (results.csv never contains transcripts).

usage: python scripts/build_dashboard.py --results results.csv --out dashboard.html
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import statistics
from html import escape
from pathlib import Path

LEVEL_STYLE = {1: ("#1b7f3b", "L1 Low"), 2: ("#b7950b", "L2 Moderate"),
               3: ("#d35400", "L3 High"), 4: ("#b03a2e", "L4 Critical")}
TARGET_MS = 30_000
STAGES = [("t_validation_ms", "validation"), ("t_preprocessing_ms", "preprocess"),
          ("t_detection_ms", "AASIST-L"), ("t_transcription_ms", "ASR (parallel)"),
          ("t_intent_ms", "intent"), ("t_risk_ms", "risk"), ("t_alert_ms", "alert")]

CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1c2833;background:#f4f6f7}
h1{margin:0 0 4px} .sub{color:#566573;margin-bottom:16px;font-size:13px}
.banner{background:#fef5e7;border-left:5px solid #d35400;padding:10px 14px;margin:8px 0;font-size:14px}
.cards{display:flex;gap:12px;margin:16px 0;flex-wrap:wrap}
.card{flex:1;min-width:150px;background:#fff;border-radius:8px;padding:14px;border-top:6px solid}
.card .n{font-size:34px;font-weight:700} .card .t{font-size:13px;color:#566573}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{padding:8px;border-bottom:1px solid #d5d8dc;text-align:left;vertical-align:top}
th{background:#2c3e50;color:#fff;position:sticky;top:0}
.badge{color:#fff;font-weight:700;padding:4px 8px;border-radius:4px;white-space:nowrap;display:inline-block}
.chip{display:inline-block;background:#eaf2f8;border:1px solid #aed6f1;border-radius:10px;
      padding:1px 7px;margin:1px;font-size:12px} .chip.red{background:#fdedec;border-color:#f5b7b1}
.muted{color:#7f8c8d;font-size:12px} .mono{font-family:Consolas,monospace;font-size:12px}
.hold{font-weight:700;color:#b03a2e} h2{margin:22px 0 8px} footer{margin-top:16px;font-size:12px;color:#566573}
"""


def e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


def chips(s: str, red=("verification_bypass", "prompt_injection")) -> str:
    if not s or s == "none":
        return '<span class="muted">none detected</span>'
    return "".join(f'<span class="chip{" red" if c in red else ""}">{e(c)}</span>' for c in s.split(";"))


MIT_STYLE = {"pending": "#b7950b", "approved": "#1b7f3b", "denied": "#566573", "expired": "#7f8c8d"}


def live_sections(cases_dir, audit_log) -> str:
    import json
    from deepguard import audit, mitigation
    parts = []
    cases = []
    if cases_dir and Path(cases_dir).is_dir():
        for p in sorted(Path(cases_dir).glob("*.json")):
            try:
                cases.append(json.loads(p.read_text()))
            except (OSError, ValueError):
                continue
    rows = []
    for c in sorted(cases, key=lambda c: c["received_utc"], reverse=True):
        color, lbl = LEVEL_STYLE.get(c["risk_level"], ("#000", "?"))
        a, io = c["alert"], c["alert"]["iocs"]
        ioc_txt = ", ".join([i["ip"] for i in io["ipv4"]] + [i["ip"] for i in io.get("ipv6", [])]
                            + io.get("domains", []) + io.get("urls", []) + io["emails"]
                            + io.get("md5", []) + io.get("sha1", []) + io.get("sha256", [])
                            + io.get("registry_keys", []) + io["phones"]) or "none"
        rep = c.get("ip_reputation") or {}
        if rep:
            ioc_txt += (f" | AbuseIPDB {rep.get('ip')}: score {rep.get('abuse_confidence_score')}, "
                        f"Tor {rep.get('is_tor')}, {rep.get('country_code')}, {rep.get('usage_type')}, "
                        f"{rep.get('total_reports')} reports" if rep.get("status") == "checked"
                        else f" | IP reputation: {rep.get('status')} ({rep.get('detail')})")
        rows.append(f"""<tr><td class="mono">{e(c['case_id'])}<div class="muted">{e(c['received_utc'])}</div></td>
<td><span class="badge" style="background:{color}">{e(lbl)}</span>{'<div class="hold">FAIL-CLOSED</div>' if c['fail_closed'] else ''}</td>
<td>{e(c['action'])}<div class="muted">class: {e((c.get('four_class') or {}).get('label', '—'))}</div></td><td><b>{e(c['voice_band'])}</b><div class="muted">softmax {e(c['spoof_softmax'])}</div></td>
<td><b>{e(c['intent_label'])}</b></td><td>{chips(';'.join(c['cue_labels']))}</td>
<td>{e(a['fields'].get('request_type'))}<div class="muted">role: {e(a['fields'].get('claimed_role'))} ·
 privileged: {e(a['fields'].get('privileged_request'))} · ticket {e(a['fields'].get('ticket_id'))}</div></td>
<td>{len(a['issues'])} issue(s)<div class="muted">{'<br>'.join(e(i) for i in a['issues'][:6])}</div></td>
<td class="mono">{e(ioc_txt)}{('<div class="muted">invalid: ' + e(', '.join(io['invalid_ipv4'])) + '</div>') if io['invalid_ipv4'] else ''}</td>
<td class="mono">{e(';'.join(c['rules_fired']) or 'none')}</td>
<td><b>{c['stage_ms']['classification_total']/1000:.2f} s</b></td></tr>""")
    parts.append("<h2>Live alert cases</h2>")
    parts.append("<table><thead><tr><th>Case</th><th>Risk level</th><th>Recommended action</th><th>Voice</th>"
                 "<th>Intent</th><th>Cues</th><th>Alert context</th><th>Input validation</th><th>IoCs</th>"
                 "<th>Rules fired</th><th>Time</th></tr></thead><tbody>"
                 + ("".join(rows) or '<tr><td colspan="11" class="muted">No live cases yet.</td></tr>')
                 + "</tbody></table>")
    acts = {}
    chain = "no audit log"
    if audit_log and Path(audit_log).exists():
        ok, msg = audit.verify(Path(audit_log))
        chain = ("verified: " if ok else "INTEGRITY FAILURE: ") + msg
        acts = mitigation.state(Path(audit_log))
    counts = {k: sum(a["status"] == k for a in acts.values()) for k in MIT_STYLE}
    mrows = []
    for aid, a in sorted(acts.items(), key=lambda kv: kv[1]["proposed_utc"], reverse=True):
        p, st = a["proposal"], a["status"]
        dec = a["decision"]
        mrows.append(f"""<tr><td class="mono">{e(aid)}</td><td class="mono">{e(p['case_id'])}</td>
<td>{e(p['action_type'])}</td><td>{e(p['target'])}</td><td>L{e(p['risk_level'])}</td>
<td><span class="badge" style="background:{MIT_STYLE[st]}">{e(st.upper())}</span>
{'<div class="muted">blocked attempts: ' + str(a['blocked_attempts']) + '</div>' if a['blocked_attempts'] else ''}</td>
<td>{e(dec['message'] + ' @ ' + dec['ts_utc']) if dec else '<span class="muted">awaiting analyst</span>'}</td>
<td>{e(a['execution']['result']) if a['execution'] else '<span class="muted">not executed</span>'}</td></tr>""")
    parts.append("<h2>Mitigation approval gate (human-in-the-loop)</h2>")
    parts.append(f'<div class="sub">Pending {counts["pending"]} · Approved {counts["approved"]} · '
                 f'Denied {counts["denied"]} · Expired {counts["expired"]} · audit chain {e(chain)}. '
                 "All mitigations are SIMULATED and run only after an analyst replies "
                 "<b>APPROVE &lt;action-id&gt;</b>; <b>DENY &lt;action-id&gt;</b> closes them.</div>")
    parts.append("<table><thead><tr><th>Action ID</th><th>Case</th><th>Type</th><th>Target</th><th>Level</th>"
                 "<th>Status</th><th>Analyst decision</th><th>Execution</th></tr></thead><tbody>"
                 + ("".join(mrows) or '<tr><td colspan="8" class="muted">No mitigations proposed.</td></tr>')
                 + "</tbody></table>")
    return "\n".join(parts)


def build(results: Path, out: Path, cases_dir: Path | None = None, audit_log: Path | None = None) -> str:
    rows = list(csv.DictReader(results.open(encoding="utf-8", newline="")))
    for r in rows:
        r["_lvl"] = int(r["risk_level"])
        if r["_lvl"] not in LEVEL_STYLE:
            raise SystemExit(f"invalid risk level for {r['clip_id']}")
    rows.sort(key=lambda r: (-r["_lvl"], r["clip_id"]))
    res_sha = hashlib.sha256(results.read_bytes()).hexdigest()
    totals = [float(r["t_total_to_classification_ms"]) for r in rows]
    counts = {n: sum(r["_lvl"] == n for r in rows) for n in LEVEL_STYLE}

    banners = []
    if any(r["provisional"] == "True" for r in rows):
        banners.append("<b>Provisional thresholds.</b> Voice results use the uncalibrated placeholder rule "
                       "(spoof softmax &gt; 0.5); the AI-strong band is unavailable until calibration.")
    if any(r["llm_status"] != "ok" for r in rows):
        banners.append("<b>Rules-only intent.</b> The LLM intent layer is on hold, so intent is never lower "
                       "than <i>suspicious</i> and Level 1 cannot be assigned.")
    if any(r["fail_closed"] == "True" for r in rows):
        banners.append("<b>Fail-closed cases present.</b> At least one clip had a stage failure and was escalated.")
    banners.append("<b>Coverage.</b> AASIST-L scores only the first 4.04 s of each clip; "
                   "unscored seconds are shown per row.")

    cards = "".join(
        f'<div class="card" style="border-color:{c}"><div class="n" style="color:{c}">{counts[n]}</div>'
        f'<div class="t">{e(lbl)}</div></div>' for n, (c, lbl) in LEVEL_STYLE.items())
    cards += (f'<div class="card" style="border-color:#2c3e50"><div class="n">{max(totals)/1000:.2f} s</div>'
              f'<div class="t">max time to classification (median {statistics.median(totals)/1000:.2f} s, '
              f'target {TARGET_MS/1000:.0f} s)</div></div>')

    body = []
    for r in rows:
        color, lbl = LEVEL_STYLE[r["_lvl"]]
        stage = "<br>".join(f'{e(n)}: {e(r[k])} ms' for k, n in STAGES if r.get(k))
        over = float(r["t_total_to_classification_ms"]) > TARGET_MS
        unsc = r["unscored_seconds"]
        body.append(f"""<tr>
<td class="mono">{e(r['clip_id'])}<div class="muted">{e(r['duration_s'])} s audio</div></td>
<td><span class="badge" style="background:{color}">{e(lbl)}</span>
  {'<div class="hold">HOLD authentication</div>' if r['hold_authentication'] == 'True' else ''}
  {'<div class="hold">FAIL-CLOSED</div>' if r['fail_closed'] == 'True' else ''}</td>
<td>{e(r['action'])}{('<div class="muted">class ' + e(r['class']) + (' (provisional)' if r.get('class_provisional') == 'True' else '') + '</div>') if r.get('class') else ''}</td>
<td><b>{e(r['voice_result'])}</b><div class="muted">softmax {e(r['spoof_softmax'])} · score {e(r['spoof_score'])}</div>
  <div class="muted">{e(unsc)} s unscored</div></td>
<td><b>{e(r['intent_result'])}</b><div class="muted">rules: {e(r['intent_rules_result'])} ·
  weight {e(r['persuasion_weight'])} · LLM {e(r['llm_status'])}</div></td>
<td>{chips(r['persuasion_cues'])}</td>
<td>{e(r['request_type'])}<div class="muted">role: {e(r['claimed_role'])} · privileged: {e(r['privileged_request'])}</div></td>
<td class="mono">{e(r['rules_fired'])}</td>
<td><b style="color:{'#b03a2e' if over else '#1c2833'}">{float(r['t_total_to_classification_ms'])/1000:.2f} s</b>
  <div class="muted">{stage}</div></td>
</tr>""")

    gen = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<title>DeepGuard – Analyst Dashboard</title><style>{CSS}</style></head><body>
<h1>DeepGuard – Analyst Dashboard (Phase 1 blind run)</h1>
<div class="sub">Apex Regional Credit · AI voice-clone detection for remote authentication ·
{len(rows)} clips · generated {e(gen)} UTC</div>
{''.join(f'<div class="banner">{b}</div>' for b in banners)}
<div class="cards">{cards}</div>
<h2>Phase 1 blind run</h2>
<table><thead><tr><th>Clip</th><th>Risk level</th><th>Recommended action</th><th>Voice (AASIST-L)</th>
<th>Intent</th><th>Persuasion cues</th><th>Context</th><th>Rules fired</th><th>Time to classification</th>
</tr></thead><tbody>{''.join(body)}</tbody></table>
{live_sections(cases_dir, audit_log)}
<footer>Source: results.csv SHA-256 <span class="mono">{res_sha}</span>.
Voice scores come from the AASIST-L model (higher softmax/score = more likely AI-generated);
intent from the rules-based transcript analyzer. No transcript text is shown or stored here.
DeepGuard recommends; SOC analysts decide (human-in-the-loop). Clip IDs are neutral; class and
gender are not inputs.</footer>
</body></html>
"""
    out.write_text(html, encoding="utf-8")
    return hashlib.sha256(html.encode()).hexdigest()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cases-dir", type=Path)
    ap.add_argument("--audit-log", type=Path)
    a = ap.parse_args()
    print("dashboard sha256", build(a.results, a.out, a.cases_dir, a.audit_log))
