"""
DeepGuard - Hugging Face Space (Gradio, CPU only)
Agentic AI system for adversarial voice-cloning detection in remote employee authentication.
Prototype for ISEC692 (DCWF T0956 detect, T0750 correlate, T0723 document/escalate).
"""
from __future__ import annotations

import os

os.environ.setdefault("GRADIO_ANALYTICS_ENABLED", "False")
os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")

import datetime as dt
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import shutil
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
MODEL_DIR = Path(os.environ.get("DEEPGUARD_MODEL_DIR", "/tmp/deepguard_models"))
DATA_DIR = Path(os.environ.get("DEEPGUARD_DATA_DIR", "/tmp/deepguard_data"))
os.environ["DEEPGUARD_AASIST_DIR"] = str(MODEL_DIR / "aasist")
os.environ["DEEPGUARD_WHISPER_DIR"] = str(MODEL_DIR / "whisper")

import gradio as gr  # noqa: E402

from deepguard import audit, mitigation, risk  # noqa: E402
from deepguard.alerts import CLIP_RE, AlertError, parse_alert_bytes  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("deepguard.app")

BANNER = "Prototype for ISEC692. Use only synthetic or consented test audio."
EXAMPLES = APP_DIR / "examples"
EXAMPLE_SET = {
    "normal": ("alert_normal_DG-731EC7D8.json", "DG-731EC7D8.wav"),
    "highrisk": ("alert_highrisk_DG-48AFCB41.json", "DG-48AFCB41.wav"),
    "noisy": ("alert_noisy_DG-11F155B4.json", "DG-11F155B4.wav"),
}
REQUEST_TYPES = [("Password reset", "password reset"), ("MFA reset", "mfa reset"),
                 ("Privileged access", "privileged access"), ("Payment change", "payment change"),
                 ("Account unlock", "account unlock"),
                 ("General", "general")]
ROLES = [("Employee", "employee"), ("Manager", "manager"), ("Executive", "executive")]
MAX_AUDIO_BYTES = 10 * 1024 * 1024
MAX_ZIP_BYTES = 60 * 1024 * 1024
MAX_ZIP_MEMBERS = 40
MAX_ZIP_AUDIO = 10
LEVEL = {1: ("#1b7f3b", "L1 LOW"), 2: ("#b7950b", "L2 MODERATE"), 3: ("#d35400", "L3 HIGH"),
         4: ("#b03a2e", "L4 CRITICAL")}
MIT_COLOR = {"pending": "#b7950b", "approved": "#1b7f3b", "denied": "#566573", "expired": "#7f8c8d"}
STAGES = [("validation", "Upload validation"), ("preprocessing", "Preprocessing"),
          ("detection", "AASIST-L detection"), ("transcription", "Transcription (parallel)"),
          ("intent", "Intent (rules)"), ("risk_scoring", "Risk scoring"),
          ("classification_total", "TOTAL upload → classification"), ("alert", "Alert + audit + proposals")]


# ============================================================================ models
def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _fetch(url: str, dest: Path, sha: str, max_bytes: int = 20 * 1024 * 1024):
    if dest.is_file() and _sha256(dest) == sha:
        return "cached"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url, timeout=60) as r, tmp.open("wb") as fh:
        n = 0
        while chunk := r.read(1 << 16):
            n += len(chunk)
            if n > max_bytes:
                raise RuntimeError(f"download too large: {url}")
            fh.write(chunk)
    if _sha256(tmp) != sha:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 mismatch for {dest.name}; refusing to load")
    tmp.replace(dest)
    return "downloaded"


def ensure_models() -> dict:
    """Download AASIST-L (pinned commit) and Whisper base.en (pinned revision); verify hashes."""
    from huggingface_hub import snapshot_download
    pkg = APP_DIR / "deepguard"
    m = json.loads((pkg / "model_manifest.json").read_text())
    root = f"https://raw.githubusercontent.com/clovaai/aasist/{m['source_commit']}"
    base = f"{root}/models"
    spec = m["models"]["AASIST-L"]
    ad = MODEL_DIR / "aasist"
    out = {
        "AASIST.py": _fetch(f"{base}/{m['code']['file']}", ad / m["code"]["file"], m["code"]["sha256"]),
        "AASIST-L.conf": _fetch(f"{root}/config/{spec['config']}", ad / spec["config"], spec["config_sha256"]),
        "AASIST-L.pth": _fetch(f"{base}/{spec['weights']}", ad / spec["weights"], spec["weights_sha256"]),
    }
    w = json.loads((pkg / "asr_manifest.json").read_text())["models"]["base.en"]
    wd = MODEL_DIR / "whisper" / "base.en"
    snapshot_download(w["repo"], revision=w["revision"], local_dir=str(wd), allow_patterns=list(w["files"]))
    for fname, meta in w["files"].items():
        if _sha256(wd / fname) != meta["sha256"]:
            raise RuntimeError(f"Whisper {fname}: SHA-256 mismatch; refusing to load")
    out["whisper base.en"] = f"verified @ {w['revision'][:10]}"
    return out


DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
log.info("Downloading and verifying models ...")
_t = time.perf_counter()
MODEL_STATUS = ensure_models()
from deepguard.pipeline import Pipeline  # noqa: E402

_threads = max(1, (os.cpu_count() or 2) // 2)
PIPE = Pipeline(asr_threads=_threads, det_threads=_threads)
STARTUP_S = round(time.perf_counter() - _t, 1)
PIPE_LOCK = threading.Lock()
log.info("Models ready in %.1f s: %s", STARTUP_S, MODEL_STATUS)


# ============================================================================ session state
def _sid(request: gr.Request | None) -> str:
    raw = (getattr(request, "session_hash", None) or "anonymous").encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def _log_path(request) -> Path:
    d = DATA_DIR / "sessions"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d / f"audit_{_sid(request)}.jsonl"


_FAILS: dict = {}
_FAIL_LOCK = threading.Lock()
MAX_FAILS, LOCKOUT_S = 5, 300


def cleanup_session(request: gr.Request):
    p = _log_path(request)
    p.unlink(missing_ok=True)
    _FAILS.pop(_sid(request), None)


def _is_temp_upload(p: Path) -> bool:
    """Only ever delete Gradio's temporary upload copies, never packaged examples."""
    try:
        rp = p.resolve()
    except OSError:
        return False
    roots = [Path(tempfile.gettempdir()).resolve()]
    if os.environ.get("GRADIO_TEMP_DIR"):
        roots.append(Path(os.environ["GRADIO_TEMP_DIR"]).resolve())
    return APP_DIR not in rp.parents and any(r in rp.parents for r in roots)


def _discard(*paths):
    for p in paths:
        if p and _is_temp_upload(Path(p)):
            Path(p).unlink(missing_ok=True)
            try:
                Path(p).parent.rmdir()
            except OSError:
                pass


# ============================================================================ analysis
def _form_alert(audio_path: Path, audio_sha: str, f: dict) -> bytes:
    stem = audio_path.stem
    a = {"ticket_id": f"WEB-{secrets.token_hex(3).upper()}",
         "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
         "claimed_employee": f["employee"], "request_type": f["request_type"],
         "claimed_role": f["role"], "privileged_request": bool(f["privileged"]),
         "source_ip": f["source_ip"], "callback_number": f["callback"], "caller_email": f["email"],
         "audio_sha256": audio_sha}
    if CLIP_RE.match(stem):
        a["clip_id"] = stem
    return json.dumps(a).encode()


def analyze_pair(audio_path: Path, alert_bytes: bytes | None, form: dict, log_p: Path, source: str) -> dict:
    received = dt.datetime.now(dt.timezone.utc)
    if audio_path.stat().st_size > MAX_AUDIO_BYTES:
        raise gr.Error("Audio file larger than 10 MB.")
    audio_sha = _sha256(audio_path)
    alert_rejected = None
    raw = alert_bytes if alert_bytes is not None else _form_alert(audio_path, audio_sha, form)
    try:
        al = parse_alert_bytes(raw)
    except AlertError as e:                       # unusable alert: analyse audio, context unknown
        alert_rejected = str(e)
        al = parse_alert_bytes(b"{}")
        al.issues.insert(0, f"ALERT REJECTED: {e}")
    case_id = al.clip_id or (audio_path.stem if CLIP_RE.match(audio_path.stem) else
                             f"DG-{secrets.token_hex(4).upper()}")
    audit.append("alert_intake", "DeepGuard-web-intake",
                 {"case_id": case_id, "source": source, "audio_sha256": audio_sha,
                  "alert_rejected": alert_rejected, "alert": al.safe_dict()}, log_p)
    with PIPE_LOCK:
        res = PIPE.run(audio_path, al.context, request_id=case_id, write_audit=False,
                       expected_sha256=al.fields.get("audio_sha256"))
    d = res.decision
    t = time.perf_counter()
    risk.record(d, path=log_p)
    f = al.fields
    props, skipped = mitigation.propose(
        {"case_id": case_id, "clip_id": al.clip_id or (case_id if CLIP_RE.match(case_id) else None),
         "risk_level": d.level, "ticket_id": f.get("ticket_id"), "claimed_employee": f.get("claimed_employee"),
         "source_ip": f.get("source_ip"), "ip_class": al.ip_class}, log_p)
    stage = dict(res.stage_ms)
    stage["alert"] = round((time.perf_counter() - t) * 1000, 1)
    return {"case_id": case_id, "source": source, "received_utc": received.isoformat(timespec="seconds"),
            "audio_sha256": audio_sha, "duration_s": d.coverage.get("audio_duration_s"),
            "unscored_s": d.coverage.get("unscored_seconds"), "alert": al.safe_dict(),
            "level": d.level, "action": d.action, "voice_band": d.voice_band, "four_class": d.four_class,
            "spoof_softmax": d.voice.get("spoof_softmax"), "spoof_score": d.voice.get("spoof_score"),
            "detector_status": d.voice.get("status"), "provisional": d.provisional,
            "intent": d.intent_label, "intent_rules": d.intent.get("rules_label"),
            "llm_status": d.intent.get("llm_status"), "transcript_status": res.transcript_status,
            "cues": res.cue_labels, "rules_fired": d.rules_fired, "fail_closed": d.fail_closed,
            "reasons": d.reasons, "stage_ms": stage, "mitigations": [p["action_id"] for p in props],
            "skipped": skipped}


def _pair_zip(zpath: Path, workdir: Path) -> tuple[list, list]:
    notes, pairs = [], []
    if zpath.stat().st_size > MAX_ZIP_BYTES:
        raise gr.Error("Zip larger than 60 MB.")
    try:
        z = zipfile.ZipFile(zpath)
    except zipfile.BadZipFile:
        raise gr.Error("Not a valid zip file.")
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > MAX_ZIP_MEMBERS:
            raise gr.Error(f"Zip has more than {MAX_ZIP_MEMBERS} files.")
        if sum(i.file_size for i in infos) > 4 * MAX_ZIP_BYTES:
            raise gr.Error("Zip expands too large (possible zip bomb).")
        audio, alerts = {}, {}
        for i in infos:
            name = Path(i.filename).name                      # basename only: no path traversal
            if i.filename.startswith("__MACOSX") or name.startswith(".") or not name:
                continue
            ext = Path(name).suffix.lower()
            if ext in (".wav", ".flac"):
                if i.file_size > MAX_AUDIO_BYTES:
                    notes.append(f"{name}: skipped (> 10 MB)")
                    continue
                p = workdir / f"{len(audio):02d}_{re.sub(r'[^A-Za-z0-9._-]', '_', name)}"
                p.write_bytes(z.read(i))
                audio[Path(name).stem] = p
            elif ext == ".json":
                if i.file_size > 64 * 1024:
                    notes.append(f"{name}: skipped (> 64 KB)")
                    continue
                alerts[Path(name).stem] = z.read(i)
            else:
                notes.append(f"{name}: ignored (not .wav/.flac/.json)")
    if len(audio) > MAX_ZIP_AUDIO:
        raise gr.Error(f"Zip has more than {MAX_ZIP_AUDIO} audio files.")
    clip_of = {}
    for stem, b in alerts.items():
        try:
            clip_of[stem] = parse_alert_bytes(b).clip_id
        except AlertError:
            clip_of[stem] = None
    used = set()
    for astem, p in sorted(audio.items()):
        clip = astem
        match = next((s for s in alerts if s == clip or clip_of.get(s) == clip or s.endswith(clip)), None)
        if match:
            used.add(match)
        else:
            notes.append(f"{astem}: no matching alert JSON; form fields used as context")
        pairs.append((p, alerts.get(match), Path(p).name.split("_", 1)[1]))
    for s in alerts:
        if s not in used:
            notes.append(f"{s}.json: no matching audio; not analysed")
    if not pairs:
        raise gr.Error("Zip contains no .wav/.flac audio.")
    return pairs, notes


# ============================================================================ rendering
def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _badge(text, color, big=False):
    pad = "8px 16px;font-size:22px" if big else "3px 8px;font-size:13px"
    return (f'<span style="background:{color};color:#fff;font-weight:700;border-radius:6px;'
            f'padding:{pad};display:inline-block;white-space:nowrap">{e(text)}</span>')


def _chips(items, red=("verification_bypass", "prompt_injection")):
    if not items:
        return '<span style="color:#7f8c8d">none detected</span>'
    return "".join(
        f'<span style="display:inline-block;margin:2px;padding:1px 8px;border-radius:10px;font-size:12px;'
        f'background:{"#fdedec" if c in red else "#eaf2f8"};border:1px solid {"#f5b7b1" if c in red else "#aed6f1"};'
        f'color:#1c2833">{e(c)}</span>' for c in items)


TBL = 'style="border-collapse:collapse;width:100%;font-size:13px;color:#1c2833;background:#fff"'
TH = 'style="background:#2c3e50;color:#fff;padding:6px;text-align:left"'
TD = 'style="padding:6px;border-bottom:1px solid #d5d8dc;vertical-align:top"'


def _case_card(c: dict, acts: dict) -> str:
    color, lbl = LEVEL[c["level"]]
    a, io = c["alert"], c["alert"]["iocs"]
    iocs = ([f"IP {i['ip']} ({i['class']})" for i in io["ipv4"]] + [f"invalid IP {x}" for x in io["invalid_ipv4"]]
            + [f"email {x}" for x in io["emails"]] + [f"phone {x}" for x in io["phones"]]
            + [f"url {x}" for x in io["urls"]] + [f"IPv6 {i['ip']}" for i in io.get("ipv6", [])]
            + [f"domain {x}" for x in io.get("domains", [])] + [f"MD5 {x}" for x in io.get("md5", [])]
            + [f"SHA-1 {x}" for x in io.get("sha1", [])] + [f"SHA-256 {x}" for x in io.get("sha256", [])]
            + [f"registry {x}" for x in io.get("registry_keys", [])])
    f = a["fields"]
    stage_rows = "".join(
        f'<tr><td {TD}>{e(n)}</td><td {TD} align="right"><b>{e(c["stage_ms"].get(k))}</b> ms</td></tr>'
        for k, n in STAGES if c["stage_ms"].get(k) is not None)
    total_s = c["stage_ms"].get("classification_total", 0) / 1000
    mit = ""
    if c["mitigations"]:
        rows = "".join(
            f'<tr><td {TD}><code>{e(aid)}</code></td><td {TD}>{e(acts[aid]["proposal"]["action_type"])}</td>'
            f'<td {TD}>{e(acts[aid]["proposal"]["target"])}</td>'
            f'<td {TD}>{_badge(acts[aid]["status"].upper(), MIT_COLOR[acts[aid]["status"]])}</td>'
            f'<td {TD}>{e(acts[aid]["execution"]["result"]) if acts[aid]["execution"] else "—"}</td></tr>'
            for aid in c["mitigations"] if aid in acts)
        mit = (f'<h4 style="margin:10px 0 4px">Proposed mitigations (simulated, require analyst approval)</h4>'
               f'<table {TBL}><tr><th {TH}>Action ID</th><th {TH}>Type</th><th {TH}>Target</th>'
               f'<th {TH}>Status</th><th {TH}>Execution</th></tr>{rows}</table>')
    if c["skipped"]:
        mit += '<div style="font-size:12px;color:#566573;margin-top:4px">Not proposed: ' + \
               "; ".join(e(s) for s in c["skipped"]) + "</div>"
    flags = []
    if c["fail_closed"]:
        flags.append(_badge("FAIL-CLOSED", "#b03a2e"))
    if c["provisional"]:
        flags.append(_badge("PROVISIONAL THRESHOLDS", "#7f8c8d"))
    return f"""
<div style="border:1px solid #d5d8dc;border-left:10px solid {color};border-radius:8px;padding:14px;margin:10px 0;background:#fff;color:#1c2833">
 <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
  {_badge(lbl, color, big=True)}
  <div><div style="font-size:18px;font-weight:700"><code>{e(c['case_id'])}</code></div>
   <div style="font-size:12px;color:#566573">{e(c['source'])} · {e(c['received_utc'])} · audio SHA-256 {e(c['audio_sha256'][:16])}…</div></div>
  <div style="margin-left:auto;text-align:right"><div style="font-size:22px;font-weight:700">{total_s:.2f} s</div>
   <div style="font-size:12px;color:#566573">upload → classification (target 30 s)</div></div>
 </div>
 <div style="margin:8px 0 0;font-size:15px"><b>Four-class label:</b> {e((c.get('four_class') or {}).get('label', '—'))}</div>
 <div style="margin:10px 0;padding:8px 12px;background:#f4f6f7;border-radius:6px"><b>Recommended action:</b> {e(c['action'])} {' '.join(flags)}</div>
 <div style="display:flex;gap:12px;flex-wrap:wrap">
  <div style="flex:1;min-width:230px"><h4 style="margin:4px 0">Voice (AASIST-L)</h4>
   <div style="font-size:20px;font-weight:700">{e(c['voice_band'])}</div>
   <div style="font-size:13px">spoof softmax <b>{e(c['spoof_softmax'])}</b> · score <b>{e(c['spoof_score'])}</b></div>
   <div style="font-size:12px;color:#566573">detector {e(c['detector_status'])} · {e(c['duration_s'])} s audio, {e(c['unscored_s'])} s beyond the scored first 4.04 s</div>
   <h4 style="margin:10px 0 4px">Intent (rules-based transcript analysis)</h4>
   <div style="font-size:20px;font-weight:700">{e(c['intent'])}</div>
   <div style="font-size:12px;color:#566573">rules: {e(c['intent_rules'] or 'n/a')} · LLM {e(c['llm_status'] or 'n/a')} · transcript {e(c['transcript_status'])} (not stored)</div>
   <div style="margin-top:4px">{_chips(c['cues'])}</div></div>
  <div style="flex:1;min-width:230px"><h4 style="margin:4px 0">Parsed IoCs</h4>
   <div style="font-size:13px">{'<br>'.join(e(x) for x in iocs) or '<span style="color:#7f8c8d">none</span>'}</div>
   <h4 style="margin:10px 0 4px">Input validation ({len(a['issues'])} issue(s))</h4>
   <div style="font-size:13px">{'<br>'.join('⚠ ' + e(i) for i in a['issues']) or '✔ all fields valid'}</div>
   <div style="font-size:12px;color:#566573;margin-top:4px">context: {e(f.get('request_type'))} · role {e(f.get('claimed_role'))} · privileged {e(f.get('privileged_request'))} · ticket {e(f.get('ticket_id'))}</div></div>
  <div style="flex:1;min-width:230px"><h4 style="margin:4px 0">Time per stage</h4><table {TBL}>{stage_rows}</table>
   <div style="font-size:12px;color:#566573;margin-top:6px">Rules fired: <code>{e(', '.join(c['rules_fired']) or 'none')}</code></div></div>
 </div>
 {mit}
</div>"""


def render(cases: list, last_ids: list, log_p: Path) -> str:
    acts = mitigation.state(log_p) if log_p.exists() else {}
    chain = audit.verify(log_p) if log_p.exists() else (True, "OK: 0 entries")
    by_id = {c["_uid"]: c for c in cases}
    latest = "".join(_case_card(by_id[u], acts) for u in last_ids if u in by_id) or \
        '<div style="color:#566573;padding:10px">Upload audio and click <b>Analyze</b>, or try an example.</div>'
    counts = {n: sum(c["level"] == n for c in cases) for n in LEVEL}
    cards = "".join(
        f'<div style="flex:1;min-width:110px;background:#fff;border-top:6px solid {col};border-radius:6px;padding:8px;color:#1c2833">'
        f'<div style="font-size:26px;font-weight:700;color:{col}">{counts[n]}</div><div style="font-size:12px">{e(lbl)}</div></div>'
        for n, (col, lbl) in LEVEL.items())
    pend = sum(a["status"] == "pending" for a in acts.values())
    cards += (f'<div style="flex:1;min-width:110px;background:#fff;border-top:6px solid #b7950b;border-radius:6px;padding:8px;color:#1c2833">'
              f'<div style="font-size:26px;font-weight:700">{pend}</div><div style="font-size:12px">mitigations pending</div></div>')
    rows = []
    for c in reversed(cases):
        col, lbl = LEVEL[c["level"]]
        st = [acts[a]["status"] for a in c["mitigations"] if a in acts]
        mst = ", ".join(f"{st.count(s)} {s}" for s in MIT_COLOR if st.count(s)) or "—"
        rows.append(f'<tr><td {TD}><code>{e(c["case_id"])}</code><div style="font-size:11px;color:#7f8c8d">{e(c["received_utc"])}</div></td>'
                    f'<td {TD}>{_badge(lbl, col)}</td><td {TD}>{e((c.get("four_class") or {}).get("label", "—"))}</td>'
                    f'<td {TD}>{e(c["voice_band"])} ({e(c["spoof_softmax"])})</td>'
                    f'<td {TD}>{e(c["intent"])}</td><td {TD}>{_chips(c["cues"])}</td>'
                    f'<td {TD}>{len(c["alert"]["issues"])}</td><td {TD}>{c["stage_ms"]["classification_total"]/1000:.2f} s</td>'
                    f'<td {TD}>{e(mst)}</td><td {TD} style="font-size:12px">{e(c["action"])}</td></tr>')
    table = (f'<table {TBL}><tr><th {TH}>Case</th><th {TH}>Risk</th><th {TH}>Class</th><th {TH}>Voice (softmax)</th><th {TH}>Intent</th>'
             f'<th {TH}>Cues</th><th {TH}>Issues</th><th {TH}>Time</th><th {TH}>Mitigations</th><th {TH}>Action</th></tr>'
             + ("".join(rows) or f'<tr><td {TD} colspan="10" style="color:#7f8c8d">No cases yet.</td></tr>') + "</table>")
    mrows = []
    for aid, a in sorted(acts.items(), key=lambda kv: kv[1]["proposed_utc"], reverse=True):
        p, st, dec = a["proposal"], a["status"], a["decision"]
        mrows.append(f'<tr><td {TD}><code>{e(aid)}</code></td><td {TD}><code>{e(p["case_id"])}</code></td>'
                     f'<td {TD}>{e(p["action_type"])}</td><td {TD}>{e(p["target"])}</td><td {TD}>L{e(p["risk_level"])}</td>'
                     f'<td {TD}>{_badge(st.upper(), MIT_COLOR[st])}</td>'
                     f'<td {TD}>{e(dec["message"] + " @ " + dec["ts_utc"]) if dec else "awaiting analyst"}</td>'
                     f'<td {TD}>{e(a["execution"]["result"]) if a["execution"] else "not executed"}</td></tr>')
    mcount = {k: sum(a["status"] == k for a in acts.values()) for k in MIT_COLOR}
    mtable = (f'<div style="font-size:13px;margin-bottom:4px">Pending {mcount["pending"]} · Approved {mcount["approved"]} · '
              f'Denied {mcount["denied"]} · Expired {mcount["expired"]} — all actions are SIMULATED.</div>'
              f'<table {TBL}><tr><th {TH}>Action ID</th><th {TH}>Case</th><th {TH}>Type</th><th {TH}>Target</th>'
              f'<th {TH}>Level</th><th {TH}>Status</th><th {TH}>Analyst decision</th><th {TH}>Execution</th></tr>'
              + ("".join(mrows) or f'<tr><td {TD} colspan="8" style="color:#7f8c8d">No mitigations proposed.</td></tr>')
              + "</table>")
    chain_txt = ("✔ audit chain verified — " if chain[0] else "✖ AUDIT CHAIN FAILURE — ") + chain[1]
    return f"""<div style="font-family:system-ui,Segoe UI,Arial,sans-serif;color:#1c2833">
<h3 style="margin:4px 0">Latest analysis</h3>{latest}
<h3 style="margin:16px 0 6px">Session summary</h3><div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px">{cards}</div>
<h3 style="margin:12px 0 6px">Mitigation status (human-in-the-loop gate)</h3>{mtable}
<h3 style="margin:12px 0 6px">All cases analysed in this session</h3>{table}
<div style="font-size:12px;color:#566573;margin-top:8px">{e(chain_txt)}. Voice scores: AASIST-L (higher = more likely AI-generated; thresholds provisional/uncalibrated). Intent: rules-based analyzer on a Whisper base.en transcript that is discarded after analysis. DeepGuard recommends; SOC analysts decide.</div>
</div>"""


def _pending_choices(log_p: Path):
    if not log_p.exists():
        return []
    return [(f"{aid} · {a['proposal']['action_type']} · {a['proposal']['target']}", aid)
            for aid, a in mitigation.state(log_p).items() if a["status"] == "pending"]


def _audit_tail(log_p: Path, n: int = 12) -> str:
    if not log_p.exists():
        return "[]"
    lines = log_p.read_text().splitlines()[-n:]
    out = []
    for ln in lines:
        x = json.loads(ln)
        out.append({"ts_utc": x["ts_utc"], "event_type": x["event_type"], "actor": x["actor"],
                    "details": {k: v for k, v in x["details"].items() if k in
                                ("case_id", "action_id", "action_type", "decision", "status", "level",
                                 "level_name", "result", "reason", "message", "source", "rules_fired")},
                    "entry_hash": x["entry_hash"][:16] + "…"})
    return json.dumps(out[::-1], indent=1)                 # newest first


def _outputs(cases, last_ids, log_p, status):
    ch = _pending_choices(log_p)
    return (render(cases, last_ids, log_p), cases, last_ids,
            gr.update(choices=ch, value=ch[0][1] if ch else None,
                      label=f"Pending mitigation ({len(ch)} awaiting decision)"),
            _audit_tail(log_p), str(log_p) if log_p.exists() else None, status)


def _run_cases(jobs, form, cases, request, status_prefix=""):
    log_p = _log_path(request)
    cases = list(cases or [])
    last = []
    for path, alert_bytes, source in jobs:
        c = analyze_pair(Path(path), alert_bytes, form, log_p, source)
        c["_uid"] = secrets.token_hex(6)
        cases.append(c)
        last.append(c["_uid"])
    lv = ", ".join(f'{cases[-len(last) + i]["case_id"]} → L{cases[-len(last) + i]["level"]}' for i in range(len(last)))
    return _outputs(cases, last, log_p, (status_prefix + f"Analysed {len(last)} clip(s): {lv}").strip())


# ============================================================================ handlers
def on_upload(f):
    if not f:
        return None, "No audio selected."
    p = Path(f)
    if p.suffix.lower() not in (".wav", ".flac"):
        _discard(f)
        return None, "⚠ Only .wav or .flac files are accepted."
    return str(p), f"Selected audio: {p.name} ({p.stat().st_size / 1024:.0f} KB)"


def analyze(audio, alert_file, zip_file, employee, req_type, role, privileged, ip, email, callback,
            cases, request: gr.Request):
    form = {"employee": employee, "request_type": req_type, "role": role, "privileged": privileged,
            "source_ip": ip, "email": email, "callback": callback}
    try:
        if zip_file:
            with tempfile.TemporaryDirectory(dir=DATA_DIR) as td:
                os.chmod(td, 0o700)
                pairs, notes = _pair_zip(Path(zip_file), Path(td))
                jobs = [(p, b, f"zip:{Path(zip_file).name}/{n}") for p, b, n in pairs]
                out = _run_cases(jobs, form, cases, request)
            note = (" | Zip notes: " + "; ".join(notes)) if notes else ""
            return (*out[:-1], out[-1] + note, None, None, None, "No audio selected.")
        if not audio or not Path(audio).is_file():
            raise gr.Error("Please upload an audio file (.wav/.flac), a zip, or click an example.")
        alert_bytes = Path(alert_file).read_bytes() if alert_file else None
        if alert_bytes is not None and len(alert_bytes) > 64 * 1024:
            raise gr.Error("Alert JSON larger than 64 KB.")
        src = "upload + alert JSON" if alert_bytes is not None else "upload + form context"
        out = _run_cases([(audio, alert_bytes, src)], form, cases, request)
        return (*out, None, None, None, "No audio selected.")
    finally:
        _discard(audio, alert_file, zip_file)          # never keep uploaded audio/alerts


def run_example(kind, cases, request):
    alert_name, clip = EXAMPLE_SET[kind]
    form = {"employee": "", "request_type": "general", "role": "employee", "privileged": False,
            "source_ip": "", "email": "", "callback": ""}
    return _run_cases([(EXAMPLES / "audio" / clip, (EXAMPLES / "alerts" / alert_name).read_bytes(),
                        f"example: {kind}")], form, cases, request)


def ex_normal(cases, request: gr.Request):
    return run_example("normal", cases, request)


def ex_high(cases, request: gr.Request):
    return run_example("highrisk", cases, request)


def ex_noisy(cases, request: gr.Request):
    return run_example("noisy", cases, request)


def _decide(verdict, action_id, passcode, cases, last_ids, request):
    log_p = _log_path(request)
    sid = _sid(request)
    expected = os.environ.get("ANALYST_PASSCODE", "")

    def done(msg):
        return (*_outputs(cases, last_ids, log_p, msg), "")            # always clear passcode box

    if len(expected) < 8:
        return done("✖ Decisions disabled: the Space secret ANALYST_PASSCODE is not set (min 8 chars).")
    if not action_id:
        return done("✖ Select a pending mitigation first.")
    with _FAIL_LOCK:
        n, since = _FAILS.get(sid, (0, 0.0))
        if n >= MAX_FAILS and time.time() - since < LOCKOUT_S:
            return done(f"✖ Too many wrong passcodes. Locked for {int(LOCKOUT_S - (time.time() - since))} s.")
    if not hmac.compare_digest((passcode or "").encode(), expected.encode()):
        with _FAIL_LOCK:
            n, _ = _FAILS.get(sid, (0, 0.0))
            _FAILS[sid] = (n + 1, time.time())
        if log_p.exists() and audit.verify(log_p)[0]:
            audit.append("mitigation_decision_rejected", "DeepGuard-web-gate",
                         {"action_id": action_id if mitigation.ID_RE.match(action_id) else "invalid-id",
                          "reason": "wrong analyst passcode"}, log_p)
        time.sleep(1.0)
        return done("✖ Wrong analyst passcode. Nothing was executed.")
    with _FAIL_LOCK:
        _FAILS.pop(sid, None)
    try:
        r = mitigation.decide(f"{verdict} {action_id}", log_p)
    except mitigation.GateError as ex:
        return done(f"✖ Refused: {ex}")
    msg = (f"✔ {action_id} APPROVED → {r['result']}" if r.get("executed")
           else f"✔ {action_id} DENIED. Nothing was executed.")
    return done(msg)


def approve(action_id, passcode, cases, last_ids, request: gr.Request):
    return _decide("APPROVE", action_id, passcode, cases, last_ids, request)


def deny(action_id, passcode, cases, last_ids, request: gr.Request):
    return _decide("DENY", action_id, passcode, cases, last_ids, request)


# ============================================================================ UI
CSS = """
#upload-audio button, #upload-audio {min-height:84px !important; font-size:20px !important}
#banner {background:#fef5e7;border-left:6px solid #d35400;padding:10px 14px;border-radius:4px;color:#1c2833}
#banner p {margin:0;font-weight:700;color:#1c2833}
"""

with gr.Blocks(title="DeepGuard – Voice-Clone Authentication Risk", delete_cache=(600, 900)) as demo:
    gr.Markdown(f"{BANNER}", elem_id="banner")
    gr.Markdown("# 🛡️ DeepGuard\nAI voice-clone detection for remote employee authentication "
                "(Apex Regional Credit help desk). Upload the call audio tied to an authentication request; "
                "DeepGuard scores it with **AASIST-L**, transcribes it with **Whisper base.en**, checks the "
                "transcript for persuasion cues, and assigns **risk level 1–4**. Level 3–4 cases propose "
                "*simulated* mitigations that run only after an analyst approves them.")
    cases_st, last_st, audio_st = gr.State([]), gr.State([]), gr.State(None)
    with gr.Row():
        with gr.Column(scale=1):
            up = gr.UploadButton("⬆  Upload audio (.wav / .flac)", file_types=[".wav", ".flac"],
                                 type="filepath", variant="primary", size="lg", elem_id="upload-audio")
            up_label = gr.Markdown("No audio selected.")
            with gr.Accordion("Help desk context", open=True):
                employee = gr.Textbox("Demo Employee", label="Claimed employee")
                with gr.Row():
                    req_type = gr.Dropdown(REQUEST_TYPES, value="password reset", label="Request type")
                    role = gr.Dropdown(ROLES, value="employee", label="Claimed role")
                privileged = gr.Checkbox(False, label="Privileged request")
                ip = gr.Textbox("198.51.100.10", label="Source IP")
                email = gr.Textbox("demo.employee@apexregional.example", label="Caller email")
                callback = gr.Textbox("+1-555-0100", label="Callback number")
            with gr.Accordion("Optional: alert JSON or batch zip", open=False):
                alert_file = gr.File(label="Alert JSON (overrides the form fields)", file_types=[".json"],
                                     type="filepath")
                zip_file = gr.File(label="Zip of audio + alert JSON pairs (every pair is analysed)",
                                   file_types=[".zip"], type="filepath")
            run_btn = gr.Button("Analyze", variant="primary", size="lg")
            gr.Markdown("**One-click examples** (synthetic clips):")
            with gr.Row():
                b1 = gr.Button("Normal request")
                b2 = gr.Button("High-risk request")
                b3 = gr.Button("Noisy alert")
        with gr.Column(scale=2):
            status = gr.Markdown(f"Models loaded and verified in {STARTUP_S} s. Ready.")
            dash = gr.HTML(render([], [], Path("/nonexistent")))
            with gr.Group():
                gr.Markdown("### Human-in-the-loop approval gate\nMitigations are simulated and run only "
                            "after an analyst approves them with the analyst passcode.")
                with gr.Row():
                    pending = gr.Dropdown([], label="Pending mitigation (0 awaiting decision)", scale=3)
                    passcode = gr.Textbox(label="Analyst passcode", type="password", scale=2)
                with gr.Row():
                    ap_btn = gr.Button("✔ Approve", variant="primary")
                    dn_btn = gr.Button("✖ Deny", variant="stop")
            with gr.Accordion("Audit log (this session, hash-chained)", open=False):
                audit_view = gr.Code("[]", language="json", label="Latest entries (newest first)")
                audit_dl = gr.File(label="Download session audit log", interactive=False)

    up.upload(on_upload, up, [audio_st, up_label])
    outs = [dash, cases_st, last_st, pending, audit_view, audit_dl, status]
    run_btn.click(analyze, [audio_st, alert_file, zip_file, employee, req_type, role, privileged, ip, email,
                            callback, cases_st], outs + [alert_file, zip_file, audio_st, up_label],
                  concurrency_id="pipeline", concurrency_limit=1)
    for b, fn in ((b1, ex_normal), (b2, ex_high), (b3, ex_noisy)):
        b.click(fn, [cases_st], outs, concurrency_id="pipeline", concurrency_limit=1)
    ap_btn.click(approve, [pending, passcode, cases_st, last_st], outs + [passcode], concurrency_id="gate",
                 concurrency_limit=1)
    dn_btn.click(deny, [pending, passcode, cases_st, last_st], outs + [passcode], concurrency_id="gate",
                 concurrency_limit=1)
    demo.unload(cleanup_session)

if __name__ == "__main__":
    demo.queue(max_size=20).launch(css=CSS, max_file_size="60mb", footer_links=[],
                                   server_name=os.environ.get("GRADIO_SERVER_NAME", "0.0.0.0"))
