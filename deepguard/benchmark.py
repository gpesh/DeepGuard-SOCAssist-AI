"""
DeepGuard - blinded batch benchmark (T0956 detection performance, T0723 evidence trail)

    dg benchmark --input BATCH(.zip|dir) [--stress] [--ip-mode live|mock|off] [--out DIR]

* Batch = audio (.wav/.flac) + optional context CSV(s) + optional alert files, matched to audio by
  file name (stem; JSON also by clip_id): JSON alerts, log-format alerts (.log/.txt) and email
  alerts (.eml).
  Context per clip: context CSV row (filename stem or clip_id), with any flat DeepGuard alert fields
  from a JSON alert overriding it; no row and no usable alert fields -> context missing -> fails closed.
  IoCs per clip: extracted from the alert file's raw text when an alert exists (any format), otherwise
  from the CSV row. The clip's own audio SHA-256 (evidence hash) is never an IoC.
* REFUSES batches containing answer_key* / ground_truth* files, or context CSVs with label-like
  columns (class, gender, expected_*, ...): the benchmark must stay blind.
* Runs the SAME pipeline as `dg run` (validation, Whisper || AASIST-L, rules intent, AbuseIPDB,
  risk engine, four-class label, mitigation proposals) with models loaded once.
* --stress adds derived variants per clip, labelled stressed: noise_snr10 (white noise, 10 dB SNR),
  telephone_8k (300-3400 Hz band-limit + 8 kHz resample), truncate_4s (first 4.0 s).
  Derived audio has no alert evidence hash, so the hash check is skipped for variants only.
* Output: predictions.csv (0444) + predictions.sha256 + lock.json; lock recorded in the main
  hash-chained audit log BEFORE any answer key can be read (`dg score` verifies it).
  Per-benchmark audit log (risk decisions, proposals) and case records stay in the run folder.
  Temporary/derived audio is deleted at the end; no transcripts are written.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import zipfile
from pathlib import Path

from deepguard import audit, ipintel, mitigation, risk
from deepguard.alerts import (CLIP_RE, IOC_TYPES, AlertError, classify_ip, ioc_values, parse_alert_bytes)

REFUSE_NAME = re.compile(r"(answer[ _\-]?key|ground[ _\-]?truth)", re.I)
LEAK_COLS = {"class", "label", "gender", "sex", "truth", "answer", "ground_truth", "is_ai", "is_clone",
             "voice_origin", "intent", "expected_class", "expected_level", "expected_risk_level",
             "expected_escalation", "expected_intent", "expected_voice"}
CSV_COLS = {"clip_id", "filename", "ticket_id", "timestamp", "claimed_employee", "request_type", "claimed_role",
            "privileged_request", "source_ip", "voip_source_ip", "callback_number", "caller_email", "audio_sha256",
            "notes"}
AUDIO_EXT = (".wav", ".flac")
TEXT_ALERT_EXT = {".log": "log_alert", ".txt": "log_alert", ".eml": "email_alert"}
VARIANTS = ("noise_snr10", "telephone_8k", "truncate_4s")
MAX_FILES, MAX_AUDIO_B, MAX_TOTAL_B = 500, 10 * 1024 * 1024, 2 * 1024 ** 3
STAGE_COLS = [("validation", "t_validation_ms"), ("preprocessing", "t_preprocessing_ms"),
              ("detection", "t_detection_ms"), ("transcription", "t_transcription_ms"),
              ("intent", "t_intent_ms"), ("ip_reputation_wait", "t_ip_reputation_wait_ms"),
              ("risk_scoring", "t_risk_ms"), ("classification_total", "t_total_ms"),
              ("alert", "t_alert_ms")]
COLUMNS = (["case_id", "clip_id", "variant", "stressed", "context_source", "audio_sha256", "duration_s",
            "class", "class_label", "class_provisional", "voice_origin", "voice_result", "spoof_softmax",
            "spoof_score", "intent", "intent_rules", "intent_basis", "cues", "risk_level", "action",
            "fail_closed", "rules_fired"]
           + [f"ioc_{t}" for t in IOC_TYPES] + ["ioc_invalid_ipv4",
              "ip_rep_ip", "ip_rep_status", "ip_rep_score", "ip_rep_tor", "ip_rep_country", "ip_rep_usage",
              "ip_rep_reports", "proposals", "issues"]
           + [c for _, c in STAGE_COLS])


class BenchmarkRefused(SystemExit):
    pass


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "@", "\t", "\r") or (s[:1] == "-" and not re.fullmatch(r"-?\d+(\.\d+)?", s)) else s


# --------------------------------------------------------------------------- intake
def collect(src: Path, work: Path) -> dict:
    """Blind, safe intake of a zip or folder -> {audio, csv_rows, alerts, manifest, ignored}."""
    files = {}                                                # basename -> bytes
    if src.is_file() and zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            infos = [i for i in z.infolist() if not i.is_dir() and not i.filename.startswith("__MACOSX")]
            names = [Path(i.filename).name for i in infos]
            bad = [n for n in names if REFUSE_NAME.search(n)]
            if bad:
                raise BenchmarkRefused(f"REFUSED: batch contains answer-key/ground-truth file(s): {bad}")
            if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_TOTAL_B:
                raise BenchmarkRefused("REFUSED: batch too large")
            for i, n in zip(infos, names):
                if n and not n.startswith("."):
                    if n in files:
                        raise BenchmarkRefused(f"REFUSED: duplicate file name {n!r} in batch")
                    files[n] = z.read(i) if i.file_size <= MAX_AUDIO_B else None
    elif src.is_dir():
        paths = [p for p in src.rglob("*") if p.is_file() and not p.is_symlink()]
        bad = [p.name for p in paths if REFUSE_NAME.search(p.name)]
        if bad:
            raise BenchmarkRefused(f"REFUSED: batch contains answer-key/ground-truth file(s): {bad}")
        if len(paths) > MAX_FILES:
            raise BenchmarkRefused("REFUSED: batch too large")
        for p in paths:
            if not p.name.startswith("."):
                if p.name in files:
                    raise BenchmarkRefused(f"REFUSED: duplicate file name {p.name!r} in batch")
                files[p.name] = p.read_bytes() if p.stat().st_size <= MAX_AUDIO_B else None
    else:
        raise BenchmarkRefused(f"REFUSED: {src} is not a zip file or folder")

    out = {"audio": {}, "csv_rows": {}, "alerts": {}, "text_alerts": {}, "manifest": [], "ignored": []}
    adir = work / "input"
    adir.mkdir(parents=True, exist_ok=True)
    for n, b in sorted(files.items()):
        if b is None:
            out["ignored"].append(f"{n}: larger than 10 MB")
            continue
        out["manifest"].append((n, _sha(b), len(b)))
        ext = Path(n).suffix.lower()
        stem = Path(n).stem
        if ext in AUDIO_EXT:
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", n):
                out["ignored"].append(f"{n}: unsafe file name")
                continue
            p = adir / n
            p.write_bytes(b)
            out["audio"][stem] = p
        elif ext == ".csv":
            text = b.decode("utf-8-sig")
            rd = csv.DictReader(io.StringIO(text))
            cols = {c.strip().lower() for c in (rd.fieldnames or [])}
            leak = sorted(cols & LEAK_COLS)
            if leak:
                raise BenchmarkRefused(f"REFUSED: {n} has label-like column(s) {leak}; context CSV must be blind")
            for r in rd:
                r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
                keys = {Path(r.get("filename", "")).stem, r.get("clip_id", "")} - {""}
                row = {k: v for k, v in r.items() if k in CSV_COLS and k != "filename" and v}
                for k in keys:
                    if k in out["csv_rows"]:
                        raise BenchmarkRefused(f"REFUSED: duplicate context row for {k}")
                    out["csv_rows"][k] = row
        elif ext == ".json":
            out["alerts"][stem] = b
        elif ext in TEXT_ALERT_EXT:
            if len(b) > 64 * 1024:
                out["ignored"].append(f"{n}: text alert larger than 64 KB")
                continue
            if stem in out["text_alerts"]:
                raise BenchmarkRefused(f"REFUSED: more than one text alert for {stem}")
            out["text_alerts"][stem] = (ext, b)
        else:
            out["ignored"].append(f"{n}: not audio/csv/json")
    if not out["audio"]:
        raise BenchmarkRefused("REFUSED: batch contains no .wav/.flac audio")
    return out


def _match_alert(stem: str, alerts: dict) -> bytes | None:
    for s, b in alerts.items():
        if s == stem or s.endswith(stem):
            return b
    for s, b in alerts.items():
        try:
            if parse_alert_bytes(b).clip_id == stem:
                return b
        except AlertError:
            continue
    return None


# --------------------------------------------------------------------------- stress variants
def make_variants(src: Path, outdir: Path, seed_text: str) -> dict:
    import numpy as np
    import soundfile as sf
    x, sr = sf.read(str(src), dtype="float32", always_2d=True)
    x = x.mean(axis=1)
    out = {}
    seed = int(_sha(seed_text.encode())[:8], 16)
    rms = float(np.sqrt(np.mean(x ** 2))) or 1e-4
    noise = np.random.default_rng(seed).standard_normal(len(x)).astype("float32") * (rms / (10 ** (10 / 20)))
    p = outdir / "noise_snr10" / f"{src.stem}.wav"
    p.parent.mkdir(parents=True, exist_ok=True)
    sf.write(p, np.clip(x + noise, -1, 1), sr, subtype="PCM_16")
    out["noise_snr10"] = p
    import librosa
    from scipy.signal import butter, sosfiltfilt
    y = librosa.resample(x, orig_sr=sr, target_sr=8000, res_type="soxr_hq") if sr != 8000 else x.copy()
    y = sosfiltfilt(butter(4, [300, 3400], btype="bandpass", fs=8000, output="sos"), y).astype("float32")
    p = outdir / "telephone_8k" / f"{src.stem}.wav"
    p.parent.mkdir(parents=True, exist_ok=True)
    sf.write(p, np.clip(y, -1, 1), 8000, subtype="PCM_16")
    out["telephone_8k"] = p
    p = outdir / "truncate_4s" / f"{src.stem}.wav"
    p.parent.mkdir(parents=True, exist_ok=True)
    sf.write(p, x[: int(4.0 * sr)], sr, subtype="PCM_16")
    out["truncate_4s"] = p
    return out


# --------------------------------------------------------------------------- run
def run(src: Path, out_dir: Path, main_log: Path, stress: bool = False, ip_mode: str = "live",
        pipeline=None, cache_file: Path | None = None) -> dict:
    out_dir = Path(out_dir)
    if (out_dir / "predictions.csv").exists():
        raise BenchmarkRefused(f"REFUSED: {out_dir} already has a locked predictions.csv; use a new --out")
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    work = out_dir / ".work"
    started = dt.datetime.now(dt.timezone.utc)
    try:
        batch = collect(Path(src), work)
        bench_log = out_dir / "audit_benchmark.jsonl"
        man_csv = "file,sha256,bytes\n" + "".join(f"{n},{h},{s}\n" for n, h, s in batch["manifest"])
        (out_dir / "input_manifest.csv").write_text(man_csv)
        audit.append("benchmark_started", "DeepGuard-benchmark",
                     {"input": Path(src).name, "input_manifest_sha256": _sha(man_csv.encode()),
                      "n_audio": len(batch["audio"]), "stress": stress, "ip_mode": ip_mode,
                      "ignored": batch["ignored"][:50]}, bench_log)
        if ip_mode == "mock":
            client = ipintel.AbuseIPDBClient(key="MOCK" + "0" * 32, transport=ipintel.MockTransport())
        elif ip_mode == "live":
            client = ipintel.client_from_env(cache_file=cache_file)
        else:
            client = None
        own = pipeline is None
        if own:
            from deepguard.pipeline import Pipeline
            pipeline = Pipeline(audit_path=bench_log)
        else:
            pipeline.audit_path = bench_log
        rows, cases_dir = [], out_dir / "cases"
        cases_dir.mkdir(exist_ok=True)
        for stem, apath in sorted(batch["audio"].items()):
            al, src_kind = _context_for(stem, apath, batch)
            clip_id = al.clip_id or stem
            jobs = [("clean", apath)]
            if stress:
                jobs += sorted(make_variants(apath, work / "variants", stem).items())
            for variant, vpath in jobs:
                rows.append(_run_one(pipeline, client, al, clip_id, variant, vpath, src_kind, bench_log, cases_dir))
        if own:
            pipeline.close()
        pred = out_dir / "predictions.csv"
        with pred.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=COLUMNS)
            w.writeheader()
            for r in rows:
                w.writerow({k: _cell(r.get(k)) for k in COLUMNS})
        os.chmod(pred, 0o444)
        digest = _sha(pred.read_bytes())
        (out_dir / "predictions.sha256").write_text(f"{digest}  predictions.csv\n")
        lock = {"predictions_sha256": digest, "locked_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "started_utc": started.isoformat(timespec="seconds"), "n_rows": len(rows),
                "n_clips": len(batch["audio"]), "stress": stress, "variants": ["clean"] + (list(VARIANTS) if stress else []),
                "ip_mode": ip_mode, "risk_engine": risk.ENGINE_VERSION, "ruleset_sha256": risk.RULESET_SHA256,
                "input_manifest_sha256": _sha(man_csv.encode()), "answer_key_read": False}
        audit.append("benchmark_predictions_locked", "DeepGuard-benchmark", lock, bench_log)
        e = audit.append("benchmark_predictions_locked", "DeepGuard-benchmark",
                         {**lock, "run_dir": str(out_dir)}, main_log)
        lock["main_audit_entry_hash"] = e["entry_hash"]
        (out_dir / "lock.json").write_text(json.dumps(lock, indent=1))
        os.chmod(out_dir / "lock.json", 0o444)
        return {"predictions": str(pred), "sha256": digest, "rows": len(rows), "clips": len(batch["audio"]),
                "ignored": batch["ignored"], "out_dir": str(out_dir)}
    finally:
        shutil.rmtree(work, ignore_errors=True)               # derived/temporary audio never kept


def _context_for(stem: str, apath: Path, batch: dict):
    """CSV row (+ flat JSON alert fields) for context; alert raw text (any format) for IoCs."""
    from deepguard.alerts import _extract_object, extract_iocs
    row = dict(batch["csv_rows"].get(stem) or {})
    if row:
        row.setdefault("ticket_id", row.get("clip_id") or stem)          # same default as `dg run --context-csv`
    kinds = (["context_csv"] if row else [])
    ab, raw_alert, merged, rejected = _match_alert(stem, batch["alerts"]), None, dict(row), None
    if ab is not None:
        try:
            obj, _ = _extract_object(ab.decode("utf-8"))
            merged.update(obj)
            kinds.append("alert_json")
            raw_alert = ab.decode("utf-8")
        except (AlertError, UnicodeDecodeError) as e:
            rejected = f"ALERT JSON REJECTED: {e}"
            kinds.append("alert_json_rejected")
    if stem in batch["text_alerts"]:
        ext, tb = batch["text_alerts"][stem]
        kinds.append(TEXT_ALERT_EXT[ext])
        raw_alert = (raw_alert + "\n" if raw_alert else "") + tb.decode("utf-8", "replace")
    try:
        al = parse_alert_bytes(json.dumps(merged).encode())
    except AlertError as e:
        al, rejected = parse_alert_bytes(json.dumps(row).encode()), f"ALERT REJECTED: {e}"
    if rejected:
        al.issues.insert(0, rejected)
    if not row and not kinds:
        al.issues.insert(0, "no context CSV row or alert provided; context missing")
    if raw_alert is not None:
        audio_sha = _sha(Path(apath).read_bytes())
        al.iocs = extract_iocs(raw_alert, exclude_hashes=(audio_sha, al.fields.get("audio_sha256") or ""))
    return al, "+".join(kinds) or "none"


def _run_one(pipe, client, al, clip_id, variant, path, src_kind, bench_log, cases_dir) -> dict:
    case_id = clip_id if variant == "clean" else f"{clip_id}__{variant}"
    vip = al.fields.get("voip_source_ip")
    ip_check = None
    if al.voip_ip_status == "malformed":
        ip_check = lambda: ipintel.IPReputation(None, "malformed", detail="voip_source_ip malformed")  # noqa: E731
    elif al.voip_ip_status in ("ok", "private") and client is not None:
        ip_check = lambda: client.check(vip)  # noqa: E731
    audit.append("alert_intake", "DeepGuard-benchmark",
                 {"case_id": case_id, "variant": variant, "context_source": src_kind,
                  "audio_sha256": _sha(Path(path).read_bytes()), "alert": al.safe_dict()}, bench_log)
    res = pipe.run(path, al.context, request_id=case_id, ip_check=ip_check,
                   expected_sha256=al.fields.get("audio_sha256") if variant == "clean" else None)
    d = res.decision
    import ipaddress
    props, skipped = mitigation.propose(
        {"case_id": case_id, "clip_id": clip_id if CLIP_RE.match(clip_id) else None, "risk_level": d.level,
         "ticket_id": al.fields.get("ticket_id"), "claimed_employee": al.fields.get("claimed_employee"),
         "source_ip": al.fields.get("source_ip"), "ip_class": al.ip_class, "voip_source_ip": vip,
         "voip_ip_class": classify_ip(ipaddress.ip_address(vip)) if vip else None}, bench_log)
    fc, rep, iv = d.four_class, d.enrichment or {}, ioc_values(al.iocs)
    row = {"case_id": case_id, "clip_id": clip_id, "variant": variant, "stressed": variant != "clean",
           "context_source": src_kind, "audio_sha256": d.voice.get("audio_sha256"),
           "duration_s": d.coverage.get("audio_duration_s"), "class": fc.get("class_id"),
           "class_label": fc.get("label"), "class_provisional": fc.get("provisional"),
           "voice_origin": fc.get("voice_origin"), "voice_result": d.voice_band,
           "spoof_softmax": d.voice.get("spoof_softmax"), "spoof_score": d.voice.get("spoof_score"),
           "intent": d.intent_label, "intent_rules": d.intent.get("rules_label"), "intent_basis": fc.get("intent_basis"),
           "cues": ";".join(res.cue_labels), "risk_level": d.level, "action": d.action,
           "fail_closed": d.fail_closed, "rules_fired": ";".join(d.rules_fired),
           **{f"ioc_{t}": ";".join(iv[t]) for t in IOC_TYPES}, "ioc_invalid_ipv4": ";".join(al.iocs.get("invalid_ipv4", [])),
           "ip_rep_ip": rep.get("ip"), "ip_rep_status": rep.get("status"), "ip_rep_score": rep.get("abuse_confidence_score"),
           "ip_rep_tor": rep.get("is_tor"), "ip_rep_country": rep.get("country_code"), "ip_rep_usage": rep.get("usage_type"),
           "ip_rep_reports": rep.get("total_reports"), "proposals": ";".join(p["action_id"] for p in props),
           "issues": " | ".join(al.issues)[:1000]}
    for k, c in STAGE_COLS:
        row[c] = res.stage_ms.get(k)
    (cases_dir / f"{case_id}.json").write_text(json.dumps(
        {**row, "four_class": fc, "reasons": d.reasons, "skipped_mitigations": skipped}, indent=1))
    return row
