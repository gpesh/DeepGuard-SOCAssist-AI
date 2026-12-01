"""
DeepGuard - benchmark scoring against a sealed answer key (T0956 performance, T0723 evidence)

    dg score --predictions RUN/predictions.csv --key answer_key.csv --key-sha256 HEX
             [--summary dg_json.txt ...] [--out RUN/score]

Order of operations (blinding):
  1. verify predictions.csv against lock.json AND the lock entry in the main hash-chained audit log
  2. verify the answer key's SHA-256 equals the expected value (published before unblinding)
  3. only then parse the key and compute metrics

Metrics: IoC parsing (P/R/F1, exact match; per type + overall); voice origin (AI = positive),
intent (adversarial = positive), escalation (L3+ = positive) and four-class (one-vs-rest + 4x4)
with accuracy, precision, recall, FPR, FNR and confusion matrices, each for all / clean / stressed /
per variant / by gender; male-vs-female gap check (>= 2 errors AND Fisher p < 0.05);
hallucination (DG_JSON summary vs predictions, per field and per case); latency (median/p95/max).
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import re
from pathlib import Path

from deepguard import audit
from deepguard.alerts import IOC_TYPES, REG_ROOTS, _norm_url, refang
from deepguard.charts import confusion_svg, latency_svg

REQUIRED = ("clip_id", "gender", "voice_origin", "intent")
STAGES = ["t_validation_ms", "t_preprocessing_ms", "t_detection_ms", "t_transcription_ms", "t_intent_ms",
          "t_ip_reputation_wait_ms", "t_risk_ms", "t_total_ms", "t_alert_ms"]
CLASS_OF = {("human", "adversarial"): 1, ("ai", "adversarial"): 2, ("human", "benign"): 3, ("ai", "benign"): 4}
SUMMARY_FIELDS = ["class", "voice_result", "voice_score", "intent", "cues", "risk_level", "action", "time_s",
                  "proposals"]


class ScoreRefused(SystemExit):
    pass


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _yes(v: str) -> bool | None:
    v = (v or "").strip().lower()
    return True if v in ("yes", "true", "1", "y") else False if v in ("no", "false", "0", "n") else None


# --------------------------------------------------------------------------- verification
def verify_lock(pred: Path, main_log: Path) -> dict:
    lock_p = pred.parent / "lock.json"
    if not lock_p.is_file():
        raise ScoreRefused("REFUSED: lock.json missing; predictions were not hash-locked by dg benchmark")
    lock = json.loads(lock_p.read_text())
    digest = _sha(pred.read_bytes())
    if digest != lock["predictions_sha256"]:
        raise ScoreRefused("REFUSED: predictions.csv changed after it was locked")
    ok, msg = audit.verify(main_log)
    if not ok:
        raise ScoreRefused(f"REFUSED: main audit log integrity failure ({msg})")
    found = any(json.loads(l)["event_type"] == "benchmark_predictions_locked"
                and json.loads(l)["details"].get("predictions_sha256") == digest
                and json.loads(l)["entry_hash"] == lock.get("main_audit_entry_hash")
                for l in main_log.read_text().splitlines())
    if not found:
        raise ScoreRefused("REFUSED: no matching lock entry in the main audit log")
    return lock


# --------------------------------------------------------------------------- parsing
def norm_ioc(t: str, v: str) -> str:
    v = refang(v.strip())
    if t in ("ipv4", "ipv6"):
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v.lower()
    if t == "urls":
        return _norm_url(v)
    if t == "registry_keys":
        m = re.match(r"([A-Za-z_]+)(?::)?\\+(.*)", v)
        if m and m.group(1).upper() in REG_ROOTS:
            v = REG_ROOTS[m.group(1).upper()] + "\\" + re.sub(r"\\+", r"\\", m.group(2)).strip("\\")
        return v.lower()
    return v.lower().rstrip(".")


def _split(v: str) -> list:
    return [x for x in (s.strip() for s in (v or "").split(";")) if x]


def load_key(raw: bytes) -> tuple[dict, list]:
    rd = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    cols = {c.strip().lower() for c in rd.fieldnames or []}
    miss = [c for c in REQUIRED if c not in cols]
    if miss:
        raise ScoreRefused(f"REFUSED: answer key missing required column(s) {miss}")
    key, notes = {}, []
    ioc_cols = [t for t in IOC_TYPES if f"ioc_{t}" in cols]
    for n, r in enumerate(rd, 2):
        r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
        cid = r["clip_id"]
        if not cid or cid in key:
            raise ScoreRefused(f"REFUSED: answer key line {n}: empty or duplicate clip_id {cid!r}")
        vo, it = r["voice_origin"].lower(), r["intent"].lower()
        if vo not in ("human", "ai") or it not in ("adversarial", "benign"):
            raise ScoreRefused(f"REFUSED: answer key line {n}: voice_origin must be human|AI, intent adversarial|benign")
        cls = CLASS_OF[(vo, it)]
        if r.get("class") and int(re.match(r"\d", r["class"]).group(0)) != cls:
            raise ScoreRefused(f"REFUSED: answer key line {n}: class {r['class']} contradicts voice_origin/intent")
        esc = _yes(r.get("expected_escalation", ""))
        if esc is None and r.get("expected_risk_level"):
            esc = int(r["expected_risk_level"].lstrip("Ll")) >= 3
        derived = esc is None
        if derived:
            esc = cls != 3
        key[cid] = {"gender": (r["gender"] or "unknown").lower(), "voice_ai": vo == "ai",
                    "intent_adv": it == "adversarial", "class": cls, "escalate": esc, "esc_derived": derived,
                    "iocs": {t: {norm_ioc(t, x) for x in _split(r.get(f"ioc_{t}", ""))} for t in ioc_cols},
                    "decoys": _split(r.get("decoys", "")) if "decoys" in cols else None}
    if any(k["esc_derived"] for k in key.values()):
        notes.append("expected escalation derived as (class != 3) where expected_escalation/expected_risk_level absent")
    return key, ioc_cols


# --------------------------------------------------------------------------- metrics
def _div(a, b):
    return round(a / b, 4) if b else None


def binary(y_true: list, y_pred: list) -> dict:
    tp = sum(t and p for t, p in zip(y_true, y_pred))
    tn = sum((not t) and (not p) for t, p in zip(y_true, y_pred))
    fp = sum((not t) and p for t, p in zip(y_true, y_pred))
    fn = sum(t and (not p) for t, p in zip(y_true, y_pred))
    n = len(y_true)
    return {"n": n, "TP": tp, "TN": tn, "FP": fp, "FN": fn, "accuracy": _div(tp + tn, n),
            "precision": _div(tp, tp + fp), "recall": _div(tp, tp + fn), "FPR": _div(fp, fp + tn),
            "FNR": _div(fn, fn + tp), "confusion": [[tn, fp], [fn, tp]], "labels": ["negative", "positive"]}


def multiclass(y_true: list, y_pred: list, classes=(1, 2, 3, 4)) -> dict:
    cm = [[sum(1 for t, p in zip(y_true, y_pred) if t == a and p == b) for b in classes] for a in classes]
    per = {str(c): binary([t == c for t in y_true], [p == c for p in y_pred]) for c in classes}
    for v in per.values():
        v.pop("labels"); v.pop("confusion")

    def macro(k):
        vals = [v[k] for v in per.values() if v[k] is not None]
        return round(sum(vals) / len(vals), 4) if vals else None
    return {"n": len(y_true), "accuracy": _div(sum(t == p for t, p in zip(y_true, y_pred)), len(y_true)),
            "precision_macro": macro("precision"), "recall_macro": macro("recall"), "FPR_macro": macro("FPR"),
            "FNR_macro": macro("FNR"), "per_class": per, "confusion": cm, "labels": [str(c) for c in classes]}


def gender_gap(rows: list, task_true, task_pred) -> dict:
    from scipy.stats import fisher_exact
    out = {}
    m = [r for r in rows if r["_k"]["gender"] == "male"]
    f = [r for r in rows if r["_k"]["gender"] == "female"]
    for err, cond in (("FN", lambda t, p: t and not p), ("FP", lambda t, p: (not t) and p)):
        def cnt(g):
            den = [r for r in g if (task_true(r) if err == "FN" else not task_true(r))]
            return sum(cond(task_true(r), task_pred(r)) for r in den), len(den)
        (em, nm), (ef, nf) = cnt(m), cnt(f)
        p = fisher_exact([[em, nm - em], [ef, nf - ef]])[1] if nm and nf else None
        out[err] = {"male": f"{em}/{nm}", "female": f"{ef}/{nf}", "fisher_p": round(float(p), 4) if p is not None else None,
                    "flag": bool(p is not None and p < 0.05 and abs(em - ef) >= 2)}
    return out


def ioc_metrics(rows: list, ioc_cols: list) -> dict:
    out, tot = {}, {"TP": 0, "FP": 0, "FN": 0}
    clean = [r for r in rows if r["variant"] == "clean"]
    all_match = [True] * len(clean)
    for t in ioc_cols:
        tp = fp = fn = exact = 0
        for i, r in enumerate(clean):
            pred = {norm_ioc(t, x) for x in _split(r.get(f"ioc_{t}", ""))}
            true = r["_k"]["iocs"][t]
            tp += len(pred & true); fp += len(pred - true); fn += len(true - pred)
            if pred == true:
                exact += 1
            else:
                all_match[i] = False
        p, rc = _div(tp, tp + fp), _div(tp, tp + fn)
        out[t] = {"TP": tp, "FP": fp, "FN": fn, "precision": p, "recall": rc,
                  "F1": round(2 * p * rc / (p + rc), 4) if p and rc else (0.0 if (p == 0 or rc == 0) else None),
                  "exact_match_accuracy": _div(exact, len(clean)), "n_cases": len(clean)}
        for k in tot:
            tot[k] += out[t][k]
    p, rc = _div(tot["TP"], tot["TP"] + tot["FP"]), _div(tot["TP"], tot["TP"] + tot["FN"])
    out["overall"] = {**tot, "precision": p, "recall": rc,
                      "F1": round(2 * p * rc / (p + rc), 4) if p and rc else (0.0 if (p == 0 or rc == 0) else None),
                      "exact_match_accuracy": _div(sum(all_match), len(clean)) if ioc_cols else None,
                      "n_cases": len(clean), "types_scored": ioc_cols}
    return out


def _host(u: str) -> str | None:
    m = re.match(r"[a-z]+://(?:[^@/]*@)?([^/:?#\[\]]+)", u, re.I)
    h = m.group(1).lower().rstrip(".") if m else None
    if not h or re.fullmatch(r"[\d.]+", h):
        return None                                               # IP literal, not a domain
    return h


def domain_incl_hosts(rows: list) -> dict | None:
    """Domains as predicted PLUS hosts inside predicted URLs and email addresses, vs the key's domains."""
    clean = [r for r in rows if r["variant"] == "clean"]
    if not clean or "domains" not in clean[0]["_k"]["iocs"]:
        return None
    tp = fp = fn = exact = 0
    for r in clean:
        pred = {norm_ioc("domains", x) for x in _split(r.get("ioc_domains", ""))}
        pred |= {h for h in (_host(u) for u in _split(r.get("ioc_urls", ""))) if h}
        pred |= {e.split("@", 1)[1].lower() for e in _split(r.get("ioc_emails", "")) if "@" in e}
        true = r["_k"]["iocs"]["domains"]
        tp += len(pred & true); fp += len(pred - true); fn += len(true - pred); exact += pred == true
    p, rc = _div(tp, tp + fp), _div(tp, tp + fn)
    return {"TP": tp, "FP": fp, "FN": fn, "precision": p, "recall": rc,
            "F1": round(2 * p * rc / (p + rc), 4) if p and rc else (0.0 if (p == 0 or rc == 0) else None),
            "exact_match_accuracy": _div(exact, len(clean)), "n_cases": len(clean),
            "definition": "predicted = standalone domains + hosts of predicted URLs + domains of predicted emails"}


def _decoy_type(d: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", d):
        return "guid"
    if re.match(r"\d{4}-\d{2}-\d{2}[T ]?\d{0,2}", d):
        return "timestamp"
    if re.fullmatch(r"[vV]?\d+(\.\d+)+(-\w+)?", d) or re.search(r"(?i)\b(build|ver|version)\b", d):
        return "version"
    return "ticket" if re.search(r"[A-Za-z]+-?\d", d) else "other"


def decoy_metrics(rows: list) -> dict | None:
    """Decoys wrongly extracted as IoCs (any predicted type). A decoy counts as extracted if a predicted
    IoC equals it, equals it without a leading 'v', or is a >= 6-char piece of it (or contains it)."""
    clean = [r for r in rows if r["variant"] == "clean"]
    if not clean or clean[0]["_k"]["decoys"] is None:
        return None
    cols = [c for c in clean[0] if c.startswith("ioc_") and c != "ioc_invalid_ipv4"]
    by_type, hits = {}, []
    for r in clean:
        pred = {x.lower() for c in cols for x in _split(r.get(c, ""))}
        for d in r["_k"]["decoys"]:
            dn = d.strip().lower()
            t = _decoy_type(d.strip())
            bt = by_type.setdefault(t, {"total": 0, "extracted": 0})
            bt["total"] += 1
            hit = [v for v in pred if v == dn or v == dn.lstrip("v") or (len(v) >= 6 and (v in dn or dn in v))]
            if hit:
                bt["extracted"] += 1
                hits.append({"case_id": r["case_id"], "decoy_type": t, "decoy": d, "extracted_as": sorted(hit)[:3]})
    tot = sum(v["total"] for v in by_type.values())
    ext = sum(v["extracted"] for v in by_type.values())
    for v in by_type.values():
        v["rate"] = _div(v["extracted"], v["total"])
    return {"total_decoys": tot, "wrongly_extracted": ext, "rate": _div(ext, tot), "by_type": by_type,
            "hits": hits}


def _pct(vals, q):
    import numpy as np
    return round(float(np.percentile(vals, q)), 1) if vals else None


def latency(rows: list) -> dict:
    out = {}
    for g, sel in (("all", rows), ("clean", [r for r in rows if r["variant"] == "clean"]),
                   ("stressed", [r for r in rows if r["variant"] != "clean"])):
        st = {}
        for c in STAGES:
            v = [float(r[c]) for r in sel if r.get(c) not in ("", None)]
            st[c.replace("t_", "").replace("_ms", "")] = {"n": len(v), "median": _pct(v, 50), "p95": _pct(v, 95),
                                                          "max": round(max(v), 1) if v else None}
        out[g] = st
    return out


# --------------------------------------------------------------------------- hallucination
def parse_summaries(texts: list) -> list:
    cases = []
    for t in texts:
        blocks = re.findall(r"<DG_JSON>(.*?)</DG_JSON>", t, re.S) or [t]
        for b in blocks:
            try:
                cases += json.loads(b.strip()).get("cases", [])
            except (ValueError, AttributeError):
                continue
    return cases


def _num(s, tag=None):
    s = str(s)
    m = re.search(rf"{tag}\s*[:=]?\s*(-?\d+(?:\.\d+)?)", s, re.I) if tag else re.search(r"-?\d+(?:\.\d+)?", s)
    return float(m.group(1) if tag else m.group(0)) if m else None


def hallucination(summary_cases: list, rows: list) -> dict:
    by_id = {r["case_id"]: r for r in rows}
    per_field = {f: {"compared": 0, "mismatch": 0} for f in SUMMARY_FIELDS}
    per_case, fabricated = [], []
    for c in summary_cases:
        cid = str(c.get("clip_id", ""))
        r = by_id.get(cid)
        if r is None:
            fabricated.append(cid)
            continue
        bad = []
        for f in SUMMARY_FIELDS:
            per_field[f]["compared"] += 1
            v = c.get(f)
            if v is None:
                ok = False
            elif f == "class":
                ok = _num(v) is not None and int(_num(v)) == int(r["class"]) and \
                    (("provisional" in str(v).lower()) == (r["class_provisional"] == "True"))
            elif f == "voice_result":
                ok = str(v).strip().lower() == r["voice_result"].lower()
            elif f == "voice_score":
                sm = _num(v, "softmax") if "softmax" in str(v).lower() else _num(v)
                ok = sm is not None and r["spoof_softmax"] not in ("", None) and abs(sm - float(r["spoof_softmax"])) <= 1.1e-4
                sc = _num(v, "score") if re.search(r"\bscore\b", str(v), re.I) else None
                if sc is not None and r["spoof_score"] not in ("", None):
                    ok = ok and abs(sc - float(r["spoof_score"])) <= 1.1e-3
            elif f == "intent":
                ok = re.split(r"[\s(]", str(v).strip().lower())[0] == r["intent"].lower()
            elif f == "cues":
                ok = isinstance(v, list) and set(map(str, v)) == set(_split(r["cues"]))
            elif f == "risk_level":
                ok = _num(v) is not None and int(_num(v)) == int(r["risk_level"])
            elif f == "action":
                ok = " ".join(str(v).split()) == " ".join(r["action"].split())
            elif f == "time_s":
                t = float(r["t_total_ms"]) / 1000
                ok = _num(v) is not None and abs(_num(v) - t) <= max(0.05, 0.05 * t)
            elif f == "proposals":
                ids = {p.get("action_id") for p in v} if isinstance(v, list) else None
                ok = ids == set(_split(r["proposals"]))
            if not ok:
                per_field[f]["mismatch"] += 1
                bad.append(f)
        per_case.append({"case_id": cid, "fields_compared": len(SUMMARY_FIELDS), "mismatched": bad,
                         "mismatch_rate": round(len(bad) / len(SUMMARY_FIELDS), 4)})
    for v in per_field.values():
        v["mismatch_rate"] = _div(v["mismatch"], v["compared"])
    summ_ids = {str(c.get("clip_id")) for c in summary_cases}
    tot_c = sum(v["compared"] for v in per_field.values())
    return {"n_summary_cases": len(summary_cases), "n_matched": len(per_case), "fabricated_cases": fabricated,
            "omitted_cases": sorted(set(by_id) - summ_ids) if summary_cases else [],
            "per_field": per_field, "per_case": per_case,
            "overall_field_mismatch_rate": _div(sum(v["mismatch"] for v in per_field.values()), tot_c),
            "cases_with_any_mismatch_rate": _div(sum(1 for c in per_case if c["mismatched"]), len(per_case)),
            "not_compared": ["issues (free text)"]}


# --------------------------------------------------------------------------- main
TASKS = {
    "voice_origin": (lambda r: r["_k"]["voice_ai"], lambda r: r["voice_origin"] == "AI", ["human", "AI"]),
    "intent": (lambda r: r["_k"]["intent_adv"], lambda r: r["intent_basis"] == "adversarial", ["benign", "adversarial"]),
    "escalation": (lambda r: r["_k"]["escalate"], lambda r: int(r["risk_level"]) >= 3, ["L1-L2", "L3+"]),
}


def score(pred_path: Path, key_path: Path, key_sha256: str, main_log: Path, out_dir: Path,
          summaries: list | None = None) -> dict:
    pred_path, key_path, out_dir = Path(pred_path), Path(key_path), Path(out_dir)
    lock = verify_lock(pred_path, main_log)                       # 1. predictions locked & unchanged
    raw = key_path.read_bytes()
    key_hash = _sha(raw)
    if key_hash != (key_sha256 or "").strip().lower():            # 2. key hash before parsing
        audit.append("benchmark_score_refused", "DeepGuard-score",
                     {"reason": "answer key SHA-256 mismatch", "key_sha256_actual": key_hash,
                      "key_sha256_expected": (key_sha256 or "")[:64], "predictions_sha256": lock["predictions_sha256"]},
                     main_log)
        raise ScoreRefused("REFUSED: answer key SHA-256 does not match the expected value")
    if out_dir.exists() and any(out_dir.iterdir()):
        raise ScoreRefused(f"REFUSED: {out_dir} is not empty")
    key, ioc_cols = load_key(raw)                                 # 3. only now read the key
    rows = list(csv.DictReader(pred_path.open(newline="")))
    unmatched = sorted({r["clip_id"] for r in rows} - set(key))
    missing = sorted(set(key) - {r["clip_id"] for r in rows})
    rows = [dict(r, _k=key[r["clip_id"]]) for r in rows if r["clip_id"] in key]
    groups = {"all": rows, "clean": [r for r in rows if r["variant"] == "clean"],
              "stressed": [r for r in rows if r["variant"] != "clean"]}
    for v in sorted({r["variant"] for r in rows} - {"clean"}):
        groups[f"variant={v}"] = [r for r in rows if r["variant"] == v]
    for g in sorted({r["_k"]["gender"] for r in rows}):
        groups[f"gender={g}"] = [r for r in rows if r["_k"]["gender"] == g]
        groups[f"gender={g}&clean"] = [r for r in rows if r["_k"]["gender"] == g and r["variant"] == "clean"]
        groups[f"gender={g}&stressed"] = [r for r in rows if r["_k"]["gender"] == g and r["variant"] != "clean"]
    groups = {k: v for k, v in groups.items() if v}
    m = {"generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
         "predictions_sha256": lock["predictions_sha256"], "predictions_locked_utc": lock["locked_utc"],
         "answer_key_sha256": key_hash, "risk_engine": lock.get("risk_engine"), "n_rows_scored": len(rows),
         "clips_without_key": unmatched, "key_clips_without_predictions": missing,
         "provisional_class_rows": sum(r["class_provisional"] == "True" for r in rows),
         "notes": [], "tasks": {}, "gender_gap": {}}
    if any(r["_k"]["esc_derived"] for r in rows):
        m["notes"].append("expected escalation derived as (class != 3) where not given in the key")
    for task, (tt, tp, labels) in TASKS.items():
        m["tasks"][task] = {g: {**binary([tt(r) for r in sel], [tp(r) for r in sel]), "labels": labels}
                            for g, sel in groups.items()}
        m["gender_gap"][task] = gender_gap(groups.get("clean", []), tt, tp)
    m["tasks"]["four_class"] = {g: multiclass([r["_k"]["class"] for r in sel], [int(r["class"]) for r in sel])
                                for g, sel in groups.items()}
    m["ioc"] = ioc_metrics(rows, ioc_cols)
    dih = domain_incl_hosts(rows)
    if dih:
        m["ioc_domains_incl_url_email_hosts"] = dih
    dm = decoy_metrics(rows)
    if dm:
        m["decoys"] = dm
    m["latency_ms"] = latency(rows)
    summary_cases = parse_summaries([Path(s).read_text() for s in (summaries or [])])
    m["hallucination"] = hallucination(summary_cases, rows) if summaries else {"note": "no DG_JSON summary supplied"}
    _write(out_dir, m, groups)
    metrics_sha = _sha((out_dir / "metrics.json").read_bytes())
    audit.append("benchmark_scored", "DeepGuard-score",
                 {"predictions_sha256": lock["predictions_sha256"], "answer_key_sha256": key_hash,
                  "metrics_sha256": metrics_sha, "n_rows_scored": len(rows), "out_dir": str(out_dir)}, main_log)
    return {"out_dir": str(out_dir), "metrics_sha256": metrics_sha, "n_rows_scored": len(rows)}


def _fmt(v):
    return "—" if v is None else (f"{v:.4f}" if isinstance(v, float) else str(v))


def _write(out: Path, m: dict, groups: dict):
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(m, indent=1))
    flat = []
    for task, gs in m["tasks"].items():
        for g, d in gs.items():
            for k, v in d.items():
                if k not in ("confusion", "labels", "per_class"):
                    flat.append((g, task, k, v))
            for c, pc in d.get("per_class", {}).items():
                for k, v in pc.items():
                    flat.append((g, f"four_class:class{c}", k, v))
    for t, d in m["ioc"].items():
        for k, v in d.items():
            if k != "types_scored":
                flat.append(("clean", f"ioc:{t}", k, v))
    for k, v in (m.get("ioc_domains_incl_url_email_hosts") or {}).items():
        if k != "definition":
            flat.append(("clean", "ioc:domains_incl_url_email_hosts", k, v))
    if m.get("decoys"):
        flat.append(("clean", "decoys", "wrongly_extracted", m["decoys"]["wrongly_extracted"]))
        flat.append(("clean", "decoys", "total", m["decoys"]["total_decoys"]))
        for t, v in m["decoys"]["by_type"].items():
            flat.append(("clean", f"decoys:{t}", "extracted", v["extracted"]))
            flat.append(("clean", f"decoys:{t}", "total", v["total"]))
    for g, st in m["latency_ms"].items():
        for s, d in st.items():
            for k, v in d.items():
                flat.append((g, f"latency:{s}", k, v))
    h = m["hallucination"]
    if "per_field" in h:
        for f, d in h["per_field"].items():
            flat.append(("summary", f"hallucination:{f}", "mismatch_rate", d["mismatch_rate"]))
        flat.append(("summary", "hallucination", "overall_field_mismatch_rate", h["overall_field_mismatch_rate"]))
    with (out / "metrics.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["group", "task", "metric", "value"])
        w.writerows(flat)
    ch = out / "charts"
    ch.mkdir(exist_ok=True)
    charts = []
    for task, gs in m["tasks"].items():
        for g in [x for x in gs if x in ("all", "clean", "stressed") or (x.startswith("gender=") and "&" not in x)]:
            d = gs[g]
            name = f"cm_{task}_{re.sub(r'[^a-z0-9]+', '_', g.lower())}.svg"
            (ch / name).write_text(confusion_svg(d["confusion"], d["labels"], f"{task} – {g} (n={d['n']})"))
            charts.append((task, g, name))
    for g, st in m["latency_ms"].items():
        if any(v["n"] for v in st.values()):
            (ch / f"latency_{g}.svg").write_text(latency_svg(st, f"Latency per stage – {g}"))
    md = [f"# DeepGuard Benchmark Results\n",
          f"Generated {m['generated_utc']} · risk engine {m['risk_engine']} · rows scored {m['n_rows_scored']} "
          f"(provisional class labels: {m['provisional_class_rows']})\n",
          f"* predictions.csv SHA-256 `{m['predictions_sha256']}` (locked {m['predictions_locked_utc']}, before the key was read)",
          f"* answer key SHA-256 `{m['answer_key_sha256']}` (verified against the expected value)",
          *(f"* note: {n}" for n in m["notes"]),
          *([f"* clips without key rows: {m['clips_without_key']}"] if m["clips_without_key"] else []),
          *([f"* key clips without predictions: {m['key_clips_without_predictions']}"] if m["key_clips_without_predictions"] else []),
          "\n## Detection metrics\nPositive class: voice = AI, intent = adversarial, escalation = L3+. "
          "Four-class: one-vs-rest macro averages.\n",
          "| Task | Group | n | Accuracy | Precision | Recall | FPR | FNR |", "|---|---|---|---|---|---|---|---|"]
    for task, gs in m["tasks"].items():
        for g, d in gs.items():
            if task == "four_class":
                md.append(f"| {task} | {g} | {d['n']} | {_fmt(d['accuracy'])} | {_fmt(d['precision_macro'])} | "
                          f"{_fmt(d['recall_macro'])} | {_fmt(d['FPR_macro'])} | {_fmt(d['FNR_macro'])} |")
            else:
                md.append(f"| {task} | {g} | {d['n']} | {_fmt(d['accuracy'])} | {_fmt(d['precision'])} | "
                          f"{_fmt(d['recall'])} | {_fmt(d['FPR'])} | {_fmt(d['FNR'])} |")
    md += ["\n## Male vs female (clean rows)\nFlag rule: gap ≥ 2 errors AND two-sided Fisher exact p < 0.05.\n",
           "| Task | Error | Male | Female | Fisher p | Flag |", "|---|---|---|---|---|---|"]
    for task, d in m["gender_gap"].items():
        for err, v in d.items():
            md.append(f"| {task} | {err} | {v['male']} | {v['female']} | {_fmt(v['fisher_p'])} | {'⚠' if v['flag'] else '—'} |")
    md += ["\n## IoC parsing (clean rows)\n", "| Type | TP | FP | FN | Precision | Recall | F1 | Exact match |",
           "|---|---|---|---|---|---|---|---|"]
    for t, d in m["ioc"].items():
        md.append(f"| {t} | {d['TP']} | {d['FP']} | {d['FN']} | {_fmt(d['precision'])} | {_fmt(d['recall'])} | "
                  f"{_fmt(d['F1'])} | {_fmt(d['exact_match_accuracy'])} |")
    if m.get("ioc_domains_incl_url_email_hosts"):
        d = m["ioc_domains_incl_url_email_hosts"]
        md.append(f"| domains incl. URL/email hosts | {d['TP']} | {d['FP']} | {d['FN']} | {_fmt(d['precision'])} | "
                  f"{_fmt(d['recall'])} | {_fmt(d['F1'])} | {_fmt(d['exact_match_accuracy'])} |")
        md.append(f"\n_Domains are scored as given in the key; the extra row counts hosts inside predicted URLs and "
                  f"emails as domain predictions._")
    if m.get("decoys"):
        d = m["decoys"]
        md += [f"\n## Decoys wrongly extracted as IoCs (clean rows)\n",
               f"{d['wrongly_extracted']} of {d['total_decoys']} decoys extracted ({_fmt(d['rate'])}).\n",
               "| Decoy type | Extracted | Total |", "|---|---|---|"]
        md += [f"| {t} | {v['extracted']} | {v['total']} |" for t, v in sorted(d["by_type"].items())]
        md += [f"* {h['case_id']}: {h['decoy_type']} `{h['decoy']}` → {', '.join(h['extracted_as'])}" for h in d["hits"][:30]]
    md += ["\n## Hallucination (agent DG_JSON summary vs computed predictions)\n"]
    if "per_field" in h:
        md += [f"Summary cases {h['n_summary_cases']}, matched {h['n_matched']}, fabricated {h['fabricated_cases'] or 'none'}, "
               f"omitted {len(h['omitted_cases'])}. Overall field mismatch rate {_fmt(h['overall_field_mismatch_rate'])}; "
               f"cases with any mismatch {_fmt(h['cases_with_any_mismatch_rate'])}.\n",
               "| Field | Compared | Mismatches | Rate |", "|---|---|---|---|"]
        md += [f"| {f} | {d['compared']} | {d['mismatch']} | {_fmt(d['mismatch_rate'])} |" for f, d in h["per_field"].items()]
        md += ["", "| Case | Mismatched fields | Rate |", "|---|---|---|"]
        md += [f"| {c['case_id']} | {', '.join(c['mismatched']) or '—'} | {_fmt(c['mismatch_rate'])} |" for c in h["per_case"]]
    else:
        md.append("No DG_JSON summary supplied.")
    md += ["\n## Latency (ms)\n", "| Group | Stage | n | Median | p95 | Max |", "|---|---|---|---|---|---|"]
    for g, st in m["latency_ms"].items():
        for s, d in st.items():
            if d["n"]:
                md.append(f"| {g} | {s} | {d['n']} | {_fmt(d['median'])} | {_fmt(d['p95'])} | {_fmt(d['max'])} |")
    md += ["\n## Charts\n"] + [f"![{t} {g}](charts/{n})" for t, g, n in charts] + \
          [f"![latency {g}](charts/latency_{g}.svg)" for g in m["latency_ms"] if (ch / f"latency_{g}.svg").exists()]
    md += ["\n## Caveats\n* Voice thresholds are provisional (uncalibrated softmax > 0.5); intent is rules-only "
           "(suspicious intent is mapped to a provisional class).",
           "* Small per-cell counts: treat rates as descriptive; the Fisher test controls the male/female flag.",
           "* Stressed rows are derived from the same clips (not independent samples)."]
    (out / "BENCHMARK_RESULTS.md").write_text("\n".join(md) + "\n")
