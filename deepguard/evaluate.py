"""
DeepGuard - evaluation harness (SOCRedIntel-AI test support)

Runs the AASIST detector over a labelled test set and reports per-clip and
aggregate results, split by gender, at the PRE-REGISTERED decision rule
(spoof if logit_spoof > logit_bonafide), plus threshold-free EER / ROC-AUC.

DCWF: T0956 (detection performance), T0750 (correlating outputs with ground
truth / attack type), T0723 (documented, reproducible evidence).

Usage:
  python -m deepguard.evaluate --test-dir /workspace/test_set \
      --prereg /workspace/results/PREREGISTRATION.md \
      --prereg-sha256 <hash> --out /workspace/results
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import statistics
import time
from pathlib import Path

import numpy as np
from scipy.stats import fisher_exact
from sklearn.metrics import roc_auc_score, roc_curve

from deepguard.detector import AASISTDetector


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (float("nan"),) * 2
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)


def eer(y_true, score_pos):
    """EER with linear interpolation on the ROC; y_true 1 = cloned (positive)."""
    fpr, tpr, _ = roc_curve(y_true, score_pos)
    fnr = 1 - tpr
    i = int(np.nanargmin(np.abs(fnr - fpr)))
    if i > 0 and (fnr[i] - fpr[i]) * (fnr[i - 1] - fpr[i - 1]) < 0:
        a, b = i - 1, i
        t = (fnr[a] - fpr[a]) / ((fnr[a] - fpr[a]) - (fnr[b] - fpr[b]))
        return float(fpr[a] + t * (fpr[b] - fpr[a]))
    return float((fpr[i] + fnr[i]) / 2)


def metrics(rows):
    y = np.array([r["label"] == "cloned" for r in rows], dtype=int)
    pred = np.array([r["pred_cloned"] for r in rows], dtype=int)
    s = np.array([r["spoof_score"] for r in rows], dtype=float)
    neg, pos = y == 0, y == 1
    fp, fn = int((pred[neg] == 1).sum()), int((pred[pos] == 0).sum())
    correct = int((pred == y).sum())
    out = {
        "n": len(rows), "n_genuine": int(neg.sum()), "n_cloned": int(pos.sum()),
        "accuracy": round(correct / len(rows), 3), "accuracy_ci95": wilson(correct, len(rows)),
        "fp": fp, "fpr": round(fp / neg.sum(), 3), "fpr_ci95": wilson(fp, int(neg.sum())),
        "fn": fn, "fnr": round(fn / pos.sum(), 3), "fnr_ci95": wilson(fn, int(pos.sum())),
    }
    if neg.any() and pos.any():
        out["eer"] = round(eer(y, s), 3)
        out["roc_auc"] = round(float(roc_auc_score(y, s)), 3)
    t = [r["t_total_ms"] for r in rows]
    out["time_ms"] = {"median": round(statistics.median(t), 1),
                      "p95": round(float(np.percentile(t, 95)), 1),
                      "max": round(max(t), 1), "mean": round(statistics.mean(t), 1)}
    return out


def gender_test(rows):
    """Fisher exact tests male vs female for FP (genuine) and FN (cloned) counts."""
    res = {}
    for err, lab, flag in (("fpr", "genuine", 1), ("fnr", "cloned", 0)):
        tab = []
        for g in ("male", "female"):
            sub = [r for r in rows if r["gender"] == g and r["label"] == lab]
            k = sum(r["pred_cloned"] == flag for r in sub)
            tab.append([k, len(sub) - k])
        _, p = fisher_exact(tab)
        diff = tab[0][0] - tab[1][0]
        res[err] = {"male_errors": tab[0][0], "female_errors": tab[1][0],
                    "diff_clips": diff, "fisher_p": round(float(p), 4),
                    "meaningful": bool(abs(diff) >= 2 and p < 0.05)}
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-dir", type=Path, required=True)
    ap.add_argument("--prereg", type=Path, required=True)
    ap.add_argument("--prereg-sha256", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--models", nargs="+", default=["AASIST-L", "AASIST"])
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()

    if sha256(a.prereg) != a.prereg_sha256:
        raise SystemExit("Pre-registration file changed since it was locked - refusing to run.")

    manifest = list(csv.DictReader(open(a.test_dir / "manifest.csv", newline="")))
    for r in manifest:   # re-verify evidence integrity at run time
        if sha256(a.test_dir / r["new_name"]) != r["sha256"]:
            raise SystemExit(f"Hash mismatch: {r['new_name']}")

    summary = {"prereg_sha256": a.prereg_sha256, "decision_rule": "logit_spoof > logit_bonafide",
               "host": {"python": platform.python_version(), "cpu_threads": a.threads,
                        "machine": platform.machine()}, "models": {}}
    all_rows = []
    for name in a.models:
        t0 = time.perf_counter()
        det = AASISTDetector(name, num_threads=a.threads, max_windows=1)
        load_ms = det.load_time_ms
        warm_ms = det.warmup()
        startup_ms = round((time.perf_counter() - t0) * 1000, 1)
        rows = []
        for m in manifest:
            r = det.detect(a.test_dir / m["new_name"], request_id=m["new_name"])
            if r.status != "ok":
                raise SystemExit(f"{name}: {m['new_name']} not scored: {r.status} {r.reason}")
            row = {"model": name, "clip": m["new_name"], "file_id": m["original_file_id"],
                   "speaker_id": m["speaker_id"], "gender": m["gender"],
                   "attack_type": m["attack_type"], "label": m["label"],
                   "duration_s": r.audio_duration_s, "sample_rate": r.original_sample_rate,
                   "bonafide_score": r.bonafide_score, "spoof_score": r.spoof_score,
                   "spoof_softmax": r.spoof_softmax,
                   "t_validate_ms": r.timings_ms["validation_and_load"],
                   "t_preprocess_ms": r.timings_ms["preprocessing"],
                   "t_inference_ms": r.timings_ms["inference"],
                   "t_total_ms": r.timings_ms["detector_total"]}
            # Pre-registered rule uses BOTH logits: spoof_softmax > 0.5 <=> logit_spoof > logit_bona
            row["pred_cloned"] = int(r.spoof_softmax > 0.5)
            row["correct"] = int(row["pred_cloned"] == (m["label"] == "cloned"))
            rows.append(row)
        det.close()
        summ = {"load_ms": load_ms, "warmup_ms": warm_ms, "startup_total_ms": startup_ms,
                "overall": metrics(rows),
                "male": metrics([r for r in rows if r["gender"] == "male"]),
                "female": metrics([r for r in rows if r["gender"] == "female"]),
                "gender_difference": gender_test(rows),
                "by_attack": {}}
        for atk in sorted({r["attack_type"] for r in rows if r["label"] == "cloned"}):
            sub = [r for r in rows if r["attack_type"] == atk]
            summ["by_attack"][atk] = {"n": len(sub), "detected": sum(r["pred_cloned"] for r in sub)}
        summary["models"][name] = summ
        all_rows += rows

    a.out.mkdir(parents=True, exist_ok=True)
    with open(a.out / "per_clip_results.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
