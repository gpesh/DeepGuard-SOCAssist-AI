"""
DeepGuard - decision-threshold calibration on the ASVspoof 2019 LA DEV set

Team decision (2026-11-19):
  tau         : AI if spoof_score >= tau, chosen so the cloned-clip miss rate
                (FNR) on dev is <= 5%  -> the LARGEST tau meeting that (lowest FPR)
  tau_strong  : chosen so the genuine-clip false-positive rate (FPR) on dev is
                <= 1%  -> the SMALLEST tau_strong meeting that (lowest FNR)
  If tau_strong < tau, it is raised to tau (the "AI-moderate" band is empty).

Never run this on evaluation / test clips: thresholds must come from data
that is not used to report performance.

DCWF: T0956 (detection operating point), T0723 (documented, hash-linked output).

Usage:
  # 1) score the calibration set (slow: ~0.25 s/clip on 4 CPU threads)
  python -m deepguard.calibrate score --calib-dir /workspace/calib_set --out /workspace/calibration
  # 2) derive thresholds from the saved scores (instant, re-runnable)
  python -m deepguard.calibrate fit --scores /workspace/calibration/dev_scores.csv --out /workspace/calibration
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import json
import math
from pathlib import Path

import numpy as np
from scipy.stats import beta, fisher_exact

TARGET_FNR = 0.05
TARGET_FPR_STRONG = 0.01
N_BOOT = 2000


def sha256(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def clopper_pearson(k: int, n: int, a: float = 0.05):
    lo = 0.0 if k == 0 else beta.ppf(a / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - a / 2, k + 1, n - k)
    return round(float(lo), 4), round(float(hi), 4)


# ---------------------------------------------------------------- thresholds
def tau_for_fnr(cloned: np.ndarray, target: float = TARGET_FNR) -> float:
    """Largest t such that mean(cloned < t) <= target."""
    c = np.sort(cloned)
    k = math.floor(target * len(c))          # misses allowed
    t = c[k]
    assert np.mean(c < t) <= target + 1e-12
    return float(t)


def tau_for_fpr(genuine: np.ndarray, target: float = TARGET_FPR_STRONG) -> float:
    """Smallest t such that mean(genuine >= t) <= target."""
    g = np.sort(genuine)[::-1]
    j = math.floor(target * len(g))          # false positives allowed
    t = float(np.nextafter(g[j], np.inf))    # just above the (j+1)-th highest genuine score
    assert np.mean(genuine >= t) <= target + 1e-12
    return t


def rates(genuine, cloned, t):
    fp, fn = int((genuine >= t).sum()), int((cloned < t).sum())
    return {"threshold": round(t, 4),
            "fp": fp, "n_genuine": len(genuine), "fpr": round(fp / len(genuine), 4),
            "fpr_ci95": clopper_pearson(fp, len(genuine)),
            "fn": fn, "n_cloned": len(cloned), "fnr": round(fn / len(cloned), 4),
            "fnr_ci95": clopper_pearson(fn, len(cloned))}


def fit(rows: list[dict], seed: int = 692) -> dict:
    s = np.array([float(r["spoof_score"]) for r in rows])
    lab = np.array([r["label"] for r in rows])
    gen = np.array([r["gender"] for r in rows])
    G, C = s[lab == "genuine"], s[lab == "cloned"]
    if len(G) < 100 or len(C) < 20:
        raise SystemExit(f"Too few clips for a 1% FPR / 5% FNR estimate "
                         f"(genuine={len(G)}, cloned={len(C)}).")

    tau = tau_for_fnr(C)
    tau_strong_raw = tau_for_fpr(G)
    tau_strong = max(tau_strong_raw, tau)

    rng = np.random.default_rng(seed)        # stratified bootstrap for stability
    bt, bts = [], []
    for _ in range(N_BOOT):
        g = rng.choice(G, len(G)); c = rng.choice(C, len(C))
        t = tau_for_fnr(c); bt.append(t); bts.append(max(tau_for_fpr(g), t))

    out = {
        "targets": {"tau": f"FNR <= {TARGET_FNR:.0%}", "tau_strong": f"FPR <= {TARGET_FPR_STRONG:.0%}"},
        "tau": round(tau, 4), "tau_strong": round(tau_strong, 4),
        "tau_strong_raised_to_tau": tau_strong_raw < tau,
        "bootstrap_95": {"tau": [round(float(np.percentile(bt, q)), 4) for q in (2.5, 97.5)],
                         "tau_strong": [round(float(np.percentile(bts, q)), 4) for q in (2.5, 97.5)]},
        "at_tau": {}, "at_tau_strong": {}, "gender_check": {},
    }
    # Gender-safe alternative: lowest per-gender tau -> FNR <= target for BOTH genders.
    per_g = {g: tau_for_fnr(s[(gen == g) & (lab == "cloned")]) for g in ("male", "female")}
    tau_gs = min(per_g.values())
    out["tau_gender_safe"] = {
        "value": round(tau_gs, 4), "per_gender_tau": {k: round(v, 4) for k, v in per_g.items()},
        "note": "team decision needed: pooled tau can exceed the FNR target for one gender",
        "pooled": rates(G, C, tau_gs),
        **{g: rates(s[(gen == g) & (lab == "genuine")], s[(gen == g) & (lab == "cloned")], tau_gs)
           for g in ("male", "female")}}
    for name, t in (("at_tau", tau), ("at_tau_strong", tau_strong)):
        out[name]["pooled"] = rates(G, C, t)
        for g in ("male", "female"):
            m = gen == g
            out[name][g] = rates(s[m & (lab == "genuine")], s[m & (lab == "cloned")], t)
    for name, err in (("at_tau", "fn"), ("at_tau", "fp"), ("at_tau_strong", "fp"), ("at_tau_strong", "fn")):
        m, f = out[name]["male"], out[name]["female"]
        n_key = "n_cloned" if err == "fn" else "n_genuine"
        _, p = fisher_exact([[m[err], m[n_key] - m[err]], [f[err], f[n_key] - f[err]]])
        out["gender_check"][f"{name}_{err}r"] = {
            "male": round(m[err] / m[n_key], 4), "female": round(f[err] / f[n_key], 4),
            "fisher_p": round(float(p), 4), "flag": bool(p < 0.05)}
    return out


# ---------------------------------------------------------------- scoring
def score(calib_dir: Path, out_dir: Path, threads: int = 4) -> Path:
    from deepguard.detector import AASISTDetector
    manifest = list(csv.DictReader(open(calib_dir / "manifest.csv", newline="")))
    if any(not r["new_name"].startswith("dev_") for r in manifest):
        raise SystemExit("Refusing: calibration set must contain only dev_ clips "
                         "(never calibrate on evaluation/test clips).")
    for r in manifest:
        if sha256(calib_dir / r["new_name"]) != r["sha256"]:
            raise SystemExit(f"Hash mismatch: {r['new_name']}")
    det = AASISTDetector("AASIST-L", num_threads=threads, max_windows=1)
    det.warmup()
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "dev_scores.csv"
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["clip", "gender", "attack_type", "label", "spoof_score", "infer_ms"])
        for i, r in enumerate(manifest, 1):
            res = det.detect(calib_dir / r["new_name"], request_id=r["new_name"])
            if res.status != "ok":
                raise SystemExit(f"{r['new_name']}: {res.status} {res.reason}")
            w.writerow([r["new_name"], r["gender"], r["attack_type"], r["label"],
                        res.spoof_score, res.timings_ms["inference"]])
            if i % 100 == 0:
                print(f"  scored {i}/{len(manifest)}", flush=True)
    det.close()
    (out_dir / "calib_manifest.sha256").write_text(sha256(calib_dir / "manifest.csv") + "\n")
    return path


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("score"); a1.add_argument("--calib-dir", type=Path, required=True)
    a1.add_argument("--out", type=Path, required=True); a1.add_argument("--threads", type=int, default=4)
    a2 = sub.add_parser("fit"); a2.add_argument("--scores", type=Path, required=True)
    a2.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    if a.cmd == "score":
        print("scores written:", score(a.calib_dir, a.out, a.threads))
        return
    rows = list(csv.DictReader(open(a.scores, newline="")))
    res = fit(rows)
    res.update({"created_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                "model": "AASIST-L", "window": "first 64600 samples (max_windows=1)",
                "scores_sha256": sha256(a.scores), "n_clips": len(rows)})
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "thresholds.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
