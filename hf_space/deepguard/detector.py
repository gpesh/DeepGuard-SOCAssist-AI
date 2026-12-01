"""
DeepGuard - AASIST CPU inference wrapper (detection stage)
==========================================================

DCWF mapping
  T0956  detection: produces an AI-synthesis score for an uploaded clip.
  T0723  documentation: every call returns a structured, JSON-serialisable
         record (model ID, artefact hashes, per-stage timings, status) for the
         case file / audit log.
  The risk scoring and classification (T0750) is a SEPARATE stage. This module
  deliberately does NOT map scores to risk levels 1-4.

Security design
  * Integrity: weights, config AND model source code are SHA-256 verified
    against model_manifest.json before anything is imported or deserialised.
  * Safe deserialisation: torch.load(weights_only=True) - no pickle code exec.
  * Input validation: extension allow-list, byte-size cap, real container
    format checked from the header (not the extension), duration/sample-rate/
    channel limits, NaN/Inf and silence checks.
  * Fail closed: any rejection, error, or timeout returns status != "ok" with
    escalate_to_analyst=True. Nothing in this module can produce a "genuine"
    verdict for audio it could not analyse.
  * Privacy: results reference audio by SHA-256 only. No waveform, embedding or
    file path is written to the result record.

Score semantics (from upstream main.py: score = output[:, 1])
  output logits = [spoof, bona fide]. Higher bona fide score = more genuine.
  `spoof_score` (= -bonafide_logit) is also given so "higher = more suspicious"
  for the downstream risk engine. Neither is a calibrated probability; the
  decision threshold must be calibrated on labelled test data.
"""

from __future__ import annotations

import concurrent.futures as cf
import hashlib
import importlib.util
import json
import os
import logging
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

log = logging.getLogger("deepguard.detector")

DEFAULT_MODEL_DIR = Path(os.environ.get("DEEPGUARD_AASIST_DIR", "/opt/deepguard/models/aasist"))
MANIFEST_PATH = Path(__file__).with_name("model_manifest.json")
TARGET_SR = 16_000


# --------------------------------------------------------------------------
# Policy / results
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ValidationPolicy:
    allowed_extensions: tuple = (".flac", ".wav")
    allowed_formats: tuple = ("FLAC", "WAV")        # soundfile header formats
    max_bytes: int = 10 * 1024 * 1024               # 10 MB
    min_duration_s: float = 1.0
    max_duration_s: float = 60.0                    # longer = reject, not truncate silently
    min_sample_rate: int = 8_000
    max_sample_rate: int = 48_000
    max_channels: int = 2
    silence_rms: float = 1e-4                       # below = treat as no usable speech


@dataclass
class DetectionResult:
    request_id: str
    status: str                       # ok | rejected | error | timeout
    escalate_to_analyst: bool         # True for anything other than a clean "ok"
    model: str
    model_weights_sha256: str
    audio_sha256: Optional[str] = None
    bonafide_score: Optional[float] = None      # raw logit, higher = more genuine
    spoof_score: Optional[float] = None         # = -bonafide_score, higher = more suspicious
    spoof_softmax: Optional[float] = None       # softmax over 2 logits; NOT calibrated
    windows_scored: int = 0
    window_bonafide_scores: list = field(default_factory=list)
    audio_duration_s: Optional[float] = None
    original_sample_rate: Optional[int] = None
    resampled: bool = False
    reason: Optional[str] = None
    timings_ms: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


class AudioRejected(Exception):
    """Input failed validation. Message is safe to show to the help desk agent."""


class IntegrityError(Exception):
    """A pinned artefact did not match its expected hash."""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for b in iter(lambda: fh.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def _verify(path: Path, expected: str, what: str) -> None:
    if not path.is_file():
        raise IntegrityError(f"{what} missing: {path}")
    actual = _sha256_file(path)
    if actual != expected:
        raise IntegrityError(f"{what} hash mismatch for {path.name}: "
                             f"expected {expected}, got {actual}")


def _pad_repeat(x: np.ndarray, n: int) -> np.ndarray:
    """Identical behaviour to upstream data_utils.pad(): crop, or tile-repeat."""
    if x.shape[0] >= n:
        return x[:n]
    reps = n // x.shape[0] + 1
    return np.tile(x, reps)[:n]


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------
class AASISTDetector:
    """Load once at service start-up and reuse (keeps per-call latency low).

    Not thread-safe for concurrent detect() calls on one instance; run one
    instance per worker process.
    """

    def __init__(self, model_name: str = "AASIST-L",
                 model_dir: Path = DEFAULT_MODEL_DIR,
                 manifest_path: Path = MANIFEST_PATH,
                 policy: ValidationPolicy = ValidationPolicy(),
                 num_threads: int = 4,
                 inference_timeout_s: float = 10.0,
                 max_windows: int = 1):
        """
        max_windows=1 reproduces the official ASVspoof evaluation (first ~4 s).
        >1 scores up to N evenly spaced 4 s windows and reports the MOST
        suspicious one (min bona fide score) - better coverage of long clips
        at ~N x inference cost. Measure before raising it.
        """
        import torch  # local import so validation-only tooling doesn't need torch

        t0 = time.perf_counter()
        self._torch = torch
        self.model_dir = Path(model_dir)
        self.policy = policy
        self.timeout_s = float(inference_timeout_s)
        self.max_windows = max(1, int(max_windows))

        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        if model_name not in manifest["models"]:
            raise ValueError(f"Unknown model {model_name!r}; "
                             f"choose from {list(manifest['models'])}")
        spec = manifest["models"][model_name]
        self.model_name = model_name
        self.weights_sha256 = spec["weights_sha256"]
        self.source_commit = manifest["source_commit"]

        # 1. Verify EVERYTHING before executing or deserialising anything.
        code_path = self.model_dir / manifest["code"]["file"]
        cfg_path = self.model_dir / spec["config"]
        w_path = self.model_dir / spec["weights"]
        _verify(code_path, manifest["code"]["sha256"], "model code")
        _verify(cfg_path, spec["config_sha256"], "model config")
        _verify(w_path, spec["weights_sha256"], "model weights")

        # 2. Import the verified architecture file.
        mspec = importlib.util.spec_from_file_location("deepguard_aasist_net", code_path)
        net = importlib.util.module_from_spec(mspec)
        mspec.loader.exec_module(net)

        # 3. Build model and load weights safely.
        self.model_config = json.loads(cfg_path.read_text(encoding="utf-8"))["model_config"]
        self.nb_samp = int(self.model_config["nb_samp"])        # 64600 = ~4.04 s @16 kHz
        torch.set_num_threads(int(num_threads))
        model = net.Model(self.model_config)
        state = torch.load(w_path, map_location="cpu", weights_only=True)
        model.load_state_dict(state, strict=True)
        model.eval()
        for p in model.parameters():
            p.requires_grad_(False)
        self.model = model

        # Single worker: inference requests are serialised; a hung call is
        # detected by the timeout and the detector marks itself degraded.
        self._pool = cf.ThreadPoolExecutor(max_workers=1, thread_name_prefix="aasist")
        self.degraded = False
        self.load_time_ms = round((time.perf_counter() - t0) * 1000, 1)
        log.info("Loaded %s (commit %s, weights %s) in %.1f ms",
                 model_name, self.source_commit[:10], self.weights_sha256[:12],
                 self.load_time_ms)

    # ---------------------------------------------------------------- warm-up
    def warmup(self) -> float:
        """Run one dummy forward pass at service start so the first real
        request doesn't pay one-off allocation costs. Returns ms."""
        t = time.perf_counter()
        with self._torch.inference_mode():
            self.model(self._torch.zeros(1, self.nb_samp))
        return round((time.perf_counter() - t) * 1000, 1)

    # ------------------------------------------------------------- validation
    def _validate_and_load(self, path: Path, res: DetectionResult) -> np.ndarray:
        import soundfile as sf

        p = self.policy
        if path.suffix.lower() not in p.allowed_extensions:
            raise AudioRejected(f"file type {path.suffix!r} not allowed")
        if not path.is_file():
            raise AudioRejected("file not found")
        size = path.stat().st_size
        if size == 0:
            raise AudioRejected("file is empty")
        if size > p.max_bytes:
            raise AudioRejected(f"file too large ({size:,} B > {p.max_bytes:,} B)")

        res.audio_sha256 = _sha256_file(path)

        try:
            info = sf.info(str(path))           # reads header only
        except Exception:
            raise AudioRejected("not a readable audio file")
        if info.format not in p.allowed_formats:
            raise AudioRejected(f"container format {info.format} not allowed")
        if info.format.lower() != path.suffix.lower().lstrip("."):
            raise AudioRejected(f"extension {path.suffix} does not match "
                                f"actual format {info.format}")
        if not (p.min_sample_rate <= info.samplerate <= p.max_sample_rate):
            raise AudioRejected(f"sample rate {info.samplerate} Hz out of range")
        if not (1 <= info.channels <= p.max_channels):
            raise AudioRejected(f"{info.channels} channels not supported")
        duration = info.frames / float(info.samplerate)
        if duration < p.min_duration_s:
            raise AudioRejected(f"audio too short ({duration:.2f}s)")
        if duration > p.max_duration_s:
            raise AudioRejected(f"audio too long ({duration:.1f}s > {p.max_duration_s}s)")

        x, sr = sf.read(str(path), dtype="float32", always_2d=True)
        x = x.mean(axis=1) if x.shape[1] > 1 else x[:, 0]
        if not np.isfinite(x).all():
            raise AudioRejected("audio contains NaN/Inf samples")
        if float(np.sqrt(np.mean(x ** 2))) < p.silence_rms:
            raise AudioRejected("audio is silent / no usable signal")
        res.audio_duration_s = round(duration, 3)
        res.original_sample_rate = int(sr)
        return x if sr == TARGET_SR else self._resample(x, sr, res)

    @staticmethod
    def _resample(x: np.ndarray, sr: int, res: DetectionResult) -> np.ndarray:
        import librosa
        res.resampled = True
        return librosa.resample(x, orig_sr=sr, target_sr=TARGET_SR,
                                res_type="soxr_hq").astype(np.float32)

    # -------------------------------------------------------------- windowing
    def _windows(self, x: np.ndarray) -> np.ndarray:
        n = self.nb_samp
        if self.max_windows == 1 or x.shape[0] <= n:
            return _pad_repeat(x, n)[None, :]
        k = min(self.max_windows, int(np.ceil(x.shape[0] / n)))
        starts = np.linspace(0, x.shape[0] - n, k).astype(int)
        return np.stack([x[s:s + n] for s in starts])

    def _infer(self, batch: np.ndarray) -> np.ndarray:
        torch = self._torch
        with torch.inference_mode():
            _, out = self.model(torch.from_numpy(batch))
        return out.numpy()                      # shape (k, 2): [spoof, bona fide]

    # ------------------------------------------------------------------ main
    def detect(self, audio_path: str | Path, request_id: Optional[str] = None) -> DetectionResult:
        res = DetectionResult(request_id=request_id or str(uuid.uuid4()),
                              status="error", escalate_to_analyst=True,
                              model=self.model_name,
                              model_weights_sha256=self.weights_sha256)
        t_all = time.perf_counter()
        try:
            if self.degraded:
                raise RuntimeError("detector degraded after a previous timeout; restart worker")

            t = time.perf_counter()
            x = self._validate_and_load(Path(audio_path), res)
            res.timings_ms["validation_and_load"] = round((time.perf_counter() - t) * 1000, 1)

            t = time.perf_counter()
            batch = self._windows(x)
            res.timings_ms["preprocessing"] = round((time.perf_counter() - t) * 1000, 1)

            t = time.perf_counter()
            fut = self._pool.submit(self._infer, batch)
            try:
                logits = fut.result(timeout=self.timeout_s)
            except cf.TimeoutError:
                self.degraded = True
                res.status = "timeout"
                res.reason = f"inference exceeded {self.timeout_s}s - escalate, do not treat as genuine"
                return res
            res.timings_ms["inference"] = round((time.perf_counter() - t) * 1000, 1)

            if not np.isfinite(logits).all():
                raise RuntimeError("model produced non-finite output")
            bona = logits[:, 1].astype(float)
            worst = int(np.argmin(bona))         # most suspicious window
            z = logits[worst] - logits[worst].max()
            probs = np.exp(z) / np.exp(z).sum()
            res.window_bonafide_scores = [round(v, 4) for v in bona.tolist()]
            res.windows_scored = len(bona)
            res.bonafide_score = round(float(bona[worst]), 4)
            res.spoof_score = round(-float(bona[worst]), 4)
            res.spoof_softmax = round(float(probs[0]), 4)
            res.status = "ok"
            # escalate_to_analyst stays True here on purpose: whether an "ok"
            # detection needs escalation is decided by the risk engine (T0750),
            # which must explicitly clear it.
            res.reason = "scored; risk level to be assigned by risk engine"
        except AudioRejected as e:
            res.status, res.reason = "rejected", f"input rejected: {e}"
        except Exception as e:                   # fail closed, never crash the caller
            log.exception("detection failure %s", res.request_id)
            res.status, res.reason = "error", f"{type(e).__name__}: {e}"
        finally:
            res.timings_ms["detector_total"] = round((time.perf_counter() - t_all) * 1000, 1)
        return res

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


# --------------------------------------------------------------------------
# CLI (for later use, once the approved test files are uploaded)
# --------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Score audio files with AASIST (CPU).")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--model", default="AASIST-L", choices=["AASIST-L", "AASIST"])
    ap.add_argument("--max-windows", type=int, default=1)
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    det = AASISTDetector(a.model, num_threads=a.threads, max_windows=a.max_windows)
    print(json.dumps({"event": "model_loaded", "load_ms": det.load_time_ms,
                      "warmup_ms": det.warmup()}))
    for f in a.files:
        print(det.detect(f).to_json())
    det.close()
