"""
DeepGuard - speech-to-text stage (faster-whisper / CTranslate2, CPU int8)

DCWF: T0956 (supplies the evidence the intent stage uses to separate misuse
from benign calls), T0723 (timings + model hashes for the case record).

Design
  * Pinned, hash-verified model files (asr_manifest.json); refuse on mismatch.
  * Loaded ONCE per worker process; call transcribe() per request.
  * English only, greedy decoding (beam_size=1) by default for speed.
  * condition_on_previous_text=False: stops Whisper from repeating or
    "hallucinating" text across segments on noisy or synthetic audio.
  * Voice-activity filter skips silence (faster, fewer hallucinations).
  * Hard timeout -> status "timeout"; any failure -> status "error".
    Downstream, either result means intent is treated as at least
    "suspicious" (risk floor L2), never as benign.

Security / privacy
  * The transcript is UNTRUSTED caller-controlled text (it may contain prompt-
    injection attempts) and contains PII. This module never logs it. Pass it
    to pii.redact() before anything leaves the process.
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

MODEL_ROOT = Path(os.environ.get("DEEPGUARD_WHISPER_DIR", "/opt/deepguard/models/whisper"))
MANIFEST = Path(__file__).with_name("asr_manifest.json")
SR = 16_000


@dataclass
class TranscriptResult:
    status: str                        # ok | empty | timeout | error
    model: str
    text: str = ""                     # UNTRUSTED + contains PII: never log
    language: str = "en"
    avg_logprob: Optional[float] = None
    max_no_speech_prob: Optional[float] = None
    n_segments: int = 0
    audio_s: float = 0.0
    reason: Optional[str] = None
    timings_ms: dict = field(default_factory=dict)

    def safe_dict(self) -> dict:
        """Loggable view: everything except the transcript text."""
        d = asdict(self)
        d["text"] = f"<{len(self.text)} chars withheld>"
        return d


class IntegrityError(Exception):
    pass


class Transcriber:
    def __init__(self, model: str = "base.en", threads: int = 4,
                 timeout_s: float = 8.0, beam_size: int = 1, vad: bool = True):
        from faster_whisper import WhisperModel

        t0 = time.perf_counter()
        spec = json.loads(MANIFEST.read_text())["models"][model]
        d = MODEL_ROOT / model
        for fname, meta in spec["files"].items():
            p = d / fname
            if not p.is_file():
                raise IntegrityError(f"missing {p}")
            h = hashlib.sha256()
            with p.open("rb") as fh:
                for b in iter(lambda: fh.read(1 << 20), b""):
                    h.update(b)
            if h.hexdigest() != meta["sha256"]:
                raise IntegrityError(f"hash mismatch for {model}/{fname}")
        self.model_name = model
        self.revision = spec["revision"]
        self.model = WhisperModel(str(d), device="cpu", compute_type="int8",
                                  cpu_threads=threads, num_workers=1, local_files_only=True)
        self.timeout_s, self.beam_size, self.vad = timeout_s, beam_size, vad
        self._pool = cf.ThreadPoolExecutor(max_workers=1, thread_name_prefix="asr")
        self.degraded = False
        self.load_time_ms = round((time.perf_counter() - t0) * 1000, 1)

    def warmup(self) -> float:
        # Silence is skipped by the VAD and never reaches the decoder, so warm up
        # with low-level noise and VAD off to force a real encoder+decoder pass.
        t = time.perf_counter()
        noise = (np.random.default_rng(0).standard_normal(2 * SR) * 0.01).astype(np.float32)
        list(self.model.transcribe(noise, language="en", beam_size=1, vad_filter=False,
                                   condition_on_previous_text=False,
                                   without_timestamps=True)[0])
        return round((time.perf_counter() - t) * 1000, 1)

    def _run(self, audio: np.ndarray):
        segs, info = self.model.transcribe(
            audio, language="en", task="transcribe", beam_size=self.beam_size,
            condition_on_previous_text=False, vad_filter=self.vad,
            without_timestamps=True, temperature=0.0)
        segs = list(segs)                  # generator: decoding actually happens here
        return segs, info

    def transcribe(self, audio: np.ndarray) -> TranscriptResult:
        """audio: mono float32 at 16 kHz (already validated by the detector's loader)."""
        res = TranscriptResult(status="error", model=f"faster-whisper-{self.model_name}",
                               audio_s=round(len(audio) / SR, 2))
        t = time.perf_counter()
        try:
            if self.degraded:
                raise RuntimeError("transcriber degraded after a previous timeout")
            if audio.dtype != np.float32 or audio.ndim != 1:
                raise ValueError("expected mono float32 audio")
            fut = self._pool.submit(self._run, audio)
            try:
                segs, info = fut.result(timeout=self.timeout_s)
            except cf.TimeoutError:
                self.degraded = True
                res.status, res.reason = "timeout", f"ASR exceeded {self.timeout_s}s"
                return res
            res.text = " ".join(s.text.strip() for s in segs).strip()
            res.n_segments = len(segs)
            if segs:
                res.avg_logprob = round(float(np.mean([s.avg_logprob for s in segs])), 3)
                res.max_no_speech_prob = round(float(max(s.no_speech_prob for s in segs)), 3)
            res.status = "ok" if res.text else "empty"
            if not res.text:
                res.reason = "no speech recognised"
        except Exception as e:
            res.status, res.reason = "error", f"{type(e).__name__}: {e}"
        finally:
            res.timings_ms["transcription"] = round((time.perf_counter() - t) * 1000, 1)
        return res

    def close(self):
        self._pool.shutdown(wait=False, cancel_futures=True)
