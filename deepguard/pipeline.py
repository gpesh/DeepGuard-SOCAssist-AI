"""
DeepGuard - end-to-end pipeline orchestrator (T0956 detect, T0750 correlate, T0723 record)

    upload validation -> [ transcription  ||  AASIST-L (preprocess + inference) ]
                      -> rules-based intent -> risk engine -> audit/alert record

* Models are loaded and warmed ONCE (constructor); run() is the per-call path.
* Transcription and AASIST-L run in parallel (2 + 2 CPU threads, best config in
  benchmarks/parallel_benchmark.json).
* Fail closed: rejection, stage error/timeout, hash change between validation and
  detection, or a slow pipeline all reach the risk engine as failures (>= L3).
* The transcript exists only in memory for the intent stage; it is never
  returned, written or logged. Only cue LABELS leave this module.
* LLM intent layer is held (team decision): IntentAnalyzer(use_llm=False).
"""
from __future__ import annotations

import concurrent.futures as cf
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from deepguard import risk
from deepguard.detector import AASISTDetector, AudioRejected, DetectionResult
from deepguard.intent import IntentAnalyzer
from deepguard.transcriber import Transcriber

STAGES = ("validation", "preprocessing", "detection", "transcription", "intent",
          "risk_scoring", "classification_total", "alert")


@dataclass
class PipelineResult:
    decision: risk.RiskDecision
    stage_ms: dict = field(default_factory=dict)
    cue_labels: list = field(default_factory=list)
    transcript_status: str = "not_run"
    transcript_meta: dict = field(default_factory=dict)   # no text


def cue_labels(intent) -> list:
    if intent is None:
        return []
    labels = sorted((intent.principles or {}).keys())
    if intent.bypass_cues:
        labels.append("verification_bypass")
    if intent.injection_cues:
        labels.append("prompt_injection")
    if intent.sensitive_request_in_transcript:
        labels.append("sensitive_request_spoken")
    return labels


class Pipeline:
    def __init__(self, thresholds: Optional[risk.Thresholds] = None, audit_path: Optional[Path] = None,
                 asr_model: str = "base.en", asr_threads: int = 2, det_threads: int = 2):
        t0 = time.perf_counter()
        self.thresholds = thresholds or risk.Thresholds.placeholder()
        self.audit_path = audit_path
        self.det = AASISTDetector("AASIST-L", num_threads=det_threads, max_windows=risk.EXPECTED_WINDOWS)
        self.asr = Transcriber(asr_model, threads=asr_threads)
        self.intent = IntentAnalyzer(use_llm=False)          # LLM layer on hold
        self.warmup_ms = {"aasist": self.det.warmup(), "asr": self.asr.warmup()}
        self._pool = cf.ThreadPoolExecutor(max_workers=2, thread_name_prefix="dg-stage")
        self._ip_pool = cf.ThreadPoolExecutor(max_workers=1, thread_name_prefix="dg-iprep")
        self.startup_ms = round((time.perf_counter() - t0) * 1000, 1)

    def run(self, audio_path: Path, ctx, request_id: str, write_audit: bool = True,
            expected_sha256: Optional[str] = None, ip_check=None) -> PipelineResult:
        """ip_check: optional zero-arg callable (IP-reputation lookup), run in parallel."""
        ms = lambda a, b: round((b - a) * 1000, 1)
        st, tstatus, tmeta, intent, det = {}, "not_run", {}, None, None
        t0 = time.perf_counter()
        f_ip = self._ip_pool.submit(ip_check) if ip_check else None
        # 1. upload validation (type, size, header, duration, hash) + load
        scratch = DetectionResult(request_id=request_id, status="error", escalate_to_analyst=True,
                                  model=self.det.model_name, model_weights_sha256=self.det.weights_sha256)
        x = None
        try:
            x = self.det._validate_and_load(Path(audio_path), scratch)
        except AudioRejected as e:
            scratch.status, scratch.reason = "rejected", f"input rejected: {e}"
            det = scratch
        except Exception as e:
            scratch.status, scratch.reason = "error", f"{type(e).__name__}: {e}"
            det = scratch
        st["validation"] = ms(t0, time.perf_counter())

        if x is not None:
            # 2+3. transcription || AASIST-L, both bounded by their own timeouts
            fa = self._pool.submit(self.asr.transcribe, x)
            fd = self._pool.submit(self.det.detect, Path(audio_path), request_id)
            budget = max(0.1, risk.WATCHDOG_S - (time.perf_counter() - t0))
            try:
                det = fd.result(timeout=budget)
            except Exception as e:
                det = scratch
                det.status, det.reason = "timeout", f"detector wait failed: {type(e).__name__}"
            try:
                tr = fa.result(timeout=max(0.1, risk.WATCHDOG_S - (time.perf_counter() - t0)))
                tstatus = tr.status
                tmeta = {k: v for k, v in tr.safe_dict().items() if k != "text"}
                st["transcription"] = tr.timings_ms.get("transcription")
            except Exception:
                tr, tstatus = None, "timeout"
            if det.status == "ok" and det.audio_sha256 != scratch.audio_sha256:
                det.status, det.reason = "error", "audio changed between validation and detection"
            st["preprocessing"] = det.timings_ms.get("preprocessing")
            st["detection"] = det.timings_ms.get("inference")
            # 4. rules-based intent (needs valid context)
            t = time.perf_counter()
            if ctx is not None and tr is not None:
                intent = self.intent.analyze(tr.text if tr.status == "ok" else "", ctx)
            if tr is not None:
                tr.text = ""                                   # drop transcript from memory
            st["intent"] = ms(t, time.perf_counter())

        # 5. risk scoring and classification
        t = time.perf_counter()
        ext = []
        if expected_sha256 and scratch.audio_sha256 and expected_sha256 != scratch.audio_sha256:
            ext.append("audio SHA-256 does not match the alert's audio_sha256")
        iprep = None
        if f_ip is not None:
            t = time.perf_counter()
            try:                                           # lookup has its own 5 s timeout
                iprep = f_ip.result(timeout=max(0.1, risk.WATCHDOG_S - (time.perf_counter() - t0)))
            except Exception as e:
                iprep = {"ip": None, "status": "unavailable", "detail": f"lookup failed ({type(e).__name__})"}
            st["ip_reputation_wait"] = ms(t, time.perf_counter())
        decision = risk.classify(det, intent, ctx, transcript_status=tstatus, external_failures=ext,
                                 ip_reputation=iprep,
                                 thresholds=self.thresholds,
                                 pipeline_elapsed_s=time.perf_counter() - t0, request_id=request_id)
        t_class = time.perf_counter()
        st["risk_scoring"] = ms(t, t_class)
        st["classification_total"] = ms(t0, t_class)
        decision.timings_ms.update({k: v for k, v in st.items()})
        # 6. analyst alert / case record (after classification; not on the critical path)
        if write_audit:
            t = time.perf_counter()
            risk.record(decision, **({"path": self.audit_path} if self.audit_path else {}))
            st["alert"] = ms(t, time.perf_counter())
        return PipelineResult(decision, st, cue_labels(intent) + decision.extra_cues, tstatus, tmeta)

    def close(self):
        self._pool.shutdown(wait=False, cancel_futures=True)
        self._ip_pool.shutdown(wait=False, cancel_futures=True)
        self.det.close()
        self.asr.close()
