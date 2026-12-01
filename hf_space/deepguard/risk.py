"""
DeepGuard - risk engine (DCWF T0750 correlation; feeds T0956 alerting and T0723 case records)

Combines three independent inputs into a risk level 1-4:
  * voice origin  - AASIST-L DetectionResult  -> human / AI-moderate / AI-strong
  * caller intent - IntentResult (transcript) -> benign / suspicious / adversarial
  * auth context  - AuthContext (help desk)   -> high_risk (executive / privileged)

Source of truth: test_phase_1/DETECTION_PLAN_MATRIX.md section 3.

    Voice \\ Intent | benign | suspicious | adversarial
    human          |   L1   |    L2      | L2 -> L3 if bypass/injection cue or high-risk context
    AI-moderate    |   L2   |    L3      | L3 -> L4 if high-risk context
    AI-strong      |   L3   |    L4      | L4

Overrides (applied after the table, can only RAISE the level):
  R-AIS-HR   AI-strong + high-risk context                      -> L4
  R-L1-GUARD L1 needs human AND benign AND non-high-risk context, else >= L2
  R-FC-*     fail closed: any stage error / timeout / rejection,
             invalid context, evidence-hash mismatch, threshold mismatch, watchdog       -> >= L3, never L1

Team decisions encoded here (2026-11-19):
  * Thresholds: gender-SAFE tau from calibrate.py once calibrated; until then
    the provisional placeholder (spoof softmax > 0.5, no tau_strong).
  * Legitimate synthetic-voice callers are escalated (L2/L3); no allow-list.
  * Only the first AASIST window (~4.04 s) is scored; the unscored remainder is
    reported to the analyst, not used to change the level.
  * LLM intent layer held; rules-only mode floors intent at "suspicious", so
    L1 cannot be reached until the LLM layer is approved.

Design properties (all unit-tested):
  * Deterministic, < 1 ms, no I/O on the hot path except optional audit write.
  * Monotone: a worse voice band or intent label never lowers the level.
  * classify() never raises: internal errors return L3 with fail_closed=True.
  * Gender is NOT an input. Audit records contain no transcript text.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Optional

from deepguard.classes import four_class

ENGINE_VERSION = "1.3.0"
PKG_DIR = Path(__file__).resolve().parent
MODEL_MANIFEST = PKG_DIR / "model_manifest.json"
WINDOW_SAMPLES, MODEL_SR = 64_600, 16_000
WINDOW_S = WINDOW_SAMPLES / MODEL_SR                     # 4.0375 s
WATCHDOG_S = 25.0                                        # matrix section 5
EXPECTED_WINDOWS = 1                                     # team decision: first 4 s only

IP_HIGH_SCORE, IP_SUSP_SCORE = 50, 25                  # AbuseIPDB abuseConfidenceScore
IP_SUSP_CUE = "IP reputation: suspicious"
VOICE_BANDS = ("human", "AI-moderate", "AI-strong")
INTENTS = ("benign", "suspicious", "adversarial")
_V = {b: i for i, b in enumerate(VOICE_BANDS)}
_I = {b: i for i, b in enumerate(INTENTS)}


class Level(IntEnum):
    LOW = 1
    MODERATE = 2
    HIGH = 3
    CRITICAL = 4


ACTIONS = {
    Level.LOW: "Proceed with normal authentication.",
    Level.MODERATE: "Recommend additional verification (MFA push); do not fail the request.",
    Level.HIGH: "Escalate case and evidence to a SOC analyst; authentication waits for analyst review.",
    Level.CRITICAL: "HOLD authentication and escalate IMMEDIATELY to a SOC analyst for a decision.",
}

# Matrix section 3, base cells (before conditional raises). Versioned by hash.
BASE_MATRIX = {
    ("human", "benign"): 1, ("human", "suspicious"): 2, ("human", "adversarial"): 2,
    ("AI-moderate", "benign"): 2, ("AI-moderate", "suspicious"): 3, ("AI-moderate", "adversarial"): 3,
    ("AI-strong", "benign"): 3, ("AI-strong", "suspicious"): 4, ("AI-strong", "adversarial"): 4,
}
_RULE_IDS = ["R-H-ADV", "R-AIM-ADV-HR", "R-AIS-HR", "R-L1-GUARD", "R-FC-VOICE", "R-FC-ASR",
             "R-FC-INTENT", "R-FC-CTX", "R-FC-EVIDENCE", "R-FC-WATCHDOG", "R-FC-ENGINE", "R-INTENT-FLOOR",
             "R-IP-HIGH", "R-IP-SUSP", "R-IP-UNAVAILABLE"]
RULESET_SHA256 = hashlib.sha256(json.dumps(
    {"version": ENGINE_VERSION, "matrix": {f"{v}|{i}": l for (v, i), l in BASE_MATRIX.items()},
     "rules": _RULE_IDS, "watchdog_s": WATCHDOG_S, "windows": EXPECTED_WINDOWS,
     "ip_rep": {"high_score": IP_HIGH_SCORE, "susp_score": IP_SUSP_SCORE, "tor": "high"},
     "four_class": {"provisional_adv_weight": 2, "classes": ["1 adv-human", "2 adv-AI", "3 benign-human", "4 benign-AI"]}},
    sort_keys=True).encode()).hexdigest()


class ThresholdError(ValueError):
    pass


def _finite(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


# --------------------------------------------------------------------------- thresholds
@dataclass(frozen=True)
class Thresholds:
    mode: str                 # placeholder_softmax | calibrated_gender_safe
    metric: str               # DetectionResult attribute compared to tau
    tau: float
    tau_strong: Optional[float]   # None -> AI-strong band unavailable
    strict: bool              # True: value > tau ; False: value >= tau
    model: Optional[str]      # detector model the thresholds apply to (None = any)
    windows: int
    provisional: bool
    source_sha256: Optional[str] = None

    @classmethod
    def placeholder(cls) -> "Thresholds":
        """Model default rule (spoof softmax > 0.5). Known to be lenient (Eval #1: 2/20 missed).
        No tau_strong exists, so the AI-strong band is unavailable in this mode."""
        return cls("placeholder_softmax", "spoof_softmax", 0.5, None, True, None,
                   EXPECTED_WINDOWS, True)

    @classmethod
    def from_calibration(cls, path: str | Path, expected_sha256: Optional[str] = None) -> "Thresholds":
        """Load calibrate.py `fit` output and use the GENDER-SAFE tau (team decision)."""
        p = Path(path)
        raw = p.read_bytes()
        if len(raw) > 1_000_000:
            raise ThresholdError("thresholds file too large")
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and digest != expected_sha256.lower():
            raise ThresholdError("thresholds file hash mismatch")
        try:
            d = json.loads(raw)
            tau = d["tau_gender_safe"]["value"]
            tau_strong = d["tau_strong"]
            model = d["model"]
            window = d.get("window", "")
        except (KeyError, TypeError, json.JSONDecodeError) as e:
            raise ThresholdError(f"malformed thresholds file: {e}") from None
        if not (_finite(tau) and _finite(tau_strong)):
            raise ThresholdError("tau / tau_strong must be finite numbers")
        if model != "AASIST-L":
            raise ThresholdError(f"thresholds were fitted for {model!r}, expected 'AASIST-L'")
        if "max_windows=1" not in window:
            raise ThresholdError("thresholds were not fitted on the first window only")
        # gender-safe tau <= pooled tau <= tau_strong by construction; enforce anyway
        return cls("calibrated_gender_safe", "spoof_score", float(tau),
                   float(max(tau_strong, tau)), False, model, EXPECTED_WINDOWS, False, digest)

    def band(self, value: float) -> str:
        above = (lambda t: value > t) if self.strict else (lambda t: value >= t)
        if self.tau_strong is not None and above(self.tau_strong):
            return "AI-strong"
        return "AI-moderate" if above(self.tau) else "human"


# --------------------------------------------------------------------------- result
@dataclass
class RiskDecision:
    request_id: str
    level: int
    level_name: str
    action: str
    hold_authentication: bool
    escalate_to_soc: bool
    immediate_escalation: bool
    recommend_mfa: bool
    voice_band: str                       # human | AI-moderate | AI-strong | unavailable
    intent_label: str                     # effective label used by the matrix
    high_risk_context: Optional[bool]     # None = context missing / invalid
    fail_closed: bool
    provisional: bool                     # True while thresholds are uncalibrated
    reasons: list = field(default_factory=list)       # human-readable, rule-ID prefixed
    rules_fired: list = field(default_factory=list)
    voice: dict = field(default_factory=dict)
    intent: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    enrichment: dict = field(default_factory=dict)     # IP reputation (no secrets)
    four_class: dict = field(default_factory=dict)     # 1-4 label (classes.py); never changes level
    extra_cues: list = field(default_factory=list)
    engine: dict = field(default_factory=dict)
    timings_ms: dict = field(default_factory=dict)
    classified_utc: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def audit_details(self) -> dict:
        """Loggable view: no transcript, no evidence quotes, no ticket text beyond the ID."""
        d = self.to_dict()
        d["intent"] = {k: v for k, v in d["intent"].items() if k != "evidence"}
        return d


# --------------------------------------------------------------------------- engine
_manifest_cache: Optional[dict] = None


def _manifest() -> dict:
    global _manifest_cache
    if _manifest_cache is None:
        _manifest_cache = json.loads(MODEL_MANIFEST.read_text())["models"]
    return _manifest_cache


def _assess_voice(det, th: Thresholds, out: dict, fails: list) -> str:
    if det is None:
        fails.append("R-FC-VOICE: no detection result")
        return "unavailable"
    status = getattr(det, "status", None)
    out.update(status=status, model=getattr(det, "model", None),
               audio_sha256=getattr(det, "audio_sha256", None),
               spoof_score=getattr(det, "spoof_score", None),
               spoof_softmax=getattr(det, "spoof_softmax", None),
               windows_scored=getattr(det, "windows_scored", None),
               metric=th.metric, tau=th.tau, tau_strong=th.tau_strong,
               threshold_mode=th.mode)
    if status != "ok":
        fails.append(f"R-FC-VOICE: detector status '{status}' ({getattr(det, 'reason', '')})")
        return "unavailable"
    model = getattr(det, "model", None)
    spec = _manifest().get(model)
    if spec is None or getattr(det, "model_weights_sha256", None) != spec["weights_sha256"]:
        fails.append(f"R-FC-VOICE: detector model/weights not in pinned manifest ({model})")
        return "unavailable"
    if th.model is not None and model != th.model:
        fails.append(f"R-FC-VOICE: thresholds fitted for {th.model}, result from {model}")
        return "unavailable"
    if getattr(det, "windows_scored", None) != th.windows:
        fails.append(f"R-FC-VOICE: {getattr(det, 'windows_scored', None)} windows scored; "
                     f"thresholds valid for {th.windows} only")
        return "unavailable"
    value = getattr(det, th.metric, None)
    if not _finite(value) or (th.metric == "spoof_softmax" and not 0.0 <= value <= 1.0):
        fails.append(f"R-FC-VOICE: invalid {th.metric} value {value!r}")
        return "unavailable"
    return th.band(float(value))


def _assess_intent(intent, transcript_status: str, out: dict, fails: list,
                   reasons: list) -> tuple[str, bool]:
    """Returns (effective label, bypass_or_injection)."""
    if transcript_status in ("timeout", "error"):
        fails.append(f"R-FC-ASR: transcription {transcript_status}")
    if intent is None or getattr(intent, "label", None) not in INTENTS:
        fails.append("R-FC-INTENT: intent result missing or invalid")
        out.update(label=None)
        return "suspicious", False
    label = intent.label
    bypass = list(getattr(intent, "bypass_cues", []) or [])
    inj = list(getattr(intent, "injection_cues", []) or [])
    llm_status = getattr(intent, "llm_status", "disabled")
    out.update(label=label, rules_label=getattr(intent, "rules_label", None),
               llm_status=llm_status, llm_label=getattr(intent, "llm_label", None),
               persuasion_weight=getattr(intent, "persuasion_weight", None),
               principles=sorted((getattr(intent, "principles", {}) or {}).keys()),
               bypass_cue_count=len(bypass), injection_cue_count=len(inj),
               evidence={"principles": getattr(intent, "principles", {}),
                         "bypass": bypass, "injection": inj})
    # Defence in depth: re-apply the intent invariants rather than trusting the label.
    if (bypass or inj) and label != "adversarial":
        reasons.append("R-INTENT-FLOOR: bypass/injection cue present -> intent raised to adversarial")
        label = "adversarial"
    if _I[label] < _I["suspicious"] and (llm_status != "ok" or transcript_status != "ok"):
        why = "LLM layer not used (rules-only)" if llm_status != "ok" else f"transcript {transcript_status}"
        reasons.append(f"R-INTENT-FLOOR: {why} -> intent floored at suspicious")
        label = "suspicious"
    return label, bool(bypass or inj)


def classify(detection, intent, ctx, *, transcript_status: str = "ok",
             thresholds: Optional[Thresholds] = None, pipeline_elapsed_s: Optional[float] = None,
             request_id: Optional[str] = None, external_failures: Optional[list] = None,
             ip_reputation=None) -> RiskDecision:
    """Combine voice, intent and context into a risk level. Never raises."""
    t0 = time.perf_counter()
    th = thresholds or Thresholds.placeholder()
    rid = request_id or "unknown"
    try:
        rid = request_id or getattr(detection, "request_id", None) or "unknown"
        return _classify(detection, intent, ctx, transcript_status, th, pipeline_elapsed_s, rid, t0,
                         external_failures or [], ip_reputation)
    except Exception as e:                              # engine bug -> fail closed, never L1
        lvl = Level.HIGH
        return RiskDecision(
            request_id=str(rid), level=int(lvl), level_name=lvl.name, action=ACTIONS[lvl],
            hold_authentication=True, escalate_to_soc=True, immediate_escalation=False,
            recommend_mfa=False, voice_band="unavailable", intent_label="suspicious",
            high_risk_context=None, fail_closed=True, provisional=th.provisional,
            reasons=[f"R-FC-ENGINE: risk engine error {type(e).__name__}; escalated for review"],
            rules_fired=["R-FC-ENGINE"],
            engine={"version": ENGINE_VERSION, "ruleset_sha256": RULESET_SHA256},
            timings_ms={"risk_scoring": round((time.perf_counter() - t0) * 1000, 3)},
            classified_utc=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"))


def _classify(det, intent, ctx, transcript_status, th, elapsed, rid, t0, ext, iprep=None) -> RiskDecision:
    reasons, fails, fired = [], [], []
    for x in ext:                                        # e.g. alert hash != audio hash
        fails.append(f"R-FC-EVIDENCE: {str(x)[:200]}")
    voice_out, intent_out, ctx_out = {}, {}, {}

    # ---- inputs
    band = _assess_voice(det, th, voice_out, fails)
    ilabel, bypass_or_inj = _assess_intent(intent, transcript_status, intent_out, fails, reasons)

    high_risk: Optional[bool]
    if ctx is None or not hasattr(ctx, "high_risk"):
        fails.append("R-FC-CTX: authentication context missing or invalid; assumed high-risk")
        high_risk = None
    else:
        high_risk = bool(ctx.high_risk)
        ctx_out = {"request_type": ctx.request_type.value, "claimed_role": ctx.claimed_role.value,
                   "privileged_request": ctx.privileged_request, "ticket_id": ctx.ticket_id,
                   "high_risk": high_risk, "sensitive": ctx.sensitive}
    hr = True if high_risk is None else high_risk     # unknown context -> worst case

    if elapsed is not None and (not _finite(elapsed) or elapsed > WATCHDOG_S):
        fails.append(f"R-FC-WATCHDOG: pipeline time {elapsed} s exceeds {WATCHDOG_S} s")

    # ---- matrix
    row = band if band in VOICE_BANDS else "AI-moderate"   # unknown voice treated as suspect
    level = BASE_MATRIX[(row, ilabel)]
    reasons.insert(0, f"MATRIX: voice={band}{' (treated as AI-moderate)' if row != band else ''}, "
                      f"intent={ilabel} -> L{level}")
    if band in ("AI-moderate", "AI-strong") and ilabel == "benign":
        reasons.append("POLICY: synthetic voice with benign intent is escalated by design "
                       "(no approved-TTS registry yet)")

    def raise_to(n: int, rule: str, why: str):
        nonlocal level
        if n > level:
            level = n
            fired.append(rule)
            reasons.append(f"{rule}: {why} -> L{n}")

    if row == "human" and ilabel == "adversarial" and (bypass_or_inj or hr):
        raise_to(3, "R-H-ADV", "adversarial human with bypass/injection cue or high-risk context")
    if row == "AI-moderate" and ilabel == "adversarial" and hr:
        raise_to(4, "R-AIM-ADV-HR", "AI-moderate + adversarial + executive/privileged context")
    if row == "AI-strong" and hr:
        raise_to(4, "R-AIS-HR", "AI-strong voice + executive/privileged context")
    if level == 1 and hr:
        raise_to(2, "R-L1-GUARD", "L1 requires non-privileged, non-executive context")
    for f in fails:
        rule = f.split(":", 1)[0]
        fired.append(rule)
        reasons.append(f)
        raise_to(3, rule, "fail closed")

    # ---- IP-reputation enrichment (applied last; can only RAISE, never lower)
    enrich, extra_cues = {}, []
    if iprep is not None:
        rep = iprep.to_dict() if hasattr(iprep, "to_dict") else dict(iprep)
        enrich = {k: rep.get(k) for k in ("ip", "status", "abuse_confidence_score", "is_tor", "country_code",
                                          "usage_type", "total_reports", "detail", "cached", "checked_utc")}
        st, score, tor = rep.get("status"), rep.get("abuse_confidence_score"), rep.get("is_tor")
        if st == "checked" and (tor is True or (_finite(score) and score >= IP_HIGH_SCORE)):
            why = "Tor exit node" if tor is True else f"AbuseIPDB score {score} >= {IP_HIGH_SCORE}"
            raise_to(min(4, max(level + 1, 3)), "R-IP-HIGH", f"{why}: +1 level, minimum L3")
            if "R-IP-HIGH" not in fired:                      # already at L4: still record it
                fired.append("R-IP-HIGH")
                reasons.append(f"R-IP-HIGH: {why} (already L{level})")
        elif st == "checked" and _finite(score) and score >= IP_SUSP_SCORE:
            extra_cues.append(IP_SUSP_CUE)
            fired.append("R-IP-SUSP")
            reasons.append(f"R-IP-SUSP: AbuseIPDB score {score} in {IP_SUSP_SCORE}-{IP_HIGH_SCORE - 1} "
                           f"-> cue '{IP_SUSP_CUE}'")
            raise_to(2, "R-IP-SUSP", "suspicious IP reputation lifts L1")
        elif st == "unavailable":
            fired.append("R-IP-UNAVAILABLE")
            reasons.append(f"R-IP-UNAVAILABLE: IP reputation unavailable ({rep.get('detail')}); risk not lowered")
        elif st == "not_checked_private":
            reasons.append("IP-REP: not checked: private/reserved address")
    fired = list(dict.fromkeys(fired))

    # ---- coverage (team decision: first window only; report, don't score)
    dur = getattr(det, "audio_duration_s", None) if det is not None else None
    scored = min(WINDOW_S, dur) if _finite(dur) else None
    coverage = {"audio_duration_s": dur,
                "scored_seconds": round(scored, 3) if scored is not None else None,
                "unscored_seconds": round(max(0.0, dur - WINDOW_S), 3) if _finite(dur) else None}
    if coverage["unscored_seconds"]:
        reasons.append(f"COVERAGE: only the first {WINDOW_S:.2f} s were voice-scored; "
                       f"{coverage['unscored_seconds']} s not analysed by AASIST")
    if th.provisional:
        reasons.append("PROVISIONAL: thresholds uncalibrated (placeholder softmax > 0.5, "
                       "no AI-strong band)")

    lvl = Level(level)
    return RiskDecision(
        request_id=str(rid), level=int(lvl), level_name=lvl.name, action=ACTIONS[lvl],
        hold_authentication=lvl >= Level.HIGH, escalate_to_soc=lvl >= Level.HIGH,
        immediate_escalation=lvl == Level.CRITICAL, recommend_mfa=lvl == Level.MODERATE,
        voice_band=band, intent_label=ilabel, high_risk_context=high_risk,
        fail_closed=bool(fails), provisional=th.provisional, reasons=reasons, rules_fired=fired,
        voice=voice_out, intent=intent_out, context=ctx_out, coverage=coverage,
        enrichment=enrich, extra_cues=extra_cues,
        four_class=four_class(band, ilabel, intent_out.get("rules_label"), intent_out.get("persuasion_weight"),
                              intent_evaluated=intent_out.get("label") is not None
                              and transcript_status not in ("timeout", "error", "not_run", "empty")),
        engine={"version": ENGINE_VERSION, "ruleset_sha256": RULESET_SHA256,
                "thresholds_mode": th.mode, "thresholds_sha256": th.source_sha256},
        timings_ms={"risk_scoring": round((time.perf_counter() - t0) * 1000, 3)},
        classified_utc=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"))


def record(decision: RiskDecision, path: Optional[Path] = None) -> dict:
    """Append the decision to the hash-chained audit log (T0723)."""
    from deepguard import audit
    kw = {"path": path} if path is not None else {}
    return audit.append("risk_decision", "DeepGuard-risk-engine", decision.audit_details(), **kw)
