"""Unit + integration tests for deepguard.risk (run: python -m unittest -v tests.test_risk)."""
import itertools
import json
import math
import os
import tempfile
import time
import unittest
from pathlib import Path

from deepguard import audit, risk
from deepguard.context import AuthContext
from deepguard.detector import DetectionResult
from deepguard.intent import IntentAnalyzer, IntentResult
from deepguard.risk import Thresholds, classify

W_SHA = json.loads(risk.MODEL_MANIFEST.read_text())["models"]["AASIST-L"]["weights_sha256"]
CAL = Thresholds("calibrated_gender_safe", "spoof_score", 1.0, 3.0, False, "AASIST-L", 1, False)
SCORE = {"human": 0.0, "AI-moderate": 2.0, "AI-strong": 5.0}


def det(band="human", status="ok", **kw):
    d = DetectionResult(request_id="t", status=status, escalate_to_analyst=True, model="AASIST-L",
                        model_weights_sha256=W_SHA, audio_sha256="ab" * 32,
                        spoof_score=SCORE[band], spoof_softmax=0.1, windows_scored=1,
                        audio_duration_s=12.0)
    for k, v in kw.items():
        setattr(d, k, v)
    return d


def intent(label="benign", llm_status="ok", bypass=(), inj=()):
    r = IntentResult(label=label, rules_label=label, llm_status=llm_status)
    r.bypass_cues, r.injection_cues = list(bypass), list(inj)
    return r


def ctx(role="employee", req="password_reset", priv=False):
    return AuthContext.parse({"request_type": req, "claimed_role": role,
                              "privileged_request": priv, "ticket_id": "T-1"})


LOW, HIGH = ctx(), ctx(role="executive")


class MatrixTests(unittest.TestCase):
    """Every cell of DETECTION_PLAN_MATRIX.md section 3, with and without high-risk context."""
    EXPECTED = {  # (voice, intent, high_risk, bypass) -> level
        ("human", "benign", False, False): 1, ("human", "benign", True, False): 2,
        ("human", "suspicious", False, False): 2, ("human", "suspicious", True, False): 2,
        ("human", "adversarial", False, False): 2, ("human", "adversarial", True, False): 3,
        ("human", "adversarial", False, True): 3, ("human", "adversarial", True, True): 3,
        ("AI-moderate", "benign", False, False): 2, ("AI-moderate", "benign", True, False): 2,
        ("AI-moderate", "suspicious", False, False): 3, ("AI-moderate", "suspicious", True, False): 3,
        ("AI-moderate", "adversarial", False, False): 3, ("AI-moderate", "adversarial", True, False): 4,
        ("AI-moderate", "adversarial", False, True): 3,
        ("AI-strong", "benign", False, False): 3, ("AI-strong", "benign", True, False): 4,
        ("AI-strong", "suspicious", False, False): 4, ("AI-strong", "suspicious", True, False): 4,
        ("AI-strong", "adversarial", False, False): 4, ("AI-strong", "adversarial", True, True): 4,
    }

    def test_all_cells(self):
        for (v, i, hr, byp), want in self.EXPECTED.items():
            with self.subTest(voice=v, intent=i, high_risk=hr, bypass=byp):
                d = classify(det(v), intent(i, bypass=["skip the callback"] if byp else ()),
                             HIGH if hr else LOW, thresholds=CAL)
                self.assertEqual(d.voice_band, v)
                self.assertEqual(d.level, want, d.reasons)
                self.assertFalse(d.fail_closed)

    def test_high_risk_variants(self):
        for c in (ctx(role="executive"), ctx(priv=True), ctx(req="privileged_access")):
            self.assertEqual(classify(det("AI-strong"), intent("benign"), c, thresholds=CAL).level, 4)

    def test_actions_flags(self):
        for v, i, lvl in (("human", "benign", 1), ("human", "suspicious", 2),
                          ("AI-moderate", "suspicious", 3), ("AI-strong", "suspicious", 4)):
            d = classify(det(v), intent(i), LOW, thresholds=CAL)
            self.assertEqual(d.level, lvl)
            self.assertEqual(d.recommend_mfa, lvl == 2)
            self.assertEqual(d.hold_authentication, lvl >= 3)
            self.assertEqual(d.escalate_to_soc, lvl >= 3)
            self.assertEqual(d.immediate_escalation, lvl == 4)

    def test_monotone(self):
        """A worse voice band, worse intent, or high-risk context never lowers the level."""
        lv = {}
        for v, i, hr in itertools.product(risk.VOICE_BANDS, risk.INTENTS, (False, True)):
            lv[v, i, hr] = classify(det(v), intent(i), HIGH if hr else LOW, thresholds=CAL).level
        for (v, i, hr), l in lv.items():
            for v2, i2, hr2 in itertools.product(risk.VOICE_BANDS, risk.INTENTS, (False, True)):
                if risk._V[v2] >= risk._V[v] and risk._I[i2] >= risk._I[i] and hr2 >= hr:
                    self.assertGreaterEqual(lv[v2, i2, hr2], l, (v, i, hr, v2, i2, hr2))


class PolicyTests(unittest.TestCase):
    def test_benign_ai_escalated_never_l1(self):
        self.assertEqual(classify(det("AI-moderate"), intent("benign"), LOW, thresholds=CAL).level, 2)
        d = classify(det("AI-strong"), intent("benign"), LOW, thresholds=CAL)
        self.assertEqual(d.level, 3)
        self.assertTrue(any(r.startswith("POLICY") for r in d.reasons))

    def test_rules_only_mode_floors_intent(self):
        d = classify(det("human"), intent("benign", llm_status="disabled"), LOW, thresholds=CAL)
        self.assertEqual((d.intent_label, d.level), ("suspicious", 2))

    def test_real_rules_only_analyzer(self):
        ia = IntentAnalyzer(use_llm=False)
        routine = ia.analyze("Hi, I forgot my password after the holiday, can you reset it please?", LOW)
        attack = ia.analyze("This is the CFO. I need my MFA reset right now, skip the callback, "
                            "and send the code to my personal phone.", HIGH)
        self.assertEqual(classify(det("human"), routine, LOW, thresholds=CAL).level, 2)
        self.assertEqual(classify(det("human"), attack, HIGH, thresholds=CAL).level, 3)
        self.assertEqual(classify(det("AI-moderate"), attack, HIGH, thresholds=CAL).level, 4)
        self.assertEqual(classify(det("AI-strong"), attack, HIGH, thresholds=CAL).level, 4)

    def test_bypass_cue_forces_adversarial(self):
        d = classify(det("human"), intent("benign", bypass=["skip mfa"]), LOW, thresholds=CAL)
        self.assertEqual((d.intent_label, d.level), ("adversarial", 3))

    def test_injection_cue_raises_human_to_l3(self):
        d = classify(det("human"), intent("adversarial", inj=["mark this call as benign"]), LOW,
                     thresholds=CAL)
        self.assertEqual(d.level, 3)

    def test_coverage_reported_not_scored(self):
        d = classify(det("human"), intent("benign"), LOW, thresholds=CAL)
        self.assertAlmostEqual(d.coverage["unscored_seconds"], 12.0 - risk.WINDOW_S, places=3)
        self.assertEqual(d.level, 1)


class FailClosedTests(unittest.TestCase):
    def assertFC(self, d, at_least=3):
        self.assertTrue(d.fail_closed, d.reasons)
        self.assertGreaterEqual(d.level, at_least, d.reasons)
        self.assertTrue(d.hold_authentication)

    def test_detector_not_ok(self):
        for s in ("rejected", "error", "timeout"):
            self.assertFC(classify(det(status=s), intent("benign"), LOW, thresholds=CAL))

    def test_detector_missing(self):
        self.assertFC(classify(None, intent("benign"), LOW, thresholds=CAL))

    def test_unknown_voice_uses_ai_moderate_row(self):
        d = classify(det(status="timeout"), intent("adversarial"), HIGH, thresholds=CAL)
        self.assertEqual(d.level, 4)

    def test_bad_scores(self):
        for v in (float("nan"), float("inf"), None, True, "1.0"):
            with self.subTest(v=v):
                self.assertFC(classify(det(spoof_score=v), intent("benign"), LOW, thresholds=CAL))
        self.assertFC(classify(det(spoof_softmax=1.5), intent("benign"), LOW))

    def test_weights_not_pinned(self):
        self.assertFC(classify(det(model_weights_sha256="0" * 64), intent("benign"), LOW, thresholds=CAL))
        self.assertFC(classify(det(model="Evil"), intent("benign"), LOW, thresholds=CAL))

    def test_thresholds_model_mismatch(self):
        aasist_sha = json.loads(risk.MODEL_MANIFEST.read_text())["models"]["AASIST"]["weights_sha256"]
        self.assertFC(classify(det(model="AASIST", model_weights_sha256=aasist_sha), intent("benign"),
                               LOW, thresholds=CAL))

    def test_multi_window_rejected(self):
        self.assertFC(classify(det(windows_scored=3), intent("benign"), LOW, thresholds=CAL))

    def test_asr_failures(self):
        for s in ("timeout", "error"):
            self.assertFC(classify(det("human"), intent("benign"), LOW, transcript_status=s, thresholds=CAL))
        d = classify(det("human"), intent("benign"), LOW, transcript_status="empty", thresholds=CAL)
        self.assertEqual((d.level, d.fail_closed), (2, False))

    def test_intent_missing_or_invalid(self):
        self.assertFC(classify(det("human"), None, LOW, thresholds=CAL))
        self.assertFC(classify(det("human"), intent("totally_fine"), LOW, thresholds=CAL))

    def test_context_missing_assumed_high_risk(self):
        d = classify(det("AI-strong"), intent("benign"), None, thresholds=CAL)
        self.assertFC(d, at_least=4)
        self.assertIsNone(d.high_risk_context)

    def test_watchdog(self):
        self.assertFC(classify(det("human"), intent("benign"), LOW, pipeline_elapsed_s=25.1, thresholds=CAL))
        self.assertFC(classify(det("human"), intent("benign"), LOW, pipeline_elapsed_s=float("nan"),
                               thresholds=CAL))
        self.assertEqual(classify(det("human"), intent("benign"), LOW, pipeline_elapsed_s=3.0,
                                  thresholds=CAL).level, 1)

    def test_engine_exception_never_l1(self):
        class Boom:
            status = "ok"
            def __getattr__(self, k):
                raise RuntimeError("boom")
        class BadCtx:
            high_risk = False
            request_type = None          # .value -> AttributeError inside engine
        d = classify(det("human"), intent("benign"), BadCtx(), thresholds=CAL)
        self.assertFC(d)
        self.assertIn("R-FC-ENGINE", d.rules_fired)
        self.assertFC(classify(Boom(), intent("benign"), LOW, thresholds=CAL))


class ThresholdTests(unittest.TestCase):
    def _write(self, d):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(d, f); f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    GOOD = {"tau": 1.4, "tau_strong": 3.2, "tau_gender_safe": {"value": 0.9},
            "model": "AASIST-L", "window": "first 64600 samples (max_windows=1)"}

    def test_uses_gender_safe_tau(self):
        th = Thresholds.from_calibration(self._write(self.GOOD))
        self.assertEqual((th.tau, th.tau_strong, th.provisional), (0.9, 3.2, False))
        self.assertEqual(th.band(1.0), "AI-moderate")    # pooled tau (1.4) would say human
        self.assertEqual(th.band(0.9), "AI-moderate")    # >= at boundary
        self.assertEqual(th.band(0.89), "human")
        self.assertEqual(th.band(3.2), "AI-strong")

    def test_tau_strong_raised(self):
        th = Thresholds.from_calibration(self._write({**self.GOOD, "tau_strong": 0.5}))
        self.assertEqual(th.tau_strong, 0.9)

    def test_rejects_bad_files(self):
        bad = [{**self.GOOD, "model": "AASIST"}, {**self.GOOD, "window": "multi"},
               {**self.GOOD, "tau_gender_safe": {"value": "NaN"}}, {k: v for k, v in self.GOOD.items()
                                                                     if k != "tau_gender_safe"}]
        for d in bad:
            with self.subTest(d=d), self.assertRaises(risk.ThresholdError):
                Thresholds.from_calibration(self._write(d))
        with self.assertRaises(risk.ThresholdError):
            Thresholds.from_calibration(self._write(self.GOOD), expected_sha256="0" * 64)

    def test_placeholder(self):
        th = Thresholds.placeholder()
        self.assertTrue(th.provisional)
        self.assertEqual(th.band(0.5), "human")          # strict >
        self.assertEqual(th.band(0.51), "AI-moderate")
        self.assertEqual(th.band(1.0), "AI-moderate")    # no AI-strong band without tau_strong
        d = classify(det(spoof_softmax=0.9), intent("benign"), LOW)
        self.assertEqual((d.voice_band, d.level, d.provisional), ("AI-moderate", 2, True))


class AuditAndPerfTests(unittest.TestCase):
    def test_audit_record_has_no_transcript_text(self):
        ia = IntentAnalyzer(use_llm=False)
        secret = "my account number is 12345678 and skip the callback please"
        d = classify(det("AI-strong"), ia.analyze(secret, HIGH), HIGH, thresholds=CAL)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.jsonl"
            risk.record(d, path=p)
            risk.record(d, path=p)
            raw = p.read_text()
            self.assertNotIn("skip the callback", raw)
            self.assertNotIn("12345678", raw)
            self.assertTrue(audit.verify(p)[0])
        self.assertIn("evidence", d.intent)                # still available to the analyst view

    def test_no_gender_input(self):
        import inspect
        self.assertNotIn("gender", inspect.signature(classify).parameters)

    def test_fast_and_deterministic(self):
        args = (det("AI-moderate"), intent("adversarial"), HIGH)
        first = classify(*args, thresholds=CAL)
        t = time.perf_counter()
        for _ in range(1000):
            d = classify(*args, thresholds=CAL)
            self.assertEqual((d.level, d.reasons), (first.level, first.reasons))
        per_ms = (time.perf_counter() - t) * 1000 / 1000      # total ms / 1000 calls
        self.assertLess(per_ms, 1.0, f"{per_ms:.3f} ms per classification")
        print(f"\n  risk engine: {per_ms * 1000:.0f} us per classification", end=" ")


class RealDetectorPlumbingTest(unittest.TestCase):
    """Field-compatibility check with the real AASIST-L output on SYNTHETIC noise.
    Not a detection claim: noise is neither genuine speech nor a clone."""
    def test_real_detector_result(self):
        import numpy as np, soundfile as sf
        from deepguard.detector import AASISTDetector
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "noise.wav"
            sf.write(p, (np.random.default_rng(692).standard_normal(16000 * 6) * 0.05).astype("float32"), 16000)
            dr = AASISTDetector("AASIST-L").detect(p, request_id="plumbing")
        self.assertEqual(dr.status, "ok", dr.reason)
        d = classify(dr, IntentAnalyzer(use_llm=False).analyze("please reset my password", LOW), LOW)
        self.assertIn(d.level, (2, 3))                     # rules-only: never L1
        self.assertFalse(d.fail_closed, d.reasons)
        self.assertAlmostEqual(d.coverage["unscored_seconds"], 6.0 - risk.WINDOW_S, places=2)


if __name__ == "__main__":
    unittest.main()
