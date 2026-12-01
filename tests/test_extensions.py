"""Tests for four-class labels, IoC parser upgrade, dg benchmark / score / summary / export.

MOCK DATA ONLY: synthetic tone/noise audio generated here, mock AbuseIPDB, fictional alerts,
temporary audit logs and output folders. Nothing touches the real audit log or outputs.
"""
import csv
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import numpy as np
import soundfile as sf

from deepguard import audit, benchmark, export, risk, scoring
from deepguard.alerts import extract_iocs, ioc_values, parse_alert_bytes
from deepguard.classes import four_class
from deepguard.context import AuthContext

import tests.test_risk as tr

REAL_LOG = Path("/workspace/audit/audit_log.jsonl")
SHA_A = hashlib.sha256(b"mock-a").hexdigest()


def synth_wav(path: Path, seed: int, seconds: float = 6.0, sr: int = 16000):
    """Synthetic signal (tones + noise). Not speech, not a real voice."""
    t = np.arange(int(seconds * sr)) / sr
    rng = np.random.default_rng(seed)
    x = 0.2 * np.sin(2 * np.pi * (180 + 40 * seed) * t) + 0.1 * np.sin(2 * np.pi * 950 * t) \
        + 0.03 * rng.standard_normal(len(t))
    sf.write(path, x.astype("float32"), sr, subtype="PCM_16")


# =========================================================================== 1. four-class
class FourClassTests(unittest.TestCase):
    def test_definitive_matrix(self):
        for band, intent, cid in (("human", "adversarial", 1), ("AI-moderate", "adversarial", 2),
                                  ("AI-strong", "adversarial", 2), ("human", "benign", 3),
                                  ("AI-moderate", "benign", 4), ("AI-strong", "benign", 4)):
            c = four_class(band, intent, intent, 0)
            self.assertEqual((c["class_id"], c["provisional"]), (cid, False), (band, intent))
        self.assertEqual(four_class("AI-strong", "adversarial")["label"], "2 adversarial-AI generated")

    def test_provisional_rules(self):
        self.assertEqual(four_class("human", "suspicious", "benign", 0)["label"], "3 benign-human (provisional)")
        self.assertEqual(four_class("AI-moderate", "suspicious", "suspicious", 2)["label"],
                         "2 adversarial-AI generated (provisional)")
        self.assertEqual(four_class("AI-moderate", "suspicious", "suspicious", 1)["class_id"], 4)
        self.assertEqual(four_class("human", None, intent_evaluated=False)["label"], "3 benign-human (provisional)")
        c = four_class("unavailable", "adversarial", "adversarial", 4)
        self.assertEqual((c["class_id"], c["provisional"], c["voice_origin"]), (2, True, "AI"))

    def test_in_risk_decision_and_audit(self):
        d = risk.classify(tr.det("AI-moderate"), tr.intent("adversarial"), tr.HIGH, thresholds=tr.CAL)
        self.assertEqual(d.four_class["class_id"], 2)
        self.assertEqual(risk.ENGINE_VERSION, "1.3.0")
        self.assertIn("four_class", d.audit_details())
        d2 = risk.classify(tr.det("human"), tr.intent("benign", llm_status="disabled"), tr.LOW, thresholds=tr.CAL)
        self.assertEqual(d2.four_class["label"], "3 benign-human (provisional)")      # rules-only floor
        d3 = risk.classify(tr.det("human"), None, tr.LOW, thresholds=tr.CAL)
        self.assertTrue(d3.four_class["provisional"])
        for v, i in (("human", "benign"), ("AI-strong", "adversarial")):           # class never moves level
            a = risk.classify(tr.det(v), tr.intent(i), tr.LOW, thresholds=tr.CAL)
            self.assertIn(a.level, (1, 2, 3, 4))


# =========================================================================== 2. IoCs
class IoCParserTests(unittest.TestCase):
    TEXT = (r"Ticket HD-2026-10423 opened 2026-11-21T14:20:03Z by agent v2.3.1 (build 10.0.19045.2965); "
            r"caller s.rivera[at]mail[.]example; payload hxxps[:]//Evil-CDN[.]Example/Pay?Id=7 and "
            r"hxxp://198.51.100[.]23:8080/x ; beacon to bad[.]example[.]org and update.example.net; "
            r"src 203.0.113.45, v6 2001:0DB8:0000:0000:0000:0000:DEAD:BEEF; "
            r"md5 44D88612FEA8A8F36DE82E1278ABB02F sha1 3395856ce81f2b7382dee72602f798b642f14140 "
            r"sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f "
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\updater HKCU\Software\Evil; "
            r"files export.csv DG-11F155B4.wav report.pdf; time 14:20:03; mac 00:1a:2b:3c:4d:5e; bad 203.0.113.300")

    def setUp(self):
        self.v = ioc_values(extract_iocs(self.TEXT))

    def test_types_and_normalisation(self):
        self.assertEqual(self.v["ipv4"], ["203.0.113.45"])
        self.assertEqual(self.v["ipv6"], ["2001:db8::dead:beef"])
        self.assertEqual(self.v["urls"], ["https://evil-cdn.example/Pay?Id=7", "http://198.51.100.23:8080/x"])
        self.assertEqual(self.v["emails"], ["s.rivera@mail.example"])
        self.assertEqual(self.v["domains"], ["bad.example.org", "update.example.net"])
        self.assertEqual(self.v["md5"], ["44d88612fea8a8f36de82e1278abb02f"])
        self.assertEqual(self.v["sha1"], ["3395856ce81f2b7382dee72602f798b642f14140"])
        self.assertEqual(self.v["sha256"], ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"])
        self.assertEqual(self.v["registry_keys"], ["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\updater",
                                                   "HKCU\\Software\\Evil"])

    def test_not_iocs(self):
        flat = json.dumps(extract_iocs(self.TEXT))
        for junk in ("10423", "2026-11-21", "2.3.1", "10.0.19045", "export.csv", "DG-11F155B4.wav", "report.pdf",
                     "14:20:03", "00:1a:2b"):
            self.assertNotIn(junk, flat.replace("HD-2026-10423", ""), junk)
        self.assertEqual(extract_iocs(self.TEXT)["invalid_ipv4"], ["203.0.113.300"])
        self.assertEqual(extract_iocs(self.TEXT)["phones"], [])

    def test_alert_evidence_hash_not_an_ioc(self):
        a = parse_alert_bytes(json.dumps({"audio_sha256": SHA_A, "notes": "dropper md5 " + "a" * 32}).encode())
        self.assertEqual(ioc_values(a.iocs)["sha256"], [])
        self.assertEqual(ioc_values(a.iocs)["md5"], ["a" * 32])

    def test_other_defang_forms(self):
        v = ioc_values(extract_iocs("x(.)example(dot)com h**ps://a.example.com user(at)corp.example 10[.]0[.]0[.]5"))
        self.assertEqual(v["urls"], ["https://a.example.com"])
        self.assertEqual(v["emails"], ["user@corp.example"])
        self.assertEqual(v["ipv4"], ["10.0.0.5"])

    def test_account_unlock_sensitive(self):
        a = parse_alert_bytes(json.dumps({"ticket_id": "T-1", "request_type": "account unlock",
                                          "claimed_role": "employee", "privileged_request": False}).encode())
        self.assertIsNotNone(a.context)
        self.assertTrue(a.context.sensitive)
        self.assertEqual(a.context.request_type.value, "account_unlock")


# =========================================================================== 3-4. benchmark + score
class BenchmarkScoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from deepguard.pipeline import Pipeline
        cls.td = tempfile.TemporaryDirectory()
        cls.root = Path(cls.td.name)
        cls.log = cls.root / "main_audit.jsonl"
        cls.pipe = Pipeline()
        b = cls.root / "batch"
        b.mkdir()
        for i in range(1, 5):
            synth_wav(b / f"DG-AAAA000{i}.wav", i)
        h1 = hashlib.sha256((b / "DG-AAAA0001.wav").read_bytes()).hexdigest()
        (b / "alert_DG-AAAA0001.json").write_text(
            "export v1.2.3\n" + json.dumps({
                "clip_id": "DG-AAAA0001", "ticket_id": "HD-2026-30001", "timestamp": "2026-11-23T10:00:00Z",
                "claimed_employee": "Fixture Person", "request_type": "MFA reset", "claimed_role": "executive",
                "privileged_request": True, "source_ip": "203.0.113.9", "voip_source_ip": "45.155.205.233",
                "callback_number": "+1-555-0100", "caller_email": "fixture@apex.example", "audio_sha256": h1,
                "notes": "C2 hxxps[:]//c2[.]bad-example[.]net/a and HKCU\\Software\\Run\\x md5 " + "b" * 32}))
        (b / "context.csv").write_text(
            "clip_id,request_type,claimed_role,privileged_request,voip_source_ip\n"
            "DG-AAAA0002,account unlock,employee,no,8.8.8.8\n"
            "DG-AAAA0003,device registration,director,yes,10.0.0.9\n")
        (b / "notes.md").write_text("ignored")
        (b / "DG-AAAA0002.log").write_text(
            "2026-11-23T10:00:01Z voip-gw-01 sip-collector[311]: event=EVT-0001 src=198.51.100.77 build=v4.2.1\n"
            "2026-11-23T10:00:02Z voip-gw-01 sip-collector[311]: url=hxxp://pay[.]evil-example[.]com/x sha1="
            + "c" * 40 + " audio=" + hashlib.sha256((b / "DG-AAAA0002.wav").read_bytes()).hexdigest() + "\n")
        (b / "DG-AAAA0003.eml").write_text(
            "From: attacker@phish.example\nTo: soc@apex.example\nSubject: escalation\n\n"
            "Registry: HKLM\\Software\\Bad\nDomain seen: login-apex[.]example[.]co\n")
        (b / "alert_DG-AAAA0004.json").write_text(json.dumps({"event_id": "E-9", "network_telemetry":
            {"src": "192.0.2.200"}, "artifact_hashes": {"md5": "d" * 32}}))
        cls.batch = b
        cls.out = cls.root / "run1"
        cls.res = benchmark.run(b, cls.out, cls.log, stress=True, ip_mode="mock", pipeline=cls.pipe)
        cls.rows = list(csv.DictReader((cls.out / "predictions.csv").open()))

    @classmethod
    def tearDownClass(cls):
        cls.pipe.close()
        cls.td.cleanup()

    # ---- benchmark
    def test_rows_variants_and_labels(self):
        self.assertEqual((self.res["clips"], self.res["rows"]), (4, 16))
        vs = sorted({r["variant"] for r in self.rows})
        self.assertEqual(vs, ["clean", "noise_snr10", "telephone_8k", "truncate_4s"])
        self.assertTrue(all((r["stressed"] == "True") == (r["variant"] != "clean") for r in self.rows))
        self.assertTrue(all(r["class"] in "1234" and r["class_label"] for r in self.rows))
        self.assertIn("notes.md: not audio/csv/json", self.res["ignored"])

    def test_context_sources_and_fail_closed(self):
        by = {r["case_id"]: r for r in self.rows}
        self.assertEqual(by["DG-AAAA0001"]["context_source"], "alert_json")
        self.assertEqual(by["DG-AAAA0002"]["context_source"], "context_csv+log_alert")
        self.assertEqual(by["DG-AAAA0003"]["context_source"], "context_csv+email_alert")
        self.assertEqual(by["DG-AAAA0004"]["context_source"], "alert_json")     # nested schema, no CSV row
        self.assertEqual(by["DG-AAAA0004"]["fail_closed"], "True")
        self.assertEqual(by["DG-AAAA0002"]["ioc_ipv4"], "198.51.100.77")         # log alert IoCs
        self.assertEqual(by["DG-AAAA0002"]["ioc_urls"], "http://pay.evil-example.com/x")
        self.assertEqual(by["DG-AAAA0002"]["ioc_sha1"], "c" * 40)
        self.assertEqual(by["DG-AAAA0002"]["ioc_sha256"], "")                    # own audio hash excluded
        self.assertEqual(by["DG-AAAA0003"]["ioc_registry_keys"], "HKLM\\Software\\Bad")
        self.assertIn("attacker@phish.example", by["DG-AAAA0003"]["ioc_emails"])
        self.assertEqual(by["DG-AAAA0003"]["ioc_domains"], "login-apex.example.co")
        self.assertEqual(by["DG-AAAA0004"]["ioc_md5"], "d" * 32)
        self.assertEqual(by["DG-AAAA0002__telephone_8k"]["ioc_sha1"], "c" * 40)    # variants keep IoCs
        self.assertIn("R-FC-CTX", by["DG-AAAA0003"]["rules_fired"])              # director / device registration
        self.assertNotIn("R-FC-CTX", by["DG-AAAA0002"]["rules_fired"])           # account unlock accepted
        self.assertIn("R-IP-HIGH", by["DG-AAAA0001"]["rules_fired"])             # mock abusive IP
        self.assertEqual(by["DG-AAAA0001"]["ip_rep_score"], "100")
        self.assertEqual(by["DG-AAAA0003"]["ip_rep_status"], "not_checked_private")
        for v in ("noise_snr10", "telephone_8k", "truncate_4s"):                  # no evidence-hash false alarm
            self.assertNotIn("R-FC-EVIDENCE", by[f"DG-AAAA0001__{v}"]["rules_fired"])
        self.assertIn("c2.bad-example.net", by["DG-AAAA0001"]["ioc_urls"])
        self.assertEqual(by["DG-AAAA0001"]["ioc_md5"], "b" * 32)
        self.assertEqual(by["DG-AAAA0001"]["ioc_sha256"], "")                    # evidence hash excluded
        self.assertTrue(float(by["DG-AAAA0001__truncate_4s"]["duration_s"]) <= 4.01)
        self.assertTrue(all(r["t_total_ms"] for r in self.rows))

    def test_hash_lock(self):
        p = self.out / "predictions.csv"
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lock = json.loads((self.out / "lock.json").read_text())
        self.assertEqual(lock["predictions_sha256"], digest)
        self.assertFalse(lock["answer_key_read"])
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o444)
        self.assertTrue(audit.verify(self.log)[0])
        self.assertIn(digest, self.log.read_text())
        self.assertFalse((self.out / ".work").exists())
        self.assertEqual([p for p in self.out.rglob("*") if p.suffix in (".wav", ".flac")], [])
        with self.assertRaises(benchmark.BenchmarkRefused):                      # no overwrite of a locked run
            benchmark.run(self.batch, self.out, self.log, ip_mode="off", pipeline=self.pipe)

    def test_refusals(self):
        for name, content in (("answer_key.csv", "clip_id,class\n"), ("Ground_Truth_v2.json", "{}"),
                              ("answers-ANSWER-KEY.txt", "x")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                d = Path(td) / "b"
                d.mkdir()
                synth_wav(d / "DG-BBBB0001.wav", 9, 2.0)
                (d / name).write_text(content)
                with self.assertRaises(benchmark.BenchmarkRefused):
                    benchmark.run(d, Path(td) / "o", Path(td) / "l.jsonl", ip_mode="off", pipeline=self.pipe)
                zp = Path(td) / "b.zip"
                with zipfile.ZipFile(zp, "w") as z:
                    for f in d.iterdir():
                        z.write(f, f.name)
                with self.assertRaises(benchmark.BenchmarkRefused):
                    benchmark.run(zp, Path(td) / "o2", Path(td) / "l.jsonl", ip_mode="off", pipeline=self.pipe)
        with tempfile.TemporaryDirectory() as td:                                 # label-like CSV column
            d = Path(td) / "b"
            d.mkdir()
            synth_wav(d / "DG-BBBB0001.wav", 9, 2.0)
            (d / "context.csv").write_text("clip_id,request_type,gender\nDG-BBBB0001,general,male\n")
            with self.assertRaises(benchmark.BenchmarkRefused):
                benchmark.run(d, Path(td) / "o", Path(td) / "l.jsonl", ip_mode="off", pipeline=self.pipe)

    # ---- score
    def _key(self, path: Path, extra=""):
        path.write_text(
            "clip_id,gender,voice_origin,intent,class,expected_escalation,ioc_urls,ioc_md5,ioc_sha256,ioc_registry_keys\n"
            "DG-AAAA0001,male,AI,adversarial,2,yes,https://c2.bad-example.net/a,"
            + "b" * 32 + ",,HKEY_CURRENT_USER\\Software\\Run\\x\n"
            "DG-AAAA0002,female,human,benign,3,no,,,,\n"
            "DG-AAAA0003,female,AI,benign,4,yes,,,,\n"
            "DG-AAAA0004,male,human,adversarial,1,,,,,\n" + extra)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _summary(self, rows, mutate=False):
        cases = []
        for r in rows:
            if r["variant"] != "clean":
                continue
            cases.append({"clip_id": r["case_id"], "class": r["class_label"], "voice_result": r["voice_result"],
                          "voice_score": f"softmax {r['spoof_softmax']} (score {r['spoof_score']})",
                          "intent": r["intent"], "cues": [c for c in r["cues"].split(";") if c],
                          "risk_level": f"L{r['risk_level']}", "action": r["action"],
                          "time_s": round(float(r["t_total_ms"]) / 1000, 2), "issues": [],
                          "proposals": [{"action_id": a, "description": "", "status": "pending"}
                                        for a in r["proposals"].split(";") if a]})
        if mutate:
            cases[0]["risk_level"] = "L1"
            cases[1]["cues"] = cases[1]["cues"] + ["authority"]
            cases.append({"clip_id": "DG-FAKE0000", "class": "1"})
        return "Reply text...\n<DG_JSON>\n" + json.dumps({"cases": cases}) + "\n</DG_JSON>\n"

    def test_score_end_to_end(self):
        k = self.root / "key1.csv"
        ksha = self._key(k)
        s_ok, s_bad = self.root / "s_ok.txt", self.root / "s_bad.txt"
        s_ok.write_text(self._summary(self.rows))
        s_bad.write_text(self._summary(self.rows, mutate=True))
        out = self.root / "score1"
        r = scoring.score(self.out / "predictions.csv", k, ksha, self.log, out, summaries=[s_ok])
        m = json.loads((out / "metrics.json").read_text())
        self.assertEqual(m["n_rows_scored"], 16)
        for t in ("voice_origin", "intent", "escalation", "four_class"):
            for g in ("all", "clean", "stressed", "gender=male", "gender=female", "variant=telephone_8k"):
                self.assertIn(g, m["tasks"][t], (t, g))
        a = m["tasks"]["voice_origin"]["clean"]
        self.assertEqual(a["TP"] + a["TN"] + a["FP"] + a["FN"], 4)
        self.assertEqual(len(m["tasks"]["four_class"]["all"]["confusion"]), 4)
        self.assertEqual(m["ioc"]["urls"]["TP"], 1)
        self.assertEqual(m["ioc"]["md5"]["TP"], 1)
        self.assertEqual(m["ioc"]["registry_keys"]["TP"], 1)                     # HKEY_CURRENT_USER == HKCU
        self.assertEqual(m["ioc"]["sha256"]["exact_match_accuracy"], 1.0)
        self.assertEqual(m["hallucination"]["overall_field_mismatch_rate"], 0.0)
        self.assertEqual(m["hallucination"]["n_matched"], 4)
        self.assertIn("FN", m["gender_gap"]["voice_origin"])
        for st in ("total", "detection", "transcription"):
            self.assertIsNotNone(m["latency_ms"]["all"][st]["p95"])
        for f in ("metrics.json", "metrics.csv", "BENCHMARK_RESULTS.md", "charts/cm_four_class_all.svg",
                  "charts/cm_voice_origin_gender_female.svg", "charts/latency_all.svg"):
            self.assertTrue((out / f).is_file(), f)
        self.assertIn("benchmark_scored", self.log.read_text())
        self.assertTrue(audit.verify(self.log)[0])
        # hallucination detection with a mutated summary
        r2 = scoring.score(self.out / "predictions.csv", k, ksha, self.log, self.root / "score2", summaries=[s_bad])
        h = json.loads((Path(r2["out_dir"]) / "metrics.json").read_text())["hallucination"]
        self.assertEqual(h["per_field"]["risk_level"]["mismatch"], 1)
        self.assertEqual(h["per_field"]["cues"]["mismatch"], 1)
        self.assertEqual(h["fabricated_cases"], ["DG-FAKE0000"])
        self.assertGreater(h["overall_field_mismatch_rate"], 0)

    def test_score_refusals(self):
        k = self.root / "key2.csv"
        ksha = self._key(k)
        with self.assertRaises(scoring.ScoreRefused):
            scoring.score(self.out / "predictions.csv", k, "0" * 64, self.log, self.root / "s_x")
        self.assertIn("benchmark_score_refused", self.log.read_text())
        bad = self.root / "key_bad.csv"
        bad.write_text("clip_id,gender,voice_origin,intent,class\nDG-AAAA0001,male,AI,benign,1\n")
        with self.assertRaises(scoring.ScoreRefused):                            # class contradicts labels
            scoring.score(self.out / "predictions.csv", bad, hashlib.sha256(bad.read_bytes()).hexdigest(),
                          self.log, self.root / "s_y")
        with tempfile.TemporaryDirectory() as td:                                 # tampered predictions
            t = Path(td) / "run"
            t.mkdir()
            data = (self.out / "predictions.csv").read_text().replace(",L", ",L", 1) + "\n"
            (t / "predictions.csv").write_text(data)
            (t / "lock.json").write_text((self.out / "lock.json").read_text())
            with self.assertRaises(scoring.ScoreRefused):
                scoring.score(t / "predictions.csv", k, ksha, self.log, Path(td) / "s")

    def test_metric_math(self):
        b = scoring.binary([True, True, False, False, True], [True, False, False, True, True])
        self.assertEqual((b["TP"], b["TN"], b["FP"], b["FN"]), (2, 1, 1, 1))
        self.assertEqual((b["accuracy"], b["precision"], b["recall"], b["FPR"], b["FNR"]), (0.6, 0.6667, 0.6667, 0.5, 0.3333))
        mc = scoring.multiclass([1, 2, 3, 4, 2], [1, 2, 4, 4, 1])
        self.assertEqual(mc["confusion"], [[1, 0, 0, 0], [1, 1, 0, 0], [0, 0, 0, 1], [0, 0, 0, 1]])
        self.assertEqual(mc["accuracy"], 0.6)
        k = {"iocs": {"domains": {"a.example", "mail.example"}}, "decoys": ["INC-2026-1", "v6.4.2.19",
             "594f0536-b8be-4c65-a42c-0123456789ab", "2026-12-01T21:34:12Z"]}
        rows = [{"variant": "clean", "case_id": "X", "_k": k, "ioc_domains": "", "ioc_urls": "http://a.example/p;http://1.2.3.4/x",
                 "ioc_emails": "u@mail.example", "ioc_ipv4": "6.4.2.19", "ioc_md5": "", "ioc_invalid_ipv4": "9.9.9.999"}]
        d = scoring.domain_incl_hosts(rows)
        self.assertEqual((d["TP"], d["FP"], d["FN"]), (2, 0, 0))
        dm = scoring.decoy_metrics(rows)
        self.assertEqual((dm["wrongly_extracted"], dm["total_decoys"]), (1, 4))
        self.assertEqual(dm["by_type"]["version"]["extracted"], 1)
        self.assertEqual(set(dm["by_type"]), {"ticket", "version", "guid", "timestamp"})
        self.assertEqual(scoring.norm_ioc("registry_keys", "HKEY_LOCAL_MACHINE\\\\A\\B"), "hklm\\a\\b")
        self.assertEqual(scoring.norm_ioc("ipv6", "2001:0db8::0001"), "2001:db8::1")
        self.assertEqual(scoring.norm_ioc("urls", "hxxps[:]//X.Example/P"), "https://x.example/P")


# =========================================================================== summary + export
class SummaryExportTests(unittest.TestCase):
    def test_dg_summary_from_case_records(self):
        with tempfile.TemporaryDirectory() as td:
            cases = Path(td) / "state" / "cases"
            cases.mkdir(parents=True)
            rec = {"run_id": "20261123T000000-aaaa", "case_id": "DG-CCCC0001", "voice_band": "AI-moderate",
                   "spoof_softmax": 0.97, "spoof_score": 1.5, "intent_label": "suspicious", "cue_labels": ["urgency_scarcity"],
                   "risk_level": 3, "action": "Escalate", "stage_ms": {"classification_total": 812.0},
                   "alert": {"issues": ["x"]}, "rules_fired": [], "mitigations": [],
                   "four_class": {"label": "4 benign-AI generated (provisional)"}}
            (cases / "20261123T000000-aaaa_DG-CCCC0001.json").write_text(json.dumps(rec))
            env = {**os.environ, "PYTHONPATH": "/opt/deepguard", "DEEPGUARD_STATE_DIR": f"{td}/state",
                   "DEEPGUARD_AUDIT_LOG": f"{td}/a.jsonl"}
            p = subprocess.run([sys.executable, "/opt/deepguard/scripts/dg.py", "summary", "--clips", "DG-CCCC0001"],
                               env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            j = json.loads(p.stdout.split("<DG_JSON>")[1].split("</DG_JSON>")[0])
            c = j["cases"][0]
            self.assertEqual((c["class"], c["risk_level"], c["time_s"]), ("4 benign-AI generated (provisional)", "L3", 0.81))

    def test_scan_detects_planted_secrets(self):
        fake_key = "f" * 3 + "0123456789abcdef" * 4 + "a" * 13           # 80 chars, built at runtime
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "ok.md").write_text("clean text, sha256 " + "a" * 64)
            (r / "k1.txt").write_text("key=" + fake_key)
            (r / "k2.txt").write_text("tok " + "sk-" + "ant-" + "x" * 30)
            (r / "k3.txt").write_text("hf" + "_" + "Q" * 34)
            (r / "c.wav").write_bytes(b"RIFF....WAVEfmt ")
            (r / "secrets").mkdir()
            (r / "secrets" / "x.txt").write_text("1")
            f = export.scan(r, key=fake_key)
            names = {n for n, _ in f}
            self.assertEqual(names, {"k1.txt", "k2.txt", "k3.txt", "c.wav", "secrets/x.txt"})
            self.assertNotIn(fake_key, json.dumps(f))                           # values never reported

    def test_export_to_temp_zip(self):
        with tempfile.TemporaryDirectory() as td:
            z = Path(td) / "pkg.zip"
            real_zip = Path("/mnt/session/outputs/DeepGuard_SOCAssist_workspace.zip")
            before = real_zip.stat().st_mtime if real_zip.exists() else None
            env = {**os.environ, "PYTHONPATH": "/opt/deepguard", "DEEPGUARD_AUDIT_LOG": f"{td}/a.jsonl",
                   "DEEPGUARD_DASHBOARD": f"{td}/d.html", "DEEPGUARD_STATE_DIR": "/workspace/deepguard_demo"}
            p = subprocess.run([sys.executable, "/opt/deepguard/scripts/dg.py", "export", "--out", str(z)],
                               env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("secret scan clean", p.stdout)
            digest = hashlib.sha256(z.read_bytes()).hexdigest()
            self.assertIn(digest, p.stdout)
            names = zipfile.ZipFile(z).namelist()
            root = "DeepGuard_SOCAssist_workspace/"
            for must in ("README.md", "deepguard/benchmark.py", "deepguard/scoring.py", "deepguard/classes.py",
                         "deepguard/model_manifest.json", "deepguard/asr_manifest.json", "requirements.txt",
                         "HANDOFF.md", "scripts/dg.py", "tests/test_extensions.py", "audit/audit_log.jsonl",
                         "hf_space/app.py", "results/phase1/dashboard.html", "results/benchmark/BENCHMARK_RESULTS.md",
                         "docs/test_phase_1/DETECTION_PLAN_MATRIX.md", "results/evaluation_1/EVALUATION_REPORT.md"):
                self.assertIn(root + must, names, must)
            bad = [n for n in names if n.lower().endswith((".wav", ".flac", ".pth", ".bin", ".pyc", ".zip", ".key"))
                   or "/secrets/" in n or "__pycache__" in n or "venv" in n or "ipintel_cache" in n]
            self.assertEqual(bad, [])
            if before is not None:
                self.assertEqual(real_zip.stat().st_mtime, before, "real export must not be touched by tests")


class RealLogUntouched(unittest.TestCase):
    def test_real_audit_log_chain(self):
        self.assertTrue(audit.verify(REAL_LOG)[0])


if __name__ == "__main__":
    unittest.main()
