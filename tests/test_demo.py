"""Tests for alert intake, the HITL mitigation gate, and the end-to-end demo CLI.

Every test uses an isolated temporary audit log / state dir / dashboard. Approve/deny
paths are exercised only on SYNTHETIC fixture proposals inside that temporary log.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from deepguard import alerts, audit, mitigation, risk
from deepguard.alerts import AlertError, parse_alert

ALERTS = Path("/mnt/session/outputs/demo_alerts")
AUDIO = Path("/workspace/phase1_test")
REAL_LOG = Path("/workspace/audit/audit_log.jsonl")
REPO = Path("/opt/deepguard")


def tmpfile(td, name, text):
    p = Path(td) / name
    p.write_text(text)
    return p


class AlertParsingTests(unittest.TestCase):
    def test_normal(self):
        a = parse_alert(ALERTS / "alert_normal_DG-A250D6C6.json")
        self.assertEqual(a.issues, [])
        self.assertIsNotNone(a.context)
        self.assertEqual((a.ip_class, a.fields["callback_number"]), ("documentation", "+15550142"))

    def test_highrisk(self):
        a = parse_alert(ALERTS / "alert_highrisk_DG-2083DEAD.json")
        self.assertEqual(a.issues, [])
        self.assertTrue(a.context.high_risk)

    def test_noisy(self):
        a = parse_alert(ALERTS / "alert_noisy_DG-11F155B4.json")
        self.assertIsNone(a.context)                                  # -> fail closed downstream
        self.assertEqual(a.junk_lines, 4)
        for f in ("claimed_role", "privileged_request", "source_ip", "callback_number", "caller_email"):
            self.assertIsNone(a.fields[f], f)
        self.assertEqual(a.fields["audio_sha256"], a.fields["audio_sha256"].lower())
        self.assertIn("203.0.113.300", a.iocs["invalid_ipv4"])
        self.assertIn("198.51.100.23", [i["ip"] for i in a.iocs["ipv4"]])
        self.assertIn("s.rivera.personal@mail.example", a.iocs["emails"])
        self.assertIn("+15550123456", a.iocs["phones"])
        self.assertEqual(a.iocs["phones"], ["+15550123456"])          # ticket id not a phone
        self.assertTrue(any("unknown fields" in i for i in a.issues))
        self.assertNotIn("notes", json.dumps(a.safe_dict()["fields"]))
        self.assertNotIn("VPN egress", json.dumps(a.safe_dict()))     # free text never kept

    def test_rejections(self):
        with tempfile.TemporaryDirectory() as td:
            for name, text in (("dup", '{"ticket_id":"A","ticket_id":"B"}'), ("none", "no json here"),
                               ("two", '{"a":1}\n{"b":2}'), ("big", '{"x":"' + "a" * 70000 + '"}')):
                with self.subTest(name), self.assertRaises(AlertError):
                    parse_alert(tmpfile(td, name, text))

    def test_field_edge_cases(self):
        with tempfile.TemporaryDirectory() as td:
            a = parse_alert(tmpfile(td, "e", json.dumps({
                "ticket_id": "x; rm -rf /", "timestamp": "2026-11-21 10:00", "claimed_employee": "<script>",
                "request_type": "wire everything", "claimed_role": "ceo", "privileged_request": "maybe",
                "source_ip": "10.0.0.5", "callback_number": "12", "caller_email": "a@b",
                "audio_sha256": "zz"})))
            self.assertIsNone(a.context)
            self.assertEqual(a.ip_class, "internal")
            for f in alerts.FIELDS:
                if f != "source_ip":
                    self.assertIsNone(a.fields[f], f)

    def test_evidence_mismatch_fails_closed(self):
        import tests.test_risk as tr
        d = risk.classify(tr.det("human"), tr.intent("benign"), tr.LOW, thresholds=tr.CAL,
                          external_failures=["audio SHA-256 does not match"])
        self.assertTrue(d.fail_closed)
        self.assertGreaterEqual(d.level, 3)
        self.assertIn("R-FC-EVIDENCE", d.rules_fired)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.log = Path(self.td.name) / "audit.jsonl"
        self.case = {"case_id": "DG-00000000", "clip_id": "DG-00000000", "risk_level": 4,
                     "ticket_id": "FIXTURE-1", "claimed_employee": "Fixture Person",
                     "source_ip": "203.0.113.9", "ip_class": "documentation"}

    def tearDown(self):
        self.td.cleanup()

    def test_no_proposals_below_l3(self):
        self.assertEqual(mitigation.propose({**self.case, "risk_level": 2}, self.log), ([], []))

    def test_proposals_pending_and_cannot_run(self):
        props, skipped = mitigation.propose(self.case, self.log)
        self.assertEqual(sorted(p["action_type"] for p in props), ["BLOCK_IP", "OPEN_TICKET", "SUSPEND_AUTH"])
        for p in props:
            self.assertRegex(p["action_id"], mitigation.ID_RE)
            with self.assertRaises(mitigation.GateError):
                mitigation.execute(p["action_id"], self.log)
        st = mitigation.state(self.log)
        self.assertTrue(all(s["status"] == "pending" and not s["executed"] for s in st.values()))
        self.assertTrue(all(s["blocked_attempts"] == 1 for s in st.values()))
        self.assertTrue(audit.verify(self.log)[0])

    def test_skips_unsafe_targets(self):
        props, skipped = mitigation.propose({**self.case, "source_ip": "10.1.2.3", "ip_class": "internal",
                                             "claimed_employee": None}, self.log)
        self.assertEqual([p["action_type"] for p in props], ["OPEN_TICKET"])
        self.assertEqual(len(skipped), 2)

    def test_message_format_enforced(self):
        props, _ = mitigation.propose(self.case, self.log)
        aid = props[0]["action_id"]
        for msg in (f"approve {aid}", f"APPROVE {aid} please", f"OK {aid}", "APPROVE ALL", aid, ""):
            with self.subTest(msg=msg), self.assertRaises(mitigation.GateError):
                mitigation.decide(msg, self.log)
        self.assertEqual(mitigation.state(self.log)[aid]["status"], "pending")

    def test_fixture_approve_executes_once_and_deny_is_final(self):
        props, _ = mitigation.propose(self.case, self.log)
        a1, a2 = props[0]["action_id"], props[1]["action_id"]
        r = mitigation.decide(f"APPROVE {a1}", self.log)           # synthetic fixture decision
        self.assertTrue(r["executed"])
        self.assertIn("SIMULATED", r["result"])
        with self.assertRaises(mitigation.GateError):
            mitigation.execute(a1, self.log)                          # single use
        mitigation.decide(f"DENY {a2}", self.log)
        for msg in (f"APPROVE {a2}", f"DENY {a1}"):
            with self.assertRaises(mitigation.GateError):
                mitigation.decide(msg, self.log)                      # decisions are final
        with self.assertRaises(mitigation.GateError):
            mitigation.execute(a2, self.log)
        st = mitigation.state(self.log)
        self.assertEqual((st[a1]["status"], st[a2]["status"]), ("approved", "denied"))

    def test_forged_or_tampered_log_refused(self):
        props, _ = mitigation.propose(self.case, self.log)
        aid = props[0]["action_id"]
        lines = self.log.read_text().splitlines()
        forged = json.loads(lines[-1])
        forged.update(event_type="mitigation_decision",
                      details={"action_id": aid, "decision": "APPROVE", "proposal_entry_hash": "x"})
        self.log.write_text("\n".join(lines + [json.dumps(forged)]) + "\n")
        with self.assertRaises(mitigation.GateError):
            mitigation.execute(aid, self.log)
        with self.assertRaises(mitigation.GateError):
            mitigation.decide(f"APPROVE {aid}", self.log)

    def test_expired_cannot_be_approved(self):
        props, _ = mitigation.propose(self.case, self.log)
        orig = mitigation.TTL_HOURS
        aid = props[0]["action_id"]
        import datetime as dt
        real_now = mitigation._now
        mitigation._now = lambda: real_now() + dt.timedelta(hours=orig + 1)
        try:
            self.assertEqual(mitigation.state(self.log)[aid]["status"], "expired")
            with self.assertRaises(mitigation.GateError):
                mitigation.decide(f"APPROVE {aid}", self.log)
        finally:
            mitigation._now = real_now


class EndToEndDemoTest(unittest.TestCase):
    """Runs the real CLI (models, pipeline, proposals, dashboard) on the 3 sample alerts."""
    def test_cli(self):
        before = REAL_LOG.read_bytes()
        with tempfile.TemporaryDirectory() as td:
            env = {**os.environ, "PYTHONPATH": str(REPO), "DEEPGUARD_AUDIT_LOG": f"{td}/audit.jsonl",
                   "DEEPGUARD_STATE_DIR": f"{td}/state", "DEEPGUARD_DASHBOARD": f"{td}/dash.html"}
            dg = [sys.executable, str(REPO / "scripts/dg.py")]
            out = {}
            for kind, clip in (("normal", "DG-A250D6C6"), ("highrisk", "DG-2083DEAD"), ("noisy", "DG-11F155B4")):
                p = subprocess.run(dg + ["run", "--alert", str(ALERTS / f"alert_{kind}_{clip}.json"),
                                         "--audio", str(AUDIO / f"{clip}.wav")],
                                   env=env, capture_output=True, text=True, timeout=240)
                self.assertEqual(p.returncode, 0, p.stderr[-800:])
                out[kind] = p.stdout
            self.assertIn("L2 MODERATE", out["normal"])
            self.assertNotIn("PROPOSED", out["normal"])
            self.assertIn("L3 HIGH", out["highrisk"])
            self.assertEqual(out["highrisk"].count("PROPOSED"), 3)
            self.assertIn("R-FC-CTX", out["noisy"])
            self.assertIn("not proposed: BLOCK_IP", out["noisy"])
            log = Path(td) / "audit.jsonl"
            st = mitigation.state(log)
            self.assertEqual(len(st), 5)
            aid = next(iter(st))
            p = subprocess.run(dg + ["execute", aid], env=env, capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("BLOCKED", p.stderr)
            p = subprocess.run(dg + ["decide", f"approve {aid}"], env=env, capture_output=True, text=True)
            self.assertIn("REFUSED", p.stderr)
            st = mitigation.state(log)
            self.assertTrue(all(s["status"] == "pending" and not s["executed"] for s in st.values()))
            self.assertTrue(audit.verify(log)[0])
            html = (Path(td) / "dash.html").read_text()
            self.assertEqual(html.count(">PENDING<"), 5)
            self.assertIn("blocked attempts: 1", html)
            self.assertIn("Live alert cases", html)
            self.assertNotIn("<script", html)
            self.assertNotIn("VPN egress", html)
        self.assertEqual(REAL_LOG.read_bytes(), before, "real audit log must be untouched by tests")


if __name__ == "__main__":
    unittest.main()
