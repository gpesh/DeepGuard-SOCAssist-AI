"""End-to-end tests of the running DeepGuard Space (gradio_client, one browser-like session)."""
import json
import re
import sys
from pathlib import Path

from gradio_client import Client, handle_file

APP = Path("/tmp/hftest/app")
PASS = "test-fixture-passcode-123"          # test-only secret set in the test environment
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))


def cards(html):
    return re.findall(r">(L[1-4] [A-Z]+)</span>", html)


c = Client("http://127.0.0.1:7860", verbose=False)

# ---- example buttons (end to end)
dash, pend, audit_json, dl, status = c.predict(api_name="/ex_normal")
check("Normal example: dashboard rendered", "Latest analysis" in dash and "DG-731EC7D8" in dash, status)
check("Normal example: risk level + voice + timing shown",
      "L3 HIGH" in dash and "AI-moderate" in dash and "upload → classification" in dash, status)
check("Normal example: alert valid (0 issues)", "Input validation (0 issue(s))" in dash)
dash, pend, audit_json, dl, status = c.predict(api_name="/ex_high")
check("High-risk example: L3 + 3 proposed mitigations",
      "DG-48AFCB41" in dash and dash.count(">PENDING<") >= 3 and "BLOCK_IP" in dash, status)
dash, pend, audit_json, dl, status = c.predict(api_name="/ex_noisy")
check("Noisy example: fail-closed with validation issues",
      "DG-11F155B4" in dash and "FAIL-CLOSED" in dash and "malformed IP address" in dash
      and "junk line" in dash, status)
check("Noisy example: IoCs parsed (refanged)",
      "198.51.100.23" in dash and "s.rivera.personal@mail.example" in dash and "invalid IP 203.0.113.300" in dash)
check("Noisy example: no free-text notes leaked", "VPN egress" not in dash)
check("Session table lists 3 cases", dash.count("<tr><td") >= 3 and "All cases analysed in this session" in dash)
choices = [ch[1] if isinstance(ch, (list, tuple)) else ch for ch in pend["choices"]]
check("8 pending mitigations offered (3 per L3 case with valid IP, 2 for noisy)", len(choices) == 8, str(pend)[:200])

# ---- HITL gate
blk = next(a for a in choices if "-BLK-" in a)
tkt = next(a for a in choices if "-TKT-" in a)
dash, pend, audit_json, dl, status, pc = c.predict(blk, "wrong-passcode", api_name="/approve")
check("Wrong passcode refused, nothing executed", "Wrong analyst passcode" in status and "SIMULATED:" not in dash, status)
check("Wrong-passcode attempt in audit log", "mitigation_decision_rejected" in audit_json)
check("Passcode box cleared after attempt", pc == "")
dash, pend, audit_json, dl, status, pc = c.predict(blk, PASS, api_name="/approve")
check("Approve updates dashboard (APPROVED + simulated result)",
      "APPROVED" in status and ">APPROVED<" in dash and "SIMULATED: firewall deny rule" in dash, status)
check("Approve logged (decision + execution)", "mitigation_decision" in audit_json and "mitigation_executed" in audit_json)
dash, pend, audit_json, dl, status, pc = c.predict(tkt, PASS, api_name="/deny")
check("Deny updates dashboard (DENIED, not executed)", "DENIED" in status and ">DENIED<" in dash, status)
choices2 = [ch[1] if isinstance(ch, (list, tuple)) else ch for ch in pend["choices"]]
check("Pending list shrinks to 6", len(choices2) == 6 and blk not in choices2 and tkt not in choices2)
try:
    _, _, _, _, st2, _ = c.predict(tkt, PASS, api_name="/approve")
    refused = "Refused" in st2
except Exception as ex:
    refused = "not in the list of choices" in str(ex)
check("Denied action cannot be approved later (not selectable / refused)", refused)
dash = c.predict(api_name="/ex_normal")[0]
check("Audit chain verified in dashboard", "audit chain verified" in dash)
log_lines = Path(dl).read_text().splitlines() if dl else []
check("Session audit log downloadable", len(log_lines) > 10)
check("Dashboard mitigation table shows approved + denied + pending", ">APPROVED<" in dash and ">DENIED<" in dash and ">PENDING<" in dash)

# ---- upload path (form context) + privacy
up = c.predict(handle_file(str(APP / "examples/audio/DG-39758E8C.wav")), api_name="/on_upload")
check("Upload button accepts .wav", "Selected audio" in str(up), str(up))
out = c.predict(None, None, "Demo Employee", "mfa reset", "manager", True, "10.0.0.8",
                "bad-email", "+1-555-0100", api_name="/analyze")
dash, status = out[0], out[4]
check("Analyze (upload + form): result rendered", "DG-39758E8C" in dash and "upload + form context" in dash, status)
check("Form validation flags bad email; internal IP not auto-blocked",
      "caller_email: not a valid email address" in dash and "internal/reserved" in dash)
leftover = [p for p in Path("/tmp/hftest/gradio_tmp").rglob("*") if p.suffix.lower() in (".wav", ".flac", ".json", ".zip")]
check("Uploaded audio deleted after analysis", not leftover, str(leftover[:3]))

# ---- alert JSON upload + zip batch
c.predict(handle_file(str(APP / "examples/audio/DG-11F155B4.wav")), api_name="/on_upload")
out = c.predict(handle_file(str(APP / "examples/alerts/alert_noisy_DG-11F155B4.json")), None,
                "x", "general", "employee", False, "", "", "", api_name="/analyze")
check("Analyze with alert JSON overrides form", "upload + alert JSON" in out[0] and "FAIL-CLOSED" in out[0], out[4])
out = c.predict(None, handle_file(str(APP / "examples/batch_example.zip")), "Demo Employee", "general", "employee",
                False, "198.51.100.10", "a@b.example", "+1-555-0100", api_name="/analyze")
check("Zip batch: every pair analysed (2 cases)", "Analysed 2 clip(s)" in out[4] and "README.txt: ignored" in out[4], out[4])
leftover = [p for p in Path("/tmp/hftest/gradio_tmp").rglob("*") if p.suffix.lower() in (".wav", ".flac", ".json", ".zip")]
check("Uploaded alert/zip files deleted after analysis", not leftover, str(leftover[:3]))
data_files = [p for p in Path("/tmp/hftest/data").rglob("*") if p.is_file()]
check("No audio or transcript stored server-side",
      all((p.name.startswith("audit_") and p.suffix == ".jsonl") or (p.name == ".mitigation.lock" and p.stat().st_size == 0) for p in data_files), str(data_files))
check("Audit logs contain no transcript text",
      all('"transcript"' not in p.read_text() and "VPN egress" not in p.read_text() for p in data_files))

# ---- examples bundled: only the 4 approved synthetic clips
clips = sorted(p.stem for p in (APP / "examples/audio").iterdir())
check("Only the 4 approved synthetic clips bundled",
      clips == sorted(["DG-48AFCB41", "DG-39758E8C", "DG-11F155B4", "DG-731EC7D8"]), str(clips))

n_ok = sum(ok for _, ok in results)
print(f"\n{n_ok}/{len(results)} checks passed")
sys.exit(0 if n_ok == len(results) else 1)
