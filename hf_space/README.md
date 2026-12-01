---
title: DeepGuard Voice-Clone Authentication Risk
emoji: 🛡️
colorFrom: red
colorTo: gray
sdk: gradio
sdk_version: 6.32.0
python_version: "3.11"
app_file: app.py
suggested_hardware: cpu-basic
pinned: false
short_description: AI voice-clone risk scoring for help-desk authentication
---

# DeepGuard – AI Voice-Clone Detection for Remote Employee Authentication

> **Prototype for ISEC692. Use only synthetic or consented test audio.**

DeepGuard helps a bank help desk (fictional *Apex Regional Credit*) judge whether the audio tied to a
remote authentication request may be AI-generated or cloned. It assigns a **risk level 1–4**, explains
why, and escalates to a SOC analyst (human-in-the-loop). It maps to the DCWF Cyber Defense Analyst tasks
T0956 (detect), T0750 (correlate) and T0723 (document and escalate).

| Level | Meaning | Action |
|---|---|---|
| L1 Low | No meaningful indicators | Proceed |
| L2 Moderate | Some or inconclusive indicators | Recommend MFA push |
| L3 High | Strong indicators | SOC review before authentication |
| L4 Critical | Very strong indicators or high-risk context | Hold and escalate immediately |

## How to use
1. Click **Upload audio** (.wav/.flac, ≤ 60 s, ≤ 10 MB) and fill in the help-desk context, or
   attach an **alert JSON** (overrides the form), or a **zip** of audio + alert JSON pairs.
2. Click **Analyze**. The dashboard appears below with the following:
   - the risk level
   - the voice score
   - persuasion cues
   - parsed IoCs and validation issues
   - the recommended action
   - per-stage timing
   - a table of every case in your session
3. Or click an example: **Normal request**, **High-risk request**, **Noisy alert**.
4. At L3/L4, DeepGuard proposes **simulated** mitigations (open SOC ticket, suspend authentication,
   block source IP). They run only after an analyst selects one, enters the passcode and clicks
   **Approve**. **Deny** closes the proposal. Each proposal and decision is written to a hash-chained
   audit log, and failed passcode attempts are logged too.

## Space secret (required for approvals)
Set **Settings → Variables and secrets → New secret**: `ANALYST_PASSCODE` (at least 8 characters).
Without it, approve and deny are disabled. After 5 wrong attempts the session is locked for 5 minutes.

## Pipeline
upload validation → [Whisper base.en transcription ‖ AASIST-L voice-spoof detection] →
rules-based persuasion/intent analysis → risk engine (matrix + fail-closed overrides) → audit + proposals.

* **Models are downloaded on startup and verified by SHA-256, and the Space refuses to start on any mismatch.**
  - AASIST-L code, config and weights come from `clovaai/aasist` at commit `a04c9863f63d…` (MIT).
  - Whisper is `Systran/faster-whisper-base.en` at revision `3d3d5dee2648…` (MIT).
  - Both models stay loaded in memory.
* **Fail-closed:** any stage error or timeout, a rejected upload, missing context, or an audio hash that does not match the alert gives at least L3, never L1.

## Privacy
* Uploaded audio, alert and zip files are deleted right after analysis. Transcripts exist only in
  memory during the intent stage and are never shown, stored or logged. Only cue labels are kept.
* Audit logs are kept per browser session in temporary storage and deleted when the session ends.
  Download the log from the *Audit log* panel if you need it.
* Do **not** upload real customer or employee voices without documented consent.

## Known limitations (prototype)
* **The thresholds are provisional.** They use the uncalibrated placeholder rule (spoof softmax > 0.5), so the *AI-strong* band is unavailable.
* **Intent uses rules only.** The LLM layer is disabled, so intent is never lower than *suspicious* and **L1 cannot be assigned**.
* **Only the first 4.04 s of each clip is voice-scored.** The rest of the clip is reported as unscored.
* **The detector is trained on ASVspoof 2019 LA.** It has not been tested on modern cloners or telephone-band (8 kHz) audio.

## Example data
`examples/audio/` contains four **synthetic** clips (DG-48AFCB41, DG-39758E8C, DG-11F155B4,
DG-731EC7D8). The sample alerts use fictional people, documentation-range IPs (RFC 5737),
555 phone numbers and `.example` domains. `examples/batch_example.zip` shows batch processing.
