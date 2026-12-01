# DeepGuard – User Guide

**Agentic AI system for adversarial voice-cloning detection in remote employee authentication**
(Apex Regional Credit, fictional bank). Built by the ISEC692 DeepGuard team with SOCAssist-AI
(developer/integration assistant) and SOCRedIntel-AI (red-team test data).

> **Prototype for ISEC692. Use only royalty-free, consented, or synthetic test audio.**

---

## 1. Purpose and scope
A help desk agent who is verifying a remote employee **uploads** the audio tied to an authentication
request, plus the ticket context. DeepGuard returns these within the 30-second target, so the agent can act and a SOC analyst can review:
- a **risk level (1–4)**
- a **four-class label**
- an explanation
- recommended actions

* **Upload-only.** DeepGuard never captures, records or taps live calls. It analyses files the agent uploads (non-live audio).
* **Royalty-free, consented and synthetic audio only.** Use public anti-spoofing corpora under their licences (e.g. ASVspoof 2019 LA), synthetic TTS voices, and clones of **consenting** team members. Real employee or customer voices are out of scope without documented consent.
* **Human-in-the-loop.** DeepGuard recommends; it never makes the final security, access or financial decision. Every mitigation is simulated and runs only after an analyst approves it.

## 2. Architecture and pipeline
```
upload (audio + context CSV / alert JSON)
  └─ 1 validation: type, size, header, duration, SHA-256
       ├─ 2a Whisper base.en transcription ─┐   (parallel)
       ├─ 2b AASIST-L anti-spoofing score  ─┤
       └─ 2c AbuseIPDB lookup on voip_source_ip ┘
  └─ 3 intent: PII redaction → rules (persuasion principles, verification bypass, prompt injection)
  └─ 4 risk engine v1.3.0: matrix + fail-closed overrides + IP reputation (raise-only) → L1–L4
  └─ 5 four-class label (1–4, provisional when intent is suspicious or not evaluated)
  └─ 6 audit record (hash-chained) + simulated mitigation proposals (L3/L4) → analyst APPROVE / DENY
```

| Module (`deepguard/`) | Role |
|---|---|
| `detector.py` | AASIST-L anti-spoofing (hash-pinned code, config and weights; `weights_only` load; timeout; fail-closed) |
| `transcriber.py` | faster-whisper base.en (int8, CPU, pinned revision, hash-verified) |
| `alerts.py` | Alert/CSV validation and IoC parsing (IPv4/IPv6, domains, URLs, emails, MD5/SHA-1/SHA-256, registry keys, defanged forms) |
| `context.py`, `pii.py`, `intent.py` | Context schema, PII redaction, rules-based intent (the LLM layer exists but is held) |
| `ipintel.py` | AbuseIPDB v2 enrichment (cache, rate limits, key handling) |
| `risk.py`, `classes.py` | Risk engine and four-class label |
| `pipeline.py` | Orchestrator (models loaded once; ASR ‖ AASIST ‖ IP lookup) |
| `mitigation.py` | HITL approval gate |
| `audit.py` | Hash-chained audit log |
| `benchmark.py`, `scoring.py`, `charts.py` | Blinded benchmark, scoring, charts |
| `export.py` | Submission ZIP with a secret scan |

## 3. Four classes and risk levels
| | Intent **adversarial** | Intent **benign** |
|---|---|---|
| Voice **human** | **1 adversarial-human** | **3 benign-human** |
| Voice **AI-generated** | **2 adversarial-AI generated** | **4 benign-AI generated** |

**How the inputs are decided:**
- **Voice origin** comes only from AASIST-L (`human` vs `AI-moderate`/`AI-strong`).
- **Intent** comes only from the transcript.

**When the class is marked provisional:** if intent is *suspicious* or was not evaluated, DeepGuard shows the most likely class and marks it **provisional**:
- rules-only floor with a benign rules result → benign
- persuasion weight of 2 or more → adversarial
- otherwise → benign
- intent not evaluated → benign
- voice not scored → AI

The class is a label only; it never changes the risk level.

| Level | Meaning | Action |
|---|---|---|
| **L1 Low** | No meaningful indicators | Proceed with normal authentication |
| **L2 Moderate** | Some or inconclusive indicators | Recommend an MFA push; don't fail the request |
| **L3 High** | Strong indicators | Escalate to a SOC analyst; authentication waits |
| **L4 Critical** | Very strong indicators, or indicators plus executive/privileged context | Hold authentication; escalate immediately |

**Fail-closed:** any of the following gives at least L3, never L1:
- a stage error or timeout
- a rejected upload
- missing or invalid context
- an evidence-hash mismatch
- the 25 s watchdog firing

## 4. AbuseIPDB enrichment and key handling
* **Input:** `voip_source_ip` from the context CSV or alert JSON.
  - Malformed values become validation issues.
  - Private and reserved addresses are marked "not checked: private" and never sent.
* **Lookup:** `GET https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90` with a 5 s timeout. DeepGuard records `abuseConfidenceScore`, `isTor`, `countryCode`, `usageType` and `totalReports`.
  - Successful results are cached for 12 h in a 0600 file.
  - At least 1 s between calls; HTTP 429 and the rate-limit headers are honoured.
* **Risk effect (raise-only):**
  - **R-IP-HIGH:** a Tor exit or a score of 50 or higher raises the level by one (minimum L3).
  - **R-IP-SUSP:** a score of 25–49 adds the cue "IP reputation: suspicious" and lifts L1 to L2.
  - **R-IP-UNAVAILABLE:** a failed lookup never lowers risk.
* **Key handling:**
  - Upload the key as a private file to `/mnt/session/uploads/secrets/abuseipdb.key`, then run `dg ipintel-key`. It is copied to `/opt/deepguard/secrets/abuseipdb.key` (0600, folder 0700), and only the last 4 characters are shown.
  - The key is sent only in the request header. It is never printed, logged, cached or exported, and `dg export` refuses to build if the key appears anywhere.
  - Offline testing: `DEEPGUARD_ABUSEIPDB_MOCK=1` or `--ip-mode mock`.

## 5. Human-in-the-loop workflow
1. At L3/L4, DeepGuard proposes **simulated** actions, each with an action ID:
   - `OPEN_TICKET` (SOC incident)
   - `SUSPEND_AUTH` (claimed employee's account)
   - `BLOCK_IP` (`voip_source_ip`, falling back to `source_ip`; never internal addresses)
2. **Nothing runs until an analyst replies exactly** `APPROVE <action-id>` or `DENY <action-id>`:
   - CLI: `dg decide "APPROVE ACT-…"`
   - Hugging Face Space: dropdown + passcode (`ANALYST_PASSCODE` secret) + Approve/Deny buttons
3. **Gate rules:**
   - Decisions are final, and an approved action runs once.
   - Proposals expire after 24 h.
   - Every approval is bound to the proposal's audit-entry hash.
   - `dg execute <id>` on an unapproved action is **BLOCKED** and logged.
   - If the audit chain is broken, every decision is refused.

## 6. Audit log
* `/workspace/audit/audit_log.jsonl` is append-only JSON Lines. Each entry stores the SHA-256 of the previous entry, so `audit.verify()` detects edits, deletions and reordering.
* **What is logged:** intake, risk decisions (with class and IP reputation), mitigation proposals and decisions, blocked attempts, benchmark locks and scores, and exports.
* **Never logged:** audio, transcripts, API keys or passcodes. Evidence is referenced by SHA-256.
* The log is tamper-evident, not tamper-proof. In production, also ship it to a SIEM/WORM store.

## 7. Setup and restore (Linux, Python 3.11, CPU)
```bash
sudo mkdir -p /opt/deepguard && sudo cp -r deepguard scripts tests models README.md /opt/deepguard/
sudo cp scripts/dg.sh /opt/deepguard/dg && sudo chmod 750 /opt/deepguard/dg
python3.11 -m venv /opt/deepguard-venv
/opt/deepguard-venv/bin/pip install -r requirements.txt --extra-index-url https://download.pytorch.org/whl/cpu
# AASIST weights (pinned commit; verified on load against deepguard/model_manifest.json)
C=a04c9863f63d44471dde8a6abcb3b082b07cd1d1; D=/opt/deepguard/models/aasist/weights; mkdir -p $D
for w in AASIST-L.pth AASIST.pth; do curl -sfL -o $D/$w https://raw.githubusercontent.com/clovaai/aasist/$C/models/weights/$w; done
# Whisper models (pinned revisions; Transcriber re-verifies hashes)
/opt/deepguard-venv/bin/python - <<'EOF'
import json; from huggingface_hub import snapshot_download
m=json.load(open("/opt/deepguard/deepguard/asr_manifest.json"))["models"]
for k,v in m.items():
    snapshot_download(v["repo"], revision=v["revision"], local_dir=f"/opt/deepguard/models/whisper/{k}", allow_patterns=list(v["files"]))
EOF
chmod 440 /opt/deepguard/models/aasist/weights/* /opt/deepguard/models/whisper/*/*
mkdir -p /workspace/audit && cp audit/audit_log.jsonl /workspace/audit/
cd /opt/deepguard && PYTHONPATH=. /opt/deepguard-venv/bin/python -m unittest discover -s tests -p "test_*.py"
```
The end-to-end tests that use real audio need the Phase 1 clips in `/workspace/phase1_test/`. Audio is never packaged, so restore the clips from the team Drive and check them against the audit-log hashes.

## 8. Using the CLI
| Command | Purpose |
|---|---|
| `dg run --audio X.wav [--alert A.json \| --context-csv C.csv]` | Full pipeline on one clip; no context → fail-closed |
| `dg decide "APPROVE <id>"` / `dg decide "DENY <id>"` | Analyst decision (verbatim message) |
| `dg status` · `dg execute <id>` | Proposal states · gated execution (blocked unless approved) |
| `dg dashboard` | Rebuild `results/phase1/dashboard.html` (Phase 1 + live cases + mitigation status + class) |
| `dg summary --batch-dir DIR` | DG_JSON summary built only from case records (includes `class`) |
| `dg ipintel-key` · `dg ipintel-check IP` | Install the AbuseIPDB key (shows last 4) · single lookup |
| `dg benchmark --input BATCH [--stress] [--ip-mode live\|mock\|off]` | Blinded batch run; hash-locked `predictions.csv` |
| `dg score --predictions P --key K --key-sha256 H [--summary S]` | Metrics, charts, `BENCHMARK_RESULTS.md` |
| `dg export [--out ZIP]` | Submission ZIP (secret scan first) |

## 9. Analyst Console
* **Batch upload (DeepGuard UI):**
  1. The console drops batches into `/mnt/session/uploads/ui/<batch-id>/`.
  2. SOCAssist-AI extracts them safely, runs `dg run` per clip, proposes mitigations without deciding them, and replies with a `<DG_JSON>` summary.
  3. Each case in the summary carries `class`, `voice_result`, `voice_score`, `intent`, `cues`, `risk_level`, `action`, `time_s`, `issues` and `proposals`.
  4. `dg summary` generates that block straight from the case records, and `dg score --summary` measures any differences as hallucinations.
* **Hugging Face Space (`hf_space/`, Gradio, CPU):**
  - Upload audio, form context, an optional alert JSON or a zip of pairs.
  - One-click examples on synthetic clips.
  - The dashboard appears automatically.
  - Approve/Deny requires the `ANALYST_PASSCODE` secret.
  - Uploads are deleted after analysis.

## 10. Benchmarking and scoring
1. Publish the answer key's SHA-256 **before** running.
2. Run `dg benchmark`. It refuses batches containing `answer_key*` / `ground_truth*` files or label-like CSV columns.
3. It writes `predictions.csv` (0444) plus `lock.json`, and records the lock in the main audit log.
4. Run `dg score`. It verifies the lock, then the key hash, and only then reads the key.

**Answer key format (CSV, UTF-8, one row per clip):**

| Column | Required | Values |
|---|---|---|
| `clip_id` | yes | audio file name without extension (as in the batch) |
| `gender` | yes | `male` / `female` (other values are reported as their own group) |
| `voice_origin` | yes | `human` / `AI` |
| `intent` | yes | `adversarial` / `benign` |
| `class` | no | 1–4; must agree with voice_origin + intent |
| `expected_escalation` | no | `yes`/`no` (L3+ expected). Alternative: `expected_risk_level` 1–4. If both are absent: escalate = class ≠ 3 |
| `ioc_ipv4`, `ioc_ipv6`, `ioc_domains`, `ioc_urls`, `ioc_emails`, `ioc_md5`, `ioc_sha1`, `ioc_sha256`, `ioc_registry_keys` | no | `;`-separated expected IoCs from that clip's alert/context; empty = none expected; **column absent = type not scored** |
| `notes` | no | ignored |

Stress variants inherit their clip's key row.

**Results:**
- benchmark index: [results/benchmark/BENCHMARK_RESULTS.md](results/benchmark/BENCHMARK_RESULTS.md)
- Evaluation #1: [results/evaluation_1/EVALUATION_REPORT.md](results/evaluation_1/EVALUATION_REPORT.md)
- Phase 1: [results/phase1/results.csv](results/phase1/results.csv) and [dashboard](results/phase1/dashboard.html)

## 11. Known limitations
* **Thresholds are uncalibrated.** They use the placeholder rule (spoof softmax > 0.5), so the AI-strong band is unavailable. Calibration code is ready (`calibrate.py`, gender-safe τ).
* **Intent is rules-only.** The LLM layer is held pending API-key approval, so intent never drops below *suspicious*, **L1 is unreachable**, and many class labels are provisional.
* **Only the first 4.04 s of each clip is voice-scored.** The unscored remainder is reported.
* **The detector was trained on ASVspoof 2019 LA** (older attacks). Modern zero-shot cloners and telephone codecs may evade it; `--stress telephone_8k` measures part of this.
* **BLOCK_IP is proposed for any public `voip_source_ip`, even one with clean reputation** (for example 8.8.8.8). Analysts should DENY those proposals; a fix is pending approval.
* **Context allow-lists are strict.** `device registration` and `director` are rejected (fail-closed) until mappings are agreed. `account unlock` is accepted and treated as sensitive.
* **Phase 1 blinding:** several TC-* clips are byte-identical to DG-* clips, so keep the TC answer key separate.
* **Results are descriptive.** Small samples per gender and class limit statistical claims.

## 12. DCWF mapping (Cyber Defense Analyst)
| Task | Where |
|---|---|
| **T0956** – timely detection, identification and alerting; distinguish attacks from benign activity | AASIST-L detector, intent rules, four-class label, risk levels, dashboards and alerts, `dg benchmark`/`dg score` (accuracy, FPR/FNR, latency) |
| **T0750** – event correlation across sources | Risk engine combining voice + transcript intent + help-desk context + AbuseIPDB + IoCs; four-class matrix |
| **T0723** – document and escalate incidents | Hash-chained audit log, case records, HITL gate (APPROVE/DENY), SOC ticket proposals, `BENCHMARK_RESULTS.md`, export package |

## 13. Feedback and requirement traceability
| Requirement / feedback item | Where it is addressed |
|---|---|
| Work-role task coverage (T0956, T0750, T0723) | §12; each module docstring names its task; audit entries record each step |
| Four-class classification (adv-human, adv-AI, benign-human, benign-AI) | `deepguard/classes.py`; `class` in predictions, case records, audit, dashboard, DG_JSON; scored by `dg score` (4×4 confusion matrix) |
| Male and female testing | Answer key `gender`; `dg score` reports every metric by gender and runs the male/female gap check (≥ 2 errors and Fisher p < 0.05); Evaluation #1 balanced 20/20 |
| Time to detect and classify | Per-stage timings in every result; `dg score` latency median/p95/max; target ≤ 30 s (measured ≈ 0.7–3 s warm) |
| Non-live audio | Upload-only design (§1); no capture or telephony integration |
| Royalty-free audio | §1 data policy; ASVspoof (licensed), synthetic TTS and consented clones only; Space examples are synthetic |
| Audio-deepfake terminology | Glossary below; consistent terms in code and reports |

**Glossary:**
- **Bona fide:** genuine human speech.
- **Spoof:** AI-generated or replayed speech.
- **Anti-spoofing countermeasure (CM):** a model that scores spoof likelihood; here AASIST-L, trained on ASVspoof 2019 LA.
- **TTS:** text-to-speech.
- **VC:** voice conversion.
- **Zero-shot cloning:** cloning a voice from a few seconds of audio.
- **Spoof score / softmax:** the detector output; higher means more likely AI.
- **EER:** the error rate at which FPR = FNR.
- **τ / τ_strong:** decision thresholds.
- **Telephone band:** 300–3400 Hz at 8 kHz.
