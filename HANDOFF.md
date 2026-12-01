# DeepGuard – Session Handoff (SOCAssist-AI, 2026-11-19)

## 1. Finished
| Component | Location | Evidence |
|---|---|---|
| CPU environment (Python 3.11 venv, torch 2.15 CPU, librosa, faster-whisper, anthropic SDK) | `requirements.txt` | Import checks passed |
| Test-set builder v2 (stdlib only; eval + dev partitions, MD5/licence/gender checks, rollback) | `build_test_set/` | Mock-zip tests; v1→v2 eval selection identical |
| AASIST-L / AASIST detector wrapper (hash-pinned code + config + weights, `weights_only=True`, input validation, timeout, fail-closed) | `deepguard/detector.py`, `model_manifest.json` | Tamper and rejection tests |
| Evaluation #1 (40 ASVspoof eval clips, pre-registered rule) | `evaluation_1/` | AASIST-L: 95% acc, FPR 0/20, FNR 2/20, EER 0, ~210 ms/clip |
| Phase 1 AASIST-L predictions (4 clips: TC-03/04/07/08, all "AI" by default rule) | `phase1/predictions.csv` | SHA-256 `608a6251f321e8fc88c8f65ef8bfadc7e15086c401d8400f9b50ac8d22d471d5` (locked before key) |
| Hash-chained audit log | `/workspace/audit/audit_log.jsonl`, `deepguard/audit.py` | 6 entries, chain verified; tamper test passed |
| Transcription stage (faster-whisper base.en, int8, pinned + hashed) | `deepguard/transcriber.py`, `asr_manifest.json` | 60 s clip ≈ 2.0 s alone |
| Context schema, PII redaction, rules-based intent | `deepguard/context.py`, `pii.py`, `intent.py` | 9/9 synthetic rule cases; ~1.5 ms |
| **Risk engine v1.0.0** (matrix §3 + overrides, fail-closed, monotone, gender-safe τ loader, audit record) | `deepguard/risk.py`, `tests/test_risk.py` | 30/30 tests; ~13 µs/decision; ruleset SHA-256 `e0d781e4…5457`; audit entry #7 |
| **Phase 1 blind run (8 DG-* clips)** + pipeline orchestrator + static dashboard | `deepguard/pipeline.py`, `scripts/run_phase1.py`, `scripts/build_dashboard.py`, `phase1/results.csv`, `phase1/dashboard.html` | L2×2, L3×6; max 2.45 s; results.csv SHA-256 `8e6e6bf2…20f7`; audit entries #8–17. Input zip SHA-256 `6770cfec…a6bf` (DG-* wavs + context.csv only; extracted to `/workspace/phase1_test`). Answer key not yet received |
| **Demo features**: alert intake + IoC parsing, HITL mitigation gate (simulated, APPROVE/DENY only), live cases + mitigation status on dashboard, risk engine v1.1.0 (R-FC-EVIDENCE) | `deepguard/alerts.py`, `deepguard/mitigation.py`, `scripts/dg.py`, `/opt/deepguard/dg`, `demo_alerts/` | 44/44 tests (isolated temp log); real audit log left at 17 entries for a clean demo. Run: `/opt/deepguard/dg run --alert A.json --audio X.wav`; decide: `dg decide "APPROVE ACT-…"` |
| **AbuseIPDB enrichment** (voip_source_ip; risk engine v1.2.0: R-IP-HIGH / R-IP-SUSP / R-IP-UNAVAILABLE, raise-only; cache + rate limits; key 0600 from upload only; BLOCK_IP prefers voip_source_ip; `dg run --context-csv`, `dg ipintel-key`, `dg ipintel-check`) | `deepguard/ipintel.py`, `tests/test_ipintel.py` | 64/64 tests (mock mode). **Live check pending user's key upload.** HF Space not yet updated |
| **Evaluation extensions**: four-class label (risk engine v1.3.0, `classes.py`), IoC parser upgrade (IPv4/IPv6, domains, URLs, emails, MD5/SHA-1/SHA-256, registry keys, defanged), `account unlock`, `dg benchmark` (blind, stress variants, hash-locked), `dg score` (metrics, gender, hallucination, latency, charts), `dg summary`, `dg export`, user guide `README.md` | `deepguard/{classes,benchmark,scoring,charts,export}.py`, `tests/test_extensions.py` | 83/83 local + 30/30 Space API + 9/9 browser (mock data). **No real benchmark or export run yet** |
| Calibration code (τ FNR≤5%, τ_strong FPR≤1%, gender-safe τ, bootstrap CIs) | `deepguard/calibrate.py` | Tested on synthetic scores only |
| Detection plan matrix, API-key plan, persistent-service design | `test_phase_1/`, `intent/`, `service/` | Documents |

Measured end-to-end (60 s clip, warm): validation 7 ms → ASR ‖ AASIST-L 1.68 s → intent rules 0.8 ms ≈ **1.7 s median, 1.8 s max**. Cold start, both models: 8.4 s (Phase 1, AASIST-L only: 19.4 s).

## 2. Partly done
* **Intent LLM layer:** code complete. **Disabled**: no key, 0 API calls, latency unmeasured, model ID not chosen.
* **Thresholds:** code ready. Not calibrated (needs `calib_set.zip`). The default rule (softmax > 0.5) is known to be lenient.
* **Phase 1:** only 4 of 8 clips received; answer key not yet scored against predictions.
* **Persistent service:** designed (systemd unit in `service/`). HTTP layer, queue and readiness hooks not built.

## 3. Not started
Analyst alerts / case store / dashboard, blind-intake tool, multi-window calibration for long clips, telephone-band (8 kHz) testing, NER-based name redaction.

## 4. Where I stopped
After building transcription and the rules-based intent stage, with timings measured. Waiting for: API-key approval, `calib_set.zip`, Phase 1 answer key, and missing clips TC-01/02/05/06.

## 5. Pending decisions (team)
1. **ON HOLD (rules-only fallback kept; L1 unreachable meanwhile):** approve `intent/API_KEY_HANDLING_PLAN.md` (key uploaded as a session file, never in chat; spend-limited, revocable) and choose a model tier.
2. ~~Pooled vs gender-safe τ~~ → **gender-safe** (decided 2026-11-19; `Thresholds.from_calibration`).
3. ~~Benign-AI policy~~ → **escalate L2/L3, no allow-list** for now (decided).
4. ~~Multi-window~~ → **first 4.04 s only** for now; unscored seconds reported to analyst (decided).
5. Whether the Phase 1 answer key is shared now (with its SHA-256 published first) or after the missing clips.
6. Production: DPA with the API provider, or a local LLM.

## 6. Restore in a fresh sandbox
```bash
# 1. Unpack (paths are relative to /)
sudo tar -xzf deepguard_handoff.tar.gz -C /
# 2. Python env (3.11)
python3 -m venv /opt/deepguard-venv
/opt/deepguard-venv/bin/pip install -r /mnt/session/outputs/requirements.txt \
    --extra-index-url https://download.pytorch.org/whl/cpu
# 3. AASIST weights from the pinned commit, then verify against model_manifest.json
C=a04c9863f63d44471dde8a6abcb3b082b07cd1d1; D=/opt/deepguard/models/aasist/weights; mkdir -p $D
for w in AASIST-L.pth AASIST.pth; do curl -sfL -o $D/$w https://raw.githubusercontent.com/clovaai/aasist/$C/models/weights/$w; done
sha256sum $D/*.pth   # expect 814331d0…ce27a (AASIST-L), 51d2d9cf…a1c0 (AASIST)
# 4. Whisper models at pinned revisions (asr_manifest.json); Transcriber() re-verifies hashes on load
/opt/deepguard-venv/bin/python - <<'EOF'
import json; from huggingface_hub import snapshot_download
m=json.load(open("/opt/deepguard/deepguard/asr_manifest.json"))["models"]
for k,v in m.items():
    snapshot_download(v["repo"], revision=v["revision"], local_dir=f"/opt/deepguard/models/whisper/{k}",
                      allow_patterns=list(v["files"]))
EOF
# 5. Verify
cd /tmp && PYTHONPATH=/opt/deepguard /opt/deepguard-venv/bin/python -c "
from deepguard import audit; print(audit.verify())
from deepguard.detector import AASISTDetector; AASISTDetector('AASIST-L'); print('AASIST-L OK')
from deepguard.transcriber import Transcriber; Transcriber('base.en'); print('ASR OK')"
cd /opt/deepguard && PYTHONPATH=/opt/deepguard /opt/deepguard-venv/bin/python -m unittest tests.test_risk
# then: chmod 440 the model files (snapshot_download leaves them writable) and rm -rf models/whisper/*/.cache
```
**Audio is not in the archive.** To restore it:
* Eval #1 set: re-run `build_test_set.py` (seed 692), or re-download from the team Drive. Check against `evaluation_1` / test_set `manifest.csv` hashes.
* Phase 1: Drive file id `17WVvQMMSnA2qtD57GPdujsWiVv4KnNkj`. **Extract the `TC-*.wav` files only; the archive also contains the answer key.** Check clip hashes in the audit log.
* Benchmarks: rebuild from the genuine eval clips (`benchmarks/SOURCE.txt`).

The sandbox `ANTHROPIC_COMMIT_*` variables are unrelated to DeepGuard. Never use them.
