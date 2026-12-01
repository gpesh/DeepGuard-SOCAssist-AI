# Running DeepGuard as a persistent service (removing the cold start)

## The problem, measured
| Measurement | Value |
|---|---|
| Phase 1: fresh process, AASIST-L only (imports + load + warm-up) | **19.4 s** |
| Today: AASIST-L + Whisper base.en, fresh process | **8.4 s** |
| AASIST-L model load alone / warm-up | 30–1,300 ms / 250–2,900 ms |
| Per-request work once warm (60 s clip, validation → rules-based intent) | **~1.7 s median** |

Almost all the cold-start time is one-off: Python imports (torch, librosa,
CTranslate2), reading weights, and first-call memory allocation. If a process
started per upload, a single upload could use most of the 30 s budget before
any analysis begins. The fix is to **pay that cost once, at service start, and
never during a request.**

## Design

```
help-desk UI ──HTTPS──► reverse proxy (TLS, auth, 10 MB body limit)
                              │
                              ▼
                 deepguard-api (systemd service, long-running)
                 ├─ startup: verify hashes → load AASIST-L + Whisper → warm-up → READY
                 ├─ /healthz  (process alive)
                 ├─ /readyz   (200 only after warm-up; 503 before)
                 └─ POST /analyze  (audio + context) → case record + risk level
                       ├─ validate (once) ─┬─► AASIST-L   (2 threads) ─┐
                       │                   └─► Whisper    (2 threads) ─┤ parallel
                       │                                               ▼
                       │                   PII redaction → rules → [Claude API] → risk engine → alert
                       └─ audit log (hash-chained) + case store
```

### Key points
1. **Load once, keep in memory.** Models are loaded and hash-verified in the
   service's start-up hook, then a warm-up pass runs on synthetic noise. The
   service reports **ready** only after warm-up. Memory use is about 1 GB
   (AASIST-L about 1 MB, Whisper base.en int8 about 150 MB, plus runtime).
2. **Never cold-start on a request.**
   * If the service isn't ready, `/analyze` returns **503**.
   * The help-desk UI must then show "analysis unavailable: escalate to SOC"
     (fail closed → Level 3), **not** Level 1.
3. **Concurrency.**
   * One worker process with one request at a time uses the 4 cores best
     (2 threads AASIST-L ‖ 2 threads Whisper).
   * More simultaneous calls → a bounded queue (e.g., 10 entries), with a
     time-in-queue limit. A request that would miss the 25 s watchdog is
     escalated, not dropped.
   * To scale, add workers per extra 4 cores, not threads.
4. **Self-healing.**
   * If a model call times out, the detector or transcriber marks itself
     `degraded`.
   * `/readyz` then fails, and systemd restarts the worker
     (`Restart=on-failure`, `WatchdogSec=`).
   * The other worker or the queue absorbs the restart. Each restart is logged
     in the audit log.
5. **Pre-load at deploy, not at first call.** Deployment/rollout waits for
   `/readyz` before sending traffic, so the cold start happens before users
   are routed to the new instance.

## Example systemd unit (hardened, least privilege)

```ini
# /etc/systemd/system/deepguard.service
[Unit]
Description=DeepGuard voice-clone detection service
After=network-online.target

[Service]
Type=notify                      # service calls sd_notify(READY=1) after warm-up
User=deepguard
Group=deepguard
WorkingDirectory=/opt/deepguard
ExecStart=/opt/deepguard-venv/bin/python -m deepguard.service --host 127.0.0.1 --port 8443
TimeoutStartSec=120              # allow model load + warm-up
WatchdogSec=30
Restart=on-failure
RestartSec=2

# Secrets: Claude API key delivered as a credential file, never as an env var
LoadCredential=anthropic_key:/etc/deepguard/secrets/anthropic_key
Environment=DEEPGUARD_ANTHROPIC_KEY_FILE=%d/anthropic_key
Environment=DEEPGUARD_LLM_ENABLED=1
Environment=DEEPGUARD_INTENT_MODEL=<verified model id>
Environment=OMP_NUM_THREADS=4

# Hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=no        # required: numba/torch JIT; document as accepted risk
CapabilityBoundingSet=
ReadOnlyPaths=/opt/deepguard /opt/deepguard-venv
ReadWritePaths=/var/lib/deepguard /var/log/deepguard
UMask=0027
MemoryMax=3G
CPUQuota=400%

[Install]
WantedBy=multi-user.target
```

Notes:
* `ReadOnlyPaths` on the model directory: a compromised process can't swap
  weights, and the hash check at start-up catches offline tampering.
* `MemoryDenyWriteExecute=yes` would break the JIT compilers used by
  torch/numba. It is left off and recorded as an accepted risk.
* The service binds to localhost. TLS, authentication and request-size limits sit
  in the reverse proxy.
* systemd starts services with a clean environment, so the sandbox's unrelated
  `ANTHROPIC_*` variables would not be inherited.

## Not built yet
`deepguard.service` (the HTTP layer with the start-up and readiness hooks), the
queue, the risk engine and alerting. The model-loading, warm-up, timeout
and `degraded` logic it depends on already exists in `detector.py` and
`transcriber.py`.
