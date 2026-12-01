# Claude API key handling – plan for team approval

**Status: NOT ACTIVE.** The intent LLM layer is built, but off by default
(`DEEPGUARD_LLM_ENABLED` unset). No key exists in this environment and no API
call has been made.

## Principles
1. **Never hardcoded.** No key in source code, config files in the repo,
   notebooks, test fixtures or the audit log.
2. **Never in chat.** Please don't paste the key into this conversation: chat
   transcripts are stored and may be shared or reviewed.
3. **Never on a command line or in an environment variable.** Command-line
   arguments show up in `ps` output and shell history, and environment variables
   are inherited by child processes and often appear in crash dumps. DeepGuard
   reads the key **only** from a file path. It deliberately ignores
   `ANTHROPIC_API_KEY`, so a stray variable can't be picked up by mistake.
4. **Least privilege and blast radius.** Use a dedicated key, in its own
   Anthropic Console workspace, with a **monthly spend limit**, used only by
   DeepGuard testing. Revoke it when testing ends.

## Proposed procedure (sandbox, testing phase)

| Step | Who | Action |
|---|---|---|
| 1 | Team key owner | Create a workspace `deepguard-test` with a low spend limit, then create a key in it |
| 2 | Key owner | Save the key alone in a text file named `anthropic_key.txt` (one line, no quotes). Upload it **as a session file** (it lands in `/mnt/session/uploads`), not in chat |
| 3 | SOCAssist-AI | Move it to `/opt/deepguard/secrets/anthropic_key` (directory `0700`, file `0400`) and securely delete the upload copy. Check only that the file is non-empty and single-line. **Never print, echo, `cat`, hash-display or log the contents** |
| 4 | SOCAssist-AI | Set `DEEPGUARD_ANTHROPIC_KEY_FILE`, `DEEPGUARD_INTENT_MODEL` and `DEEPGUARD_LLM_ENABLED=1` **in the process that runs DeepGuard only**, not in shell profiles |
| 5 | SOCAssist-AI | First call: `GET /v1/models` to confirm the chosen model ID exists for this key (no transcript sent). Then measure latency on **synthetic** transcripts only |
| 6 | Audit log | Record "key provisioned" (timestamp, file path, permissions, workspace name). **Never the key or any fragment of it** |
| 7 | Key owner | **Revoke the key** when the testing phase ends; we record revocation in the audit log |

The code enforces these protections:
* It refuses to start if the key file is readable by group or others.
* It builds the client with an explicit key and a short timeout.
* It allows `max_retries=1`, to protect the 30 s budget.
* The API is called only after local PII redaction.
* Only **redacted transcript + request type, claimed role and privileged flag**
  are sent. The ticket ID and audio are never sent.

### Honest limitation
In this sandbox the key file sits on a filesystem I can read. The protections
above stop **accidental** exposure (logs, chat, process listings, commits). They
are not a hard barrier against the environment itself. That's why the
spend-limited, revocable, test-only key matters.

## Production (documented requirement, not built)
* The key lives in a secrets manager (e.g., HashiCorp Vault, AWS Secrets
  Manager, Azure Key Vault). It is delivered to the service at start-up through
  systemd `LoadCredential=` (a `0400` file in `/run/credentials/<unit>`, visible only to
  the service user), and rotated on a schedule.
* Outbound network access is restricted to the API endpoint (egress allow-list).
* **Sending transcripts to an external API in production requires a
  data-processing agreement (DPA) with the provider** covering retention,
  sub-processors and data residency. Otherwise use a **locally hosted model**.
  Even redacted transcripts can contain residual PII. Name redaction without
  cue phrases is a known gap in `pii.py`.

## Decision needed
Approve steps 1–7? Also confirm which model tier to use (a fast tier is
preferred to stay within the 8 s intent budget). I'll verify the exact model ID
against the key's `/v1/models` list instead of hardcoding one.
