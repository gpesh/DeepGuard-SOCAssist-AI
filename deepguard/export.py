"""
DeepGuard - submission export (T0723 documentation package)

    dg export [--out /mnt/session/outputs/DeepGuard_SOCAssist_workspace.zip]

Builds a staging folder from an explicit ALLOW-LIST of sources, scans it, and only then zips it.
Excluded: model weights, venvs, all audio (and any archive that could carry audio), caches,
intake copies, the secrets folder and the AbuseIPDB cache. The scan refuses the export if it
finds the installed AbuseIPDB key (exact or partial), common secret/token patterns, audio
magic bytes, or excluded file types. Only file names are reported, never matched values.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

OPT, OUT, WS = Path("/opt/deepguard"), Path("/mnt/session/outputs"), Path("/workspace")
DEFAULT_ZIP = OUT / "DeepGuard_SOCAssist_workspace.zip"
ROOT = "DeepGuard_SOCAssist_workspace"
SECRET_PATTERNS = {
    "80-hex API key": rb"(?<![0-9a-fA-F])[0-9a-f]{80}(?![0-9a-fA-F])",
    "Anthropic key": rb"sk-ant-[A-Za-z0-9_\-]{10,}",
    "OpenAI-style key": rb"\bsk-[A-Za-z0-9]{32,}",
    "Hugging Face token": rb"\bhf_[A-Za-z0-9]{30,}",
    "AWS access key": rb"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": rb"\bgh[pousr]_[A-Za-z0-9]{30,}",
    "private key block": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "bearer token": rb"Bearer [A-Za-z0-9._\-]{24,}",
    "AbuseIPDB key header": rb"[\"']Key[\"']\s*:\s*[\"'][0-9a-f]{40,}[\"']",
}
FORBIDDEN_EXT = {".wav", ".flac", ".mp3", ".ogg", ".m4a", ".aac", ".opus", ".pth", ".pt", ".bin", ".onnx",
                 ".safetensors", ".ckpt", ".key", ".pem", ".p12", ".pfx", ".zip", ".tar", ".gz", ".7z", ".pyc"}
AUDIO_MAGIC = (b"RIFF", b"fLaC", b"OggS", b"ID3", b"PK\x03\x04")


def _copy(src: Path, dst: Path):
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _copy_tree(src: Path, dst: Path, exclude=lambda p: False):
    if not src.is_dir():
        return
    for p in src.rglob("*"):
        rel = p.relative_to(src)
        if p.is_symlink() or not p.is_file() or exclude(p) or "__pycache__" in p.parts or ".work" in p.parts:
            continue
        if p.suffix.lower() in FORBIDDEN_EXT:
            continue
        _copy(p, dst / rel)


def stage(dest: Path) -> Path:
    r = dest / ROOT
    _copy_tree(OPT / "deepguard", r / "deepguard")
    _copy_tree(OPT / "scripts", r / "scripts")
    _copy(OPT / "dg", r / "scripts" / "dg.sh")
    _copy_tree(OPT / "tests", r / "tests")
    for f in ("hf_space_api_test.py", "hf_space_browser_test.py"):
        _copy(OUT / "tests" / f, r / "tests" / f)
    for f in ("AASIST.py", "AASIST.conf", "AASIST-L.conf", "LICENSE"):
        _copy(OPT / "models" / "aasist" / f, r / "models" / "aasist" / f)
    _copy(OPT / "README.md", r / "README.md")
    _copy(OUT / "requirements.txt", r / "requirements.txt")
    _copy(OUT / "HANDOFF.md", r / "HANDOFF.md")
    for d in ("test_phase_1", "intent", "service", "build_test_set", "benchmarks"):
        _copy_tree(OUT / d, r / "docs" / d)
    _copy_tree(OUT / "evaluation_1", r / "results" / "evaluation_1")
    _copy(WS / "results" / "run.log", r / "results" / "evaluation_1" / "run.log")
    _copy_tree(OUT / "phase1", r / "results" / "phase1")
    _copy(WS / "phase1_test" / "context.csv", r / "results" / "phase1" / "phase1_context.csv")
    _copy_tree(OUT / "demo_alerts", r / "results" / "demo_alerts")
    _copy_tree(WS / "deepguard_demo" / "cases", r / "results" / "demo_cases")
    if (WS / "ui_batches").is_dir():
        for b in sorted((WS / "ui_batches").iterdir()):
            for c in b.glob("*.csv"):
                _copy(c, r / "results" / "ui_batches" / b.name / c.name)
            for j in b.glob("*.json"):
                _copy(j, r / "results" / "ui_batches" / b.name / j.name)
    runs = sorted(p for p in (WS / "benchmarks").glob("*") if p.is_dir()) if (WS / "benchmarks").is_dir() else []
    for b in runs:
        _copy_tree(b, r / "results" / "benchmark" / b.name)
    idx = ["# Benchmark results index\n"]
    for b in runs:
        rep = next(iter(sorted(b.rglob("BENCHMARK_RESULTS.md"))), None)
        rel = rep.relative_to(b) if rep else None
        idx.append(f"* `{b.name}`: " + (f"[BENCHMARK_RESULTS.md]({b.name}/{rel})" if rel else "predictions locked, not yet scored"))
    if not runs:
        idx.append("No benchmark has been run yet. Run `dg benchmark` then `dg score`; the report appears here.")
    (r / "results" / "benchmark").mkdir(parents=True, exist_ok=True)
    (r / "results" / "benchmark" / "BENCHMARK_RESULTS.md").write_text("\n".join(idx) + "\n")
    _copy_tree(OUT / "hf_space", r / "hf_space", exclude=lambda p: "audio" in p.parts)
    _copy(WS / "audit" / "audit_log.jsonl", r / "audit" / "audit_log.jsonl")
    return r


def scan(root: Path, key: str | None) -> list:
    """Return [(relative file, finding)] - never the matched value."""
    rx = {k: re.compile(v) for k, v in SECRET_PATTERNS.items()}
    kb = key.encode() if key else None
    findings = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(root))
        b = p.read_bytes()
        if p.suffix.lower() in FORBIDDEN_EXT:
            findings.append((rel, f"forbidden file type {p.suffix}"))
        if b[:4] in AUDIO_MAGIC or b[:3] == b"ID3":
            findings.append((rel, "audio/archive magic bytes"))
        if kb and (kb in b or kb[-16:] in b or kb[:16] in b):
            findings.append((rel, "installed AbuseIPDB key (or part of it)"))
        if "secrets" in p.parts or p.name == "ipintel_cache.json" or "venv" in rel:
            findings.append((rel, "excluded location"))
        for name, r in rx.items():
            if r.search(b):
                findings.append((rel, name))
    return findings


def build(out_zip: Path = DEFAULT_ZIP, key: str | None = None) -> dict:
    out_zip = Path(out_zip)
    with tempfile.TemporaryDirectory(prefix="dg_export_") as td:
        r = stage(Path(td))
        findings = scan(r, key)
        if findings:
            return {"ok": False, "findings": findings}
        files = sorted(p for p in r.rglob("*") if p.is_file())
        tmp = out_zip.with_suffix(".zip.part")
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                z.write(p, str(p.relative_to(Path(td))))
        with zipfile.ZipFile(tmp) as z:
            assert z.testzip() is None
        os.replace(tmp, out_zip)
    digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    return {"ok": True, "zip": str(out_zip), "sha256": digest, "bytes": out_zip.stat().st_size,
            "files": len(files), "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
