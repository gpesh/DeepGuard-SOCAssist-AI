"""
DeepGuard - AbuseIPDB IP-reputation enrichment for voip_source_ip (T0750 correlation)

* validate_ip(): missing | malformed | private (private/reserved/non-global: not checked) | ok
* AbuseIPDBClient.check(): GET /api/v2/check?ipAddress=..&maxAgeInDays=90, 5 s timeout.
  Records abuseConfidenceScore, isTor, countryCode, usageType, totalReports.
* Cache: successful lookups cached per IP (memory + optional 0600 JSON file, TTL 12 h).
  Failures are never cached.
* Rate limits: >= 1 s between live calls; honours HTTP 429 Retry-After and
  X-RateLimit-Remaining/Reset. While limited, lookups return "unavailable" without a call.
* Key: read ONLY from the protected copy (0600) installed from the uploaded file.
  Never printed, logged, cached or returned; error strings are scrubbed. Only the last
  4 characters are ever shown (key_hint).
* Any failure -> status "unavailable"; the risk engine never lowers risk on enrichment.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90
TIMEOUT_S = 5.0
CACHE_TTL_S = 12 * 3600
MIN_INTERVAL_S = 1.0
UPLOADED_KEY = Path("/mnt/session/uploads/secrets/abuseipdb.key")
KEY_PATH = Path(os.environ.get("DEEPGUARD_ABUSEIPDB_KEY_FILE", "/opt/deepguard/secrets/abuseipdb.key"))
KEY_RE = re.compile(r"^[A-Za-z0-9]{32,128}$")


class KeyError_(RuntimeError):
    pass


# --------------------------------------------------------------------------- validation
def validate_ip(raw) -> tuple[Optional[str], str]:
    """-> (normalised ip or None, status) with status in missing|malformed|private|ok."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, "missing"
    if not isinstance(raw, str) or len(raw) > 64:
        return None, "malformed"
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None, "malformed"
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return str(ip), ("ok" if ip.is_global else "private")


# --------------------------------------------------------------------------- key handling
def install_key(src: Path = UPLOADED_KEY, dst: Path = KEY_PATH) -> str:
    """Copy the uploaded key into a 0600 file in a 0700 dir. Returns the last-4 hint only."""
    if not src.is_file() or src.is_symlink():
        raise KeyError_(f"key file not found at {src}")
    key = src.read_text(encoding="utf-8", errors="strict").strip()
    if not KEY_RE.match(key):
        raise KeyError_("key file content is not a valid API key (expected 32-128 alphanumerics)")
    dst.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dst.parent, 0o700)
    tmp = dst.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key)
    os.chmod(tmp, 0o600)
    tmp.replace(dst)
    return key_hint(key)


def key_hint(key: str) -> str:
    return "…" + key[-4:] if key and len(key) >= 8 else "…????"


def load_key(path: Path = KEY_PATH) -> str:
    if not path.is_file():
        raise KeyError_("AbuseIPDB key not installed")
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeyError_(f"key file permissions too open ({oct(mode & 0o777)}); expected 0600")
    key = path.read_text().strip()
    if not KEY_RE.match(key):
        raise KeyError_("installed key is malformed")
    return key


# --------------------------------------------------------------------------- result
@dataclass
class IPReputation:
    ip: Optional[str]
    status: str                      # checked | not_checked_private | malformed | not_provided | unavailable
    abuse_confidence_score: Optional[int] = None
    is_tor: Optional[bool] = None
    country_code: Optional[str] = None
    usage_type: Optional[str] = None
    total_reports: Optional[int] = None
    detail: Optional[str] = None     # human-readable, key-free
    cached: bool = False
    checked_utc: Optional[str] = None
    source: str = "AbuseIPDB v2 /check (maxAgeInDays=90)"

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- transports
@dataclass
class HTTPResponse:
    status: int
    body: bytes
    headers: dict


def urllib_transport(url: str, headers: dict, timeout: float) -> HTTPResponse:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return HTTPResponse(r.status, r.read(1_000_000), {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        return HTTPResponse(e.code, e.read(100_000) if e.fp else b"", {k.lower(): v for k, v in (e.headers or {}).items()})


class MockTransport:
    """Offline fixtures for tests/demos. Keyed by IP; unknown IPs are clean."""
    FIXTURES = {
        "8.8.8.8": {"abuseConfidenceScore": 0, "isTor": False, "countryCode": "US",
                    "usageType": "Content Delivery Network", "totalReports": 0},
        "45.155.205.233": {"abuseConfidenceScore": 100, "isTor": False, "countryCode": "RU",
                           "usageType": "Data Center/Web Hosting/Transit", "totalReports": 2381},
        "185.220.101.1": {"abuseConfidenceScore": 12, "isTor": True, "countryCode": "DE",
                          "usageType": "Reserved", "totalReports": 140},
        "91.240.118.172": {"abuseConfidenceScore": 37, "isTor": False, "countryCode": "NL",
                           "usageType": "Data Center/Web Hosting/Transit", "totalReports": 22},
    }
    TIMEOUT_IPS = {"1.2.3.4"}

    def __init__(self):
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append(url)
        ip = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["ipAddress"][0]
        if ip in self.TIMEOUT_IPS:
            raise TimeoutError("timed out")
        d = {"ipAddress": ip, **self.FIXTURES.get(ip, {"abuseConfidenceScore": 0, "isTor": False,
                                                       "countryCode": "US", "usageType": None,
                                                       "totalReports": 0})}
        return HTTPResponse(200, json.dumps({"data": d}).encode(),
                            {"x-ratelimit-remaining": "999", "x-ratelimit-limit": "1000"})


# --------------------------------------------------------------------------- client
class AbuseIPDBClient:
    def __init__(self, key: Optional[str] = None, transport: Optional[Callable] = None,
                 cache_file: Optional[Path] = None, timeout_s: float = TIMEOUT_S):
        self._key = key
        self._transport = transport or urllib_transport
        self.timeout_s = timeout_s
        self.cache_file = cache_file
        self._lock = threading.Lock()
        self._cache: dict = {}
        self._blocked_until = 0.0
        self._last_call = 0.0
        self._load_cache()

    @property
    def key_hint(self) -> str:
        return key_hint(self._key or "")

    def __repr__(self):                                   # never expose the key
        return f"AbuseIPDBClient(key={self.key_hint})"

    # ---- cache (results only, never the key)
    def _load_cache(self):
        if self.cache_file and self.cache_file.is_file():
            try:
                d = json.loads(self.cache_file.read_text())
                self._cache = {k: v for k, v in d.get("results", {}).items() if v["expires"] > time.time()}
                self._blocked_until = float(d.get("blocked_until", 0))
            except (ValueError, KeyError, TypeError):
                self._cache = {}

    def _save_cache(self):
        if not self.cache_file:
            return
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"results": self._cache, "blocked_until": self._blocked_until}, fh)
        tmp.replace(self.cache_file)

    def _scrub(self, s: str) -> str:
        return s.replace(self._key, "[REDACTED]") if self._key else s

    def check(self, raw_ip) -> IPReputation:
        ip, v = validate_ip(raw_ip)
        if v == "missing":
            return IPReputation(None, "not_provided", detail="no voip_source_ip supplied")
        if v == "malformed":
            return IPReputation(None, "malformed", detail="voip_source_ip is not a valid IP address")
        if v == "private":
            return IPReputation(ip, "not_checked_private", detail="not checked: private")
        with self._lock:
            hit = self._cache.get(ip)
            if hit and hit["expires"] > time.time():
                return IPReputation(**{**hit["result"], "cached": True})
            if not self._key:
                return IPReputation(ip, "unavailable", detail="AbuseIPDB key not installed")
            now = time.time()
            if now < self._blocked_until:
                return IPReputation(ip, "unavailable",
                                    detail=f"rate limited; retry after {int(self._blocked_until - now)} s")
            wait = MIN_INTERVAL_S - (now - self._last_call)
            if wait > 0:
                time.sleep(min(wait, MIN_INTERVAL_S))
            self._last_call = time.time()
            url = ENDPOINT + "?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": MAX_AGE_DAYS})
            try:
                r = self._transport(url, {"Key": self._key, "Accept": "application/json"}, self.timeout_s)
            except (TimeoutError, OSError) as e:                 # urllib timeouts are OSError/URLError
                kind = "timeout" if "timed out" in str(e).lower() or isinstance(e, TimeoutError) else "network error"
                return IPReputation(ip, "unavailable", detail=f"lookup {kind}")
            except Exception as e:
                return IPReputation(ip, "unavailable", detail=self._scrub(f"lookup error {type(e).__name__}"))
            if r.status == 429 or r.headers.get("x-ratelimit-remaining") == "0":
                retry = r.headers.get("retry-after") or r.headers.get("x-ratelimit-reset")
                try:
                    secs = float(retry) if retry and float(retry) < 10**6 else (float(retry) - time.time() if retry else 60)
                except ValueError:
                    secs = 60.0
                self._blocked_until = time.time() + max(1.0, min(secs, 86400))
                self._save_cache()
                if r.status == 429:
                    return IPReputation(ip, "unavailable", detail="rate limited by AbuseIPDB (HTTP 429)")
            if r.status != 200:
                return IPReputation(ip, "unavailable", detail=f"AbuseIPDB HTTP {r.status}")
            try:
                d = json.loads(r.body)["data"]
                score, tor, reports = d["abuseConfidenceScore"], d["isTor"], d["totalReports"]
                if not (isinstance(score, int) and 0 <= score <= 100 and isinstance(tor, bool)
                        and isinstance(reports, int) and reports >= 0):
                    raise ValueError("unexpected field types")
                cc, ut = d.get("countryCode"), d.get("usageType")
                res = IPReputation(ip, "checked", score, tor,
                                   cc if isinstance(cc, str) and re.fullmatch(r"[A-Z]{2}", cc) else None,
                                   ut[:80] if isinstance(ut, str) else None, reports,
                                   checked_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
            except (ValueError, KeyError, TypeError):
                return IPReputation(ip, "unavailable", detail="AbuseIPDB response malformed")
            self._cache[ip] = {"result": res.to_dict(), "expires": time.time() + CACHE_TTL_S}
            self._save_cache()
            return res


def client_from_env(cache_file: Optional[Path] = None) -> AbuseIPDBClient:
    """Mock mode if DEEPGUARD_ABUSEIPDB_MOCK=1; otherwise the installed key (or no key -> unavailable)."""
    if os.environ.get("DEEPGUARD_ABUSEIPDB_MOCK") == "1":
        return AbuseIPDBClient(key="MOCK" + "0" * 32, transport=MockTransport(), cache_file=None)
    try:
        key = load_key()
    except KeyError_:
        key = None
    return AbuseIPDBClient(key=key, cache_file=cache_file)
