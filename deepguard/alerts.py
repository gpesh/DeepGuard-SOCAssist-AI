"""
DeepGuard - help-desk alert intake: strict validation + IoC extraction (T0956 / T0750)

* Accepts a JSON alert, tolerating junk lines around ONE JSON object (counted, ignored).
* Duplicate keys, oversize files and unknown fields are rejected or flagged.
* Each field is validated independently; an invalid field becomes None plus an issue.
* AuthContext is built only from valid request_type / claimed_role / privileged_request /
  ticket_id. Otherwise context=None, so the risk engine fails closed (>= L3).
* IoCs are extracted from the whole raw text (refanged) for the analyst, but only the
  validated structured `source_ip` may ever drive a block proposal.
* Free-text `notes` are never stored or logged; only the IoCs found in them.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from deepguard.context import AuthContext, ContextError, TICKET_RE

MAX_BYTES = 64 * 1024
FIELDS = ("ticket_id", "timestamp", "claimed_employee", "request_type", "claimed_role",
          "privileged_request", "source_ip", "callback_number", "caller_email", "audio_sha256")
OPTIONAL = ("clip_id", "notes", "voip_source_ip")
CLIP_RE = re.compile(r"^DG-[0-9A-F]{8}$")
REQ_MAP = {"password reset": "password_reset", "password_reset": "password_reset",
           "mfa reset": "mfa_reset", "mfa_reset": "mfa_reset",
           "privileged access": "privileged_access", "privileged_access": "privileged_access",
           "payment change": "payment_change", "payment_change": "payment_change",
           "account unlock": "account_unlock", "account_unlock": "account_unlock",
           "general": "general"}
ROLES = {"employee", "manager", "executive"}
BOOLS = {"yes": True, "true": True, "no": False, "false": False}
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'\-]{1,63}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


class AlertError(ValueError):
    """Alert cannot be parsed at all (no JSON object, too large, duplicate keys)."""


@dataclass
class AlertResult:
    source_sha256: str
    fields: dict = field(default_factory=dict)      # validated values (None if invalid/missing)
    issues: list = field(default_factory=list)
    iocs: dict = field(default_factory=dict)
    junk_lines: int = 0
    ip_class: Optional[str] = None                  # global | documentation | internal | None
    voip_ip_status: str = "missing"                 # missing | malformed | private | ok
    context: Optional[AuthContext] = None
    context_errors: list = field(default_factory=list)
    clip_id: Optional[str] = None
    notes_present: bool = False

    def safe_dict(self) -> dict:
        return {"source_sha256": self.source_sha256, "fields": self.fields, "issues": self.issues,
                "iocs": self.iocs, "junk_lines": self.junk_lines, "ip_class": self.ip_class, "voip_ip_status": self.voip_ip_status,
                "context_valid": self.context is not None, "context_errors": self.context_errors,
                "clip_id": self.clip_id, "notes_present": self.notes_present}


def _no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise AlertError(f"duplicate keys in alert: {sorted({k for k in keys if keys.count(k) > 1})}")
    return dict(pairs)


def _extract_object(text: str) -> tuple[dict, int]:
    dec = json.JSONDecoder(object_pairs_hook=_no_dupes)
    for m in re.finditer(r"\{", text):
        try:
            obj, end = dec.raw_decode(text, m.start())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            outside = text[:m.start()] + text[end:]
            if re.search(r"\{\s*\"", outside):
                raise AlertError("more than one JSON object in alert")
            return obj, sum(1 for ln in outside.splitlines() if ln.strip())
    raise AlertError("no JSON object found in alert")


def refang(s: str) -> str:
    s = re.sub(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", ".", s, flags=re.I)
    s = re.sub(r"\s?\[\s*(?:@|at)\s*\]\s?|\s?\(\s*(?:@|at)\s*\)\s?|\s?\{\s*(?:@|at)\s*\}\s?", "@", s, flags=re.I)
    s = re.sub(r"\[\s*:\s*\]", ":", s)
    s = re.sub(r"\[\s*/\s*\]", "/", s)
    return re.sub(r"\bh(?:xx|\[xx\]|\*\*)p(s?)(?=[:\[])", r"http\1", s, flags=re.I)


def classify_ip(ip) -> str:
    if any(ip in n for n in DOC_NETS):
        return "documentation"
    return "global" if ip.is_global else "internal"


IOC_TYPES = ("ipv4", "ipv6", "domains", "urls", "emails", "md5", "sha1", "sha256", "registry_keys")
REG_ROOTS = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_CLASSES_ROOT": "HKCR",
             "HKEY_USERS": "HKU", "HKEY_CURRENT_CONFIG": "HKCC", "HKLM": "HKLM", "HKCU": "HKCU",
             "HKCR": "HKCR", "HKU": "HKU", "HKCC": "HKCC"}
# file extensions that look like TLDs in plain text ("export.csv", "clip.wav") -> never domains
FILE_EXT = {"wav", "flac", "mp3", "ogg", "m4a", "json", "csv", "txt", "py", "js", "ts", "exe", "dll", "zip",
            "log", "md", "html", "htm", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg",
            "jpeg", "gif", "conf", "cfg", "ini", "yaml", "yml", "xml", "sh", "bat", "ps1", "tmp", "bin",
            "pth", "sys", "msi", "jar", "rar", "gz", "tar", "7z", "iso", "img", "lnk", "vbs", "hta", "dat"}
_HEX = "0-9a-fA-F"
_RX_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}|\\^`]{1,2000}", re.I)
_RX_EMAIL = re.compile(r"(?<![\w.%+\-])[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_RX_DOMAIN = re.compile(r"(?<![\w@.\-/])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w\-@]|\.[A-Za-z0-9])")
_RX_IPV4 = re.compile(r"(?<![\w.:/\-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w\-]|\.\d)")
_RX_IPV6 = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?)(?![\w:])")
_RX_VERSION_CTX = re.compile(r"(?:\bv|\bver(?:sion)?\.?\s*|\bbuild\s*|\brelease\s*)$", re.I)
_RX_REG = re.compile(r"\b(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG"
                     r"|HKLM|HKCU|HKCR|HKU|HKCC)(?::)?\\{1,2}([^\s\"'<>,;|]{1,500})")


def _norm_url(u: str) -> str:
    u = u.rstrip(".,;:!?)'\"")
    m = re.match(r"([a-z]+)://([^/?#]+)(.*)", u, re.I)
    return (m.group(1).lower() + "://" + m.group(2).lower() + m.group(3)) if m else u


def _norm_reg(root: str, path: str) -> str:
    path = re.sub(r"\\+", r"\\", path).strip("\\").rstrip(".,")
    return f"{REG_ROOTS[root.upper()]}\\{path}"


def extract_iocs(raw: str, exclude_hashes: tuple = ()) -> dict:
    """Extract and normalise IoCs from raw text (defanged forms are refanged first).

    Normalisation: IPs canonical (ipaddress); domains/emails/hashes lowercase; URLs scheme+host lowercase;
    registry keys short root (HKLM/HKCU/HKCR/HKU/HKCC) + single backslashes. Domains are standalone only
    (not hosts inside URLs/emails). Not IoCs: ticket numbers, timestamps, version numbers, file names,
    and the alert's own audio_sha256 evidence hash.
    """
    t = refang(raw)
    out = {k: [] for k in IOC_TYPES}
    out["invalid_ipv4"], out["phones"] = [], []
    add = lambda k, v: v not in out[k] and out[k].append(v)  # noqa: E731
    urls = [m for m in _RX_URL.finditer(t)]
    for m in urls:
        add("urls", _norm_url(m.group(0)))
    masked = _RX_URL.sub(" ", t)                                 # hosts inside URLs are not standalone
    for m in _RX_EMAIL.finditer(masked):
        add("emails", m.group(0).lower())
    masked = _RX_EMAIL.sub(" ", masked)
    for m in _RX_REG.finditer(masked):
        add("registry_keys", _norm_reg(m.group(1), m.group(2)))
    masked = _RX_REG.sub(" ", masked)
    # IPv4 (skip version numbers: "v1.2.3.4", "version 10.0.19045.2965", 5+ dotted parts)
    for m in _RX_IPV4.finditer(masked):
        if _RX_VERSION_CTX.search(masked[max(0, m.start() - 12):m.start()]):
            continue
        c = m.group(1)
        try:
            ip = ipaddress.ip_address(c)
            if c not in [x["ip"] for x in out["ipv4"]]:
                out["ipv4"].append({"ip": str(ip), "class": classify_ip(ip)})
        except ValueError:
            if c not in out["invalid_ipv4"]:
                out["invalid_ipv4"].append(c)
    for m in _RX_IPV6.finditer(masked):
        c = m.group(1)
        if c.count(":") < 2 or not re.search(r"[0-9A-Fa-f]", c):
            continue
        try:
            ip = ipaddress.IPv6Address(c.split("%")[0])
        except ValueError:
            continue                                             # times (14:20:03), MACs, junk
        if str(ip) not in [x["ip"] for x in out["ipv6"]]:
            out["ipv6"].append({"ip": str(ip), "class": classify_ip(ip)})
    masked_ip = _RX_IPV4.sub(" ", masked)
    for m in _RX_DOMAIN.finditer(masked_ip):
        d = m.group(0).lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in FILE_EXT or re.fullmatch(r"[\d.]+", d):
            continue
        add("domains", d)
    ex = {h.lower() for h in exclude_hashes if h}
    for k, n in (("sha256", 64), ("sha1", 40), ("md5", 32)):
        for h in re.findall(rf"(?<![{_HEX}\w])[{_HEX}]{{{n}}}(?![{_HEX}\w])", masked):
            if h.lower() not in ex:
                add(k, h.lower())
    masked_ph = re.sub(r"(?:\bv|\bver(?:sion)?\.?\s*|\bbuild\s*|\brelease\s*)\d+(?:\.\d+)+", " ", masked_ip, flags=re.I)
    masked_ph = re.sub(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?", " ", masked_ph)
    for c in re.findall(r"(?<![\w.\-:])\+?\d[\d ().\-]{5,18}\d(?![\w.\-:])", masked_ph):
        d = re.sub(r"[^\d+]", "", c)
        if 7 <= len(d.lstrip("+")) <= 15 and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", c.strip()):
            add("phones", d)
    return out


def ioc_values(iocs: dict) -> dict:
    """{type: [normalised string values]} for the scored IoC types."""
    return {k: [x["ip"] if isinstance(x, dict) else x for x in iocs.get(k, [])] for k in IOC_TYPES}


def parse_alert(path: str | Path, now: Optional[dt.datetime] = None) -> AlertResult:
    return parse_alert_bytes(Path(path).read_bytes(), now)


def parse_alert_bytes(raw_b: bytes, now: Optional[dt.datetime] = None) -> AlertResult:
    if len(raw_b) > MAX_BYTES:
        raise AlertError(f"alert file too large ({len(raw_b)} B > {MAX_BYTES} B)")
    try:
        raw = raw_b.decode("utf-8")
    except UnicodeDecodeError:
        raise AlertError("alert is not valid UTF-8") from None
    res = AlertResult(source_sha256=hashlib.sha256(raw_b).hexdigest())
    obj, res.junk_lines = _extract_object(raw)
    if res.junk_lines:
        res.issues.append(f"{res.junk_lines} non-JSON junk line(s) ignored")
    unknown = sorted(set(obj) - set(FIELDS) - set(OPTIONAL))
    if unknown:
        res.issues.append(f"unknown fields ignored: {unknown[:10]}")
    f = res.fields

    def bad(name, why):
        f[name] = None
        res.issues.append(f"{name}: {why}")

    for name in FIELDS:
        v = obj.get(name)
        if v is None or (isinstance(v, str) and not v.strip()):
            bad(name, "missing")
            continue
        if name == "privileged_request":
            if isinstance(v, bool):
                f[name] = v
            elif isinstance(v, str) and v.strip().lower() in BOOLS:
                f[name] = BOOLS[v.strip().lower()]
            else:
                bad(name, "must be true/false or yes/no")
            continue
        if not isinstance(v, str) or len(v) > 256:
            bad(name, "must be a string (<= 256 chars)")
            continue
        s = v.strip()
        if name == "ticket_id":
            f[name] = s if TICKET_RE.match(s) else bad(name, "invalid format")
        elif name == "timestamp":
            try:
                ts = dt.datetime.fromisoformat(s)
                if ts.tzinfo is None:
                    raise ValueError("no timezone")
                f[name] = ts.isoformat()
                ref = now or dt.datetime.now(dt.timezone.utc)
                if ts - ref > dt.timedelta(minutes=5):
                    res.issues.append("timestamp: in the future (clock skew or forged)")
            except ValueError as e:
                bad(name, f"not ISO 8601 with timezone ({e})")
        elif name == "claimed_employee":
            f[name] = s if NAME_RE.match(s) else bad(name, "invalid characters or length")
        elif name == "request_type":
            f[name] = REQ_MAP.get(s.lower()) or bad(name, f"unknown value {s[:40]!r}")
        elif name == "claimed_role":
            f[name] = s.lower() if s.lower() in ROLES else bad(name, f"unknown value {s[:40]!r}")
        elif name == "source_ip":
            try:
                ip = ipaddress.ip_address(s)
                f[name], res.ip_class = str(ip), classify_ip(ip)
            except ValueError:
                bad(name, f"malformed IP address {s[:45]!r}")
        elif name == "callback_number":
            d = re.sub(r"[\s().\-]", "", s)
            f[name] = d if re.fullmatch(r"\+?\d{7,15}", d) else bad(name, "not a valid phone number")
        elif name == "caller_email":
            f[name] = s.lower() if EMAIL_RE.match(s) else bad(name, "not a valid email address")
        elif name == "audio_sha256":
            f[name] = s.lower() if SHA_RE.match(s) else bad(name, "not a 64-hex SHA-256")

    from deepguard.ipintel import validate_ip
    vip_raw = obj.get("voip_source_ip")
    vip, res.voip_ip_status = validate_ip(vip_raw)
    f["voip_source_ip"] = vip
    if res.voip_ip_status == "malformed":
        res.issues.append(f"voip_source_ip: malformed IP address {str(vip_raw)[:45]!r}")
    elif res.voip_ip_status == "private":
        res.issues.append(f"voip_source_ip: {vip} is private/reserved (not checked: private)")

    cid = obj.get("clip_id")
    if isinstance(cid, str) and CLIP_RE.match(cid.strip()):
        res.clip_id = cid.strip()
    elif cid is not None:
        res.issues.append("clip_id: invalid format (expected DG-XXXXXXXX)")
    notes = obj.get("notes")
    res.notes_present = isinstance(notes, str) and bool(notes.strip())
    ah = obj.get("audio_sha256") if isinstance(obj.get("audio_sha256"), str) else None
    res.iocs = extract_iocs(raw, exclude_hashes=(ah,) if ah else ())

    missing_ctx = [k for k in ("request_type", "claimed_role", "privileged_request", "ticket_id")
                   if f.get(k) is None]
    if missing_ctx:
        res.context_errors = [f"{k} missing/invalid" for k in missing_ctx]
    else:
        try:
            res.context = AuthContext.parse({k: f[k] for k in
                                             ("request_type", "claimed_role", "privileged_request", "ticket_id")})
        except ContextError as e:
            res.context_errors = [str(e)]
    return res
