"""
DeepGuard - authentication context supplied by the help desk agent (T0750)

Team decision (2026-11-19). All fields are validated against allow-lists;
anything unexpected is rejected rather than coerced.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class RequestType(str, Enum):
    PASSWORD_RESET = "password_reset"
    MFA_RESET = "mfa_reset"
    PRIVILEGED_ACCESS = "privileged_access"
    PAYMENT_CHANGE = "payment_change"
    ACCOUNT_UNLOCK = "account_unlock"
    GENERAL = "general"


class ClaimedRole(str, Enum):
    EMPLOYEE = "employee"
    MANAGER = "manager"
    EXECUTIVE = "executive"


SENSITIVE_REQUESTS = {RequestType.PASSWORD_RESET, RequestType.MFA_RESET, RequestType.ACCOUNT_UNLOCK,
                      RequestType.PRIVILEGED_ACCESS, RequestType.PAYMENT_CHANGE}
TICKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


class ContextError(ValueError):
    pass


@dataclass(frozen=True)
class AuthContext:
    request_type: RequestType
    claimed_role: ClaimedRole
    privileged_request: bool
    ticket_id: str           # internal reference only; NEVER sent to external APIs

    @classmethod
    def parse(cls, d: dict) -> "AuthContext":
        allowed = {"request_type", "claimed_role", "privileged_request", "ticket_id"}
        extra = set(d) - allowed
        if extra:
            raise ContextError(f"unexpected context fields: {sorted(extra)}")
        try:
            rt = RequestType(str(d["request_type"]).strip().lower())
            role = ClaimedRole(str(d["claimed_role"]).strip().lower())
        except (KeyError, ValueError) as e:
            raise ContextError(f"invalid request_type / claimed_role: {e}") from None
        priv = d.get("privileged_request")
        if not isinstance(priv, bool):
            raise ContextError("privileged_request must be true or false")
        tid = str(d.get("ticket_id", "")).strip()
        if not TICKET_RE.match(tid):
            raise ContextError("ticket_id must be 1-32 chars: letters, digits, - or _")
        return cls(rt, role, priv, tid)

    @property
    def sensitive(self) -> bool:
        return self.request_type in SENSITIVE_REQUESTS or self.privileged_request

    @property
    def high_risk(self) -> bool:
        """Executive impersonation or privileged access -> Level 4 escalation path."""
        return (self.claimed_role == ClaimedRole.EXECUTIVE or self.privileged_request
                or self.request_type == RequestType.PRIVILEGED_ACCESS)

    def for_llm(self) -> dict:
        """Minimal categorical context for the external API (no ticket ID)."""
        return {"request_type": self.request_type.value,
                "claimed_role": self.claimed_role.value,
                "privileged_request": self.privileged_request}
