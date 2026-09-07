from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Target:
    name: str
    domain: str
    owner_contact: str = ""


@dataclass
class RegistrationInfo:
    status: str = "unknown"  # registered, unregistered, unknown, unavailable
    source: str = "none"  # rdap, whois, none
    created_at: str | None = None
    updated_at: str | None = None
    expires_at: str | None = None
    registrar: str | None = None
    error: str | None = None


@dataclass
class ScanResult:
    target_name: str
    protected_domain: str
    owner_contact: str
    candidate_domain: str
    candidate_tld: str
    checked_at: str
    registration: RegistrationInfo = field(default_factory=RegistrationInfo)
    dns_active: bool = False
    dns_records: dict[str, list[str]] = field(default_factory=dict)
    http_active: bool = False
    http_url: str | None = None
    http_status: int | None = None
    http_location: str | None = None
    http_error: str | None = None
    observed: bool = False
    is_new: bool = False
    recent_registration: bool = False
    risk_score: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
