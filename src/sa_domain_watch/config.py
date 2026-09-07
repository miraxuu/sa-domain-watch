from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    protected_tld: str
    alternate_tlds: tuple[str, ...]
    recent_registration_days: int
    dns_timeout_seconds: float
    http_timeout_seconds: float
    max_workers: int
    http_probe: bool
    whois_fallback_mode: str
    whois_timeout_seconds: float
    baseline_first_run: bool
    targets_file: Path
    state_file: Path
    reports_dir: Path


def _clean_tld(value: str) -> str:
    return value.strip().lower().lstrip(".")


def load_settings(path: Path) -> Settings:
    path = path.resolve()
    root = path.parent
    with path.open("rb") as handle:
        raw = tomllib.load(handle)

    protected_tld = _clean_tld(raw.get("protected_tld", "sa"))
    alternate_tlds = tuple(_clean_tld(x) for x in raw.get("alternate_tlds", ["se", "as"]))
    alternate_tlds = tuple(x for x in alternate_tlds if x and x != protected_tld)
    if not alternate_tlds:
        raise ValueError("alternate_tlds must contain at least one TLD different from protected_tld")

    whois_mode = str(raw.get("whois_fallback_mode", "dns_only")).lower()
    if whois_mode not in {"off", "dns_only", "all"}:
        raise ValueError("whois_fallback_mode must be one of: off, dns_only, all")

    def resolve_config_path(value: str, default: str) -> Path:
        p = Path(raw.get(value, default))
        return p if p.is_absolute() else (root / p).resolve()

    return Settings(
        protected_tld=protected_tld,
        alternate_tlds=alternate_tlds,
        recent_registration_days=int(raw.get("recent_registration_days", 30)),
        dns_timeout_seconds=float(raw.get("dns_timeout_seconds", 3.0)),
        http_timeout_seconds=float(raw.get("http_timeout_seconds", 5.0)),
        max_workers=max(1, int(raw.get("max_workers", 10))),
        http_probe=bool(raw.get("http_probe", True)),
        whois_fallback_mode=whois_mode,
        whois_timeout_seconds=float(raw.get("whois_timeout_seconds", 8.0)),
        baseline_first_run=bool(raw.get("baseline_first_run", True)),
        targets_file=resolve_config_path("targets_file", "config/targets.csv"),
        state_file=resolve_config_path("state_file", "state/state.json"),
        reports_dir=resolve_config_path("reports_dir", "reports"),
    )
