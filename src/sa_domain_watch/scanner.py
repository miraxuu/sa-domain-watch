from __future__ import annotations
import sys

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from dateutil import parser as date_parser

from .candidates import generate_tld_swaps, registration_query_domain
from .config import Settings
from .models import ScanResult, Target
from .network import check_dns, check_http
from .registration import get_registration


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _days_old(created_at: str | None, now: datetime) -> int | None:
    if not created_at:
        return None
    try:
        dt = date_parser.parse(created_at)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (now - dt.astimezone(timezone.utc)).days)
    except (ValueError, TypeError, OverflowError):
        return None


def _score(result: ScanResult, recent_days: int) -> int:
    score = 0
    if result.registration.status == "registered":
        score += 20
    if result.dns_active:
        score += 25
    if result.http_active:
        score += 25
    if result.recent_registration:
        score += 20
    if result.is_new:
        score += 20
    return min(score, 100)


def _scan_one(target: Target, candidate: str, settings: Settings, now: datetime) -> ScanResult:
    dns = check_dns(candidate, settings.dns_timeout_seconds)
    query_domain = registration_query_domain(candidate)
    registration = get_registration(
        query_domain,
        dns_active=dns.active,
        whois_mode=settings.whois_fallback_mode,
        timeout=settings.whois_timeout_seconds,
    )

    http_active = False
    http_url = None
    http_status = None
    http_location = None
    http_error = None
    if settings.http_probe and dns.active:
        http_active, http_url, http_status, http_location, http_error = check_http(
            candidate, settings.http_timeout_seconds, dns.records
        )

    days_old = _days_old(registration.created_at, now)
    recent = days_old is not None and days_old <= settings.recent_registration_days
    observed = registration.status == "registered" or dns.active or http_active

    notes: list[str] = []
    if query_domain != candidate:
        notes.append(f"registration metadata queried for {query_domain}")
    if days_old is not None:
        notes.append(f"registration age: {days_old} day(s)")
    if registration.status in {"unknown", "unavailable"}:
        notes.append("registration metadata unavailable or inconclusive")

    return ScanResult(
        target_name=target.name,
        protected_domain=target.domain,
        owner_contact=target.owner_contact,
        candidate_domain=candidate,
        candidate_tld=candidate.rsplit(".", 1)[-1],
        checked_at=now.isoformat(),
        registration=registration,
        dns_active=dns.active,
        dns_records=dns.records,
        http_active=http_active,
        http_url=http_url,
        http_status=http_status,
        http_location=http_location,
        http_error=http_error,
        observed=observed,
        recent_registration=recent,
        notes=notes,
    )


def scan_targets(targets: list[Target], settings: Settings, previous_state: dict) -> tuple[list[ScanResult], dict]:
    now = _utc_now()
    jobs: list[tuple[Target, str]] = []
    for target in targets:
        for candidate in generate_tld_swaps(target.domain, settings.protected_tld, settings.alternate_tlds):
            jobs.append((target, candidate))

    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=settings.max_workers) as executor:
        future_map = {
            executor.submit(_scan_one, target, candidate, settings, now): (target, candidate)
            for target, candidate in jobs
        }
                # Real-time scan progress tracker
        total = len(future_map)
        interactive = sys.stderr.isatty()

        print(f"\nScanning {total} candidate domains...", 
              file=sys.stderr, flush=True)

        for future in as_completed(future_map):
            results.append(future.result())

            completed = len(results)
            percentage = completed / total * 100

            bar_length = 30
            filled = int(bar_length * completed / total)
            bar = "#" * filled + "-" * (bar_length - filled)

            if interactive:
                print(
                    f"\rProgress: [{bar}] "
                    f"{completed}/{total} ({percentage:.1f}%)",
                    end="",
                    file=sys.stderr,
                    flush=True
                )

        if interactive and total:
            print(file=sys.stderr)

        print("Domain checks completed.", 
              file=sys.stderr, flush=True)

    prior_candidates = previous_state.get("candidates", {})
    first_state = not bool(prior_candidates)
    next_candidates: dict[str, dict] = {}

    for result in results:
        prior = prior_candidates.get(result.candidate_domain)
        if prior is None:
            result.is_new = False if (first_state and settings.baseline_first_run) else result.observed
        else:
            result.is_new = bool(result.observed and not prior.get("observed", False))

        result.risk_score = _score(result, settings.recent_registration_days)
        next_candidates[result.candidate_domain] = {
            "observed": result.observed,
            "registration_status": result.registration.status,
            "dns_active": result.dns_active,
            "http_active": result.http_active,
            "created_at": result.registration.created_at,
            "last_checked_at": result.checked_at,
            "last_risk_score": result.risk_score,
        }

    results.sort(key=lambda r: (-r.risk_score, r.protected_domain, r.candidate_domain))
    next_state = {
        "version": 1,
        "updated_at": now.isoformat(),
        "candidates": next_candidates,
    }
    return results, next_state
