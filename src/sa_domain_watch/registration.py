from __future__ import annotations

import json
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache

import httpx
from dateutil import parser as date_parser

from .models import RegistrationInfo

IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
IANA_WHOIS_SERVER = "whois.iana.org"
NO_MATCH_MARKERS = (
    "no match",
    "not found",
    "no entries found",
    "no data found",
    "domain not found",
    "status: free",
    "available for registration",
)
DATE_LABELS = {
    "created_at": ("created", "creation date", "registered", "registration date", "created on"),
    "updated_at": ("updated", "last updated", "changed"),
    "expires_at": ("expires", "expiry date", "expiration date", "paid-till"),
}


def _iso(value: str | None) -> str | None:
    if not value:
        return None
    try:
        dt = date_parser.parse(value, fuzzy=False)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError):
        return None


@lru_cache(maxsize=1)
def _rdap_bootstrap() -> dict:
    with httpx.Client(timeout=10.0, headers={"User-Agent": "SA-Domain-Watch/0.1"}) as client:
        response = client.get(IANA_RDAP_BOOTSTRAP)
        response.raise_for_status()
        return response.json()


def _rdap_base_for_tld(tld: str) -> str | None:
    try:
        data = _rdap_bootstrap()
    except Exception:
        return None
    for tlds, urls in data.get("services", []):
        if tld.lower() in {x.lower() for x in tlds} and urls:
            return urls[0]
    return None


def _entity_registrar(payload: dict) -> str | None:
    for entity in payload.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue
        for item in entity.get("vcardArray", [None, []])[1]:
            if item and item[0] == "fn" and len(item) >= 4:
                return str(item[3])
        return entity.get("handle")
    return None


def query_rdap(domain: str, timeout: float = 8.0) -> RegistrationInfo:
    tld = domain.rsplit(".", 1)[-1]
    base = _rdap_base_for_tld(tld)
    if not base:
        return RegistrationInfo(status="unavailable", source="rdap", error="no IANA RDAP service for TLD")

    url = base.rstrip("/") + "/domain/" + domain
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "SA-Domain-Watch/0.1"}) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        return RegistrationInfo(status="unknown", source="rdap", error=type(exc).__name__)

    if response.status_code == 404:
        return RegistrationInfo(status="unregistered", source="rdap")
    if response.status_code == 429:
        return RegistrationInfo(status="unknown", source="rdap", error="rate limited")
    if response.status_code >= 400:
        return RegistrationInfo(status="unknown", source="rdap", error=f"HTTP {response.status_code}")

    try:
        payload = response.json()
    except json.JSONDecodeError:
        return RegistrationInfo(status="unknown", source="rdap", error="invalid JSON")

    events: dict[str, str] = {}
    for event in payload.get("events", []):
        action = str(event.get("eventAction", "")).lower()
        date = event.get("eventDate")
        if action and date:
            events[action] = date

    return RegistrationInfo(
        status="registered",
        source="rdap",
        created_at=_iso(events.get("registration")),
        updated_at=_iso(events.get("last changed") or events.get("last update of rdap database")),
        expires_at=_iso(events.get("expiration")),
        registrar=_entity_registrar(payload),
    )


def _whois_query(server: str, query: str, timeout: float) -> str:
    chunks: list[bytes] = []
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8"))
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 512_000:
                break
    return b"".join(chunks).decode("utf-8", errors="replace")


@lru_cache(maxsize=256)
def discover_whois_server(tld: str, timeout: float = 8.0) -> str | None:
    try:
        response = _whois_query(IANA_WHOIS_SERVER, tld, timeout)
    except OSError:
        return None
    match = re.search(r"(?im)^whois:\s*([^\s]+)\s*$", response)
    return match.group(1).strip() if match else None


def _extract_labeled_date(text: str, labels: tuple[str, ...]) -> str | None:
    label_re = "|".join(re.escape(label) for label in labels)
    match = re.search(rf"(?im)^\s*(?:{label_re})\s*:\s*(.+?)\s*$", text)
    return _iso(match.group(1).strip()) if match else None


def parse_whois(text: str) -> RegistrationInfo:
    lowered = text.lower()
    if any(marker in lowered for marker in NO_MATCH_MARKERS):
        return RegistrationInfo(status="unregistered", source="whois")

    created_at = _extract_labeled_date(text, DATE_LABELS["created_at"])
    updated_at = _extract_labeled_date(text, DATE_LABELS["updated_at"])
    expires_at = _extract_labeled_date(text, DATE_LABELS["expires_at"])

    registrar_match = re.search(r"(?im)^\s*registrar\s*:\s*(.+?)\s*$", text)
    registrar = registrar_match.group(1).strip() if registrar_match else None

    # A non-empty WHOIS answer without a no-match marker is treated as registered,
    # but the parsed dates may still be unavailable because ccTLD formats vary.
    return RegistrationInfo(
        status="registered" if text.strip() else "unknown",
        source="whois",
        created_at=created_at,
        updated_at=updated_at,
        expires_at=expires_at,
        registrar=registrar,
    )


def query_whois(domain: str, timeout: float = 8.0) -> RegistrationInfo:
    tld = domain.rsplit(".", 1)[-1]
    server = discover_whois_server(tld, timeout)
    if not server:
        return RegistrationInfo(status="unavailable", source="whois", error="no WHOIS server discovered")
    try:
        text = _whois_query(server, domain, timeout)
    except OSError as exc:
        return RegistrationInfo(status="unknown", source="whois", error=type(exc).__name__)
    result = parse_whois(text)
    return result


def get_registration(domain: str, dns_active: bool, whois_mode: str, timeout: float) -> RegistrationInfo:
    rdap = query_rdap(domain, timeout)
    if rdap.status in {"registered", "unregistered"}:
        return rdap

    should_whois = whois_mode == "all" or (whois_mode == "dns_only" and dns_active)
    if not should_whois:
        return rdap

    whois = query_whois(domain, timeout)
    if whois.status != "unavailable":
        return whois
    return rdap
