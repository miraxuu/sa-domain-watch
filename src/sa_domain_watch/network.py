from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass

import dns.exception
import dns.resolver
import httpx


@dataclass
class DNSResult:
    active: bool
    records: dict[str, list[str]]


def check_dns(domain: str, timeout: float) -> DNSResult:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = min(1.5, timeout)
    resolver.lifetime = max(6.0, timeout)
    records: dict[str, list[str]] = {}

    for record_type in ("A", "AAAA", "CNAME", "NS", "MX"):
        try:
            answers = resolver.resolve(domain, record_type, raise_on_no_answer=False)
            values = [str(r).rstrip(".") for r in answers] if answers.rrset else []
            if values:
                records[record_type] = values
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            #debugging purposes cuz dns wasnt working
            #print(f"[DNS DEBUG] {domain} {record_type}: {exc}")
            continue
        except Exception as exc:
            #debugging purposes cuz dns wasnt working
            #print(f"[DNS DEBUG] {domain} {record_type}: {type(exc).__name__}: {exc}")
            continue

    return DNSResult(active=bool(records), records=records)


def _public_ip_from_dns(records: dict[str, list[str]]) -> bool:
    addresses = records.get("A", []) + records.get("AAAA", [])
    if not addresses:
        return True
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip.is_global:
            return True
    return False


def check_http(domain: str, timeout: float, dns_records: dict[str, list[str]]) -> tuple[bool, str | None, int | None, str | None, str | None]:
    if not _public_ip_from_dns(dns_records):
        return False, None, None, None, "skipped: resolved only to non-public IP space"

    headers = {"User-Agent": "SA-Domain-Watch/0.1 defensive-monitor"}
    errors: list[str] = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            with httpx.Client(timeout=timeout, follow_redirects=False, headers=headers) as client:
                response = client.head(url)
                if response.status_code == 405:
                    response = client.get(url, headers={**headers, "Range": "bytes=0-1023"})
            return (
                True,
                url,
                response.status_code,
                response.headers.get("location"),
                None,
            )
        except (httpx.HTTPError, ssl.SSLError, socket.error) as exc:
            errors.append(f"{scheme}: {type(exc).__name__}")
        except Exception as exc:
            errors.append(f"{scheme}: {type(exc).__name__}")
    return False, None, None, None, "; ".join(errors) if errors else "no response"
