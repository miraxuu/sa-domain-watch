from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import ScanResult


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_reports(results: list[ScanResult], reports_dir: Path) -> tuple[Path, Path]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = _stamp()
    json_path = reports_dir / f"scan-{stamp}.json"
    csv_path = reports_dir / f"scan-{stamp}.csv"

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "checked": len(results),
            "observed": sum(1 for r in results if r.observed),
            "new": sum(1 for r in results if r.is_new),
            "recent": sum(1 for r in results if r.recent_registration),
            "http_active": sum(1 for r in results if r.http_active),
        },
        "results": [r.to_dict() for r in results],
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    json_path.write_text(text, encoding="utf-8")
    (reports_dir / "latest.json").write_text(text, encoding="utf-8")

    fieldnames = [
        "target_name",
        "protected_domain",
        "owner_contact",
        "candidate_domain",
        "candidate_tld",
        "registration_status",
        "registration_source",
        "created_at",
        "updated_at",
        "expires_at",
        "registrar",
        "dns_active",
        "http_active",
        "http_url",
        "http_status",
        "http_location",
        "observed",
        "is_new",
        "recent_registration",
        "risk_score",
        "checked_at",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow(
                {
                    "target_name": r.target_name,
                    "protected_domain": r.protected_domain,
                    "owner_contact": r.owner_contact,
                    "candidate_domain": r.candidate_domain,
                    "candidate_tld": r.candidate_tld,
                    "registration_status": r.registration.status,
                    "registration_source": r.registration.source,
                    "created_at": r.registration.created_at,
                    "updated_at": r.registration.updated_at,
                    "expires_at": r.registration.expires_at,
                    "registrar": r.registration.registrar,
                    "dns_active": r.dns_active,
                    "http_active": r.http_active,
                    "http_url": r.http_url,
                    "http_status": r.http_status,
                    "http_location": r.http_location,
                    "observed": r.observed,
                    "is_new": r.is_new,
                    "recent_registration": r.recent_registration,
                    "risk_score": r.risk_score,
                    "checked_at": r.checked_at,
                }
            )
    (reports_dir / "latest.csv").write_text(csv_path.read_text(encoding="utf-8"), encoding="utf-8")
    return json_path, csv_path


def print_summary(results: list[ScanResult], json_path: Path, csv_path: Path) -> None:
    observed = [r for r in results if r.observed]
    new = [r for r in results if r.is_new]
    print(f"Checked {len(results)} candidate domain(s).")
    print(f"Observed/registered/resolving: {len(observed)} | New since previous run: {len(new)}")

    if observed:
        print("\nHighest-priority findings:")
        for r in observed[:20]:
            flags = []
            if r.is_new:
                flags.append("NEW")
            if r.recent_registration:
                flags.append("RECENT")
            if r.dns_active:
                flags.append("DNS")
            if r.http_active:
                flags.append(f"HTTP:{r.http_status}")
            created = r.registration.created_at or "unknown"
            print(
                f"  score={r.risk_score:3d}  {r.candidate_domain:35s} "
                f"created={created}  {' '.join(flags)}"
            )
    else:
        print("No candidate domains were observed in this run.")

    print(f"\nJSON report: {json_path}")
    print(f"CSV report:  {csv_path}")
