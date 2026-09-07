from __future__ import annotations

import csv
from pathlib import Path
from urllib.parse import urlsplit

from .models import Target


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value:
        raise ValueError("empty domain")

    if "://" in value:
        parsed = urlsplit(value)
        value = parsed.hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]

    if value.startswith("www."):
        value = value[4:]

    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid internationalized domain: {value}") from exc

    if "." not in value:
        raise ValueError(f"not a fully-qualified domain: {value}")
    return value


def load_targets(path: Path, protected_tld: str) -> list[Target]:
    targets: list[Target] = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        required = {"name", "domain", "owner_contact"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError(f"targets CSV needs columns: {', '.join(sorted(required))}")

        for line_no, row in enumerate(reader, start=2):
            if not (row.get("domain") or "").strip():
                continue
            domain = normalize_domain(row["domain"])
            if not domain.endswith(f".{protected_tld}"):
                raise ValueError(
                    f"line {line_no}: {domain!r} does not end in .{protected_tld}"
                )
            targets.append(
                Target(
                    name=(row.get("name") or domain).strip() or domain,
                    domain=domain,
                    owner_contact=(row.get("owner_contact") or "").strip(),
                )
            )

    if not targets:
        raise ValueError(f"no targets found in {path}")
    return targets
