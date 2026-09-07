from __future__ import annotations


def generate_tld_swaps(domain: str, protected_tld: str, alternate_tlds: tuple[str, ...]) -> list[str]:
    suffix = f".{protected_tld}"
    if not domain.endswith(suffix):
        raise ValueError(f"{domain!r} does not end with {suffix}")
    stem = domain[: -len(suffix)]
    return [f"{stem}.{tld}" for tld in alternate_tlds]


def registration_query_domain(candidate: str) -> str:
    """Best-effort registrable domain for single-label alternative TLDs.

    For www.brand.se -> brand.se. For brand.se -> brand.se.
    This project intentionally focuses on direct ccTLD swaps, not arbitrary public suffix logic.
    """
    labels = candidate.rstrip(".").split(".")
    if len(labels) < 2:
        return candidate
    return ".".join(labels[-2:])
