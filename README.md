# SA Domain Watch

A small defensive cybersecurity tool for monitoring **TLD-swap lookalikes** of Saudi websites that
end in `.sa`.

## Recent Improvements — December 2026

### Real-time Scan Progress

- Added a dynamic terminal progress bar.
- Displays completed candidates, total candidates, and scan completion percentage.
- Improves operational visibility during large-scale domain monitoring.
- Suppresses continuous progress updates in non-interactive environments to maintain clean automation logs.

### DNS Resolution Reliability

- Separated individual DNS server timeouts from the overall query lifetime.
- Improved DNS retry and fallback behavior when multiple resolvers are configured.
- Validated DNS record retrieval and restored dependent HTTP enrichment during testing.

Example threat pattern:

- protected: `brand.sa`
- candidates: `brand.se`, `brand.as`

The project is designed for periodic monitoring. It remembers the previous scan, so a candidate that
starts resolving or becomes registered later can be highlighted as **new**.

> A newly registered lookalike domain is an early-warning indicator, not proof of an attack. Review
> findings before escalating or contacting a site owner.

## What it checks

For each configured `.sa` target and alternate TLD, the scanner performs read-only checks:

1. **DNS** — A, AAAA, CNAME, NS, and MX records.
2. **Registration metadata** — RDAP first; WHOIS can be used as a best-effort ccTLD fallback.
3. **Creation date** — when published by the registry/registrar data source.
4. **HTTP(S)** — a shallow HEAD request only when public DNS exists.
5. **State change** — whether the candidate became observable since the previous run.
6. **Risk score** — prioritizes registration, DNS, live HTTP, recent creation, and new appearance.

It does **not** crawl content, submit forms, authenticate, exploit, brute-force, or perform
vulnerability scanning.

## Why RDAP first?

RDAP is the modern structured protocol for domain registration data and supports authoritative service
discovery. ccTLD support varies, so the project can fall back to WHOIS when configured. Creation dates
are not guaranteed to be public for every TLD.

## Quick start

Requirements: Python 3.11+

```bash
git clone <your-repo-url>
cd sa-domain-watch
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\\Scripts\\activate
python -m pip install -e '.[dev]'
pytest -q
sa-domain-watch scan
```

Reports are written to `reports/latest.json`, `reports/latest.csv`, and timestamped files.
Persistent comparison state is stored in `state/state.json`.

## 1. Add your protected Saudi websites

Edit `config/targets.csv`:

```csv
name,domain,owner_contact
Example Ministry,example.sa,security-team@example.org
Example Service,service.sa,
```

Replace the sample row with your real monitoring list. The `owner_contact` field is optional and is
only copied into the report so an analyst knows whom to notify after review.

Inputs may be domains or URLs; `www.` is normalized away. This first version is optimized for direct
`.sa` domains such as `brand.sa`. See **Current scope** for multi-label Saudi namespaces.

## 2. Customize the lookalike endings

Edit `config.toml`:

```toml
alternate_tlds = ["se", "as"]
```

For example, adding `so` makes `brand.so` another candidate. Keep the list focused to avoid unnecessary
queries and noise.

## 3. Run a scan

```bash
sa-domain-watch scan
```

The first run establishes a baseline by default. Existing candidates still appear in the report, but
they are not all marked `NEW` simply because the tool has never seen them before.

On a later run, a transition from not-observed to observed is marked `is_new=true`.

For CI or cron-style alerting:

```bash
sa-domain-watch scan --fail-on-new
```

That exits with code `2` when a newly observed candidate is found.

## 4. GitHub Actions monitoring

`.github/workflows/monitor.yml` runs every Monday and can also be started manually from the Actions tab.
It:

- restores the previous scan state from GitHub Actions cache;
- runs the scanner;
- uploads reports as an artifact;
- saves the new state;
- fails the workflow if a new candidate appears.

A failed scheduled workflow gives the repository maintainers a visible alert. Review the report artifact
before notifying a website owner.

Change the cron schedule in the workflow if weekly is too frequent or too slow.

## Example output

```text
Checked 200 candidate domain(s).
Observed/registered/resolving: 3 | New since previous run: 1

Highest-priority findings:
  score=100  example.se                          created=2026-09-05T10:31:00+00:00  NEW RECENT DNS HTTP:200
```

The exact values depend on what the registry publishes and what is reachable at scan time.

## Risk score

The score is only a triage aid:

- registered: +20
- DNS exists: +25
- HTTP(S) responds: +25
- registered within `recent_registration_days`: +20
- newly observed since last scan: +20
- capped at 100

A high score means “review sooner,” not “malicious.”

## Registration-data behaviour

`config.toml` has three WHOIS fallback modes:

- `off` — use RDAP only;
- `dns_only` — default; use WHOIS only if RDAP is inconclusive and DNS exists;
- `all` — query WHOIS for every candidate where RDAP is inconclusive.

`dns_only` is deliberately conservative because ccTLD WHOIS services can have stricter acceptable-use
rules and rate limits. If you use `all` across a large list, verify the relevant registry policies first.

## Current scope and an important `.gov.sa` caveat

This version detects **direct TLD swaps**. For `brand.sa`, it checks `brand.se`, `brand.as`, and any
other TLDs you configure.

For a multi-label Saudi hostname such as `agency.gov.sa`, the literal swap is `agency.gov.se`. The
registrable domain in that example may be `gov.se`, so creation-date attribution can be ambiguous.
The scanner reports when it had to query a parent registration domain, but you should not interpret
that parent domain's creation date as attacker registration evidence.

A sensible v2 is to add carefully scoped brand permutations such as `agency-gov.se`, `agencygov.se`,
IDN/homoglyph checks, certificate-transparency monitoring, and screenshot/content similarity. Keep
those as separate signals so analysts can understand why each candidate was generated.

## Operational guidance

- Start with a focused, approved list of high-value domains rather than the whole namespace.
- Run weekly or daily depending on your threat model.
- Keep the alternate-TLD list small and evidence-based.
- Review `NEW + RECENT + DNS/HTTP` findings first.
- Preserve reports for incident timelines.
- Notify owners through established security/abuse channels after analyst verification.
- Respect registry/registrar terms, rate limits, and applicable law.

## Repository layout

```text
sa-domain-watch/
├── config.toml
├── config/targets.csv
├── src/sa_domain_watch/
│   ├── candidates.py
│   ├── cli.py
│   ├── config.py
│   ├── models.py
│   ├── network.py
│   ├── registration.py
│   ├── reporting.py
│   ├── scanner.py
│   ├── state.py
│   └── targets.py
├── tests/
├── reports/
├── state/
└── .github/workflows/monitor.yml
```

## Publish it to GitHub

After creating an empty repository on GitHub:

```bash
git init
git add .
git commit -m "Initial SA Domain Watch release"
git branch -M main
git remote add origin git@github.com:YOUR-USERNAME/sa-domain-watch.git
git push -u origin main
```

Or, if GitHub CLI is installed and authenticated:

```bash
gh repo create sa-domain-watch --private --source=. --remote=origin --push
```

Consider keeping the target list private if it contains internal contacts, prioritization, or sensitive
monitoring strategy.
