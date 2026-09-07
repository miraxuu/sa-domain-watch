from __future__ import annotations

import argparse
from pathlib import Path

from .config import load_settings
from .reporting import print_summary, write_reports
from .scanner import scan_targets
from .state import load_state, save_state
from .targets import load_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sa-domain-watch",
        description="Defensive TLD-swap monitor for .sa websites.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan configured targets")
    scan.add_argument("--config", default="config.toml", help="path to TOML config")
    scan.add_argument(
        "--fail-on-new",
        action="store_true",
        help="exit with code 2 when a newly observed candidate is found",
    )
    scan.add_argument(
        "--no-save-state",
        action="store_true",
        help="do not update persistent state after this run",
    )
    return parser


def run_scan(args: argparse.Namespace) -> int:
    settings = load_settings(Path(args.config))
    targets = load_targets(settings.targets_file, settings.protected_tld)
    previous = load_state(settings.state_file)
    results, next_state = scan_targets(targets, settings, previous)
    json_path, csv_path = write_reports(results, settings.reports_dir)
    if not args.no_save_state:
        save_state(settings.state_file, next_state)
    print_summary(results, json_path, csv_path)

    if args.fail_on_new and any(r.is_new for r in results):
        return 2
    return 0


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "scan":
        raise SystemExit(run_scan(args))
    raise SystemExit(1)


if __name__ == "__main__":
    main()
