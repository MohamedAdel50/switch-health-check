"""Command line entry point: python -m swhealth --inventory switches.csv"""

from __future__ import annotations

import argparse
import sys

from .collect import InventoryEntry, load_inventory, run_checks
from .report import render_console, write_csv, write_html
from .simulator import default_lab


def build_parser():
    parser = argparse.ArgumentParser(
        prog="swhealth",
        description=(
            "Poll every Cisco and Aruba switch in an inventory over SNMP v2c and "
            "report which switch is down, which ports are down and which ports "
            "have errors."
        ),
    )
    parser.add_argument(
        "--inventory",
        default="inventory.csv",
        help="CSV with columns name,host,vendor,community and optional port (default: inventory.csv)",
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="ignore the inventory and run against the built-in fake network",
    )
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for each reply (default 2)")
    parser.add_argument("--retries", type=int, default=1, help="retries per request (default 1)")
    parser.add_argument("--jobs", type=int, default=8, help="switches polled at once (default 8)")
    parser.add_argument(
        "--reboot-hours",
        type=float,
        default=24.0,
        help="flag a switch whose uptime is under this many hours (default 24)",
    )
    parser.add_argument(
        "--sample-errors",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="re-read error counters after this long to show errors arriving now (default off)",
    )
    parser.add_argument("--csv", metavar="PATH", help="also write a CSV report")
    parser.add_argument("--html", metavar="PATH", help="also write a self-contained HTML report")
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.simulate:
            network = default_lab()
            with network:
                entries = [InventoryEntry(**row) for row in network.entries()]
                run = run_checks(
                    entries,
                    timeout=args.timeout,
                    retries=args.retries,
                    reboot_hours=args.reboot_hours,
                    sample_seconds=args.sample_errors,
                    jobs=args.jobs,
                    inventory_label="the built-in simulator",
                    simulated=True,
                )
        else:
            entries = load_inventory(args.inventory)
            run = run_checks(
                entries,
                timeout=args.timeout,
                retries=args.retries,
                reboot_hours=args.reboot_hours,
                sample_seconds=args.sample_errors,
                jobs=args.jobs,
                inventory_label=args.inventory,
            )
    except (ValueError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty()
    print(render_console(run, color=use_color), end="")
    if args.csv:
        write_csv(args.csv, run)
        print("\nCSV report: %s" % args.csv)
    if args.html:
        write_html(args.html, run)
        print("HTML report: %s" % args.html)
    return 0 if run.healthy else 1


if __name__ == "__main__":
    sys.exit(main())
