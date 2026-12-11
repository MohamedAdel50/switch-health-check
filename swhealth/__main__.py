"""Command line entry point: python -m swhealth --inventory switches.csv"""

from __future__ import annotations

import argparse
import sys

from .collect import InventoryEntry, load_inventory, run_checks
from .report import (
    render_console,
    render_lookup,
    render_preflight,
    render_where,
    write_csv,
    write_html,
)
from .discover import investigate
from .trace import preflight, where
from .simulator import LookupLab, default_lab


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


def build_lookup_parser():
    parser = argparse.ArgumentParser(
        prog="swhealth lookup",
        description=(
            "Look up one device: name, vendor, model, serial number, location, uptime "
            "and every interface with its state and counters."
        ),
    )
    parser.add_argument("ip", help="address of the device, or a simulated device name with --simulate")
    parser.add_argument("--community", default="public", help="SNMP read-only community (default public)")
    parser.add_argument("--port", type=int, default=161, help="SNMP port (default 161)")
    parser.add_argument(
        "--platform",
        "--vendor",
        dest="vendor",
        default="",
        help="platform to assume when sysDescr does not say: cisco, aruba-procurve or aruba-cx",
    )
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for each reply (default 2)")
    parser.add_argument("--retries", type=int, default=1, help="retries per request (default 1)")
    parser.add_argument(
        "--sample-errors",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="re-read error counters after this long to show errors arriving now (default off)",
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="look up a device on the built-in fake network, by name (for example CORE-SW1)",
    )
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    return parser


def run_lookup(argv):
    args = build_lookup_parser().parse_args(argv)
    simulated = False
    entry = InventoryEntry(
        name=args.ip,
        host=args.ip,
        platform=args.vendor,
        community=args.community,
        port=args.port,
    )

    if args.simulate:
        network = default_lab()
        switch_names = [switch.name for switch in network.switches]
        if any(name.lower() == args.ip.lower() for name in switch_names):
            with network:
                row = [row for row in network.entries() if row["name"].lower() == args.ip.lower()][0]
                entry = InventoryEntry(**row)
                info = investigate(
                    entry,
                    timeout=args.timeout,
                    retries=args.retries,
                    sample_seconds=args.sample_errors,
                    simulate=True,
                )
        else:
            lab = LookupLab()
            with lab:
                if args.ip not in lab.targets:
                    print(
                        "error: no simulated device called %r. Try one of: %s"
                        % (args.ip, ", ".join(switch_names + lab.names())),
                        file=sys.stderr,
                    )
                    return 2
                target = lab.targets[args.ip]
                entry = InventoryEntry(
                    name=args.ip, host=target["host"], platform=args.vendor,
                    community=args.community, port=args.port,
                )
                info = investigate(
                    entry,
                    timeout=args.timeout,
                    retries=args.retries,
                    sample_seconds=args.sample_errors,
                    port_map=target["port_map"],
                    simulate=True,
                )
        simulated = True
    else:
        info = investigate(
            entry,
            timeout=args.timeout,
            retries=args.retries,
            sample_seconds=args.sample_errors,
        )

    use_color = not args.no_color and sys.stdout.isatty()
    print(render_lookup(info, color=use_color, simulated=simulated), end="")
    return 0 if (info.reachable or info.open_ports or info.alive) else 1


def build_where_parser():
    parser = argparse.ArgumentParser(
        prog="swhealth where",
        description=(
            "Answer one question: which switch port and which VLAN is this IP on, "
            "and what is the device."
        ),
    )
    parser.add_argument("ip", help="the address to trace, or a simulated device name with --simulate")
    parser.add_argument("--inventory", default="inventory.csv", help="switch list (default inventory.csv)")
    parser.add_argument("--router", default="", help="router IP to read the ARP table from, for another subnet")
    parser.add_argument("--router-community", default="public", help="SNMP community for the router")
    parser.add_argument("--community", default="public", help="SNMP community for the target device")
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds per SNMP reply (default 2)")
    parser.add_argument("--retries", type=int, default=1, help="retries per request (default 1)")
    parser.add_argument("--simulate", action="store_true", help="use the built-in fake network")
    parser.add_argument(
        "--vendor-fdb-oid",
        default="",
        help="vendor forwarding-table OID to try when the standard tables come back empty",
    )
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    return parser


def build_preflight_parser():
    parser = argparse.ArgumentParser(
        prog="swhealth preflight",
        description="Check every switch in the inventory: reachable, SNMP readable, tables readable.",
    )
    parser.add_argument("--inventory", default="inventory.csv", help="switch list (default inventory.csv)")
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds per SNMP reply (default 2)")
    parser.add_argument("--retries", type=int, default=1, help="retries per request (default 1)")
    parser.add_argument("--jobs", type=int, default=8, help="switches checked at once (default 8)")
    parser.add_argument(
        "--vendor-fdb-oid",
        default="",
        help="vendor forwarding-table OID to try when the standard tables come back empty",
    )
    parser.add_argument("--simulate", action="store_true", help="use the built-in fake network")
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    return parser


def run_preflight(argv):
    args = build_preflight_parser().parse_args(argv)
    if args.simulate:
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            rows = preflight(entries, timeout=0.4, retries=0, jobs=args.jobs)
        label = "the built-in simulator"
    else:
        try:
            entries = load_inventory(args.inventory)
        except (ValueError, OSError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        rows = preflight(
            entries, timeout=args.timeout, retries=args.retries,
            vendor_fdb_oid=args.vendor_fdb_oid, jobs=args.jobs,
        )
        label = args.inventory
    use_color = not args.no_color and sys.stdout.isatty()
    print(render_preflight(rows, inventory=label, color=use_color), end="")
    return 0 if all(row.verdict == "OK" for row in rows) else 1


def run_where(argv):
    args = build_where_parser().parse_args(argv)
    simulated = False
    if args.simulate:
        network = default_lab()
        lab = LookupLab()
        names = [switch.name for switch in network.switches] + lab.names()
        with network, lab:
            if args.ip in lab.targets:
                target = lab.targets[args.ip]
                identity = investigate(
                    InventoryEntry(name=args.ip, host=target["host"]),
                    timeout=0.4, retries=0, port_map=target["port_map"], simulate=True,
                )
                entries = [InventoryEntry(**row) for row in network.entries()]
                result = where(
                    "10.6.120.156", entries, mac_override="4419B61A2B3C",
                    timeout=0.5, retries=0, simulate=True, identify_device=False,
                )
                result.identity = identity
                result.ip = args.ip
            elif any(switch.name.lower() == args.ip.lower() for switch in network.switches):
                entries = [InventoryEntry(**row) for row in network.entries()]
                target = [switch for switch in network.switches if switch.name.lower() == args.ip.lower()][0]
                result = where(
                    args.ip, entries, mac_override="001B78ABCDEF", timeout=0.5, retries=0,
                    simulate=True, identify_device=False,
                )
                result.identity = investigate(
                    InventoryEntry(**[row for row in network.entries() if row["name"] == target.name][0]),
                    timeout=0.4, retries=0, simulate=True, port_map={},
                )
            else:
                print("error: no simulated device called %r. Try one of: %s"
                      % (args.ip, ", ".join(names)), file=sys.stderr)
                return 2
        simulated = True
    else:
        try:
            entries = load_inventory(args.inventory)
        except (ValueError, OSError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        result = where(
            args.ip, entries,
            router=args.router or None,
            router_community=args.router_community,
            timeout=args.timeout, retries=args.retries,
            vendor_fdb_oid=args.vendor_fdb_oid,
        )

    use_color = not args.no_color and sys.stdout.isatty()
    print(render_where(result, color=use_color), end="")
    return 0 if result.answer is not None else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "lookup":
        return run_lookup(argv[1:])
    if argv and argv[0] == "where":
        return run_where(argv[1:])
    if argv and argv[0] == "preflight":
        return run_preflight(argv[1:])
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
