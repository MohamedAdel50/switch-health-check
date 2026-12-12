"""Turning a run into something a person can read: console, CSV and HTML."""

from __future__ import annotations

import csv
import html
import os
from datetime import datetime

from .collect import human_duration

RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
GREY = "\033[90m"


def _paint(text, code, color):
    return "%s%s%s" % (code, text, RESET) if color else text


def _security_label(run):
    """What to say about the credentials in the header: never the secret itself."""
    kinds = set()
    for switch in getattr(run, "switches", []):
        label = getattr(switch, "credential_label", "") or ""
        if "authPriv" in label:
            kinds.add("SNMPv3 authPriv")
        elif "authNoPriv" in label:
            kinds.add("SNMPv3 authNoPriv")
        elif "noAuthNoPriv" in label:
            kinds.add("SNMPv3 noAuthNoPriv")
        elif "v2c" in label:
            kinds.add("v2c (last resort)")
    if not kinds:
        return "read-only SNMP"
    if len(kinds) == 1:
        return kinds.pop()
    return "mixed: " + ", ".join(sorted(kinds))


def _stamp(moment):
    return moment.strftime("%Y-%m-%d %H:%M")


def _attention_lines(run, color):
    lines = []
    for switch in run.unreachable:
        lines.append(
            "  %s %-14s unreachable - %s"
            % (_paint("[!]", RED, color), switch.name, switch.error or "no answer")
        )
    for switch, port in run.link_down:
        detail = "admin %s, oper %s" % (port.admin, port.oper)
        lines.append(
            "  %s %-14s %-22s link down (%s)%s"
            % (
                _paint("[!]", RED, color),
                switch.name,
                port.name,
                detail,
                _alias(port),
            )
        )
    for switch, port in run.climbing_ports:
        lines.append(
            "  %s %-14s %-22s %d new errors in %gs%s"
            % (
                _paint("[!]", RED, color),
                switch.name,
                port.name,
                port.errors_in_sample,
                switch.sample_seconds,
                _alias(port),
            )
        )
    for switch, port in run.error_ports:
        if port.errors_in_sample:
            continue
        lines.append(
            "  %s %-14s %-22s %d errors counted since last clear (in %d / out %d)%s"
            % (
                _paint("[!]", YELLOW, color),
                switch.name,
                port.name,
                port.total_errors,
                port.in_errors,
                port.out_errors,
                _alias(port),
            )
        )
    for switch in run.rebooted:
        lines.append(
            "  %s %-14s rebooted - uptime %s"
            % (_paint("[!]", YELLOW, color), switch.name, human_duration(switch.uptime_seconds))
        )
    return lines


def _alias(port):
    return "  (%s)" % port.alias if port.alias else ""


def render_console(run, color=False):
    """The report he reads on the laptop. ASCII only, so Windows is safe."""
    color = bool(color)
    lines = []
    header = "Switch health check - %d switch(es) from %s" % (
        len(run.switches),
        run.inventory or "inventory",
    )
    lines.append(_paint(header, BOLD, color))
    lines.append(
        "%s   timeout %gs   retries %d   %s"
        % (_stamp(run.started_at), run.timeout, run.retries, _security_label(run))
    )
    if run.simulated:
        lines.append(
            _paint(
                "SIMULATOR RUN - every device below is fake, nothing on the network was touched",
                YELLOW,
                color,
            )
        )
    lines.append("")

    attention = _attention_lines(run, color)
    if attention:
        lines.append(_paint("NEEDS ATTENTION (%d)" % len(attention), BOLD, color))
        lines.extend(attention)
    else:
        lines.append(_paint("NEEDS ATTENTION (0) - nothing broken", GREEN, color))
    lines.append("")

    lines.append(_paint("SUMMARY", BOLD, color))
    lines.append(
        "  switches   %d in the inventory, %d answered, %d did not"
        % (len(run.switches), len(run.reachable), len(run.unreachable))
    )
    lines.append(
        "  ports      %d physical, %d up, %d link down, %d disabled"
        % (run.total_ports, run.up_port_count, len(run.link_down), len(run.disabled_ports))
    )
    lines.append(
        "  errors     %d port(s) with error counters, %d climbing right now"
        % (len(run.error_ports), len(run.climbing_ports))
    )
    lines.append("  reboots    %d switch(es) up less than a day" % len(run.rebooted))
    lines.append("  run took   %.1fs" % run.duration)
    lines.append("")

    for switch in run.switches:
        lines.extend(_switch_block(switch, color))
        lines.append("")

    verdict = "no problems found" if run.healthy else "%d problem(s) to fix" % run.problem_count
    lines.append(_paint(verdict.upper(), GREEN if run.healthy else RED, color))
    return "\n".join(lines).rstrip() + "\n"


def _switch_block(switch, color):
    lines = []
    title = "%s   %s   %s" % (switch.name, switch.address, switch.vendor)
    if not switch.reachable:
        lines.append(_paint(title, RED, color))
        lines.append("  did not answer: %s" % (switch.error or "no response"))
        return lines
    lines.append(_paint(title, BOLD, color))
    detail = "  "
    if switch.model:
        detail += switch.model + " - "
    detail += switch.sys_location or "no location set"
    lines.append(detail)
    summary = "  uptime %s   ports %d/%d up   %d disabled" % (
        human_duration(switch.uptime_seconds),
        len(switch.up_ports),
        len(switch.physical_ports),
        len(switch.disabled_ports),
    )
    if switch.sys_name and switch.sys_name != switch.name:
        summary += "   sysName %s" % switch.sys_name
    lines.append(summary)
    if switch.rebooted:
        lines.append(_paint("  ** rebooted less than a day ago **", YELLOW, color))
    for note in switch.notes:
        lines.append("  note: %s" % note)
    if not switch.ports:
        return lines

    lines.append("")
    header = "  %-22s %-24s %-6s %-9s %-6s %s" % (
        "PORT",
        "ALIAS",
        "ADMIN",
        "OPER",
        "SPEED",
        "ERRORS in/out",
    )
    lines.append(_paint(header, GREY, color))
    ordered = sorted(
        switch.ports,
        key=lambda port: (
            0 if port.state == "link down" else 1 if port.errors_in_sample else 2
            if port.total_errors else 3 if port.state == "disabled" else 4,
            port.index,
        ),
    )
    for port in ordered:
        oper = port.oper
        row = "  %-22s %-24s %-6s %-9s %-6s %d/%d" % (
            port.name[:22],
            (port.alias or "-")[:24],
            port.admin,
            oper,
            port.speed_label,
            port.in_errors,
            port.out_errors,
        )
        if port.state == "link down":
            row = _paint(row, RED, color)
        elif port.errors_in_sample:
            row = _paint(row, RED, color)
        elif port.total_errors:
            row = _paint(row, YELLOW, color)
        elif port.state == "disabled":
            row = _paint(row, GREY, color)
        lines.append(row)
        if port.errors_in_sample:
            lines.append(
                _paint(
                    "  %-22s %d new errors in %gs on this port"
                    % ("", port.errors_in_sample, switch.sample_seconds),
                    RED,
                    color,
                )
            )
    return lines


def render_lookup(info, color=False, simulated=False):
    """Everything known about one address, ending in one conclusion line."""
    color = bool(color)
    simulated = simulated or bool(getattr(info, "simulated", False))
    lines = []
    lines.append(_paint("Device lookup - %s  %s" % (info.name, info.address), BOLD, color))
    lines.append("%s   read-only   short TCP timeouts" % _stamp(datetime.now()))
    if simulated:
        lines.append(
            _paint(
                "SIMULATOR RUN - this device is fake and its ports are simulated on this machine",
                YELLOW,
                color,
            )
        )
    lines.append("")

    def field(label, value, note=""):
        row = "  %-13s %s" % (label, value if value else "-")
        if note:
            row = "%-58s %s" % (row, note)
        lines.append(row)

    alive = info.alive
    alive_text = "yes" if alive is True else "no" if alive is False else "could not tell"
    field("alive", "%s (%s)" % (alive_text, info.alive_detail or "no detail"))
    if info.mac:
        vendor = info.mac_vendor or "vendor unknown"
        field("MAC", info.mac, "%s (prefix %s) - %s" % (vendor, info.mac_prefix, info.mac_detail))
    else:
        field("MAC", "not in the ARP table", info.mac_detail)
    if info.open_ports:
        field("open ports", ", ".join(str(port) for port in info.open_ports))
    else:
        field("open ports", "none of the usual ones")
    for port in sorted(info.http):
        entry = info.http[port]
        if entry.get("error"):
            field("http :%d" % port, "no readable page", entry["error"][:60])
        else:
            title = entry.get("title") or "no title"
            field(
                "http :%d" % port,
                "HTTP %s" % entry.get("status"),
                'Server: %s   title "%s"' % (entry.get("server") or "-", title),
            )
    field("SNMP", "answered" if info.reachable else "no answer (%s)" % (info.error or "silent"))
    lines.append("")

    if info.reachable:
        field("sysName", info.sys_name or "-")
        field("vendor", info.vendor or "-", info.vendor_source)
        field("model", info.model, info.model_source)
        field("serial", info.serial, info.serial_source)
        field("location", info.sys_location or "not set")
        field("uptime", human_duration(info.uptime_seconds))
        if info.hardware_rev:
            field("hardware rev", info.hardware_rev)
        if info.software_rev:
            field("software rev", info.software_rev)
        if info.rebooted:
            lines.append(_paint("  ** this device restarted less than a day ago **", YELLOW, color))
        for note in info.notes:
            lines.append("  note: %s" % note)
        if info.sys_descr:
            descr = info.sys_descr
            lines.append("  %-13s %s" % ("sysDescr", descr[:96]))
            while len(descr) > 96:
                descr = descr[96:]
                lines.append("  %-13s %s" % ("", descr[:96]))
        lines.append("")

    if info.ports:
        lines.append(
            _paint(
                "INTERFACES (%d physical, %d up, %d link down, %d with errors)"
                % (
                    len(info.physical_ports),
                    len(info.up_ports),
                    len(info.link_down_ports),
                    len(info.error_ports),
                ),
                BOLD,
                color,
            )
        )
        header = "  %-22s %-22s %-6s %-9s %-6s %-14s %-14s %s" % (
            "PORT", "ALIAS", "ADMIN", "OPER", "SPEED",
            "ERRORS in/out", "DISCARDS in/out", "STATE",
        )
        lines.append(_paint(header, GREY, color))
        ordered = sorted(
            info.ports,
            key=lambda port: (
                0 if port.state == "link down" else 1 if port.errors_in_sample else 2
                if port.total_errors else 3 if port.state == "disabled" else 4,
                port.index,
            ),
        )
        for port in ordered:
            row = "  %-22s %-22s %-6s %-9s %-6s %-14s %-14s %s" % (
                port.name[:22],
                (port.alias or "-")[:22],
                port.admin,
                port.oper,
                port.speed_label,
                "%d/%d" % (port.in_errors, port.out_errors),
                "%d/%d" % (port.in_discards, port.out_discards),
                port.state,
            )
            if port.state == "link down" or port.errors_in_sample:
                row = _paint(row, RED, color)
            elif port.total_errors:
                row = _paint(row, YELLOW, color)
            elif port.state == "disabled":
                row = _paint(row, GREY, color)
            lines.append(row)
        lines.append("")

    verdict = info.verdict or {"type": "unidentified", "confidence": "thin", "reasons": []}
    good = verdict["type"] != "unidentified"
    lines.append(_paint("CONCLUSION", BOLD, color))
    lines.append(
        _paint(
            "  %s (%s)" % (verdict["type"], verdict["confidence"]),
            GREEN if good and verdict["confidence"] == "strong" else YELLOW if good else GREY,
            color,
        )
    )
    for reason in verdict["reasons"]:
        lines.append("   - %s" % reason)
    if not good:
        lines.append("   nothing here is specific enough to name the device.")
    return "\n".join(lines).rstrip() + "\n"


def render_where(result, color=False):
    """The answer he asked for first, the evidence under it."""
    color = bool(color)
    identity = result.identity
    verdict = (identity.verdict if identity else {}) or {}
    kind = verdict.get("type", "unidentified")
    confidence = verdict.get("confidence", "thin")
    answer = result.answer
    lines = []
    lines.append(
        _paint("%s is %s" % (result.ip, kind), BOLD, color)
        + ("   (%s)" % confidence if kind != "unidentified" else "")
    )
    if result.simulated:
        lines.append(
            _paint("SIMULATOR RUN - the device and the switches here are all fake", YELLOW, color)
        )
    lines.append("")

    def field(label, value, note=""):
        row = "  %-11s %s" % (label, value)
        if note:
            row = "%-52s %s" % (row, note)
        lines.append(row)

    if identity is not None:
        serial = identity.serial
        field("serial", serial, "" if serial == "not reported" else identity.serial_source)
        if identity.model and identity.model != "not reported":
            field("model", identity.model, identity.model_source)
    if answer is not None:
        link = "link up" if answer.link_up else "link down"
        port = answer.if_name or ("ifIndex %s" % answer.if_index if answer.if_index else "?")
        note = ('"%s"' % answer.if_alias) if answer.if_alias else ""
        field("on", "%s port %s (%s)" % (answer.switch, port, link), note)
        if answer.vlan_id:
            vlan = "VLAN %s" % answer.vlan_id
            if answer.vlan_name:
                vlan += " %s" % answer.vlan_name
            pvid = "   (port PVID %s)" % answer.pvid if answer.pvid else ""
            field("VLAN", vlan + pvid)
        field("bridge", "port %s, %s" % (answer.bridge_port, answer.status or "learned"),
              answer.source)
    else:
        field("on", "not found in any switch forwarding table")
    if result.mac:
        field("MAC", result.mac, "%s - %s" % (result.mac_vendor or "vendor unknown", result.mac_source))
    else:
        field("MAC", "unknown", result.mac_detail)
    if identity is not None and identity.open_ports:
        field("open ports", ", ".join(str(port) for port in identity.open_ports))
    lines.append("")

    lines.append(_paint("EVIDENCE", BOLD, color))
    for reason in verdict.get("reasons", []):
        lines.append("   - %s" % reason)
    if answer is not None:
        lines.append(
            "   - MAC %s is in %s's forwarding table on bridge port %s%s"
            % (
                answer.mac,
                answer.switch,
                answer.bridge_port,
                (", VLAN %s" % answer.vlan_id) if answer.vlan_id else "",
            )
        )
    elif result.mac:
        lines.append("   - MAC %s was not found on the switches that answered" % result.mac)
    if result.not_found_reason:
        lines.append("")
        lines.append(_paint("WHY NOT FOUND", BOLD, color))
        for chunk in _wrap(result.not_found_reason, 96):
            lines.append("  %s" % chunk)
    if result.errors:
        lines.append("")
        lines.append(_paint("SWITCHES THAT COULD NOT BE READ", BOLD, color))
        for error in result.errors:
            lines.append("   - %s" % error)
    if identity is not None and kind == "unidentified":
        lines.append("")
        lines.append("  Nothing here identifies the device. The report says unidentified")
        lines.append("  rather than guessing.")
    return "\n".join(lines).rstrip() + "\n"


def _wrap(text, width):
    words = str(text).split()
    lines = []
    current = ""
    for word in words:
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def render_preflight(rows, inventory="inventory.csv", color=False):
    """One short line per switch: can the tool reach it and read its tables."""
    color = bool(color)
    lines = []
    lines.append(_paint("Preflight - %d switch(es) from %s" % (len(rows), inventory), BOLD, color))
    lines.append("%s   read-only SNMP" % _stamp(datetime.now()))
    lines.append("")
    ok = warn = fail = 0
    for row in rows:
        if row.verdict == "OK":
            ok += 1
            tag = _paint("OK  ", GREEN, color)
        elif row.verdict == "WARN":
            warn += 1
            tag = _paint("WARN", YELLOW, color)
        else:
            fail += 1
            tag = _paint("FAIL", RED, color)
        detail = row.fdb_table if row.verdict == "OK" else (row.error or "")
        lines.append(
            "  %s  %-14s %-16s %-30s %s"
            % (tag, row.name, row.host, row.platform_label, detail)
        )
    lines.append("")
    lines.append(
        "%d OK, %d warning, %d failed"
        % (ok, warn, fail)
    )
    if fail:
        lines.append("")
        lines.append("A failed switch cannot be read: check the credentials (the SNMPv3 user")
        lines.append("and passphrases, or a v2c community if that switch is on the last-resort")
        lines.append("path), whether the switch allows SNMP from this laptop, and that it is")
        lines.append("up. Wrong credentials look exactly like a dead switch.")
    if warn:
        lines.append("A warning means SNMP answers but the forwarding table did not, so `where`")
        lines.append("cannot find ports on that switch.")
    return "\n".join(lines).rstrip() + "\n"


CSV_COLUMNS = [
    "switch",
    "host",
    "vendor",
    "reachable",
    "error",
    "sys_name",
    "model",
    "location",
    "uptime",
    "port",
    "alias",
    "if_type",
    "admin",
    "oper",
    "state",
    "speed_mbps",
    "in_errors",
    "out_errors",
    "in_discards",
    "out_discards",
    "errors_in_sample",
    "needs_attention",
]


def write_csv(path, run):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for switch in run.switches:
            base = {
                "switch": switch.name,
                "host": switch.address,
                "vendor": switch.vendor,
                "reachable": "yes" if switch.reachable else "no",
                "error": switch.error,
                "sys_name": switch.sys_name,
                "model": switch.model,
                "location": switch.sys_location,
                "uptime": human_duration(switch.uptime_seconds) if switch.reachable else "",
            }
            if not switch.ports:
                writer.writerow(base)
                continue
            for port in switch.ports:
                row = dict(base)
                row.update(
                    {
                        "port": port.name,
                        "alias": port.alias,
                        "if_type": port.type_name,
                        "admin": port.admin,
                        "oper": port.oper,
                        "state": port.state,
                        "speed_mbps": port.speed_mbps,
                        "in_errors": port.in_errors,
                        "out_errors": port.out_errors,
                        "in_discards": port.in_discards,
                        "out_discards": port.out_discards,
                        "errors_in_sample": port.errors_in_sample,
                        "needs_attention": "yes" if port.needs_attention else "no",
                    }
                )
                writer.writerow(row)
    return path


STYLE = """
:root {
  --bg: #0a1120; --panel: #111d31; --panel-2: #16243c; --line: #24374f;
  --text: #e8eef7; --muted: #93a4bd; --good: #22c55e; --warn: #f59e0b;
  --bad: #ef4444; --accent: #38bdf8;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
  font-size: 15px; line-height: 1.45; }
.wrap { max-width: 1100px; margin: 0 auto; padding: 28px 18px 60px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 0 0 2px; }
.meta { color: var(--muted); font-size: 13px; }
.banner { margin: 16px 0 0; padding: 10px 14px; border-radius: 10px;
  background: rgba(245,158,11,.12); border: 1px solid rgba(245,158,11,.45);
  color: #fde68a; font-size: 13px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px; margin: 22px 0; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }
.card .n { font-size: 26px; font-weight: 700; }
.card .l { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
.bad .n { color: var(--bad); } .warn .n { color: var(--warn); } .good .n { color: var(--good); }
section.sw { background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
  padding: 16px 18px; margin: 0 0 16px; }
.sw-head { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: baseline; }
.pill { font-size: 11px; padding: 2px 9px; border-radius: 999px; border: 1px solid var(--line);
  color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.pill.bad { color: #fecaca; border-color: rgba(239,68,68,.6); background: rgba(239,68,68,.12); }
.pill.warn { color: #fde68a; border-color: rgba(245,158,11,.6); background: rgba(245,158,11,.12); }
.pill.good { color: #bbf7d0; border-color: rgba(34,197,94,.5); background: rgba(34,197,94,.1); }
table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13.5px; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid rgba(36,55,79,.7); }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase;
  letter-spacing: .04em; }
tr.down td { background: rgba(239,68,68,.1); }
tr.err td { background: rgba(245,158,11,.09); }
tr.off td { color: var(--muted); }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
.empty { color: var(--muted); font-style: italic; margin-top: 10px; }
footer { color: var(--muted); font-size: 12px; margin-top: 30px; border-top: 1px solid var(--line);
  padding-top: 14px; }
"""


def _badge(switch):
    if not switch.reachable:
        return '<span class="pill bad">unreachable</span>'
    if switch.link_down_ports:
        return '<span class="pill bad">link down</span>'
    if switch.error_ports or switch.rebooted:
        return '<span class="pill warn">check</span>'
    return '<span class="pill good">ok</span>'


def _port_rows(switch):
    rows = []
    ordered = sorted(
        switch.ports,
        key=lambda port: (
            0 if port.state == "link down" else 1 if port.errors_in_sample else 2
            if port.total_errors else 3 if port.state == "disabled" else 4,
            port.index,
        ),
    )
    for port in ordered:
        css = ""
        if port.state == "link down":
            css = ' class="down"'
        elif port.errors_in_sample or port.total_errors:
            css = ' class="err"'
        elif port.state == "disabled":
            css = ' class="off"'
        errors = "%d / %d" % (port.in_errors, port.out_errors)
        if port.errors_in_sample:
            errors += " (+%d now)" % port.errors_in_sample
        rows.append(
            "<tr%s><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            '<td class="num">%s</td><td class="num">%s</td></tr>'
            % (
                css,
                html.escape(port.name),
                html.escape(port.alias or "-"),
                html.escape(port.admin),
                html.escape(port.state),
                html.escape(port.speed_label),
                html.escape(errors),
                port.errors_in_sample or port.total_errors,
            )
        )
    return "\n".join(rows)


def write_html(path, run, title="Switch health report"):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append("<title>%s</title>" % html.escape(title))
    parts.append("<style>%s</style></head><body><div class=\"wrap\">" % STYLE)
    parts.append("<h1>%s</h1>" % html.escape(title))
    parts.append(
        '<div class="meta">%s &middot; %d switch(es) from %s &middot; %s &middot; timeout %gs, %d retr%s</div>'
        % (
            html.escape(_stamp(run.started_at)),
            len(run.switches),
            html.escape(run.inventory or "inventory"),
            html.escape(_security_label(run)),
            run.timeout,
            run.retries,
            "y" if run.retries == 1 else "ies",
        )
    )
    if run.simulated:
        parts.append(
            '<div class="banner">Simulated run: every switch in this report is fake. '
            "It was produced by the built-in simulator so the report can be seen and "
            "checked without touching a real network.</div>"
        )
    cards = [
        ("good" if not run.unreachable else "bad", len(run.reachable), "answered"),
        ("bad" if run.unreachable else "good", len(run.unreachable), "no answer"),
        ("bad" if run.link_down else "good", len(run.link_down), "ports link down"),
        ("warn" if run.error_ports else "good", len(run.error_ports), "ports with errors"),
        ("good", len(run.disabled_ports), "ports disabled"),
        ("warn" if run.rebooted else "good", len(run.rebooted), "recent reboots"),
    ]
    parts.append('<div class="cards">')
    for css, number, label in cards:
        parts.append(
            '<div class="card %s"><div class="n">%s</div><div class="l">%s</div></div>'
            % (css, number, html.escape(label))
        )
    parts.append("</div>")

    for switch in run.switches:
        parts.append('<section class="sw">')
        parts.append('<div class="sw-head"><h2>%s</h2>%s' % (html.escape(switch.name), _badge(switch)))
        parts.append('<span class="meta">%s &middot; %s</span></div>' % (
            html.escape(switch.address), html.escape(switch.vendor)))
        if not switch.reachable:
            parts.append(
                '<p class="empty">Did not answer: %s</p>' % html.escape(switch.error or "no response")
            )
            parts.append("</section>")
            continue
        meta = []
        if switch.model:
            meta.append(html.escape(switch.model))
        meta.append(html.escape(switch.sys_location or "no location set"))
        meta.append("uptime " + html.escape(human_duration(switch.uptime_seconds)))
        meta.append("%d of %d physical ports up" % (len(switch.up_ports), len(switch.physical_ports)))
        parts.append('<div class="meta">%s</div>' % " &middot; ".join(meta))
        if switch.rebooted:
            parts.append(
                '<div class="banner" style="margin-top:10px">Up for only %s: this switch restarted recently.</div>'
                % html.escape(human_duration(switch.uptime_seconds))
            )
        for note in switch.notes:
            parts.append('<div class="meta">note: %s</div>' % html.escape(note))
        if switch.ports:
            parts.append("<table><thead><tr><th>Port</th><th>Alias</th><th>Admin</th>"
                         "<th>State</th><th>Speed</th><th>Errors in / out</th>"
                         "<th>Total</th></tr></thead><tbody>")
            parts.append(_port_rows(switch))
            parts.append("</tbody></table>")
        else:
            parts.append('<p class="empty">No interface table returned.</p>')
        parts.append("</section>")

    parts.append(
        "<footer>Generated by switch-health-check on %s in %.1fs. "
        "Port counters are totals since the switch last cleared them; only the "
        "sample column shows what is happening right now. "
        "Built for hotel IT by Eng. Mohamed Adel.</footer>"
        % (html.escape(datetime.now().strftime("%Y-%m-%d %H:%M")), run.duration)
    )
    parts.append("</div></body></html>")
    text = "\n".join(parts)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path
