"""Answer one question: which switch port and which VLAN is this IP on?

The chain is the one a network engineer does by hand:

  IP -> MAC (ARP)  ->  switch forwarding table  ->  bridge port -> ifIndex
      ->  port name and link state  ->  VLAN and port PVID

Every step can fail, and each failure has its own honest explanation, because
"not found" and "not readable" are different answers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .collect import InventoryEntry, human_duration
from .discover import arp_mac, investigate, oui_vendor
from .snmp import SnmpClient, SnmpError, SnmpTimeout

# BRIDGE-MIB: the older, universal forwarding table.
DOT1D_TP_FDB_ADDRESS = "1.3.6.1.2.1.17.4.3.1.1"
DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
DOT1D_TP_FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
DOT1D_BASE_PORT_IF_INDEX = "1.3.6.1.2.1.17.1.4.1.2"

# Q-BRIDGE-MIB: the same table, split per VLAN, plus VLAN names and port PVIDs.
DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
DOT1Q_TP_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
DOT1Q_VLAN_STATIC_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
DOT1Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"

FDB_STATUS = {1: "other", 2: "invalid", 3: "learned", 4: "self", 5: "management"}


def mac_digits(mac):
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    return digits if len(digits) == 12 else ""


def mac_from_oid_suffix(suffix):
    """dot1dTpFdbTable index is the MAC as six decimal octets: 68.156.1.2.3.4."""
    parts = suffix.split(".")
    if len(parts) != 6:
        return ""
    try:
        octets = [int(part) for part in parts]
    except ValueError:
        return ""
    if any(octet < 0 or octet > 255 for octet in octets):
        return ""
    return "".join("%02X" % octet for octet in octets)


def mac_from_qbridge_suffix(suffix):
    """dot1qTpFdbTable index is vlan.b1.b2.b3.b4.b5.b6 -> (vlan, MAC digits)."""
    parts = suffix.split(".")
    if len(parts) != 7:
        return "", ""
    try:
        vlan = int(parts[0])
        octets = [int(part) for part in parts[1:]]
    except ValueError:
        return "", ""
    if any(octet < 0 or octet > 255 for octet in octets):
        return "", ""
    return vlan, "".join("%02X" % octet for octet in octets)


@dataclass
class PortAnswer:
    """What one switch said about the MAC."""

    switch: str
    host: str
    vendor: str = ""
    mac: str = ""
    bridge_port: str = ""
    if_index: str = ""
    if_name: str = ""
    if_alias: str = ""
    link_up: bool = False
    vlan_id: str = ""
    vlan_name: str = ""
    pvid: str = ""
    status: str = ""
    source: str = ""
    error: str = ""
    readable: bool = True


@dataclass
class WhereResult:
    ip: str
    mac: str = ""
    mac_source: str = ""
    mac_detail: str = ""
    mac_vendor: str = ""
    identity: object = None
    answer: object = None
    checked: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    not_found_reason: str = ""
    simulated: bool = False


def read_fdb(client):
    """{MAC digits: (bridge_port, vlan_id, status)} from Q-BRIDGE, then BRIDGE."""
    table = {}
    try:
        ports = client.walk_column(DOT1Q_TP_FDB_PORT, as_int=True)
    except SnmpError:
        ports = {}
    if ports:
        try:
            statuses = client.walk_column(DOT1Q_TP_FDB_STATUS, as_int=True)
        except SnmpError:
            statuses = {}
        for suffix, bridge_port in ports.items():
            vlan, mac = mac_from_qbridge_suffix(suffix)
            if not mac:
                continue
            table[mac] = (str(bridge_port), str(vlan or ""),
                          FDB_STATUS.get(statuses.get(suffix, 0), ""))
        return table, "Q-BRIDGE dot1qTpFdbTable"

    try:
        ports = client.walk_column(DOT1D_TP_FDB_PORT, as_int=True)
    except SnmpError:
        ports = {}
    try:
        statuses = client.walk_column(DOT1D_TP_FDB_STATUS, as_int=True)
    except SnmpError:
        statuses = {}
    for suffix, bridge_port in ports.items():
        mac = mac_from_oid_suffix(suffix)
        if not mac:
            continue
        table[mac] = (str(bridge_port), "", FDB_STATUS.get(statuses.get(suffix, 0), ""))
    return table, "BRIDGE dot1dTpFdbTable"


def bridge_port_ifindex(client):
    try:
        column = client.walk_column(DOT1D_BASE_PORT_IF_INDEX, as_int=True)
    except SnmpError:
        return {}
    return {str(port): str(ifindex) for port, ifindex in column.items()}


def vlan_names(client):
    try:
        return {str(vlan): name for vlan, name in client.walk_column(DOT1Q_VLAN_STATIC_NAME).items()}
    except SnmpError:
        return {}


def port_pvids(client):
    try:
        column = client.walk_column(DOT1Q_PVID, as_int=True)
    except SnmpError:
        return {}
    return {str(port): str(pvid) for port, pvid in column.items()}


def ask_switch(entry, mac, timeout=2.0, retries=1):
    """Does this switch know where the MAC is? Never raises."""
    answer = PortAnswer(switch=entry.name, host=entry.host, vendor=entry.vendor, mac=mac)
    client = SnmpClient(entry.host, entry.community, entry.port, timeout=timeout, retries=retries)
    try:
        table, source = read_fdb(client)
        answer.source = source
        if not table:
            answer.readable = False
            answer.error = "no forwarding table came back over SNMP"
            return answer
        found = table.get(mac)
        if not found:
            return answer
        bridge_port, vlan_id, status = found
        answer.bridge_port = bridge_port
        answer.vlan_id = vlan_id
        answer.status = status

        if_index = bridge_port_ifindex(client).get(bridge_port, "")
        answer.if_index = if_index
        if if_index:
            try:
                names = client.walk_column("1.3.6.1.2.1.2.2.1.2")
                aliases = client.walk_column("1.3.6.1.2.1.31.1.1.1.18")
                oper = client.walk_column("1.3.6.1.2.1.2.2.1.8", as_int=True)
                answer.if_name = str(names.get(if_index, "") or "")
                answer.if_alias = str(aliases.get(if_index, "") or "")
                answer.link_up = oper.get(if_index) == 1
            except SnmpError:
                pass
        if vlan_id:
            answer.vlan_name = vlan_names(client).get(vlan_id, "")
        pvid = port_pvids(client).get(bridge_port, "")
        if pvid:
            answer.pvid = pvid
        return answer
    except SnmpTimeout as exc:
        answer.readable = False
        answer.error = str(exc)
        return answer
    except SnmpError as exc:
        answer.readable = False
        answer.error = str(exc)
        return answer
    finally:
        client.close()


def router_arp_mac(router_ip, target_ip, community="public", port=161, timeout=2.0, retries=1):
    """Read a router's ARP table over SNMP (ipNetToMediaPhysAddress)."""
    oid = "1.3.6.1.2.1.4.22.1.2"
    client = SnmpClient(router_ip, community, port, timeout=timeout, retries=retries)
    try:
        rows = client.walk(oid, raw=True)
    except SnmpError as exc:
        return "", "router %s: %s" % (router_ip, exc)
    finally:
        client.close()
    for row_oid, _tag, value in rows:  # value is the raw payload bytes
        suffix = row_oid[len(oid) + 1:]
        parts = suffix.split(".")
        if len(parts) != 5:
            continue
        address = ".".join(parts[1:])
        if address != target_ip:
            continue
        if isinstance(value, bytes):
            digits = "".join("%02X" % byte for byte in value)
        else:
            digits = mac_digits(str(value))
        if digits:
            return ":".join(digits[i:i + 2] for i in range(0, 12, 2)), "router %s ARP table" % router_ip
    return "", "router %s ARP table has no entry for %s" % (router_ip, target_ip)


def where(ip, entries, router=None, router_community="public", mac_override="", timeout=2.0,
          retries=1, port_timeout=0.6, simulate=False, identify_device=True):
    """Resolve an IP to switch, port and VLAN, with the evidence."""
    result = WhereResult(ip=ip, simulated=simulate)

    if mac_override:
        result.mac = ":".join(mac_override.upper()[i:i + 2] for i in range(0, 12, 2))
        result.mac_source = "the simulator"
        result.mac_detail = "simulated MAC address"
    elif router:
        # If the router is also in the switch inventory, use its port and
        # community from there; otherwise assume the standard port.
        router_port = 161
        community = router_community
        for entry in entries:
            if entry.host == router:
                router_port = entry.port
                if router_community == "public":
                    community = entry.community
                break
        mac, detail = router_arp_mac(
            router, ip, community, port=router_port, timeout=timeout, retries=retries
        )
        result.mac_source = "the router's ARP table (%s)" % router if mac else ""
        result.mac_detail = detail
        if mac:
            result.mac = mac
    if not result.mac:
        mac, detail = arp_mac(ip)
        if mac:
            result.mac = mac
            result.mac_source = "the local ARP table"
            result.mac_detail = detail
        elif not result.mac_detail:
            result.mac_detail = detail

    if result.mac:
        vendor, prefix = oui_vendor(result.mac)
        result.mac_vendor = vendor or ""
        result.mac_prefix = prefix
    else:
        result.mac_prefix = ""

    if identify_device:
        result.identity = investigate(
            InventoryEntry(name=ip, host=ip, community="public"),
            timeout=timeout, retries=retries, port_timeout=port_timeout, simulate=simulate,
        )

    if not result.mac:
        result.not_found_reason = (
            "no MAC address for %s: %s" % (ip, result.mac_detail or "not in any ARP table")
        )
        return result

    digits = mac_digits(result.mac)
    for entry in entries:
        answer = ask_switch(entry, digits, timeout=timeout, retries=retries)
        result.checked.append(answer)
        if not answer.readable:
            result.errors.append("%s: %s" % (entry.name, answer.error))
            continue
        if answer.bridge_port:
            result.answer = answer
            return result

    readable = [answer for answer in result.checked if answer.readable]
    if not readable:
        result.not_found_reason = (
            "the MAC is known but no switch could be read over SNMP, so the port is unknown"
        )
    else:
        result.not_found_reason = (
            "the MAC %s is not in the forwarding table of any readable switch (%d checked). "
            "That happens when the device is behind an unmanaged switch or a wireless access "
            "point, when the entry has aged out (usually five minutes), or when the device is "
            "on a VLAN that the switch cannot be read for."
            % (result.mac, len(readable))
        )
    return result
