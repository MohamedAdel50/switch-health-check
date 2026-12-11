"""A fake SNMP network, so the tool can be run and tested with no hardware.

Each simulated switch is a real UDP socket on 127.0.0.1 that answers SNMP v2c
the way a switch does: GET, GETNEXT and GETBULK against a table of OIDs, and
silence when the community string is wrong. The polling code that talks to it
is the same code that talks to a real switch, so the tests exercise the real
path and not a mock.

`default_lab()` builds a property that looks like a hotel: a healthy core
switch, a floor switch with a dead port, a disabled port and a port eating
errors, a switch that rebooted minutes ago, and a switch that does not answer
at all.
"""

from __future__ import annotations

import bisect
import socket
import threading
import time

from .snmp import (
    PDU_GET,
    PDU_GETBULK,
    PDU_GETNEXT,
    PDU_RESPONSE,
    TAG_END_OF_MIB,
    TAG_GAUGE32,
    TAG_INTEGER,
    TAG_NO_SUCH_OBJECT,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    TAG_TIMETICKS,
    decode_int,
    decode_oid,
    encode_int,
    encode_oid,
    encode_uint,
    oid_key,
    read_tlv,
    tlv,
)

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

ADMIN_UP, ADMIN_DOWN = 1, 2
OPER_UP, OPER_DOWN = 1, 2

# ifType values used below.
ETHERNET = 6
LAG = 161


class SimulatedPort:
    """One interface on a simulated switch."""

    def __init__(
        self,
        name,
        alias="",
        if_type=ETHERNET,
        admin=ADMIN_UP,
        oper=OPER_UP,
        speed_mbps=1000,
        in_errors=0,
        out_errors=0,
        in_discards=0,
        out_discards=0,
        error_rate_per_second=0.0,
    ):
        self.name = name
        self.alias = alias
        self.if_type = if_type
        self.admin = admin
        self.oper = oper
        self.speed_mbps = speed_mbps
        self.in_errors = in_errors
        self.out_errors = out_errors
        self.in_discards = in_discards
        self.out_discards = out_discards
        # Errors that keep arriving while the simulation runs, per second.
        self.error_rate_per_second = error_rate_per_second


class SimulatedSwitch:
    """One device. `alive=False` means it is powered off or firewalled."""

    def __init__(
        self,
        name,
        vendor="cisco",
        sys_descr="",
        location="IDF - floor 1",
        uptime_seconds=45 * 24 * 3600,
        ports=None,
        community="public",
        alive=True,
        advertise_if_name=True,
        advertise_if_alias=True,
        supports_bulk=True,
    ):
        self.name = name
        self.vendor = vendor
        self.sys_descr = sys_descr or self._default_descr(vendor)
        self.location = location
        self.uptime_seconds = uptime_seconds
        self.ports = list(ports or [])
        self.community = community
        self.alive = alive
        self.advertise_if_name = advertise_if_name
        self.advertise_if_alias = advertise_if_alias
        # Old firmware that refuses GETBULK. The client must fall back to
        # plain GETNEXT instead of failing the switch.
        self.supports_bulk = supports_bulk
        self.host = "127.0.0.1"
        self.port = 0
        self.started_at = time.monotonic()
        self.requests = 0

    @staticmethod
    def _default_descr(vendor):
        if vendor == "aruba":
            return (
                "Aruba 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0011, "
                "ROM WC.16.01.0008 (/ws/swbuildm/rel_zinfandel_qaoff/"
                "code/builds/WC.16.10.0011)"
            )
        return (
            "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
            "Version 15.2(7)E3, RELEASE SOFTWARE (fc2) "
            "Technical Support: http://www.cisco.com/techsupport"
        )

    # -- the MIB table this device serves ---------------------------------
    def table(self):
        elapsed = time.monotonic() - self.started_at
        ticks = int((self.uptime_seconds + elapsed) * 100)
        rows = {
            SYS_DESCR: (TAG_OCTET_STRING, self.sys_descr.encode("utf-8")),
            SYS_UPTIME: (TAG_TIMETICKS, b""),
            SYS_NAME: (TAG_OCTET_STRING, self.name.encode("utf-8")),
            SYS_LOCATION: (TAG_OCTET_STRING, self.location.encode("utf-8")),
        }
        # encode_uint returns a full TLV; keep only the payload bytes.
        rows[SYS_UPTIME] = (TAG_TIMETICKS, _payload(encode_uint(ticks, TAG_TIMETICKS)))
        for index, port in enumerate(self.ports, start=1):
            suffix = str(index)
            in_errors = port.in_errors + int(port.error_rate_per_second * elapsed)
            rows[IF_DESCR + "." + suffix] = (
                TAG_OCTET_STRING,
                port.name.encode("utf-8"),
            )
            rows[IF_TYPE + "." + suffix] = (TAG_INTEGER, _payload(encode_int(port.if_type)))
            rows[IF_SPEED + "." + suffix] = (
                TAG_GAUGE32,
                _payload(encode_uint(port.speed_mbps * 1_000_000, TAG_GAUGE32)),
            )
            rows[IF_ADMIN + "." + suffix] = (TAG_INTEGER, _payload(encode_int(port.admin)))
            rows[IF_OPER + "." + suffix] = (TAG_INTEGER, _payload(encode_int(port.oper)))
            rows[IF_IN_DISCARDS + "." + suffix] = (
                TAG_GAUGE32,
                _payload(encode_uint(port.in_discards, TAG_GAUGE32)),
            )
            rows[IF_IN_ERRORS + "." + suffix] = (
                TAG_GAUGE32,
                _payload(encode_uint(in_errors, TAG_GAUGE32)),
            )
            rows[IF_OUT_DISCARDS + "." + suffix] = (
                TAG_GAUGE32,
                _payload(encode_uint(port.out_discards, TAG_GAUGE32)),
            )
            rows[IF_OUT_ERRORS + "." + suffix] = (
                TAG_GAUGE32,
                _payload(encode_uint(port.out_errors, TAG_GAUGE32)),
            )
            if self.advertise_if_name:
                rows[IF_NAME + "." + suffix] = (
                    TAG_OCTET_STRING,
                    port.name.encode("utf-8"),
                )
            if self.advertise_if_alias:
                rows[IF_ALIAS + "." + suffix] = (
                    TAG_OCTET_STRING,
                    port.alias.encode("utf-8"),
                )
            if port.speed_mbps:
                rows[IF_HIGH_SPEED + "." + suffix] = (
                    TAG_GAUGE32,
                    _payload(encode_uint(port.speed_mbps, TAG_GAUGE32)),
                )
        return rows


def _payload(encoded_tlv: bytes) -> bytes:
    _tag, payload, _end = read_tlv(encoded_tlv, 0)
    return payload


class _SwitchServer(threading.Thread):
    """Answers SNMP on one UDP port until stopped."""

    def __init__(self, switch):
        super().__init__(daemon=True, name="sim-%s" % switch.name)
        self.switch = switch
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((switch.host, switch.port))
        self.switch.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self._stop_event = threading.Event()
        self.errors = []

    def run(self):
        while not self._stop_event.is_set():
            try:
                data, address = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.switch.requests += 1
            if not self.switch.alive:
                # A dead switch still has something listening on the address
                # here, but it never answers. That is what a powered-off or
                # firewalled device looks like to the poller: silence.
                continue
            try:
                reply = self.handle(data)
            except Exception as exc:  # pragma: no cover - defensive
                self.errors.append(exc)
                continue
            if reply:
                try:
                    self.sock.sendto(reply, address)
                except OSError:
                    pass

    def stop(self):
        self._stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass

    # -- SNMP handling -----------------------------------------------------
    def handle(self, data):
        tag, body, _end = read_tlv(data, 0)
        if tag != TAG_SEQUENCE:
            return None
        offset = 0
        _tag, _version, offset = read_tlv(body, offset)
        _tag, community, offset = read_tlv(body, offset)
        if community.decode("utf-8", "replace") != self.switch.community:
            # A real device drops the packet without a word. So does this one.
            return None
        pdu_tag, pdu_body, offset = read_tlv(body, offset)
        if pdu_tag not in (PDU_GET, PDU_GETNEXT, PDU_GETBULK):
            return None
        position = 0
        _tag, raw, position = read_tlv(pdu_body, position)
        request_id = decode_int(raw)
        non_repeaters = 0
        max_repetitions = 0
        if pdu_tag == PDU_GETBULK:
            _tag, raw, position = read_tlv(pdu_body, position)
            non_repeaters = decode_int(raw)
            _tag, raw, position = read_tlv(pdu_body, position)
            max_repetitions = decode_int(raw)
        else:
            _tag, _raw, position = read_tlv(pdu_body, position)
            _tag, _raw, position = read_tlv(pdu_body, position)
        _tag, varbinds_raw, position = read_tlv(pdu_body, position)
        oids = []
        cursor = 0
        while cursor < len(varbinds_raw):
            _tag, varbind, cursor = read_tlv(varbinds_raw, cursor)
            _tag, oid_raw, _inner = read_tlv(varbind, 0)
            oids.append(decode_oid(oid_raw))

        if pdu_tag == PDU_GETBULK and not self.switch.supports_bulk:
            return self._response(
                request_id, [(oid, TAG_NO_SUCH_OBJECT, b"") for oid in oids],
                error_status=5,
            )

        table = self.switch.table()
        ordered = sorted(table, key=oid_key)
        keys = [oid_key(oid) for oid in ordered]

        replies = []
        if pdu_tag == PDU_GET:
            for oid in oids:
                value_tag, payload = table.get(oid, (TAG_NO_SUCH_OBJECT, b""))
                replies.append((oid, value_tag, payload))
        else:
            for position_index, oid in enumerate(oids):
                current = oid
                if pdu_tag == PDU_GETNEXT or position_index < non_repeaters:
                    repetitions = 1
                else:
                    repetitions = max(0, max_repetitions)
                for _ in range(repetitions):
                    nxt = _next_oid(ordered, keys, current)
                    if nxt is None:
                        replies.append((current, TAG_END_OF_MIB, b""))
                        break
                    value_tag, payload = table[nxt]
                    replies.append((nxt, value_tag, payload))
                    current = nxt
        return self._response(request_id, replies)

    def _response(self, request_id, replies, error_status=0):
        varbinds = b"".join(
            tlv(TAG_SEQUENCE, encode_oid(oid) + tlv(tag, payload))
            for oid, tag, payload in replies
        )
        body = (
            encode_int(request_id)
            + encode_int(error_status)
            + encode_int(0)
            + tlv(TAG_SEQUENCE, varbinds)
        )
        message = tlv(
            TAG_SEQUENCE,
            encode_int(1)
            + tlv(TAG_OCTET_STRING, self.switch.community.encode("utf-8"))
            + tlv(PDU_RESPONSE, body),
        )
        return message


def _next_oid(ordered, keys, current):
    position = bisect.bisect_right(keys, oid_key(current))
    if position >= len(ordered):
        return None
    return ordered[position]


class SimulatedNetwork:
    """A set of simulated switches listening on 127.0.0.1."""

    def __init__(self, switches):
        self.switches = list(switches)
        self._servers = []

    def __enter__(self):
        for switch in self.switches:
            server = _SwitchServer(switch)
            server.start()
            self._servers.append(server)
        return self

    def __exit__(self, *_exc):
        self.stop()

    def stop(self):
        for server in self._servers:
            server.stop()
        for server in self._servers:
            server.join(timeout=1.0)
        self._servers = []

    def entries(self):
        """Inventory rows pointing at the simulated devices."""
        return [
            {
                "name": switch.name,
                "host": switch.host,
                "port": switch.port,
                "vendor": switch.vendor,
                "community": switch.community,
            }
            for switch in self.switches
        ]

    def write_inventory(self, path):
        lines = ["name,host,port,vendor,community"]
        for switch in self.switches:
            lines.append(
                "%s,%s,%d,%s,%s"
                % (switch.name, switch.host, switch.port, switch.vendor, switch.community)
            )
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")
        return path


def default_lab():
    """A property with the faults that actually happen in a hotel."""

    core_ports = [
        SimulatedPort("GigabitEthernet1/0/1", "Uplink to router", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/2", "Trunk to FLOOR2-SW", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/3", "Trunk to SPA-SW", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/4", "Server - Opera Cloud", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/5", "NVR - CCTV", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/6", "Backup NAS", speed_mbps=1000),
        SimulatedPort("GigabitEthernet1/0/7", "Spare", admin=ADMIN_DOWN, oper=OPER_DOWN),
        SimulatedPort("GigabitEthernet1/0/8", "Spare", admin=ADMIN_DOWN, oper=OPER_DOWN),
        SimulatedPort("Port-channel1", "Core LAG", if_type=LAG, speed_mbps=2000),
    ]

    floor_ports = [
        SimulatedPort("1/1", "Reception PC"),
        SimulatedPort("1/2", "Front desk printer"),
        SimulatedPort("1/3", "Lobby AP"),
        SimulatedPort("1/4", "POS terminal"),
        SimulatedPort("1/5", "Old office PC", admin=ADMIN_DOWN, oper=OPER_DOWN),
        SimulatedPort("1/6", "Housekeeping AP"),
        SimulatedPort("1/7", "Meeting room AP", in_errors=1180, error_rate_per_second=12.0),
        SimulatedPort("1/8", "Kitchen printer"),
        SimulatedPort("1/9", "Elevator camera", admin=ADMIN_UP, oper=OPER_DOWN),
        SimulatedPort("1/10", "Bar AP"),
        SimulatedPort("1/11", "Manager PC", in_errors=42),
        SimulatedPort("1/12", "Spare", admin=ADMIN_DOWN, oper=OPER_DOWN),
    ]

    spa_ports = [
        SimulatedPort("1/1", "Spa reception PC"),
        SimulatedPort("1/2", "Spa AP"),
        SimulatedPort("1/3", "Pool bar AP"),
        SimulatedPort("1/4", "Spare", admin=ADMIN_DOWN, oper=OPER_DOWN),
    ]

    pool_ports = [
        SimulatedPort("GigabitEthernet1/0/1", "Pool pump room"),
        SimulatedPort("GigabitEthernet1/0/2", "Beach bar AP"),
    ]

    return SimulatedNetwork(
        [
            SimulatedSwitch(
                "CORE-SW1",
                vendor="cisco",
                location="Server room - rack 1",
                uptime_seconds=45 * 24 * 3600 + 3 * 3600 + 12 * 60,
                ports=core_ports,
            ),
            SimulatedSwitch(
                "FLOOR2-SW",
                vendor="aruba",
                sys_descr=(
                    "HP ProCurve J9727A 2920-24G Switch, revision WB.15.16.0008, "
                    "ROM WB.15.12.0001 (/ws/swbuildm/rel_yosemite_qaoff/"
                    "code/builds/WB.15.16.0008)"
                ),
                location="IDF - floor 2 corridor",
                uptime_seconds=112 * 24 * 3600,
                ports=floor_ports,
                # An older ArubaOS-Switch build: no ifName / ifAlias column.
                # The tool has to fall back to ifDescr, which the tests check.
                advertise_if_name=False,
                advertise_if_alias=True,
            ),
            SimulatedSwitch(
                "SPA-SW",
                vendor="aruba",
                location="Spa - back office",
                uptime_seconds=180,
                ports=spa_ports,
            ),
            SimulatedSwitch(
                "POOL-SW",
                vendor="cisco",
                location="Pool technical room",
                uptime_seconds=9 * 24 * 3600,
                ports=pool_ports,
                alive=False,
            ),
        ]
    )
