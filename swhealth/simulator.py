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
import http.server
import secrets
import os
import struct
import re
import socket
import threading
import time

from .snmpv3 import (
    AUTH_PROTOCOLS,
    FLAG_AUTH,
    FLAG_PRIV,
    auth_digest,
    build_message,
    build_scoped_pdu,
    cfb_decrypt,
    cfb_encrypt,
    localized_keys,
    parse_message,
    parse_scoped_pdu,
)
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
    TAG_OID,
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

ENTITY_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
ENTITY_VENDOR_TYPE = "1.3.6.1.2.1.47.1.1.1.1.3"
ENTITY_CONTAINED_IN = "1.3.6.1.2.1.47.1.1.1.1.4"
ENTITY_CLASS = "1.3.6.1.2.1.47.1.1.1.1.5"
ENTITY_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
ENTITY_HARDWARE_REV = "1.3.6.1.2.1.47.1.1.1.1.8"
ENTITY_SOFTWARE_REV = "1.3.6.1.2.1.47.1.1.1.1.10"
ENTITY_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11"
ENTITY_MFG_NAME = "1.3.6.1.2.1.47.1.1.1.1.12"
ENTITY_MODEL_NAME = "1.3.6.1.2.1.47.1.1.1.1.13"
ENTITY_IS_FRU = "1.3.6.1.2.1.47.1.1.1.1.16"

DOT1D_TP_FDB_ADDRESS = "1.3.6.1.2.1.17.4.3.1.1"
DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
DOT1D_TP_FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
DOT1D_BASE_PORT_IF_INDEX = "1.3.6.1.2.1.17.1.4.1.2"
DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
DOT1Q_TP_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
DOT1Q_VLAN_STATIC_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
DOT1Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"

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
        community=None,
        alive=True,
        advertise_if_name=True,
        advertise_if_alias=True,
        supports_bulk=True,
        serial=None,
        model_name=None,
        expose_entity_mib=True,
        vlan_names=None,
        pvids=None,
        fdb=None,
        expose_bridge_mib=True,
        expose_qbridge=True,
        arp_table=None,
        platform="",
        v3_users=None,
        engine_id=None,
    ):
        self.name = name
        self.vendor = vendor
        self.platform = platform or ("cisco" if vendor == "cisco" else "aruba-procurve")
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
        # ENTITY-MIB. Real switches report the chassis serial here; some older
        # builds do not implement the table at all, which is why the lookup
        # has to cope with "not reported".
        self.expose_entity_mib = expose_entity_mib
        self.serial = serial or _fake_serial(name)
        self.model_name = model_name or _default_model_name(self.sys_descr)
        # Bridge tables: VLAN names, port PVIDs, and the forwarding database.
        # fdb rows are (mac, bridge_port, vlan_id).
        self.vlan_names = dict(vlan_names or {})
        self.pvids = dict(pvids or {})
        self.fdb = list(fdb or [])
        self.expose_bridge_mib = expose_bridge_mib
        # Older ArubaOS-Switch builds answer plain dot1dTpFdbTable only.
        self.expose_qbridge = expose_qbridge
        # ipNetToMediaPhysAddress rows, for the router-ARP path: ip -> mac.
        self.arp_table = dict(arp_table or {})
        # SNMPv3 users: [{"username","auth_protocol","auth_passphrase",
        #                 "priv_protocol","priv_passphrase"}]
        if community is None:
            # Not a real secret: a fresh token per run, so no community string is
            # ever written into this repository.
            community = "sim-" + secrets.token_hex(6)
        self.community = community
        if not v3_users:
            # The simulated switches answer SNMPv3 with a per-run random user, so
            # the v3 code path is exercised without committing a passphrase.
            v3_users = [{
                "username": "swhealth-ro",
                "auth_protocol": "sha256",
                "auth_passphrase": secrets.token_urlsafe(18),
                "priv_protocol": "aes128",
                "priv_passphrase": secrets.token_urlsafe(18),
            }]
        self.v3_users = list(v3_users or [])
        self.engine_id = engine_id or (b"\x80\x00\x1f\x88\x04" + name.encode("utf-8")[:8].ljust(8, b"\x00"))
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
        if self.expose_entity_mib:
            rows.update(self.entity_table())
        if self.expose_bridge_mib:
            rows.update(self.bridge_table())
        if self.arp_table:
            rows.update(self.arp_table_rows())
        return rows

    def arp_table_rows(self):
        rows = {}
        for address, mac in self.arp_table.items():
            octets = [int(part) for part in address.split(".")]
            if len(octets) != 4:
                continue
            suffix = ".".join(["1"] + [str(octet) for octet in octets])
            rows["1.3.6.1.2.1.4.22.1.2." + suffix] = (
                TAG_OCTET_STRING,
                bytes(int(mac.replace(":", "")[i:i + 2], 16) for i in range(0, 12, 2)),
            )
        return rows

    def bridge_table(self):
        """BRIDGE and Q-BRIDGE rows: port mapping, VLAN names, PVIDs, FDB."""
        rows = {}
        for bridge_port, vlan in self.pvids.items():
            rows[DOT1Q_PVID + "." + str(bridge_port)] = (
                TAG_GAUGE32, _payload(encode_uint(vlan, TAG_GAUGE32)))
        for vlan, name in self.vlan_names.items():
            rows[DOT1Q_VLAN_STATIC_NAME + "." + str(vlan)] = (
                TAG_OCTET_STRING, str(name).encode("utf-8"))
        for index in range(1, len(self.ports) + 1):
            # Bridge port N is ifIndex N on these devices, which is what real
            # switches normally report too.
            rows[DOT1D_BASE_PORT_IF_INDEX + "." + str(index)] = (
                TAG_INTEGER, _payload(encode_int(index)))
        for mac, bridge_port, vlan in self.fdb:
            octets = mac_octets(mac)
            if not octets:
                continue
            dot1d_suffix = ".".join(str(part) for part in octets)
            rows[DOT1D_TP_FDB_ADDRESS + "." + dot1d_suffix] = (
                TAG_OCTET_STRING, bytes(octets))
            rows[DOT1D_TP_FDB_PORT + "." + dot1d_suffix] = (
                TAG_INTEGER, _payload(encode_int(bridge_port)))
            rows[DOT1D_TP_FDB_STATUS + "." + dot1d_suffix] = (
                TAG_INTEGER, _payload(encode_int(3)))
            if not self.expose_qbridge:
                continue
            suffix = ".".join(str(part) for part in [vlan] + octets)
            rows[DOT1Q_TP_FDB_PORT + "." + suffix] = (
                TAG_INTEGER, _payload(encode_int(bridge_port)))
            rows[DOT1Q_TP_FDB_STATUS + "." + suffix] = (
                TAG_INTEGER, _payload(encode_int(3)))
        return rows

    def entity_table(self):
        """ENTITY-MIB rows: the chassis, plus one module that is not the chassis.

        The second entry is there on purpose: it proves the lookup picks the
        chassis and not simply the first serial number it finds.
        """
        entries = [
            # index, descr, class, contained_in, name, serial, model, is_fru
            (1, self.model_name + " chassis", 3, 0, "Chassis", self.serial, self.model_name, 2),
            (1001, "Power supply 1", 9, 1, "PS 1", self.serial + "-PS1", "", 1),
        ]
        rows = {}
        for index, descr, klass, contained, name, serial, model, is_fru in entries:
            suffix = str(index)
            rows[ENTITY_DESCR + "." + suffix] = (TAG_OCTET_STRING, descr.encode("utf-8"))
            rows[ENTITY_VENDOR_TYPE + "." + suffix] = (
                TAG_OID,
                _payload(encode_oid("1.3.6.1.4.1.9.12.3.1.3.1")),
            )
            rows[ENTITY_CONTAINED_IN + "." + suffix] = (
                TAG_INTEGER, _payload(encode_int(contained)))
            rows[ENTITY_CLASS + "." + suffix] = (TAG_INTEGER, _payload(encode_int(klass)))
            rows[ENTITY_NAME + "." + suffix] = (TAG_OCTET_STRING, name.encode("utf-8"))
            rows[ENTITY_HARDWARE_REV + "." + suffix] = (TAG_OCTET_STRING, b"V03")
            rows[ENTITY_SOFTWARE_REV + "." + suffix] = (TAG_OCTET_STRING, b"15.2(7)E3")
            rows[ENTITY_SERIAL + "." + suffix] = (TAG_OCTET_STRING, serial.encode("utf-8"))
            rows[ENTITY_MFG_NAME + "." + suffix] = (TAG_OCTET_STRING, self.vendor.encode("utf-8"))
            rows[ENTITY_MODEL_NAME + "." + suffix] = (TAG_OCTET_STRING, model.encode("utf-8"))
            rows[ENTITY_IS_FRU + "." + suffix] = (TAG_INTEGER, _payload(encode_int(is_fru)))
        return rows


def mac_octets(mac):
    digits = "".join(char for char in str(mac) if char.isalnum()).upper()
    if len(digits) != 12:
        return []
    return [int(digits[index:index + 2], 16) for index in range(0, 12, 2)]


def _fake_serial(name):
    """A serial that is obviously fake but stable for a given device name."""
    import hashlib

    digest = hashlib.sha1(name.encode("utf-8")).hexdigest().upper()[:6]
    stem = "".join(char for char in name.upper() if char.isalnum())[:6]
    return "SIM%s%s" % (stem, digest)


def _default_model_name(sys_descr):
    match = re.search(r"MODEL:\s*([A-Za-z0-9+\-/]+)", sys_descr or "")
    if match:
        return match.group(1)
    match = re.search(r"Cisco IOS Software,\s*([A-Za-z0-9\-]+)\s*Software", sys_descr or "")
    if match:
        return match.group(1)
    match = re.search(r"^Aruba\s+([A-Za-z0-9+\-/]+)", sys_descr or "")
    if match:
        return match.group(1)
    match = re.search(r"HP ProCurve\s+([A-Za-z0-9\-]+)", sys_descr or "")
    if match:
        return match.group(1)
    return "SIM-MODEL"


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
                if _is_v3(data):
                    reply = self.handle_v3(data)
                else:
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

        return self._answer(pdu_tag, oids, non_repeaters, max_repetitions, request_id)

    def _answer(self, pdu_tag, oids, non_repeaters, max_repetitions, request_id):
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


    # -- SNMPv3 ------------------------------------------------------------
    def handle_v3(self, data):
        parsed = parse_message(data)
        boots, engine_time = 1, int(time.monotonic() - self.switch.started_at)
        if not parsed["engine_id"]:
            return self._v3_report(parsed["msg_id"], "1.3.6.1.6.3.15.1.1.4.0", boots, engine_time)
        user = self._v3_user(parsed["user"])
        if user is None:
            return self._v3_report(parsed["msg_id"], "1.3.6.1.6.3.15.1.1.3.0", boots, engine_time)

        auth_key, priv_key = localized_keys(
            user["auth_passphrase"], self.switch.engine_id,
            user.get("auth_protocol", "sha256"), user.get("priv_protocol", "aes128"),
        )
        if parsed["flags"] & FLAG_AUTH:
            check = (data[:parsed["auth_offset"]] + b"\x00" * len(parsed["auth"])
                     + data[parsed["auth_offset"] + len(parsed["auth"]):])
            expected = auth_digest(auth_key, check, user.get("auth_protocol", "sha256"))
            if expected != parsed["auth"]:
                return self._v3_report(parsed["msg_id"], "1.3.6.1.6.3.15.1.1.5.0", boots, engine_time)
        if parsed["flags"] & FLAG_PRIV:
            iv = struct.pack(">II", parsed["boots"], parsed["engine_time"]) + parsed["priv"]
            plain = cfb_decrypt(priv_key, iv, parsed["msg_data"])
        else:
            plain = parsed["msg_data"]

        pdu_tag, _status, _index, _varbinds = parse_scoped_pdu(plain)
        oids, non_repeaters, max_repetitions, request_id = _scoped_request(plain)
        replies = self._answer_varbinds(pdu_tag, oids, non_repeaters, max_repetitions)
        scoped = _build_scoped_response(self.switch.engine_id, request_id, replies)
        return self._v3_wrap(parsed["msg_id"], scoped, user, auth_key, priv_key, boots, engine_time)

    def _answer_varbinds(self, pdu_tag, oids, non_repeaters, max_repetitions):
        table = self.switch.table()
        ordered = sorted(table, key=oid_key)
        keys = [oid_key(oid) for oid in ordered]
        replies = []
        if pdu_tag == PDU_GET:
            for oid in oids:
                value_tag, payload = table.get(oid, (TAG_NO_SUCH_OBJECT, b""))
                replies.append((oid, value_tag, payload))
            return replies
        for position_index, oid in enumerate(oids):
            current = oid
            repetitions = 1 if (pdu_tag == PDU_GETNEXT or position_index < non_repeaters) else max(0, max_repetitions)
            for _ in range(repetitions):
                nxt = _next_oid(ordered, keys, current)
                if nxt is None:
                    replies.append((current, TAG_END_OF_MIB, b""))
                    break
                value_tag, payload = table[nxt]
                replies.append((nxt, value_tag, payload))
                current = nxt
        return replies

    def _v3_user(self, username):
        for user in self.switch.v3_users:
            if user.get("username") == username:
                return user
        return None

    def _v3_wrap(self, msg_id, scoped, user, auth_key, priv_key, boots, engine_time):
        salt = os.urandom(8)
        iv = struct.pack(">II", boots, engine_time) + salt
        encrypted = cfb_encrypt(priv_key, iv, scoped)
        digest_length = AUTH_PROTOCOLS[user.get("auth_protocol", "sha256")][1]
        message, auth_offset = build_message(
            msg_id, FLAG_AUTH | FLAG_PRIV, self.switch.engine_id, boots, engine_time,
            user["username"], b"\x00" * digest_length, salt, tlv(TAG_OCTET_STRING, encrypted),
        )
        digest = auth_digest(auth_key, message, user.get("auth_protocol", "sha256"))
        return message[:auth_offset] + digest + message[auth_offset + digest_length:]

    def _v3_report(self, msg_id, oid, boots, engine_time):
        scoped = build_scoped_pdu(self.switch.engine_id, 0xA8, [oid], 0)
        return build_message(
            msg_id, 0, self.switch.engine_id, boots, engine_time, "", b"", b"", scoped
        )[0]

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

    def entries(self, security="v3"):
        """Inventory rows pointing at the simulated devices.

        security="v3" (the default) hands back SNMPv3 credentials, so the tests and
        the demo run the path the README recommends. security="v2c" hands back the
        per-run community instead, for the last-resort path.
        """
        rows = []
        for switch in self.switches:
            row = {
                "name": switch.name,
                "host": switch.host,
                "port": switch.port,
                "platform": switch.platform,
                "credential": switch.name,
            }
            if security == "v2c":
                row["community"] = switch.community
            else:
                row["credentials"] = self.credentials_table()[switch.name]
            rows.append(row)
        return rows

    def credentials_table(self):
        """{switch name: Credentials} for the simulated v3 users."""
        from .credentials import Credentials

        table = {}
        for switch in self.switches:
            user = switch.v3_users[0]
            table[switch.name] = Credentials(
                username=user["username"],
                security_level="authPriv",
                auth_protocol=user["auth_protocol"],
                auth_passphrase=user["auth_passphrase"],
                priv_protocol=user["priv_protocol"],
                priv_passphrase=user["priv_passphrase"],
                source="the simulator",
            )
        return table

    def write_inventory(self, path):
        """Write the address columns only. Credentials stay in credentials_table()."""
        lines = ["name,host,port,platform,credential"]
        for switch in self.switches:
            lines.append(
                "%s,%s,%d,%s,%s"
                % (switch.name, switch.host, switch.port, switch.platform, switch.name)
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
        SimulatedPort("1/6", "Housekeeping AP", admin=ADMIN_UP, oper=OPER_DOWN),
        SimulatedPort("1/7", "Meeting room AP", in_errors=1180, error_rate_per_second=12.0),
        SimulatedPort("1/8", "Kitchen printer"),
        SimulatedPort("1/9", "Elevator camera"),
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
                model_name="WS-C2960X-24TS-L",
                serial="FOC0000X0AB",
                arp_table={"10.6.120.156": "44:19:B6:1A:2B:3C"},
                vlan_names={1: "MGMT", 20: "STAFF", 120: "Guest-CCTV"},
                pvids={1: 1, 2: 20, 3: 20, 4: 20, 5: 120, 6: 20, 7: 20, 8: 20, 9: 20},
                fdb=[("00:1B:78:AB:CD:EF", 4, 20)],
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
                expose_entity_mib=False,
                vlan_names={1: "MGMT", 10: "GUEST-WIFI", 20: "STAFF", 120: "Guest-CCTV"},
                pvids={1: 20, 2: 20, 3: 20, 4: 20, 5: 20, 6: 10, 7: 10, 8: 20,
                       9: 120, 10: 10, 11: 20, 12: 20},
                fdb=[
                    ("44:19:B6:1A:2B:3C", 9, 120),
                    ("3C:52:82:11:22:33", 2, 20),
                    ("A4:C3:61:0F:8D:21", 7, 10),
                ],
            ),
            SimulatedSwitch(
                "SPA-SW",
                vendor="aruba",
                location="Spa - back office",
                sys_descr=(
                    "ArubaOS-CX FL.10.06.0010 (build FL.10.06.0010) "
                    "on Aruba 6300M 48G Class4 PoE 4SFP+ Switch"
                ),
                uptime_seconds=180,
                ports=spa_ports,
                model_name="JL762A",
                serial="CN0000A0AA",
                platform="aruba-cx",
                expose_bridge_mib=False,
            ),
            SimulatedSwitch(
                "BAR-SW",
                vendor="aruba",
                sys_descr=(
                    "HP ProCurve J9773A 2530-24G-PoE+-4SFP+ Switch, revision "
                    "YA.15.16.0008, ROM YA.15.12.0001 (/ws/swbuildm/rel_yosemite_qaoff/"
                    "code/builds/YA.15.16.0008)"
                ),
                location="Bar - service corridor",
                uptime_seconds=20 * 24 * 3600,
                ports=[
                    SimulatedPort("1/1", "Bar printer"),
                    SimulatedPort("1/2", "Bar POS"),
                    SimulatedPort("1/3", "Bar AP"),
                ],
                expose_qbridge=False,
                vlan_names={20: "STAFF"},
                pvids={1: 20, 2: 20, 3: 20},
                fdb=[("AA:BB:CC:00:11:22", 2, 20)],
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


# --------------------------------------------------------------------------
# Fake non-SNMP devices, so `lookup --simulate` can show a camera and a device
# that answers nothing useful without needing a real network.
# --------------------------------------------------------------------------


class _FakeHttp(threading.Thread):
    """A tiny web server with a chosen title and Server header."""

    def __init__(self, title, server="webs"):
        super().__init__(daemon=True)
        page = (
            "<html><head><title>%s</title></head><body><h1>%s</h1>"
            "<form><input name=username><input name=password type=password></form>"
            "</body></html>" % (title, title)
        ).encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            server_version = server
            sys_version = ""

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]

    def run(self):
        self.httpd.serve_forever(poll_interval=0.1)

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _FakeTcp(threading.Thread):
    """An open TCP port that says nothing, like a camera's RTSP port."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop_event = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self._stop_event.is_set():
            try:
                connection, _address = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                connection.close()
            except OSError:
                pass

    def stop(self):
        self._stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


class LookupLab:
    """Two fake non-SNMP devices: a camera and something anonymous."""

    def __init__(self):
        self.targets = {}
        self._parts = []

    def __enter__(self):
        camera_page = _FakeHttp("Hikvision Network Camera - Login", server="webs")
        rtsp = _FakeTcp()
        hik_port = _FakeTcp()
        anonymous = _FakeTcp()
        for part in (camera_page, rtsp, hik_port, anonymous):
            part.start()
            self._parts.append(part)
        self.targets["CAM-LOBBY"] = {
            "host": "127.0.0.1",
            "port_map": {80: camera_page.port, 554: rtsp.port, 8000: hik_port.port},
        }
        self.targets["UNKNOWN-DEVICE"] = {
            "host": "127.0.0.1",
            "port_map": {80: anonymous.port},
        }
        return self

    def __exit__(self, *_exc):
        for part in self._parts:
            part.stop()

    def names(self):
        return sorted(self.targets)


def _is_v3(data):
    try:
        tag, body, _end = read_tlv(data, 0)
        _tag, raw_version, _offset = read_tlv(body, 0)
        return decode_int(raw_version) == 3
    except (ValueError, IndexError):
        return False


def _scoped_request(scoped):
    """Pull the request OIDs and the PDU type back out of a scoped PDU."""
    tag, body, _end = read_tlv(scoped, 0)
    position = 0
    _tag, _engine, position = read_tlv(body, position)
    _tag, _context, position = read_tlv(body, position)
    pdu_tag, pdu_body, position = read_tlv(body, position)
    cursor = 0
    _tag, raw_id, cursor = read_tlv(pdu_body, cursor)
    request_id = decode_int(raw_id)
    non_repeaters = 0
    max_repetitions = 0
    if pdu_tag == PDU_GETBULK:
        _tag, raw, cursor = read_tlv(pdu_body, cursor)
        non_repeaters = decode_int(raw)
        _tag, raw, cursor = read_tlv(pdu_body, cursor)
        max_repetitions = decode_int(raw)
    else:
        _tag, _raw, cursor = read_tlv(pdu_body, cursor)
        _tag, _raw, cursor = read_tlv(pdu_body, cursor)
    _tag, varbinds_raw, cursor = read_tlv(pdu_body, cursor)
    oids = []
    inner = 0
    while inner < len(varbinds_raw):
        _tag, varbind, inner = read_tlv(varbinds_raw, inner)
        _tag, oid_raw, _item = read_tlv(varbind, 0)
        oids.append(decode_oid(oid_raw))
    return oids, non_repeaters, max_repetitions, request_id


def _build_scoped_response(engine_id, request_id, replies):
    varbinds = b"".join(
        tlv(TAG_SEQUENCE, encode_oid(oid) + tlv(tag, payload))
        for oid, tag, payload in replies
    )
    body = encode_int(request_id) + encode_int(0) + encode_int(0) + tlv(TAG_SEQUENCE, varbinds)
    return tlv(
        TAG_SEQUENCE,
        tlv(TAG_OCTET_STRING, engine_id) + tlv(TAG_OCTET_STRING, b"")
        + tlv(PDU_RESPONSE, body),
    )
