"""A small SNMP v2c client built on the standard library.

Only what this tool needs: BER encode/decode, GET, GETNEXT and GETBULK. No
third-party packages, so it runs on a locked-down Windows laptop with a plain
python.org install.

SNMP v2c is a simple request/response protocol over UDP: one datagram out,
one back, matched by request id. That is all this file implements.
"""

from __future__ import annotations

import random
import socket
import time

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_GETBULK = 0xA5

ERROR_STATUS = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}

# Tags that mean "the agent answered, and the answer is not a value".
SENTINEL_TAGS = {
    TAG_NO_SUCH_OBJECT: "noSuchObject",
    TAG_NO_SUCH_INSTANCE: "noSuchInstance",
    TAG_END_OF_MIB: "endOfMibView",
}


class SnmpError(Exception):
    """A request reached the agent and came back as an error."""


class SnmpTimeout(SnmpError):
    """Nothing came back. Switch down, wrong community, ACL or wrong address."""


class _NotForUs(Exception):
    """A datagram arrived that is not the answer to our request."""


# --------------------------------------------------------------------------
# BER
# --------------------------------------------------------------------------


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(payload)) + payload


def read_tlv(data: bytes, offset: int = 0):
    """Return (tag, payload, offset_after_payload)."""
    if offset + 2 > len(data):
        raise ValueError("truncated BER")
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0:
            raise ValueError("indefinite length is not allowed in SNMP")
        if offset + count > len(data):
            raise ValueError("truncated BER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated BER value")
    return tag, data[offset:end], end


def encode_int(value: int, tag: int = TAG_INTEGER) -> bytes:
    """Signed integer (request ids, error status)."""
    length = max(1, (value.bit_length() + 8) // 8)
    return tlv(tag, value.to_bytes(length, "big", signed=True))


def encode_uint(value: int, tag: int = TAG_INTEGER) -> bytes:
    """Unsigned integer (counters, gauges, time ticks)."""
    value = max(0, int(value))
    length = max(1, (value.bit_length() + 7) // 8)
    return tlv(tag, value.to_bytes(length, "big"))


def decode_int(payload: bytes) -> int:
    return int.from_bytes(payload, "big", signed=True) if payload else 0


def decode_uint(payload: bytes) -> int:
    return int.from_bytes(payload, "big") if payload else 0


def encode_oid(dotted: str) -> bytes:
    parts = [int(part) for part in str(dotted).strip(".").split(".") if part != ""]
    if len(parts) < 2:
        raise ValueError("an OID needs at least two arcs: %r" % dotted)
    if parts[0] not in (0, 1, 2):
        raise ValueError("first OID arc must be 0, 1 or 2: %r" % dotted)
    values = [40 * parts[0] + parts[1]] + parts[2:]
    out = bytearray()
    for value in values:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append((value & 0x7F) | 0x80)
            value >>= 7
        out.extend(reversed(chunk))
    return tlv(TAG_OID, bytes(out))


def decode_oid(payload: bytes) -> str:
    values = []
    value = 0
    for byte in payload:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(value)
            value = 0
    if not values:
        return ""
    first = values[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    parts.extend(values[1:])
    return ".".join(str(part) for part in parts)


def decode_value(tag: int, payload: bytes):
    if tag in SENTINEL_TAGS:
        return SENTINEL_TAGS[tag]
    if tag == TAG_INTEGER:
        return decode_int(payload)
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return decode_uint(payload)
    if tag == TAG_OID:
        return decode_oid(payload)
    if tag == TAG_NULL:
        return None
    if tag == TAG_IPADDRESS and len(payload) == 4:
        return ".".join(str(byte) for byte in payload)
    if tag == TAG_OCTET_STRING:
        return payload.decode("utf-8", "replace").rstrip("\x00")
    if tag == TAG_OPAQUE:
        return payload.decode("latin-1", "replace")
    return payload


def oid_key(oid: str):
    """Sort key so 1.3.6.1.2.1.2.2.1.2.10 sorts after .2.9, not before."""
    return tuple(int(part) for part in oid.split(".") if part.isdigit())


def is_under(oid: str, base: str) -> bool:
    return oid == base or oid.startswith(base + ".")


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------


class SnmpClient:
    """One client per switch. Reuses one UDP socket for the whole poll."""

    def __init__(self, host, community="public", port=161, timeout=2.0, retries=1):
        self.host = host
        self.community = community
        self.port = int(port)
        self.timeout = float(timeout)
        self.retries = int(retries)
        self._sock = None
        self._request_id = random.randint(1, 0x3FFFFF)
        self.exchanges = 0

    # -- socket handling ---------------------------------------------------
    def _socket(self):
        if self._sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            self._sock = sock
        return self._sock

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    # -- message building --------------------------------------------------
    def _next_id(self) -> int:
        self._request_id = (self._request_id + 1) & 0x7FFFFFFF
        if self._request_id == 0:
            self._request_id = 1
        return self._request_id

    def _build(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0):
        request_id = self._next_id()
        varbinds = b"".join(
            tlv(TAG_SEQUENCE, encode_oid(oid) + tlv(TAG_NULL, b"")) for oid in oids
        )
        if pdu_tag == PDU_GETBULK:
            body = (
                encode_int(request_id)
                + encode_int(non_repeaters)
                + encode_int(max_repetitions)
                + tlv(TAG_SEQUENCE, varbinds)
            )
        else:
            body = (
                encode_int(request_id)
                + encode_int(0)
                + encode_int(0)
                + tlv(TAG_SEQUENCE, varbinds)
            )
        message = tlv(
            TAG_SEQUENCE,
            encode_int(1)
            + tlv(TAG_OCTET_STRING, self.community.encode("utf-8"))
            + tlv(pdu_tag, body),
        )
        return request_id, message

    # -- transport ---------------------------------------------------------
    def _exchange(self, message, request_id):
        sock = self._socket()
        self.exchanges += 1
        problem = "no response"
        for _attempt in range(self.retries + 1):
            try:
                sock.sendto(message, (self.host, self.port))
            except OSError as exc:
                problem = "cannot send: %s" % exc
                continue
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    problem = self._no_answer()
                    break
                try:
                    sock.settimeout(remaining)
                    data, _address = sock.recvfrom(65535)
                except socket.timeout:
                    problem = self._no_answer()
                    break
                except OSError as exc:
                    problem = "network error: %s" % exc
                    break
                try:
                    return self._parse_response(data, request_id)
                except _NotForUs:
                    continue
        raise SnmpTimeout(problem)

    def _no_answer(self):
        if self.retries:
            return "no answer in %gs after %d tries" % (self.timeout, self.retries + 1)
        return "no answer in %gs" % self.timeout

    def _parse_response(self, data, request_id):
        tag, body, _end = read_tlv(data, 0)
        if tag != TAG_SEQUENCE:
            raise _NotForUs()
        offset = 0
        _tag, _version, offset = read_tlv(body, offset)
        _tag, _community, offset = read_tlv(body, offset)
        pdu_tag, pdu_body, offset = read_tlv(body, offset)
        if pdu_tag != PDU_RESPONSE:
            raise _NotForUs()
        position = 0
        _tag, raw, position = read_tlv(pdu_body, position)
        if decode_int(raw) != request_id:
            raise _NotForUs()
        _tag, raw, position = read_tlv(pdu_body, position)
        error_status = decode_int(raw)
        _tag, raw, position = read_tlv(pdu_body, position)
        error_index = decode_int(raw)
        _tag, raw, position = read_tlv(pdu_body, position)
        varbinds = []
        cursor = 0
        while cursor < len(raw):
            _tag, varbind, cursor = read_tlv(raw, cursor)
            inner = 0
            _tag, oid_raw, inner = read_tlv(varbind, inner)
            value_tag, value_raw, inner = read_tlv(varbind, inner)
            varbinds.append(
                (decode_oid(oid_raw), value_tag, decode_value(value_tag, value_raw), value_raw)
            )
        return error_status, error_index, varbinds

    # -- operations --------------------------------------------------------
    def _request(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0, raw=False):
        request_id, message = self._build(pdu_tag, oids, non_repeaters, max_repetitions)
        status, index, varbinds = self._exchange(message, request_id)
        if status:
            name = ERROR_STATUS.get(status, "error %d" % status)
            raise SnmpError("%s (varbind %d)" % (name, index))
        if raw:
            return [(oid, tag, payload) for oid, tag, _value, payload in varbinds]
        return [(oid, tag, value) for oid, tag, value, _payload in varbinds]

    def get(self, oids, raw=False):
        return self._request(PDU_GET, list(oids), raw=raw)

    def get_next(self, oids, raw=False):
        return self._request(PDU_GETNEXT, list(oids), raw=raw)

    def bulk(self, oids, max_repetitions=25, raw=False):
        return self._request(PDU_GETBULK, list(oids), 0, max_repetitions, raw=raw)

    def walk(self, base, max_rows=4000, raw=False):
        """Return [(oid, tag, value), ...] for everything under `base`."""
        base = str(base).strip(".")
        rows = []
        current = base
        use_bulk = True
        while len(rows) < max_rows:
            try:
                if use_bulk:
                    pairs = self.bulk([current], max_repetitions=25, raw=raw)
                else:
                    pairs = self.get_next([current], raw=raw)
            except SnmpError:
                if use_bulk:
                    # Some agents (and a few proxies) refuse GETBULK. Fall back
                    # to plain GETNEXT rather than failing the whole switch.
                    use_bulk = False
                    continue
                raise
            if not pairs:
                break
            progressed = False
            for oid, tag, value in pairs:
                if tag == TAG_END_OF_MIB or value == "endOfMibView":
                    return rows
                if not is_under(oid, base) or oid == base:
                    return rows
                rows.append((oid, tag, value))
                current = oid
                progressed = True
                if len(rows) >= max_rows:
                    return rows
            if not progressed:
                break
        return rows

    def walk_column(self, base, as_int=False):
        """Return {index_suffix: value} for a single MIB column."""
        column = {}
        for oid, _tag, value in self.walk(base):
            index = oid[len(base) + 1:] if oid.startswith(base + ".") else ""
            if not index:
                continue
            if as_int and not isinstance(value, int):
                continue
            column[index] = value
        return column
