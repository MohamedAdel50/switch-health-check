"""SNMPv3 with USM: authenticated and encrypted, standard library only.

Why this exists: a community string is a shared password that travels in clear
text, and the first one anybody tries is the one everybody configures. This
module speaks SNMPv3 at authPriv, so the passphrase is never on the wire and
nothing here depends on a community.

What is implemented, from the RFCs:

  RFC 3412  message processing (msgGlobalData, scoped PDU, reportable flag)
  RFC 3414  USM: engine discovery, key localisation, HMAC authentication
  RFC 3414  auth protocols MD5 and SHA-1, RFC 7860 SHA-256
  RFC 3826  privacy protocol AES-128 in CFB mode
  RFC 3416  the PDU types the rest of the tool already uses

DES privacy is not implemented: it is deprecated and AES is what both Cisco
and Aruba offer.

Honest note: this code is checked against the published AES and key
derivation vectors, and against the simulator, which speaks the same protocol.
It has not been run against a real switch yet.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import random
import socket
import struct
import time

from .snmp import (
    PDU_GET,
    PDU_GETBULK,
    PDU_GETNEXT,
    PDU_RESPONSE,
    TAG_END_OF_MIB,
    TAG_INTEGER,
    TAG_NULL,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    SnmpError,
    SnmpTimeout,
    decode_int,
    decode_oid,
    decode_value,
    encode_int,
    encode_oid,
    is_under,
    read_tlv,
    tlv,
)

SNMP_V3 = 3
SECURITY_MODEL_USM = 3
FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04

AUTH_PROTOCOLS = {
    # name: (hashlib name, truncated digest length)
    "md5": ("md5", 12),
    "sha1": ("sha1", 12),
    "sha256": ("sha256", 24),
}

REPORT_OIDS = {
    "1.3.6.1.6.3.15.1.1.1.0": "usmStatsUnsupportedSecLevels",
    "1.3.6.1.6.3.15.1.1.2.0": "usmStatsNotInTimeWindows",
    "1.3.6.1.6.3.15.1.1.3.0": "usmStatsUnknownUserNames",
    "1.3.6.1.6.3.15.1.1.4.0": "usmStatsUnknownEngineIDs",
    "1.3.6.1.6.3.15.1.1.5.0": "usmStatsWrongDigests",
    "1.3.6.1.6.3.15.1.1.6.0": "usmStatsDecryptionErrors",
    "1.3.6.1.6.3.15.1.1.7.0": "usmStatsUnknownSecurityModels",
    "1.3.6.1.6.3.15.1.1.8.0": "usmStatsInvalidMsgs",
}

# --------------------------------------------------------------------------
# AES-128 (FIPS-197) and CFB mode (RFC 3826)
# --------------------------------------------------------------------------

SBOX = bytes((
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
))
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(value):
    value <<= 1
    if value & 0x100:
        value = (value ^ 0x1B) & 0xFF
    return value


def expand_key(key):
    """AES-128 key schedule: 11 round keys of 16 bytes."""
    if len(key) != 16:
        raise ValueError("AES-128 needs a 16-byte key")
    words = [list(key[index * 4:(index + 1) * 4]) for index in range(4)]
    for index in range(4, 44):
        temp = list(words[index - 1])
        if index % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[byte] for byte in temp]
            temp[0] ^= RCON[index // 4 - 1]
        words.append([words[index - 4][position] ^ temp[position] for position in range(4)])
    return [sum(words[4 * round_index:4 * round_index + 4], []) for round_index in range(11)]


def encrypt_block(round_keys, block):
    state = list(block)
    for position in range(16):
        state[position] ^= round_keys[0][position]
    for round_index in range(1, 11):
        for position in range(16):
            state[position] = SBOX[state[position]]
        for row in range(1, 4):
            values = [state[4 * column + row] for column in range(4)]
            values = values[row:] + values[:row]
            for column in range(4):
                state[4 * column + row] = values[column]
        if round_index != 10:
            for column in range(4):
                a = state[4 * column:4 * column + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                b = list(a)
                a[0] = b[0] ^ total ^ _xtime(b[0] ^ b[1])
                a[1] = b[1] ^ total ^ _xtime(b[1] ^ b[2])
                a[2] = b[2] ^ total ^ _xtime(b[2] ^ b[3])
                a[3] = b[3] ^ total ^ _xtime(b[3] ^ b[0])
                state[4 * column:4 * column + 4] = a
        for position in range(16):
            state[position] ^= round_keys[round_index][position]
    return bytes(state)


def cfb_encrypt(key, iv, plaintext):
    round_keys = expand_key(key)
    output = bytearray()
    feedback = iv
    for start in range(0, len(plaintext), 16):
        block = plaintext[start:start + 16]
        keystream = encrypt_block(round_keys, feedback)
        cipher_block = bytes(a ^ b for a, b in zip(block, keystream))
        output.extend(cipher_block)
        feedback = cipher_block if len(cipher_block) == 16 else cipher_block + feedback[len(cipher_block):]
    return bytes(output)


def cfb_decrypt(key, iv, ciphertext):
    round_keys = expand_key(key)
    output = bytearray()
    feedback = iv
    for start in range(0, len(ciphertext), 16):
        block = ciphertext[start:start + 16]
        keystream = encrypt_block(round_keys, feedback)
        output.extend(bytes(a ^ b for a, b in zip(block, keystream)))
        feedback = block if len(block) == 16 else block + feedback[len(block):]
    return bytes(output)


# --------------------------------------------------------------------------
# Key localisation (RFC 3414 A.2)
# --------------------------------------------------------------------------


def password_to_key(passphrase, protocol):
    """RFC 3414: hash one megabyte of the repeated passphrase."""
    hash_name, _digest = AUTH_PROTOCOLS[protocol]
    data = passphrase.encode("utf-8")
    if not data:
        raise ValueError("empty passphrase")
    # The RFC repeats the passphrase to exactly one megabyte and hashes that
    # stream. It is not the same as hashing one 64 KB block sixteen times,
    # because 64 KB is not a whole number of passphrases.
    megabyte = (data * (1048576 // len(data) + 1))[:1048576]
    return hashlib.new(hash_name, megabyte).digest()


def localize_key(key, engine_id, protocol):
    hash_name, _digest = AUTH_PROTOCOLS[protocol]
    digest = hashlib.new(hash_name)
    digest.update(key)
    digest.update(engine_id)
    digest.update(key)
    return digest.digest()


def localized_keys(passphrase, engine_id, auth_protocol, priv_protocol="aes128"):
    """Return (auth key, privacy key) for one engine."""
    auth_key = localize_key(password_to_key(passphrase, auth_protocol), engine_id, auth_protocol)
    if priv_protocol == "none":
        return auth_key, b""
    # RFC 3826 uses the auth protocol's own key derivation for AES.
    priv_key = localize_key(
        password_to_key(passphrase, auth_protocol), engine_id, auth_protocol
    )
    return auth_key, priv_key[:16]


def auth_digest(key, message, protocol):
    """HMAC over the message, truncated the way USM wants it."""
    hash_name, digest_length = AUTH_PROTOCOLS[protocol]
    return hmac.new(key, message, hash_name).digest()[:digest_length]


def _encode_length(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


# --------------------------------------------------------------------------
# Message building and parsing
# --------------------------------------------------------------------------


class UsmError(SnmpError):
    """The agent answered, but the USM layer refused us."""


class EngineId:
    def __init__(self, engine_id=b"", boots=0, engine_time=0):
        self.engine_id = engine_id
        self.boots = boots
        self.engine_time = engine_time

    def __repr__(self):
        return "EngineId(%s, boots=%d, time=%d)" % (self.engine_id.hex(), self.boots, self.engine_time)


def build_message(msg_id, flags, engine_id, boots, engine_time, user, auth_params,
                  priv_params, msg_data):
    """Assemble a whole SNMPv3 message and report where the auth digest sits."""
    version_field = encode_int(SNMP_V3)
    header_data = tlv(
        TAG_SEQUENCE,
        encode_int(msg_id) + encode_int(65507) + tlv(TAG_OCTET_STRING, bytes([flags]))
        + encode_int(SECURITY_MODEL_USM),
    )
    security_prefix = (
        tlv(TAG_OCTET_STRING, engine_id) + encode_int(boots) + encode_int(engine_time)
        + tlv(TAG_OCTET_STRING, user.encode("utf-8") if isinstance(user, str) else user)
    )
    auth_field = tlv(TAG_OCTET_STRING, auth_params)
    priv_field = tlv(TAG_OCTET_STRING, priv_params)
    security_body = security_prefix + auth_field + priv_field
    security_params = tlv(TAG_SEQUENCE, security_body)
    body = (
        version_field + header_data + tlv(TAG_OCTET_STRING, security_params) + msg_data
    )
    message = tlv(TAG_SEQUENCE, body)

    outer_header = len(message) - len(body)
    sec_octet_header = len(tlv(TAG_OCTET_STRING, security_params)) - len(security_params)
    sec_header = len(security_params) - len(security_body)
    auth_offset = (
        outer_header + len(version_field) + len(header_data) + sec_octet_header
        + sec_header + len(security_prefix) + 2
    )
    return message, auth_offset


def parse_message(data):
    """Decode an SNMPv3 message into the pieces the client needs."""
    tag, body, _end = read_tlv(data, 0)
    if tag != TAG_SEQUENCE:
        raise UsmError("not an SNMP message")
    base = len(data) - len(body)

    position = 0
    before = position
    _tag, raw_version, position = read_tlv(body, position)
    version_length = position - before
    if decode_int(raw_version) != SNMP_V3:
        raise UsmError("not an SNMPv3 message")

    before = position
    _tag, header, position = read_tlv(body, position)
    header_length = position - before

    before = position
    _tag, security_wrapper, position = read_tlv(body, position)
    security_octet_length = position - before
    # The octet string carries the encoded USM parameters sequence.
    _tag, security_octets, _inner = read_tlv(security_wrapper, 0)

    msg_data_tag, msg_data, position = read_tlv(body, position)

    header_position = 0
    _tag, raw_msg_id, header_position = read_tlv(header, header_position)
    _tag, _raw_max, header_position = read_tlv(header, header_position)
    _tag, raw_flags, header_position = read_tlv(header, header_position)
    flags = raw_flags[0] if raw_flags else 0

    sec_position = 0
    _tag, engine_raw, sec_position = read_tlv(security_octets, sec_position)
    _tag, raw_boots, sec_position = read_tlv(security_octets, sec_position)
    _tag, raw_time, sec_position = read_tlv(security_octets, sec_position)
    _tag, user_raw, sec_position = read_tlv(security_octets, sec_position)
    auth_start = sec_position
    _tag, auth_raw, sec_position = read_tlv(security_octets, sec_position)
    auth_length = sec_position - auth_start
    _tag, priv_raw, sec_position = read_tlv(security_octets, sec_position)

    octet_header = security_octet_length - len(security_wrapper)
    sec_header = len(security_wrapper) - len(security_octets)
    auth_offset = (
        base + version_length + header_length + octet_header + sec_header
        + auth_start + (auth_length - len(auth_raw))
    )
    return {
        "msg_id": decode_int(raw_msg_id),
        "flags": flags,
        "engine_id": engine_raw,
        "boots": decode_int(raw_boots),
        "engine_time": decode_int(raw_time),
        "user": user_raw.decode("utf-8", "replace"),
        "auth": auth_raw,
        "priv": priv_raw,
        "auth_offset": auth_offset,
        "msg_data_tag": msg_data_tag,
        "msg_data": msg_data,
    }


def build_scoped_pdu(engine_id, pdu_tag, oids, request_id, non_repeaters=0, max_repetitions=0):
    varbinds = b"".join(
        tlv(TAG_SEQUENCE, encode_oid(oid) + tlv(TAG_NULL, b"")) for oid in oids
    )
    if pdu_tag == PDU_GETBULK:
        pdu_body = (
            encode_int(request_id) + encode_int(non_repeaters)
            + encode_int(max_repetitions) + tlv(TAG_SEQUENCE, varbinds)
        )
    else:
        pdu_body = encode_int(request_id) + encode_int(0) + encode_int(0) + tlv(TAG_SEQUENCE, varbinds)
    return tlv(
        TAG_SEQUENCE,
        tlv(TAG_OCTET_STRING, engine_id) + tlv(TAG_OCTET_STRING, b"") + tlv(pdu_tag, pdu_body),
    )


def parse_scoped_pdu(data, raw=False):
    """Return (pdu_tag, error_status, error_index, varbinds).

    raw=True keeps the undecoded payload, the way SnmpClient's raw mode does.
    """
    tag, body, _end = read_tlv(data, 0)
    if tag != TAG_SEQUENCE:
        raise UsmError("bad scoped PDU")
    position = 0
    _tag, _context_engine, position = read_tlv(body, position)
    _tag, _context_name, position = read_tlv(body, position)
    pdu_tag, pdu_body, position = read_tlv(body, position)
    cursor = 0
    _tag, raw_id, cursor = read_tlv(pdu_body, cursor)
    _tag, raw_status, cursor = read_tlv(pdu_body, cursor)
    _tag, raw_index, cursor = read_tlv(pdu_body, cursor)
    _tag, varbinds_raw, cursor = read_tlv(pdu_body, cursor)
    varbinds = []
    inner = 0
    while inner < len(varbinds_raw):
        _tag, varbind, inner = read_tlv(varbinds_raw, inner)
        item = 0
        _tag, oid_raw, item = read_tlv(varbind, item)
        value_tag, value_raw, item = read_tlv(varbind, item)
        oid = decode_oid(oid_raw)
        if raw:
            varbinds.append((oid, value_tag, decode_value(value_tag, value_raw), value_raw))
        else:
            varbinds.append((oid, value_tag, decode_value(value_tag, value_raw)))
    return pdu_tag, decode_int(raw_status), decode_int(raw_index), varbinds


class SnmpV3Client:
    """The same surface as SnmpClient, over SNMPv3 authPriv."""

    def __init__(self, host, credentials, port=161, timeout=2.0, retries=1):
        self.host = host
        self.credentials = credentials
        self.port = int(port)
        self.timeout = float(timeout)
        self.retries = int(retries)
        self.engine = None
        self._sock = None
        self._msg_id = random.randint(1, 0x3FFFFF)
        self._salt = random.randint(0, 0xFFFFFFFFFFFFFFFF)
        self.exchanges = 0

    # -- plumbing ---------------------------------------------------------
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

    def _next_id(self):
        self._msg_id = (self._msg_id + 1) & 0x7FFFFFFF or 1
        return self._msg_id

    def _next_salt(self):
        self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
        return self._salt.to_bytes(8, "big")

    def _send(self, message, request_id):
        sock = self._socket()
        problem = "no answer in %gs" % self.timeout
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
                    break
                try:
                    sock.settimeout(remaining)
                    data, _address = sock.recvfrom(65535)
                except socket.timeout:
                    break
                except OSError as exc:
                    problem = "network error: %s" % exc
                    break
                try:
                    parsed = parse_message(data)
                except (UsmError, ValueError):
                    continue
                if parsed["msg_id"] != request_id:
                    continue
                return data, parsed
        raise SnmpTimeout(problem)

    # -- engine discovery -------------------------------------------------
    def discover(self):
        if self.engine is not None:
            return self.engine
        request_id = self._next_id()
        scoped = build_scoped_pdu(b"", PDU_GET, ["1.3.6.1.2.1.1.1.0"], request_id)
        message, _offset = build_message(
            request_id, FLAG_REPORTABLE, b"", 0, 0, "", b"", b"", scoped
        )
        _data, parsed = self._send(message, request_id)
        if not parsed["engine_id"]:
            raise UsmError("the agent did not report an engine id")
        self.engine = EngineId(parsed["engine_id"], parsed["boots"], parsed["engine_time"])
        return self.engine

    # -- requests ---------------------------------------------------------
    def _request(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0, reportable=True,
                 raw=False):
        engine = self.discover()
        credentials = self.credentials
        request_id = self._next_id()
        scoped = build_scoped_pdu(
            engine.engine_id, pdu_tag, list(oids), request_id, non_repeaters, max_repetitions
        )
        flags = FLAG_AUTH | FLAG_PRIV | (FLAG_REPORTABLE if reportable else 0)
        auth_key, priv_key = localized_keys(
            credentials.auth_passphrase, engine.engine_id,
            credentials.auth_protocol, credentials.priv_protocol,
        )
        salt = self._next_salt()
        iv = struct.pack(">II", engine.boots, engine.engine_time) + salt
        encrypted = cfb_encrypt(priv_key, iv, scoped)
        msg_data = tlv(TAG_OCTET_STRING, encrypted)
        digest_length = AUTH_PROTOCOLS[credentials.auth_protocol][1]
        message, auth_offset = build_message(
            request_id, flags, engine.engine_id, engine.boots, engine.engine_time,
            credentials.username, b"\x00" * digest_length, salt, msg_data,
        )
        digest = auth_digest(auth_key, message, credentials.auth_protocol)
        message = message[:auth_offset] + digest + message[auth_offset + digest_length:]
        self.exchanges += 1
        data, parsed = self._send(message, request_id)

        if parsed["auth"] and parsed["flags"] & FLAG_AUTH:
            check = data[:parsed["auth_offset"]] + b"\x00" * len(parsed["auth"]) + \
                    data[parsed["auth_offset"] + len(parsed["auth"]):]
            expected = auth_digest(auth_key, check, credentials.auth_protocol)
            if not hmac.compare_digest(expected, parsed["auth"]):
                raise UsmError("the reply failed authentication: wrong auth passphrase?")

        if parsed["msg_data_tag"] == TAG_OCTET_STRING:
            response_iv = struct.pack(">II", parsed["boots"], parsed["engine_time"]) + parsed["priv"]
            plain = cfb_decrypt(priv_key, response_iv, parsed["msg_data"])
        else:
            # An unencrypted reply (a Report, for example) arrives as a scoped PDU;
            # put back the sequence header that parse_message stripped.
            plain = tlv(parsed["msg_data_tag"], parsed["msg_data"])
        pdu_tag_out, error_status, error_index, varbinds = parse_scoped_pdu(plain, raw=raw)
        if pdu_tag_out == 0xA8:  # Report
            name = "report"
            if varbinds and varbinds[0][0] in REPORT_OIDS:
                name = REPORT_OIDS[varbinds[0][0]]
            raise UsmError(_report_message(name, credentials))
        if error_status:
            raise SnmpError("SNMP error %d (varbind %d)" % (error_status, error_index))
        return varbinds

    def get(self, oids, raw=False):
        return self._request(PDU_GET, oids, raw=raw)

    def get_next(self, oids, raw=False):
        return self._request(PDU_GETNEXT, oids, raw=raw)

    def bulk(self, oids, max_repetitions=25, raw=False):
        return self._request(PDU_GETBULK, oids, 0, max_repetitions, raw=raw)

    def walk(self, base, max_rows=4000, raw=False):
        base = str(base).strip(".")
        rows = []
        current = base
        while len(rows) < max_rows:
            pairs = self.bulk([current], max_repetitions=25, raw=raw)
            if not pairs:
                break
            progressed = False
            for pair in pairs:
                oid, tag, value = pair[0], pair[1], pair[2]
                if tag == TAG_END_OF_MIB or value == "endOfMibView":
                    return rows
                if not is_under(oid, base) or oid == base:
                    return rows
                rows.append(pair if raw else (oid, tag, value))
                current = oid
                progressed = True
                if len(rows) >= max_rows:
                    return rows
            if not progressed:
                break
        return rows

    def walk_column(self, base, as_int=False):
        column = {}
        for oid, _tag, value in self.walk(base):
            index = oid[len(base) + 1:] if oid.startswith(base + ".") else ""
            if not index:
                continue
            if as_int and not isinstance(value, int):
                continue
            column[index] = value
        return column


def _report_message(name, credentials):
    hints = {
        "usmStatsUnknownEngineIDs": "the agent rejected engine discovery",
        "usmStatsUnknownUserNames": "the agent does not know the user %r" % credentials.username,
        "usmStatsWrongDigests": "wrong auth passphrase, or the wrong auth protocol",
        "usmStatsNotInTimeWindows": "the agent's clock and ours disagree (time window)",
        "usmStatsUnsupportedSecLevels": "the agent does not allow authPriv for this user",
        "usmStatsDecryptionErrors": "wrong privacy passphrase, or the wrong privacy protocol",
    }
    return "SNMPv3 refused: %s - %s" % (name, hints.get(name, "see the agent's log"))
