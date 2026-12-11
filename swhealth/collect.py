"""Inventory, polling and the data the reports are built from."""

from __future__ import annotations

import csv
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from .snmp import SnmpClient, SnmpError, SnmpTimeout

OIDS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifSpeed": "1.3.6.1.2.1.2.2.1.5",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifInDiscards": "1.3.6.1.2.1.2.2.1.13",
    "ifInErrors": "1.3.6.1.2.1.2.2.1.14",
    "ifOutDiscards": "1.3.6.1.2.1.2.2.1.19",
    "ifOutErrors": "1.3.6.1.2.1.2.2.1.20",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
}

# ENTITY-MIB, for the chassis model and serial number.
ENTITY_OIDS = {
    "descr": "1.3.6.1.2.1.47.1.1.1.1.2",
    "class": "1.3.6.1.2.1.47.1.1.1.1.5",
    "contained": "1.3.6.1.2.1.47.1.1.1.1.4",
    "name": "1.3.6.1.2.1.47.1.1.1.1.7",
    "hardware": "1.3.6.1.2.1.47.1.1.1.1.8",
    "software": "1.3.6.1.2.1.47.1.1.1.1.10",
    "serial": "1.3.6.1.2.1.47.1.1.1.1.11",
    "mfg": "1.3.6.1.2.1.47.1.1.1.1.12",
    "model": "1.3.6.1.2.1.47.1.1.1.1.13",
    "is_fru": "1.3.6.1.2.1.47.1.1.1.1.16",
}

ENTITY_CLASS_CHASSIS = 3
NOT_REPORTED = "not reported"

ADMIN_STATUS = {1: "up", 2: "down", 3: "testing"}
OPER_STATUS = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

IF_TYPE_NAMES = {
    1: "other",
    6: "ethernet",
    24: "loopback",
    53: "virtual",
    62: "fastEthernet",
    71: "wifi",
    117: "gigabitEthernet",
    131: "tunnel",
    135: "vlan",
    136: "vlan",
    161: "LAG",
}

# Interface types that carry a cable and a person's device. A port going down
# on one of these is a real fault; a VLAN or loopback going down is not.
PHYSICAL_IF_TYPES = {6, 62, 71, 117, 161}

# Platforms he actually runs. The inventory column is `platform`; the older
# `vendor` column still works, and "aruba" means ArubaOS-Switch.
PLATFORMS = ("cisco", "aruba-procurve", "aruba-cx")
PLATFORM_ALIASES = {
    "cisco": "cisco",
    "ios": "cisco",
    "ios-xe": "cisco",
    "aruba": "aruba-procurve",
    "aruba-procurve": "aruba-procurve",
    "procurve": "aruba-procurve",
    "hp": "aruba-procurve",
    "arubaos-switch": "aruba-procurve",
    "aruba-cx": "aruba-cx",
    "arubaos-cx": "aruba-cx",
    "cx": "aruba-cx",
}
VENDORS = ("cisco", "aruba")  # kept for older inventories


def human_duration(seconds) -> str:
    """45d 3h, 3h 12m, 4m 20s, 38s - the size that reads best."""
    if seconds is None:
        return "unknown"
    seconds = int(max(0, seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return "%dd %dh" % (days, hours)
    if hours:
        return "%dh %dm" % (hours, minutes)
    if minutes:
        return "%dm %ds" % (minutes, secs)
    return "%ds" % secs


@dataclass
class InventoryEntry:
    name: str
    host: str
    platform: str = ""
    community: str = ""
    port: int = 161
    credential: str = ""
    credentials: object = None

    def __post_init__(self):
        self.platform = normalise_platform(self.platform)
        self.port = int(self.port or 161)
        self.vendor = self.platform or "cisco"
        if not self.name:
            raise ValueError("every inventory row needs a name")
        if not self.host:
            raise ValueError("inventory row %r has no host" % self.name)

    def client(self, timeout=2.0, retries=1):
        """The SNMP client this row should use.

        SNMPv3 (authPriv) whenever the row has v3 credentials. v2c only when the
        row was given a community, which is the last-resort path.
        """
        from .credentials import CredentialError
        from .snmpv3 import SnmpV3Client

        credentials = self.credentials
        if credentials is not None and getattr(credentials, "is_v3", False):
            return SnmpV3Client(
                self.host, credentials, self.port, timeout=timeout, retries=retries
            )
        community = self.community or getattr(credentials, "community", "") or ""
        if not community:
            raise CredentialError(
                "switch %s has no credentials. Give it an SNMPv3 entry in the credentials "
                "file (recommended), or a v2c community there as a last resort. A community "
                "string never goes in the inventory CSV." % self.name
            )
        return SnmpClient(
            host=self.host, community=community, port=self.port,
            timeout=timeout, retries=retries,
        )

    def credential_label(self):
        """A one-line description safe to print: never the passphrase."""
        credentials = self.credentials
        if credentials is None:
            return "v2c, community ***" if self.community else "no credentials"
        return credentials.redacted()


def normalise_platform(value):
    """Accept cisco / aruba-procurve / aruba-cx, older vendor words, or blank."""
    text = (value or "").strip().lower().replace("_", "-").replace(" ", "-")
    if not text:
        return ""
    return PLATFORM_ALIASES.get(text, "")


def detect_platform(sys_descr):
    """Work out the platform from what the device says about itself."""
    text = (sys_descr or "").lower()
    if "arubaos-cx" in text or "aruba cx" in text or "arubaos-cx" in text:
        return "aruba-cx", "sysDescr says ArubaOS-CX"
    if "ios-xe" in text or "ios xe" in text:
        return "cisco", "sysDescr says IOS-XE"
    if "cisco ios" in text or "ios software" in text:
        return "cisco", "sysDescr says Cisco IOS"
    if "procurve" in text or "arubaos-switch" in text or "hp " in text:
        return "aruba-procurve", "sysDescr says ArubaOS-Switch (ProCurve)"
    if "aruba" in text:
        return "aruba-procurve", "sysDescr says Aruba"
    return "", ""


def load_inventory(path, credentials=None):
    """Read the inventory CSV. Header required, # comments and blanks ignored.

    The CSV holds addresses only. Passphrases and communities come from the
    credentials file, so a CSV with a secret column is refused outright.
    """
    from .credentials import (
        CredentialError,
        assert_usable,
        credentials_for,
        inventory_has_secrets,
    )

    secret_columns = inventory_has_secrets(path)
    if secret_columns:
        raise ValueError(
            "inventory %s has the column(s) %s. Credentials never go in the inventory: "
            "move them to the credentials file and keep only a credential name here."
            % (path, ", ".join(secret_columns))
        )
    credentials = credentials or {}
    entries = []
    seen = set()
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        rows = [line for line in handle if line.strip() and not line.lstrip().startswith("#")]
    reader = csv.DictReader(rows)
    if reader.fieldnames is None:
        raise ValueError("inventory %s is empty" % path)
    fields = {(name or "").strip().lower() for name in reader.fieldnames}
    missing = {"name", "host"} - fields
    if missing:
        raise ValueError(
            "inventory %s is missing the column(s): %s"
            % (path, ", ".join(sorted(missing)))
        )
    for number, row in enumerate(reader, start=2):
        clean = {(key or "").strip().lower(): (value or "").strip() for key, value in row.items()}
        name = clean.get("name", "")
        host = clean.get("host", "")
        if not name or not host:
            continue
        raw_platform = clean.get("platform", "") or clean.get("vendor", "")
        if raw_platform and not normalise_platform(raw_platform):
            raise ValueError(
                "row %d (%s): platform %r is not one of %s (leave it blank to auto-detect)"
                % (number, name, raw_platform, ", ".join(PLATFORMS))
            )
        platform = normalise_platform(raw_platform)
        try:
            port = int(clean.get("port") or 161)
        except ValueError:
            raise ValueError("row %d (%s): port %r is not a number" % (number, name, clean.get("port")))
        key = (host, port)
        if key in seen:
            raise ValueError("row %d (%s): %s:%d is listed twice" % (number, name, host, port))
        seen.add(key)
        credential_name = clean.get("credential", "") or clean.get("credential_name", "")
        entry = InventoryEntry(
            name=name,
            host=host,
            platform=platform,
            community=clean.get("community", ""),
            port=port,
            credential=credential_name,
        )
        entries.append(entry)
    if not entries:
        raise ValueError("inventory %s has no switch rows" % path)
    for entry in entries:
        found = credentials_for(entry.credential or entry.name, credentials)
        if found is None:
            raise CredentialError(
                "row (%s): no credentials for it. Add an entry called %r to the "
                "credentials file, or a \"*\" entry that covers every switch."
                % (entry.name, entry.credential or entry.name)
            )
        assert_usable(found, entry.name)
        entry.credentials = found
    return entries


@dataclass
class Port:
    index: int
    name: str
    alias: str = ""
    if_type: int = 6
    admin: str = "unknown"
    oper: str = "unknown"
    speed_mbps: int = 0
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0
    errors_in_sample: int = 0

    @property
    def type_name(self) -> str:
        return IF_TYPE_NAMES.get(self.if_type, "type %d" % self.if_type)

    @property
    def physical(self) -> bool:
        return self.if_type in PHYSICAL_IF_TYPES

    @property
    def total_errors(self) -> int:
        return self.in_errors + self.out_errors

    @property
    def total_discards(self) -> int:
        return self.in_discards + self.out_discards

    @property
    def state(self) -> str:
        if self.oper == "notPresent":
            return "not present"
        if self.admin == "down":
            return "disabled"
        if self.oper == "up":
            return "up"
        if self.oper in ("down", "lowerLayerDown", "dormant"):
            return "link down"
        return self.oper

    @property
    def needs_attention(self) -> bool:
        if self.state == "link down":
            return True
        if self.errors_in_sample > 0:
            return True
        return self.total_errors > 0

    @property
    def speed_label(self) -> str:
        if not self.speed_mbps:
            return "-"
        if self.speed_mbps >= 1000:
            value = self.speed_mbps / 1000.0
            return ("%gG" % value) if value >= 1 else "%dM" % self.speed_mbps
        return "%dM" % self.speed_mbps


@dataclass
class SwitchResult:
    name: str
    host: str
    port_number: int
    vendor: str
    community: str = ""
    credential_label: str = ""
    platform: str = ""
    platform_detected: str = ""
    platform_source: str = ""
    reachable: bool = False
    error: str = ""
    sys_name: str = ""
    sys_descr: str = ""
    sys_location: str = ""
    uptime_seconds: float = 0.0
    ports: list = field(default_factory=list)
    rebooted: bool = False
    elapsed: float = 0.0
    sample_seconds: float = 0.0
    notes: list = field(default_factory=list)

    # -- convenience views used by the reports ----------------------------
    @property
    def address(self) -> str:
        if self.port_number and self.port_number != 161:
            return "%s:%d" % (self.host, self.port_number)
        return self.host

    @property
    def model(self) -> str:
        text = self.sys_descr or ""
        patterns = (
            r"MODEL:\s*([A-Za-z0-9+\-/]+)",
            r"Cisco IOS Software,\s*([A-Za-z0-9\-]+)\s*Software",
            r"^Aruba\s+([A-Za-z0-9+\-/]+)",
            r"HP ProCurve\s+([A-Za-z0-9\-]+)",
            r"ArubaOS-CX\s*([A-Za-z0-9+\-/]*)",
        )
        for pattern in patterns:
            match = re.search(pattern, text)
            if match and match.group(1):
                return match.group(1)
        return ""

    @property
    def physical_ports(self):
        return [port for port in self.ports if port.physical]

    @property
    def link_down_ports(self):
        return [port for port in self.physical_ports if port.state == "link down"]

    @property
    def disabled_ports(self):
        return [port for port in self.physical_ports if port.state == "disabled"]

    @property
    def up_ports(self):
        return [port for port in self.physical_ports if port.state == "up"]

    @property
    def error_ports(self):
        ports = [port for port in self.ports if port.needs_attention and port.state != "link down"]
        return sorted(
            ports,
            key=lambda port: (port.errors_in_sample, port.total_errors),
            reverse=True,
        )

    @property
    def climbing_ports(self):
        return [port for port in self.ports if port.errors_in_sample > 0]

    @property
    def attention_ports(self):
        ports = [port for port in self.ports if port.needs_attention]
        return sorted(ports, key=lambda port: (port.state != "link down", -port.total_errors))

    @property
    def healthy(self) -> bool:
        return self.reachable and not self.link_down_ports and not self.error_ports and not self.rebooted


def _safe_walk(client, oid, as_int=False):
    try:
        return client.walk_column(oid, as_int=as_int)
    except SnmpError:
        return {}


def _index_number(index):
    try:
        return (0, int(index))
    except (TypeError, ValueError):
        return (1, 0)


def poll_switch(entry, timeout=2.0, retries=1, reboot_hours=24.0, sample_seconds=0.0):
    """Poll one switch and return a SwitchResult. Never raises for a dead box."""
    result = SwitchResult(
        name=entry.name,
        host=entry.host,
        port_number=entry.port,
        vendor=entry.vendor,
        community=entry.community,
        credential_label=entry.credential_label(),
        platform=entry.platform,
        sample_seconds=sample_seconds,
    )
    started = time.monotonic()
    try:
        client = entry.client(timeout=timeout, retries=retries)
    except Exception as exc:
        result.error = str(exc)
        result.elapsed = time.monotonic() - started
        return result
    try:
        scalars = client.get(
            [OIDS["sysDescr"], OIDS["sysUpTime"], OIDS["sysName"], OIDS["sysLocation"]]
        )
        values = {oid: value for oid, _tag, value in scalars}
        result.sys_descr = _text(values.get(OIDS["sysDescr"]))
        result.sys_name = _text(values.get(OIDS["sysName"]))
        result.sys_location = _text(values.get(OIDS["sysLocation"]))
        ticks = values.get(OIDS["sysUpTime"])
        if isinstance(ticks, int):
            result.uptime_seconds = ticks / 100.0
        detected, source = detect_platform(result.sys_descr)
        result.platform_detected = detected
        result.platform_source = source
        if not result.platform and detected:
            result.platform = detected
        if result.platform:
            result.vendor = result.platform
        result.reachable = True
    except SnmpTimeout as exc:
        result.error = str(exc)
        result.elapsed = time.monotonic() - started
        client.close()
        return result
    except SnmpError as exc:
        result.error = str(exc)
        result.elapsed = time.monotonic() - started
        client.close()
        return result

    descr = _safe_walk(client, OIDS["ifDescr"])
    names = _safe_walk(client, OIDS["ifName"])
    aliases = _safe_walk(client, OIDS["ifAlias"])
    types = _safe_walk(client, OIDS["ifType"], as_int=True)
    high_speed = _safe_walk(client, OIDS["ifHighSpeed"], as_int=True)
    raw_speed = _safe_walk(client, OIDS["ifSpeed"], as_int=True)
    admin = _safe_walk(client, OIDS["ifAdminStatus"], as_int=True)
    oper = _safe_walk(client, OIDS["ifOperStatus"], as_int=True)
    in_errors = _safe_walk(client, OIDS["ifInErrors"], as_int=True)
    out_errors = _safe_walk(client, OIDS["ifOutErrors"], as_int=True)
    in_discards = _safe_walk(client, OIDS["ifInDiscards"], as_int=True)
    out_discards = _safe_walk(client, OIDS["ifOutDiscards"], as_int=True)

    indexes = set(descr) | set(names) | set(admin) | set(oper)
    if not indexes:
        result.notes.append("answered SNMP but returned no interface table")
    ports = []
    for index in sorted(indexes, key=_index_number):
        try:
            number = int(index)
        except (TypeError, ValueError):
            number = 0
        speed = high_speed.get(index) or 0
        if not speed and raw_speed.get(index):
            speed = int(round(raw_speed[index] / 1_000_000.0))
        ports.append(
            Port(
                index=number,
                name=_text(names.get(index)) or _text(descr.get(index)) or "if%s" % index,
                alias=_text(aliases.get(index)),
                if_type=types.get(index, 6),
                admin=ADMIN_STATUS.get(admin.get(index), "unknown"),
                oper=OPER_STATUS.get(oper.get(index), "unknown"),
                speed_mbps=int(speed),
                in_errors=in_errors.get(index, 0),
                out_errors=out_errors.get(index, 0),
                in_discards=in_discards.get(index, 0),
                out_discards=out_discards.get(index, 0),
            )
        )
    result.ports = ports

    if result.uptime_seconds and reboot_hours:
        result.rebooted = result.uptime_seconds < reboot_hours * 3600

    if sample_seconds and ports:
        # Counters are totals since the switch last cleared them, which can be
        # years of history. Two readings a few seconds apart show what is
        # happening now, which is the difference between an old scar and a
        # port that is failing as you look at it.
        baseline = {port.index: port.total_errors for port in ports}
        time.sleep(sample_seconds)
        now_in = _safe_walk(client, OIDS["ifInErrors"], as_int=True)
        now_out = _safe_walk(client, OIDS["ifOutErrors"], as_int=True)
        for port in ports:
            suffix = _suffix_for(port.index, now_in, now_out, in_errors)
            if suffix is None:
                continue
            total = now_in.get(suffix, 0) + now_out.get(suffix, 0)
            port.errors_in_sample = max(0, total - baseline.get(port.index, 0))

    client.close()
    result.elapsed = time.monotonic() - started
    return result


def _suffix_for(index, *columns):
    for column in columns:
        for key in column:
            try:
                if int(key) == index:
                    return key
            except (TypeError, ValueError):
                continue
    return None


def _text(value):
    if value is None or isinstance(value, int):
        return ""
    return str(value).strip()


@dataclass
class RunResult:
    inventory: str
    started_at: datetime
    duration: float
    switches: list
    timeout: float = 2.0
    retries: int = 1
    jobs: int = 1
    simulated: bool = False

    @property
    def reachable(self):
        return [switch for switch in self.switches if switch.reachable]

    @property
    def unreachable(self):
        return [switch for switch in self.switches if not switch.reachable]

    @property
    def total_ports(self) -> int:
        return sum(len(switch.physical_ports) for switch in self.switches)

    @property
    def up_port_count(self) -> int:
        return sum(len(switch.up_ports) for switch in self.switches)

    @property
    def link_down(self):
        return [(switch, port) for switch in self.switches for port in switch.link_down_ports]

    @property
    def error_ports(self):
        return [(switch, port) for switch in self.switches for port in switch.error_ports]

    @property
    def disabled_ports(self):
        return [(switch, port) for switch in self.switches for port in switch.disabled_ports]

    @property
    def climbing_ports(self):
        return [(switch, port) for switch in self.switches for port in switch.climbing_ports]

    @property
    def rebooted(self):
        return [switch for switch in self.switches if switch.rebooted]

    @property
    def attention(self):
        return [(switch, port) for switch in self.switches for port in switch.attention_ports]

    @property
    def problem_count(self) -> int:
        return len(self.unreachable) + len(self.link_down) + len(self.error_ports) + len(self.rebooted)

    @property
    def healthy(self) -> bool:
        return self.problem_count == 0


def run_checks(entries, timeout=2.0, retries=1, reboot_hours=24.0, sample_seconds=0.0,
               jobs=1, inventory_label="", simulated=False):
    """Poll every switch in the inventory, in parallel, keeping its order."""
    started_at = datetime.now()
    started = time.monotonic()

    def work(entry):
        return poll_switch(
            entry,
            timeout=timeout,
            retries=retries,
            reboot_hours=reboot_hours,
            sample_seconds=sample_seconds,
        )

    workers = max(1, int(jobs or 1))
    if workers == 1 or len(entries) == 1:
        results = [work(entry) for entry in entries]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(entries))) as pool:
            results = list(pool.map(work, entries))

    return RunResult(
        inventory=inventory_label or "",
        started_at=started_at,
        duration=time.monotonic() - started,
        switches=results,
        timeout=timeout,
        retries=retries,
        jobs=workers,
        simulated=simulated,
    )


@dataclass
class DeviceInfo:
    """Everything about one device, for the lookup command."""

    name: str
    host: str
    port_number: int = 161
    community: str = ""
    reachable: bool = False
    error: str = ""
    sys_name: str = ""
    sys_descr: str = ""
    sys_location: str = ""
    uptime_seconds: float = 0.0
    rebooted: bool = False
    vendor: str = ""
    vendor_source: str = ""
    model: str = NOT_REPORTED
    model_source: str = ""
    serial: str = NOT_REPORTED
    serial_source: str = ""
    hardware_rev: str = ""
    software_rev: str = ""
    entity_entries: int = 0
    ports: list = field(default_factory=list)
    sample_seconds: float = 0.0
    elapsed: float = 0.0
    notes: list = field(default_factory=list)
    # Filled in by discover.investigate: the layers that do not need SNMP.
    alive: object = None
    alive_detail: str = ""
    open_ports: list = field(default_factory=list)
    http: dict = field(default_factory=dict)
    mac: str = ""
    mac_detail: str = ""
    mac_vendor: str = ""
    mac_prefix: str = ""
    verdict: dict = field(default_factory=dict)
    simulated: bool = False

    @property
    def address(self) -> str:
        if self.port_number and self.port_number != 161:
            return "%s:%d" % (self.host, self.port_number)
        return self.host

    @property
    def physical_ports(self):
        return [port for port in self.ports if port.physical]

    @property
    def up_ports(self):
        return [port for port in self.physical_ports if port.state == "up"]

    @property
    def link_down_ports(self):
        return [port for port in self.physical_ports if port.state == "link down"]

    @property
    def error_ports(self):
        return [port for port in self.ports if port.total_errors or port.errors_in_sample]


def detect_vendor(sys_descr):
    """Return (vendor, where it came from) from the device's own description."""
    text = (sys_descr or "").lower()
    if "cisco" in text or "ios software" in text:
        return "cisco", "sysDescr"
    if "aruba" in text:
        return "aruba", "sysDescr"
    if "procurve" in text or "hp " in text:
        return "aruba", "sysDescr"
    return "", ""


def read_entity(client):
    """Read the ENTITY-MIB physical table. Returns [] when the device has none."""
    descr = _safe_walk(client, ENTITY_OIDS["descr"])
    serials = _safe_walk(client, ENTITY_OIDS["serial"])
    models = _safe_walk(client, ENTITY_OIDS["model"])
    classes = _safe_walk(client, ENTITY_OIDS["class"], as_int=True)
    contained = _safe_walk(client, ENTITY_OIDS["contained"], as_int=True)
    names = _safe_walk(client, ENTITY_OIDS["name"])
    hardware = _safe_walk(client, ENTITY_OIDS["hardware"])
    software = _safe_walk(client, ENTITY_OIDS["software"])
    mfg = _safe_walk(client, ENTITY_OIDS["mfg"])

    indexes = set(serials) | set(models) | set(classes) | set(descr)
    entries = []
    for index in sorted(indexes, key=_index_number):
        entries.append(
            {
                "index": index,
                "class": classes.get(index, 0),
                "contained": contained.get(index, 0),
                "name": _text(names.get(index)),
                "descr": _text(descr.get(index)),
                "serial": _text(serials.get(index)),
                "model": _text(models.get(index)),
                "hardware": _text(hardware.get(index)),
                "software": _text(software.get(index)),
                "mfg": _text(mfg.get(index)),
            }
        )
    return entries


def pick_chassis(entries):
    """The chassis entry, not the first serial number in the table.

    A switch reports its power supplies and line cards in the same table with
    their own serials, so picking entry 1 blindly can hand back a PSU serial.
    """
    if not entries:
        return None
    chassis = [entry for entry in entries if entry["class"] == ENTITY_CLASS_CHASSIS]
    if chassis:
        chassis.sort(key=lambda entry: (entry["contained"] != 0, _index_number(entry["index"])))
        return chassis[0]
    with_serial = [entry for entry in entries if entry["serial"]]
    if with_serial:
        return with_serial[0]
    return entries[0]


def lookup_device(entry, timeout=2.0, retries=1, reboot_hours=24.0, sample_seconds=0.0):
    """Everything about one device: scalars, ENTITY-MIB model and serial, ports."""
    result = poll_switch(
        entry,
        timeout=timeout,
        retries=retries,
        reboot_hours=reboot_hours,
        sample_seconds=sample_seconds,
    )
    info = DeviceInfo(
        name=result.name,
        host=result.host,
        port_number=result.port_number,
        community=result.community,
        reachable=result.reachable,
        error=result.error,
        sys_name=result.sys_name,
        sys_descr=result.sys_descr,
        sys_location=result.sys_location,
        uptime_seconds=result.uptime_seconds,
        rebooted=result.rebooted,
        ports=result.ports,
        sample_seconds=sample_seconds,
        elapsed=result.elapsed,
        notes=list(result.notes),
    )
    vendor, source = detect_vendor(result.sys_descr)
    info.vendor, info.vendor_source = (vendor, source) if vendor else (entry.vendor, "the command line")

    if not result.reachable:
        info.model_source = NOT_REPORTED
        info.serial_source = NOT_REPORTED
        return info

    try:
        client = entry.client(timeout=timeout, retries=retries)
    except Exception as exc:
        info.notes.append(str(exc))
        return info
    try:
        entries = read_entity(client)
    except SnmpError:
        entries = []
    finally:
        client.close()
    info.entity_entries = len(entries)

    chassis = pick_chassis(entries)
    if chassis and chassis["serial"]:
        info.serial = chassis["serial"]
        info.serial_source = "ENTITY-MIB entPhysicalSerialNum"
    else:
        info.serial = NOT_REPORTED
        info.serial_source = NOT_REPORTED
        if not entries:
            info.notes.append("this device does not answer for the ENTITY-MIB physical table")

    if chassis and chassis["model"]:
        info.model = chassis["model"]
        info.model_source = "ENTITY-MIB entPhysicalModelName"
    else:
        from_descr = SwitchResult(
            name=result.name,
            host=result.host,
            port_number=result.port_number,
            vendor=result.vendor,
            sys_descr=result.sys_descr,
        ).model
        if from_descr:
            info.model = from_descr
            info.model_source = "sysDescr"
        else:
            info.model = NOT_REPORTED
            info.model_source = NOT_REPORTED

    if chassis:
        info.hardware_rev = chassis["hardware"]
        info.software_rev = chassis["software"]
    return info
