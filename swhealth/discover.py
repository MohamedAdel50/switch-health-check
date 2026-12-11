"""Work out what a device is, starting from nothing but an IP address.

Most devices on a hotel network do not speak SNMP: cameras, printers, phones,
TVs, PCs. So the lookup runs in layers and stops as soon as something
identifies the device:

  1. is it alive (ICMP, then a TCP probe when ICMP is blocked)
  2. SNMP, when the device answers it
  3. the MAC address from the local ARP table, then the vendor from the OUI
  4. common ports, with short timeouts
  5. the web page title and Server header where HTTP or HTTPS answers
  6. one conclusion line with the evidence, or "unidentified"

Standard library only, and every network step has a timeout so a dead address
costs a second or two rather than a hung terminal.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from .collect import DeviceInfo, InventoryEntry, NOT_REPORTED, lookup_device

# Ports worth probing on a hotel network, with the reason each one matters.
COMMON_PORTS = {
    22: "ssh",
    23: "telnet",
    80: "http",
    139: "netbios",
    443: "https",
    445: "smb",
    515: "lpd printing",
    554: "rtsp video",
    5060: "sip (ip phones)",
    3389: "rdp (windows)",
    8000: "http-alt (hikvision)",
    9100: "jetdirect printing",
    62078: "iphone sync",
}

# A small offline OUI table. It is deliberately short: the tool says "vendor
# unknown" rather than inventing an owner for a prefix it does not know.
OUI_VENDORS = {
    "00000C": "Cisco", "000142": "Cisco", "001B0C": "Cisco", "00170F": "Cisco",
    "0024C4": "Cisco", "F4CFE2": "Cisco", "2C3F38": "Cisco", "7081FA": "Hewlett Packard Enterprise",
    "001A1E": "Aruba Networks", "6CF37F": "Aruba Networks", "84D47E": "Aruba Networks",
    "24DEC6": "Aruba Networks", "9C1C12": "Aruba Networks", "0024A5": "Buffalo",
    "4419B6": "Hangzhou Hikvision", "BCAD28": "Hangzhou Hikvision", "C0562D": "Hangzhou Hikvision",
    "4C11BF": "Hangzhou Hikvision", "A41437": "Hangzhou Hikvision", "E0CA3C": "Hangzhou Hikvision",
    "3C0F02": "Dahua Technology", "9002A9": "Dahua Technology", "E0508B": "Dahua Technology",
    "00408C": "Axis Communications", "ACCC8E": "Axis Communications", "B8A44F": "Axis Communications",
    "000F60": "Polycom", "00907A": "Polycom", "000413": "Snom", "805E0C": "Yealink",
    "249AD8": "Yealink", "0004F2": "Polycom", "001565": "Yealink", "C074AD": "Grandstream",
    "000B82": "Grandstream", "0026AB": "Avaya", "3C2C30": "Dell", "B8AC6F": "Dell",
    "001C42": "Parallels", "005056": "VMware", "080027": "VirtualBox", "00155D": "Microsoft Hyper-V",
    "3C5282": "Hewlett Packard", "002673": "Hewlett Packard", "9CB654": "Hewlett Packard",
    "6CC217": "Hewlett Packard", "A45D36": "Hewlett Packard", "001B78": "Hewlett Packard",
    "0000AA": "Xerox", "0020B6": "Canon", "F48139": "Canon", "001BA9": "Brother",
    "008077": "Brother", "30055C": "Brother", "0026AB": "Avaya", "0000F0": "Samsung",
    "8C7712": "Samsung", "C82A14": "Apple", "A4C361": "Apple", "F0766F": "Apple",
    "3C0754": "Apple", "001124": "Apple", "F01898": "Apple", "0026BB": "Apple",
    "001CB3": "Apple", "7CD1C3": "Apple", "F81EDF": "Apple", "F4F5D8": "Apple",
    "001DBA": "Sony", "0024BE": "Sony", "B0C554": "D-Link", "1CBDB9": "D-Link",
    "F4F26D": "TP-Link", "A42BB0": "TP-Link", "50C7BF": "TP-Link", "002722": "Ubiquiti",
    "788A20": "Ubiquiti", "0418D6": "Ubiquiti", "F09FC2": "Ubiquiti", "00156D": "Ubiquiti",
    "001E58": "D-Link", "001CC0": "Intel", "A4C494": "Intel", "3C970E": "Wistron",
    "001DD8": "Microsoft", "0050F2": "Microsoft", "0C8268": "Tp-Link", "002454": "LG Electronics",
    "A039F7": "LG Electronics", "001E75": "LG Electronics", "3C6789": "Samsung", "D0176A": "Samsung",
    "001599": "Samsung", "5C0A5B": "Samsung", "0017C9": "Samsung", "E8508B": "Samsung",
    "000E58": "Sonos", "B8E937": "Sonos", "48A6B8": "Sonos", "001E06": "Wistron",
    "00248C": "ASUSTek", "1C872C": "ASUSTek", "D850E6": "ASUSTek", "2C56DC": "ASUSTek",
    "001CF0": "D-Link", "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "2CCF67": "Raspberry Pi", "001132": "Synology",
    "0011D8": "ASUSTek", "24A43C": "Ubiquiti", "687F74": "Cisco-Linksys",
    "0018E7": "Cameo Communications", "00A0C9": "Intel", "000D93": "Apple",
}

CAMERA_WORDS = (
    "hikvision", "dahua", "axis", "ip camera", "network camera", "nvr", "dvr",
    "webcam", "vivotek", "uniview", "reolink", "foscam", "amcrest", "ipcam",
)
PHONE_WORDS = ("polycom", "yealink", "grandstream", "avaya", "snom", "mitel", "cisco spa", "sip phone")
PRINTER_WORDS = ("printer", "laserjet", "officejet", "deskjet", "xerox", "brother", "canon", "epson", "kyocera", "ricoh")
SWITCH_WORDS = ("switch", "catalyst", "procurve", "arubaos", "ios software", "nexus")

MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


# --------------------------------------------------------------------------
# Layer 1: is it alive
# --------------------------------------------------------------------------


def ping(host, timeout=1.0):
    """Ping using the OS tool, because raw ICMP needs administrator rights.

    Returns (alive, detail). alive is None when this machine has no ping tool
    at all, which happens in slim containers.
    """
    if sys.platform.startswith("win"):
        command = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host]
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout + 3,
            check=False,
        )
    except FileNotFoundError:
        return None, "no ping command on this machine"
    except subprocess.TimeoutExpired:
        return False, "ping timed out"
    output = result.stdout.decode("utf-8", "replace")
    if result.returncode == 0:
        return True, "ICMP reply"
    if "ttl" in output.lower():
        return True, "ICMP reply"
    return False, "no ICMP reply"


def tcp_open(host, port, timeout=0.6, port_map=None):
    """True when something accepts a TCP connection on that port."""
    real_port = (port_map or {}).get(port, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, real_port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def probe_ports(host, ports=None, timeout=0.6, port_map=None, workers=12):
    """Probe several ports at once so a dead address costs one timeout, not ten.

    With a port_map (the simulator), only the mapped ports are probed and
    everything else counts as closed. Probing 127.0.0.1 without that would
    report whatever happens to be listening on the machine running the test,
    which is not the device we are pretending to look at.
    """
    ports = list(ports or COMMON_PORTS)
    if port_map is not None:
        return {port: (tcp_open(host, port, timeout, port_map) if port in port_map else False)
                for port in ports}
    with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as pool:
        results = list(pool.map(lambda port: tcp_open(host, port, timeout, port_map), ports))
    return dict(zip(ports, results))


# --------------------------------------------------------------------------
# Layer 3: the MAC address and its vendor
# --------------------------------------------------------------------------


def arp_mac(host, timeout=3):
    """Read the local ARP table. Returns (mac, detail); mac is None when absent."""
    if sys.platform.startswith("win"):
        commands = [["arp", "-a", host]]
    else:
        commands = [["ip", "neigh", "show", host], ["arp", "-n", host]]
    for command in commands:
        try:
            result = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=timeout, check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        output = result.stdout.decode("utf-8", "replace")
        match = MAC_RE.search(output)
        if match:
            return normalise_mac(match.group(1)), "local ARP table"
    if not sys.platform.startswith("win"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if parts and parts[0] == host and len(parts) > 3:
                        match = MAC_RE.search(parts[3])
                        if match and parts[3] != "00:00:00:00:00:00":
                            return normalise_mac(match.group(1)), "/proc/net/arp"
        except OSError:
            pass
    return None, "not in the ARP table (normal when the device is on another subnet)"


def normalise_mac(mac):
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(digits) != 12:
        return mac.upper()
    return ":".join(digits[index:index + 2] for index in range(0, 12, 2))


def oui_vendor(mac):
    """Returns (vendor, prefix). vendor is None when the prefix is not known."""
    if not mac:
        return None, ""
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(digits) < 6:
        return None, ""
    prefix = digits[:6]
    return OUI_VENDORS.get(prefix), prefix


# --------------------------------------------------------------------------
# Layer 5: what the web interface says
# --------------------------------------------------------------------------


def http_banner(host, port, tls=False, timeout=1.2, port_map=None):
    """Fetch the title and Server header from a web interface."""
    real_port = (port_map or {}).get(port, port)
    if tls:
        context = ssl.create_default_context()
        # Cameras and printers use self-signed certificates, and refusing to
        # read the banner would hide exactly the device we are trying to find.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, real_port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, real_port, timeout=timeout)
    try:
        connection.request("GET", "/", headers={"User-Agent": "switch-health-check", "Connection": "close"})
        response = connection.getresponse()
        body = response.read(4096).decode("utf-8", "replace")
        return {
            "port": port,
            "status": response.status,
            "server": response.getheader("Server") or "",
            "title": clean_title(body),
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"port": port, "error": str(exc) or exc.__class__.__name__}
    finally:
        connection.close()


def clean_title(body):
    match = TITLE_RE.search(body or "")
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:120]


# --------------------------------------------------------------------------
# Layer 6: the conclusion
# --------------------------------------------------------------------------


def identify(evidence):
    """Best guess at the device type, with the evidence, or unidentified.

    Returns {"type", "confidence", "reasons"}. confidence is strong, likely or
    thin, and a thin answer is reported as unidentified on purpose: a guess
    with nothing behind it is worse than saying "I do not know".
    """
    open_ports = {port for port, is_open in (evidence.get("tcp") or {}).items() if is_open}
    http = evidence.get("http") or {}
    server = " ".join((entry.get("server") or "") for entry in http.values()).lower()
    titles = " ".join((entry.get("title") or "") for entry in http.values()).lower()
    mac_vendor = (evidence.get("mac_vendor") or "").lower()
    snmp = evidence.get("snmp") or {}
    haystack = " ".join([server, titles, mac_vendor, (snmp.get("sys_descr") or "").lower()])

    def found(word_list):
        for word in word_list:
            if word in haystack:
                return word
        return ""

    reasons = []

    # Cameras: RTSP is the giveaway, then the words the device uses for itself.
    if 554 in open_ports:
        reasons.append("RTSP video is open on port 554")
        word = found(CAMERA_WORDS)
        if word:
            reasons.append('the device calls itself "%s"' % word)
            return {"type": "IP camera", "confidence": "strong", "reasons": reasons}
        return {"type": "IP camera", "confidence": "likely", "reasons": reasons}

    word = found(CAMERA_WORDS)
    if word:
        reasons.append('the device calls itself "%s"' % word)
        if 8000 in open_ports:
            reasons.append("port 8000 is the Hikvision web/stream port")
            return {"type": "IP camera", "confidence": "strong", "reasons": reasons}
        return {"type": "IP camera", "confidence": "likely", "reasons": reasons}

    # Printers.
    if 9100 in open_ports or 515 in open_ports:
        reasons.append("port 9100 (raw printing) is open" if 9100 in open_ports
                       else "port 515 (LPD printing) is open")
        word = found(PRINTER_WORDS)
        if word:
            reasons.append('the device calls itself "%s"' % word)
        return {"type": "Network printer", "confidence": "strong", "reasons": reasons}

    word = found(PRINTER_WORDS)
    if word:
        reasons.append('the device calls itself "%s"' % word)
        return {"type": "Network printer", "confidence": "likely", "reasons": reasons}

    # IP phones.
    if 5060 in open_ports:
        reasons.append("SIP is open on port 5060, which is how IP phones register")
        word = found(PHONE_WORDS)
        if word:
            reasons.append('the device calls itself "%s"' % word)
        return {"type": "IP phone", "confidence": "strong", "reasons": reasons}

    word = found(PHONE_WORDS)
    if word:
        reasons.append('the device calls itself "%s"' % word)
        return {"type": "IP phone", "confidence": "likely", "reasons": reasons}

    # Apple handhelds.
    if 62078 in open_ports:
        reasons.append("port 62078 is the iPhone/iPad sync service")
        return {"type": "iPhone or iPad", "confidence": "strong", "reasons": reasons}

    # Anything that answered SNMP and described itself.
    if snmp and snmp.get("reachable"):
        descr = (snmp.get("sys_descr") or "").lower()
        word = found(SWITCH_WORDS)
        reasons.append("it answered SNMP")
        if snmp.get("vendor"):
            reasons.append("and describes itself as %s" % snmp["vendor"])
        if word:
            reasons.append('its description contains "%s"' % word)
            return {"type": "Network switch", "confidence": "strong", "reasons": reasons}
        return {"type": "Network device (SNMP)", "confidence": "likely", "reasons": reasons}

    # Windows.
    if 3389 in open_ports:
        reasons.append("port 3389 (Remote Desktop) is open")
        return {"type": "Windows PC or server", "confidence": "likely", "reasons": reasons}
    if 445 in open_ports:
        reasons.append("port 445 (file sharing) is open")
        return {"type": "Windows PC or server", "confidence": "likely", "reasons": reasons}

    # Everything else is thin, and the report says so.
    if 22 in open_ports:
        reasons.append("only SSH is open, which every Unix box and many switches have")
    if 23 in open_ports:
        reasons.append("only telnet is open, which switches and old printers both use")
    if http and any(entry.get("status") for entry in http.values()):
        reasons.append("it serves a web page with nothing identifying on it")
    if not reasons:
        if evidence.get("alive") is False:
            reasons.append("nothing answered: no ICMP reply and no open port")
        else:
            reasons.append("it answered something, but nothing said what it is")
    if mac_vendor:
        reasons.append("the MAC prefix belongs to %s" % evidence.get("mac_vendor"))
    return {"type": "unidentified", "confidence": "thin", "reasons": reasons}


# --------------------------------------------------------------------------
# The whole investigation
# --------------------------------------------------------------------------


def investigate(entry, timeout=2.0, retries=1, reboot_hours=24.0, sample_seconds=0.0,
                port_timeout=0.6, ports=None, port_map=None, simulate=False,
                skip_snmp=False):
    """Run every layer for one address and return a DeviceInfo."""
    info = DeviceInfo(name=entry.name, host=entry.host, port_number=entry.port,
                      community=entry.community)

    alive, alive_detail = ping(entry.host, timeout=min(timeout, 1.0))
    info.alive = alive
    info.alive_detail = alive_detail

    tcp = probe_ports(entry.host, ports, port_timeout, port_map)
    info.open_ports = sorted(port for port, is_open in tcp.items() if is_open)

    if alive is not True and info.open_ports:
        # ICMP is often blocked while the device is perfectly alive. An open
        # TCP port is stronger evidence than a missing ping reply.
        alive = True
        info.alive = True
        info.alive_detail = "no ICMP reply, but port %d accepted a connection" % info.open_ports[0]

    http_results = {}
    for port, tls in ((80, False), (443, True)):
        if tcp.get(port):
            http_results[port] = http_banner(entry.host, port, tls=tls, timeout=1.2, port_map=port_map)
    info.http = http_results

    mac, mac_detail = arp_mac(entry.host)
    info.mac = mac or ""
    info.mac_detail = mac_detail
    vendor, prefix = oui_vendor(mac)
    info.mac_vendor = vendor or ""
    info.mac_prefix = prefix

    if not skip_snmp:
        snmp = lookup_device(
            entry, timeout=timeout, retries=retries,
            reboot_hours=reboot_hours, sample_seconds=sample_seconds,
        )
        for field_name in (
            "reachable", "error", "sys_name", "sys_descr", "sys_location", "uptime_seconds",
            "rebooted", "vendor", "vendor_source", "model", "model_source", "serial",
            "serial_source", "hardware_rev", "software_rev", "entity_entries", "ports",
            "notes", "elapsed",
        ):
            setattr(info, field_name, getattr(snmp, field_name))
    else:
        info.model_source = NOT_REPORTED
        info.serial_source = NOT_REPORTED

    if info.reachable and info.alive is not True:
        info.alive = True
        info.alive_detail = "SNMP answered (ICMP did not)"
        alive = True

    evidence = {
        "alive": alive,
        "tcp": tcp,
        "http": http_results,
        "mac_vendor": info.mac_vendor,
        "snmp": {
            "reachable": info.reachable,
            "sys_descr": info.sys_descr,
            "vendor": info.vendor,
        },
    }
    info.verdict = identify(evidence)
    info.simulated = simulate
    return info
