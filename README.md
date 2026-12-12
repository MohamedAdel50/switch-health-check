# switch-health-check

One command that walks every Cisco and Aruba switch on the property over SNMP
and tells you, in plain words, which switch is not answering, which ports are
down and which ports are collecting errors.

Built for a hotel network: a few dozen access switches, no monitoring server,
and a supervisor with a laptop. Python 3, standard library only, runs on
Windows.

```
Switch health check - 5 switch(es) from the built-in simulator
2026-12-12 11:41   timeout 2s   retries 1   SNMPv3 authPriv
SIMULATOR RUN - every device below is fake, nothing on the network was touched

NEEDS ATTENTION (5)
  [!] POOL-SW        unreachable - no answer in 2s
  [!] FLOOR2-SW      1/6                    link down (admin up, oper down)  (Housekeeping AP)
  [!] FLOOR2-SW      1/7                    1186 errors counted since last clear (in 1186 / out 0)  (Meeting room AP)
  [!] FLOOR2-SW      1/11                   42 errors counted since last clear (in 42 / out 0)  (Manager PC)
  [!] SPA-SW         rebooted - uptime 3m 0s

SUMMARY
  switches   5 in the inventory, 4 answered, 1 did not
  ports      28 physical, 22 up, 1 link down, 5 disabled
  errors     2 port(s) with error counters, 0 climbing right now
  reboots    1 switch(es) up less than a day
  run took   4.0s
```

That run is the built-in simulator, and the banner says so. Against your own
inventory the report has the same shape with your switch names, over SNMPv3
authPriv.

## Enable read-only SNMPv3 on the switches (do this once)

The tool talks SNMPv3 with authentication and privacy (`authPriv`): the password
is never sent in the clear and the replies are encrypted. Nothing here gives
write access.

Two values go into every command below. Pick them once and keep them out of
chats and out of any file that git tracks:

- an **auth passphrase**, at least 8 characters
- a **privacy passphrase**, at least 8 characters, different from the first

The tool defaults to `sha256` for authentication and `aes128` for privacy. If a
switch rejects `sha256`, use `sha` (SHA-1) there and set `"auth_protocol":
"sha1"` for that switch in the credentials file.

Syntax differs between firmware versions on all three platforms. If a line is
rejected, put the switch in that configuration mode and type `?` to see what
your version accepts. Nothing below changes forwarding: it adds a read-only
user and, on Cisco, an access list that limits it to your laptop.

**Cisco IOS and IOS-XE** (Catalyst 2960, 3560, 9200, 9300):

```
conf t
snmp-server view SWHEALTH iso included
snmp-server group SWHEALTH v3 priv read SWHEALTH access 90
access-list 90 permit 10.20.0.50
snmp-server user swhealth-ro SWHEALTH v3 auth sha AUTH-PASSPHRASE priv aes 128 PRIV-PASSPHRASE
snmp-server location Server room rack 1
snmp-server contact it@yourhotel
end
write memory
```

`v3 priv` is authPriv: authentication and encryption. `read SWHEALTH` with the
`iso` view is read-only for every object. Replace `10.20.0.50` with the
supervisor's laptop. Check it with `show snmp user` and `show snmp group`.

**ArubaOS-Switch** (ProCurve 2530, 2920, 2930, 3810):

```
configure terminal
snmpv3 enable
snmpv3 user "swhealth-ro" auth sha "AUTH-PASSPHRASE" priv aes "PRIV-PASSPHRASE"
snmpv3 group operatorpriv user "swhealth-ro" sec-model ver3
write memory
```

`operatorpriv` is the read-only group with authentication and privacy;
`managerpriv` is read-write and the tool does not need it. The quotes are part
of the syntax on this platform. `snmpv3 enable` asks a couple of questions the
first time; answer them, then run the rest. Check it with `show snmpv3 user`.

**ArubaOS-CX** (6000, 6300, 8320):

```
configure terminal
snmpv3 user swhealth-ro auth sha auth-pass AUTH-PASSPHRASE priv aes priv-pass PRIV-PASSPHRASE
snmpv3 user swhealth-ro security-level auth-priv
end
write memory
```

A user created this way is read-only; write access needs an `snmpv3 group`
entry, and the tool does not need one. Check it with `show snmpv3 user`.

Then confirm from the laptop before running anything else:

```
python -m swhealth check-creds --inventory inventory.csv
```

### v2c: last resort only, with a warning

SNMPv2c sends one shared string, in the clear, on every request, and anyone who
sees it once can read every switch that uses it. Use it only for a switch whose
firmware cannot do SNMPv3, and only on a management VLAN.

```
! Cisco IOS / IOS-XE - last resort
snmp-server community READ-ONLY-STRING RO 90

! ArubaOS-Switch - last resort
snmp-server community "READ-ONLY-STRING" operator

! ArubaOS-CX - last resort
snmp-server community READ-ONLY-STRING
```

The string goes in the credentials file with `"security_level": "v2c"`, never in
the inventory CSV. The report marks those switches `v2c (last resort)` so you
can see which ones are still on it.

## Where the credentials live (and never live)

The passphrases live in one file on the management laptop, or in environment
variables. They never live in the inventory CSV, in this repository, or in a
chat message.

1. Copy `credentials.example.json` to `snmp-credentials.json`.
2. Fill in the real passphrases. The file is already in `.gitignore`.
3. Put the switch addresses in `inventory.csv` (copied from
   `inventory.example.csv`) with a `credential` column naming the entry.

```
{
  "switches": {
    "CORE-SW1": {
      "username": "swhealth-ro",
      "security_level": "authPriv",
      "auth_protocol": "sha256",
      "auth_passphrase": "the real one",
      "priv_protocol": "aes128",
      "priv_passphrase": "the other real one"
    },
    "*": { "username": "swhealth-ro", "auth_passphrase": "...", "priv_passphrase": "..." }
  }
}
```

A `*` entry covers every switch that has no entry of its own. Instead of a file
you can use environment variables, one set per switch name:

```
set SWH_CORE_SW1_USERNAME=swhealth-ro
set SWH_CORE_SW1_AUTH_PASSPHRASE=...
set SWH_CORE_SW1_PRIV_PASSPHRASE=...
```

or point `SWHEALTH_CREDENTIALS` at a file somewhere else.

The tool refuses to run when:

- the credentials file is **tracked by git** (`git ls-files` finds it), because
  that means the passphrases are in a commit. It tells you to run
  `git rm --cached` and to rotate them on the switches.
- a passphrase is still a placeholder from the example file.
- an inventory CSV has a `community`, `passphrase` or similar column.

`credentials.example.json` is the one file exempt from that check, because it
is meant to be in the repository: it holds placeholders, and the placeholder
check above is what stops a run that copied it without filling it in.

**Keep the inventory and the credentials on the management machine, never in a chat or a public repo.**

## Check the credentials before anything else (`check-creds`)

```
python -m swhealth check-creds --inventory inventory.csv
```

One line per switch: `OK` when it answered over SNMPv3 authPriv, `V2C` when it
only answered over v2c (the last-resort path), `FAILED` when it did not answer,
and `MISSING` when there is no credential entry for that switch. It prints the
username, the protocols and `***` where a passphrase would be. Exit code 1 means
at least one switch failed.

## What it does not do

- **It has never been run against a real switch.** Every test in this
  repository runs against the built-in simulator, over real SNMP over real UDP.
  The first run on the property may still surface something the simulator
  cannot: a community string, a VLAN, an ACL, an odd `ifIndex`, a firmware
  quirk.
- It does not change anything on a device. Every request is a read.
- It does not discover switches, keep history, or send alerts. You supply the
  inventory, and each run is a snapshot.
- It does not read vendor-private data: no CPU, temperature, PoE budget or
  spanning-tree state.
- It cannot make an old switch support SNMPv3. Where a switch only speaks v2c,
  the tool still works, but that switch's shared string travels unencrypted and
  the report says so.

## What you need

- Python 3.10 or newer (`python --version`). Nothing to install with pip.
- An SNMPv3 **read-only** user on the switches, with authentication and privacy
  (see the enable section above). A v2c read-only community still works as a
  last resort for a switch that cannot do v3.
- Your laptop able to reach the switches on UDP 161. On most hotel networks the
  management VLAN is where the switches live, so you may need to be on that
  VLAN or on a VPN into it.

No device is changed. The tool only reads standard MIB-II and IF-MIB objects.

## Try it with no hardware

```
python -m swhealth --simulate --sample-errors 5
```

That starts a fake property on 127.0.0.1: a healthy core switch, a floor switch
with a dead port, a disabled port and a port eating errors, a switch that
rebooted three minutes ago, and a switch that never answers. Every number in
the output comes from that fake network, and the output says so.

Write the same run to files:

```
python -m swhealth --simulate --csv report.csv --html report.html
```

Open `report.html` in a browser to see the version you would send to
management. It is one file with no external images, scripts or fonts, so it
works as an email attachment or on a USB stick.

## Against the real switches

1. Copy `inventory.example.csv` to `inventory.csv` and put in your own rows.
2. Copy `credentials.example.json` to `snmp-credentials.json` and fill it in.
3. Run:

```
python -m swhealth --inventory inventory.csv --html report.html --csv report.csv
```

Inventory columns: `name`, `host`, `platform`, `credential`, and optional `port`
(default 161). Lines starting with `#` are ignored. There is deliberately no
column for a passphrase or a community: a CSV with one is refused, because
inventory files get emailed around and committed by accident.

`platform` is `cisco`, `aruba-procurve` (ArubaOS-Switch, the ProCurve line:
2530, 2920, 2930, 3810) or `aruba-cx` (ArubaOS-CX: 6000, 6300, 8320). Leave it
blank and the tool works it out from `sysDescr` and reports what it actually
talked to. The older `vendor` column with `cisco` or `aruba` still works, and
`aruba` means ArubaOS-Switch.

### Options

| Option | Default | What it does |
| --- | --- | --- |
| `--inventory PATH` | `inventory.csv` | the switch list, addresses only |
| `--credentials PATH` | `snmp-credentials.json` | where the passphrases are (or set `SWHEALTH_CREDENTIALS`) |
| `--simulate` | off | ignore the inventory, run against the fake property |
| `--timeout SECONDS` | 2 | how long to wait for one reply |
| `--retries N` | 1 | retries per request, so one dead switch costs seconds, not minutes |
| `--jobs N` | 8 | switches polled at the same time |
| `--reboot-hours H` | 24 | flag a switch whose uptime is under this many hours |
| `--sample-errors SECONDS` | off | read the error counters twice, this far apart, and report errors arriving now |
| `--csv PATH` | off | also write a CSV, one row per port |
| `--html PATH` | off | also write the self-contained HTML report |
| `--no-color` | off | plain output, for a log file |

### Exit codes

- `0` everything answered and nothing is broken
- `1` at least one problem: a switch down, a link down, a port with errors, or a recent reboot
- `2` the inventory could not be read

That makes it usable from Task Scheduler: run it every morning, and let the
exit code or the HTML file be the alert.

## Check the switches before anything else (`preflight`)

```
python -m swhealth preflight --inventory inventory.csv
```

One line per switch: can it be reached, can its SNMP be read, and can the
forwarding table the tool needs be read. A healthy property looks like this:

```
Preflight - 5 switch(es) from inventory.csv
2026-12-11 21:20   read-only SNMP

  OK    CORE-SW1       10.20.0.11       cisco                          Q-BRIDGE dot1qTpFdbTable
  OK    FLOOR2-SW      10.20.2.12       aruba-procurve                 Q-BRIDGE dot1qTpFdbTable
  OK    SPA-SW         10.20.3.13       aruba-cx                       Q-BRIDGE dot1qTpFdbTable
  OK    BAR-SW         10.20.5.15       aruba-procurve                 BRIDGE dot1dTpFdbTable
  FAIL  POOL-SW        10.20.4.14       cisco                          no answer in 2s after 2 tries

4 OK, 0 warning, 1 failed
```

- `OK` - SNMP answers and the forwarding table is readable, so `where` will work.
- `WARN` - SNMP answers but no forwarding table came back, so `where` cannot
  find ports on that switch.
- `FAIL` - nothing answered. Wrong credentials look exactly like a dead switch,
  so run `check-creds` first, then check the management VLAN, then the box.

The platform column shows what was configured, or what was detected from the
switch's own description when the column was left blank.

Exit codes: `0` every switch is OK, `1` at least one warning or failure.

## Look up one device

When you have an address and do not know what is on it, skip the inventory:

```
python -m swhealth lookup 10.20.0.11 --credentials snmp-credentials.json
```

It works down a list of layers and stops as soon as something identifies the
device. Most devices on a hotel network never speak SNMP: cameras, printers,
phones, TVs, PCs.

1. **Is it alive** - an ICMP ping, and a TCP probe when ICMP is blocked, which
   is common on camera and guest VLANs.
2. **SNMP**, when the device answers it: sysName, vendor, model, serial
   number, location, uptime, and every interface with admin and oper state,
   speed, alias, error and discard counters.
3. **The MAC address** from the local ARP table, then the vendor from a
   bundled offline OUI table. When the prefix is not in the table it says
   "vendor unknown" rather than inventing an owner.
4. **Common ports**, probed in parallel with short timeouts: 22, 23, 80, 139,
   443, 445, 515, 554, 5060, 3389, 8000, 9100, 62078.
5. **The web interface**: page title and `Server` header over HTTP and HTTPS,
   self-signed certificates included, because that is exactly what cameras and
   printers serve.
6. **One conclusion line** naming the device type with the evidence behind it,
   or `unidentified` when the evidence is thin.

Model and serial come from the ENTITY-MIB physical table, which is where a
switch keeps its own identity:

- `serial` is `entPhysicalSerialNum` of the **chassis** entry, not the first
  serial in the table, because power supplies and line cards have their own.
- `model` is `entPhysicalModelName`, falling back to the model inside
  `sysDescr` when the device does not implement ENTITY-MIB.
- Every line says where its value came from. A device that does not report a
  serial gets `not reported`, never a guess.

Three simulated devices, no hardware needed:

```
python -m swhealth lookup CORE-SW1 --simulate
python -m swhealth lookup CAM-LOBBY --simulate
python -m swhealth lookup UNKNOWN-DEVICE --simulate
```

Options: `--credentials`, `--port`, `--timeout`, `--retries`,
`--sample-errors`, `--vendor` (only used when `sysDescr` does not say), and
`--no-color`.

Exit codes: `0` the device answered something, `1` nothing answered, `2` a
usage error.

A dead address costs a couple of seconds rather than a hung terminal: every
probe has its own timeout and they run in parallel.

## Where is this IP? (`where`)

The question that comes up most often on a live network: someone hands you an
address, or you find one in the logs, and you need to know what it is and which
switch port it is plugged into.

```
python -m swhealth where 10.6.120.156 --inventory inventory.csv
```

The answer comes first, the evidence under it:

```
10.6.120.156 is IP camera   (strong)
  serial      DS-2CD2143G0-I20190101AAWR    ENTITY-MIB entPhysicalSerialNum
  model       DS-2CD2143G0-I                ENTITY-MIB entPhysicalModelName
  on          FLOOR2-SW port 1/9 (link up)           "Elevator camera"
  VLAN        VLAN 120 Guest-CCTV   (port PVID 120)
  MAC         44:19:B6:1A:2B:3C              Hangzhou Hikvision - the local ARP table
```

How it gets there, in the same order a person would:

1. **IP to MAC** from the local ARP table. When the device is on another
   subnet, add `--router 10.6.120.1` and it reads the router's own ARP table
   (`ipNetToMediaPhysAddress`) instead, and says which table it used.
2. **MAC to switch port** by polling every switch in the inventory for its
   forwarding table: `dot1qTpFdbTable` first, `dot1dTpFdbTable` when the switch
   is too old for Q-BRIDGE. The bridge port is then mapped to its `ifIndex` and
   its interface name through `dot1dBasePortIfIndex`, and the port's link state
   is read from `ifOperStatus`.
3. **VLAN** from the Q-BRIDGE tables: the VLAN the MAC is learned in, its name
   from `dot1qVlanStaticName`, and the port's PVID from `dot1qPvid` when the
   switch reports it.
4. **The device itself**, from the same layers as `lookup`: SNMP identity,
   model, serial, OUI vendor, open ports, and the one-line conclusion.

If the MAC is not in any switch's table the report says so and says why: the
device is behind an unmanaged switch or a wireless access point, the entry has
aged out (five minutes on most switches), or the switches cannot be read over
SNMP. It never fills the gap with a guess.

Try the whole chain with no hardware:

```
python -m swhealth where CAM-LOBBY --simulate
python -m swhealth where CORE-SW1 --simulate
```

Options: `--inventory`, `--credentials`, `--router`,
`--timeout`, `--retries`, `--no-color`.

Exit codes: `0` the port was found, `1` it was not, `2` a usage error.

## What it reports

Per switch: reachable or not, `sysName`, `sysDescr`, model, location, uptime,
and a warning when the uptime says the switch restarted recently.

Per port: admin status, operational status, speed, and the in/out error and
discard counters. Ports are sorted so the broken ones come first, and the
report opens with a single list of everything that needs attention, grouped by
switch.

Down means two different things and the report keeps them apart:

- **link down** - admin up, but nothing is up on the other end. A cable, a
  dead device or a bad port. This is a fault.
- **disabled** - turned off on purpose. Not a fault, but it is counted, so a
  port that was disabled by mistake is visible.

VLAN interfaces, loopbacks and tunnels are polled but never counted as faults;
only physical ports and LAGs are.

## Honest limits

- **Never run against a real switch.** Everything in this repository was
  tested against the built-in simulator, over real SNMP over real UDP. It has not touched a Cisco or Aruba device. Expect a
  first run on the real property to surface something: a v3 user the switch
  rejects, a VLAN, an ACL, an odd `ifIndex`. The simulator covers the
  protocol, not the hardware.
- **Error counters are totals since the switch last cleared them.** A switch up
  for two years with 40 old errors on a port is not the same as a port taking
  40 errors a minute. That is what `--sample-errors` is for: it shows what is
  arriving right now. Without it, treat the totals as a hint, not a verdict.
- **Uptime wraps.** `sysUpTime` is a 32-bit counter of hundredths of a second,
  so it rolls over after about 497 days. A switch up longer than that can look
  freshly rebooted.
- **No vendor-specific data.** No CPU, temperature, PoE budget or spanning-tree
  state. Those live in private MIBs that differ per platform and firmware, and
  getting them wrong is worse than not having them.
- **It does not find switches.** You give it the inventory. If a switch is
  missing from the CSV, the report is happy and wrong.
- **v2c is cleartext when you use it.** SNMPv3 authPriv is what this tool is
  built for and what the enable section sets up. v2c exists only for a switch
  whose firmware cannot do v3: its one shared string travels unencrypted, so
  keep it on the management VLAN and never reuse a password.
- **No SNMPv1.** v2c and v3 only. A device that answers nothing but v1 (very old
  firmware) cannot be read, and the report will call it unreachable.
- **SNMPv3 support stops at the standard.** USM with MD5, SHA-1 or SHA-256
  authentication and AES-128 privacy, authPriv or below. There is no DES
  privacy, no SHA-512, no AES-192 or AES-256, no SNMPv3 over IPv6, and no traps
  or informs. What the tool can read is decided by the switch's own view and
  access list; the tool does not configure them.
- **The tool cannot create or change the SNMPv3 user.** The enable commands in
  this README are text for an engineer to run on the switch. The tool only
  reads, and it cannot tell you a passphrase is wrong until it tries it.
- **No history.** Each run is a snapshot. For trending and alerting, point
  Checkmk or Zabbix at the same switches; this tool is for the five-minute
  morning check, not for replacing a monitoring server.
- **The MAC address only appears for devices on the same subnet.** It comes
  from your laptop's ARP table, so anything behind a router shows nothing. The
  bundled OUI table is a short list of the vendors common in hotels, not the
  full IEEE register; an unknown prefix is reported as unknown.
- **The device type is a judgement, not a fact.** A camera is recognised
  because RTSP is open or the page says Hikvision; a printer because port 9100
  answers. When the evidence is thin the report says `unidentified` and lists
  what it did see. It never labels a device on a hunch.
- **Forwarding tables differ by platform.** Cisco IOS and IOS-XE and
  ArubaOS-CX answer Q-BRIDGE `dot1qTpFdbTable`. ArubaOS-Switch answers plain
  BRIDGE `dot1dTpFdbTable` on many builds, which carries no VLAN number, so
  `where` can name the port but not the VLAN on those. If a platform exposes
  neither standard table, `--vendor-fdb-oid` lets you point at its own table;
  the tool will not guess one.
- **`where` needs every switch readable.** One switch that refuses SNMP can be
  the switch the device is on. The report lists the switches it could not read
  separately from the ones that answered and did not know the MAC.
- **Forwarding tables are short-lived.** A quiet device drops out of the table
  after about five minutes of silence, so a printer that is asleep may not be
  found until it sends traffic again. Ping it and look again.
- **Wireless clients appear on the access point's uplink port**, not on the
  port of the AP's switch, because that is where their MAC is actually
  learned. That is the truth of the network, not a bug in the tool.
- **Interface names differ.** Cisco gives you `GigabitEthernet1/0/7` with
  `ifName` `Gi1/0/7`; ArubaOS-Switch gives `1/7`. The alias column is whatever
  the engineer typed into `ifAlias`, and some older ArubaOS builds have no
  `ifName` at all, so the tool falls back to `ifDescr`. It is worth naming your
  ports on the switches; the report is much easier to read when it says
  "Reception printer" instead of "1/2".

## How it is tested

94 unit tests, standard library `unittest`, no hardware:

```
python -m unittest discover -s tests -t . -v
```

The tests stand up the simulator on real UDP sockets and check the whole path:
BER encoding, OID round trips, GET, GETNEXT, GETBULK with fallback for firmware
that refuses it, wrong community, a dead switch, a link-down port, a disabled
port, error counters that climb while the test watches, a recent reboot,
inventory parsing and its error messages, console ordering, the CSV, and the
HTML (self-contained, and escaping what a switch reports). For the lookup:
MAC normalisation and OUI lookup, page-title cleaning, ENTITY-MIB chassis
selection over a power supply, the "not reported" path, and the identification
logic for a camera, a printer, an IP phone, a switch, a device with only SSH
open, and a device that answered nothing at all. For `where`: the forwarding
table suffix parsing, a MAC resolving to switch port, VLAN and PVID, an unknown
MAC being reported as not found with its reason, the router-ARP path, and the
whole command end to end in the simulator.

For SNMPv3 the suite checks the key derivation against the published RFC 3414
test vectors (both MD5 and SHA-1, unlocalized and localized) and AES-128 against
the FIPS-197 vector, then runs a whole health check over v3 against the
simulator: discovery, authenticated and encrypted GET and GETBULK, a wrong
passphrase being refused, and an unknown user being named in the error. The
credential rules have their own tests: a credentials file that git tracks is
refused, placeholders stop the run, the example file carries placeholders only,
an inventory with a secret column is refused, `check-creds` prints no
passphrase, and no file in the repository uses the old shared name.

GitHub Actions runs the same suite on every push, on Python 3.12 and 3.13, then
runs the tool end to end against the simulator and uploads the sample reports.

## Layout

```
swhealth/snmp.py        BER codec and a small SNMP v2c client (GET/GETNEXT/GETBULK)
swhealth/snmpv3.py      SNMPv3: USM key derivation, auth digests, AES-128 CFB, the client
swhealth/credentials.py where the passphrases come from, and how they are kept out of git
swhealth/collect.py     inventory, polling, port state and the run model
swhealth/report.py      console report, CSV, self-contained HTML
swhealth/simulator.py   fake switches on real UDP sockets, plus the demo property
swhealth/discover.py    what is this IP: ping, ports, MAC/OUI, web banner, verdict
swhealth/trace.py       where is this IP: ARP, forwarding tables, bridge port, VLAN
swhealth/__main__.py    command line
tests/test_swhealth.py  94 tests, all against the simulator
credentials.example.json  the shape of the credentials file, placeholders only
docs/index.html         a sample HTML report, from a simulator run
```

Built for hotel IT by Eng. Mohamed Adel.
