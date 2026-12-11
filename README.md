# switch-health-check

One command that walks every Cisco and Aruba switch on the property over SNMP
and tells you, in plain words, which switch is not answering, which ports are
down and which ports are collecting errors.

Built for a hotel network: a few dozen access switches, no monitoring server,
and a supervisor with a laptop. Python 3, standard library only, runs on
Windows.

```
Switch health check - 4 switch(es) from inventory.csv
2026-12-11 21:02   timeout 2s   retries 1   SNMP v2c read-only

NEEDS ATTENTION (5)
  [!] POOL-SW        unreachable - no answer in 2s after 2 tries
  [!] FLOOR2-SW      1/9                    link down (admin up, oper down)  (Elevator camera)
  [!] FLOOR2-SW      1/7                    1180 errors counted since last clear (in 1180 / out 0)  (Meeting room AP)
  [!] FLOOR2-SW      1/7                    61 new errors in 5s  (Meeting room AP)
  [!] SPA-SW         rebooted - uptime 3m 0s
```

## What you need

- Python 3.9 or newer (`python --version`). Nothing to install with pip.
- An SNMP **read-only** community string on the switches. On Cisco that is
  usually `snmp-server community <string> RO`; on Aruba it is the SNMPv1/v2c
  community under `snmp-server community <string> operator`.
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
2. Run:

```
python -m swhealth --inventory inventory.csv --html report.html --csv report.csv
```

Inventory columns: `name`, `host`, `vendor` (`cisco` or `aruba`), `community`,
and optional `port` (default 161). Lines starting with `#` are ignored.

### Options

| Option | Default | What it does |
| --- | --- | --- |
| `--inventory PATH` | `inventory.csv` | the switch list |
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
  tested against the built-in simulator, over real SNMP over real UDP, on
  Python 3.9 and 3.12. It has not touched a Cisco or Aruba device. Expect a
  first run on the real property to surface something: a community string, a
  VLAN, an ACL, an odd `ifIndex`. The simulator covers the protocol, not the
  hardware.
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
- **SNMP v2c is cleartext.** The community string travels unencrypted. Use a
  read-only community, keep management on its own VLAN, and do not reuse a
  password. SNMPv3 is not implemented.
- **No history.** Each run is a snapshot. For trending and alerting, point
  Checkmk or Zabbix at the same switches; this tool is for the five-minute
  morning check, not for replacing a monitoring server.
- **Interface names differ.** Cisco gives you `GigabitEthernet1/0/7` with
  `ifName` `Gi1/0/7`; ArubaOS-Switch gives `1/7`. The alias column is whatever
  the engineer typed into `ifAlias`, and some older ArubaOS builds have no
  `ifName` at all, so the tool falls back to `ifDescr`. It is worth naming your
  ports on the switches; the report is much easier to read when it says
  "Reception printer" instead of "1/2".

## How it is tested

36 unit tests, standard library `unittest`, no hardware:

```
python -m unittest discover -s tests -t . -v
```

The tests stand up the simulator on real UDP sockets and check the whole path:
BER encoding, OID round trips, GET, GETNEXT, GETBULK with fallback for firmware
that refuses it, wrong community, a dead switch, a link-down port, a disabled
port, error counters that climb while the test watches, a recent reboot,
inventory parsing and its error messages, console ordering, the CSV, and the
HTML (self-contained, and escaping what a switch reports).

GitHub Actions runs the same suite on every push on Python 3.9 and 3.12, then
runs the tool end to end against the simulator and uploads the sample reports.

## Layout

```
swhealth/snmp.py        BER codec and a small SNMP v2c client (GET/GETNEXT/GETBULK)
swhealth/collect.py     inventory, polling, port state and the run model
swhealth/report.py      console report, CSV, self-contained HTML
swhealth/simulator.py   fake switches on real UDP sockets, plus the demo property
swhealth/__main__.py    command line
tests/test_swhealth.py  36 tests, all against the simulator
docs/index.html         a sample HTML report, from a simulator run
```

Built for hotel IT by Eng. Mohamed Adel.
