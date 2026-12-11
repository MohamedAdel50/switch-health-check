"""Tests for switch-health-check.

Everything here runs against the built-in simulator, because there is no
switch to point the tool at. The simulator answers real SNMP over UDP, so the
code under test is the same code that would run against a real Cisco or Aruba.
"""

import contextlib
import csv
import io
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from swhealth import collect, report
from swhealth.credentials import (
    Credentials,
    CredentialError,
    assert_usable,
    inventory_has_secrets,
    load_credentials,
    looks_like_placeholder,
)
from swhealth.snmpv3 import (
    SnmpV3Client,
    encrypt_block,
    expand_key,
    localize_key,
    password_to_key,
)
from swhealth.collect import (
    InventoryEntry,
    detect_platform,
    normalise_platform,
    load_inventory,
    lookup_device,
    pick_chassis,
    poll_switch,
    run_checks,
    human_duration,
)
from swhealth.trace import mac_from_oid_suffix, mac_from_qbridge_suffix, preflight, where
from swhealth.discover import clean_title, identify, investigate, normalise_mac, oui_vendor
from swhealth.simulator import (
    ADMIN_DOWN,
    OPER_DOWN,
    SimulatedNetwork,
    SimulatedPort,
    SimulatedSwitch,
    default_lab,
)
from swhealth.__main__ import run_check_creds
from swhealth.snmp import (
    SnmpClient,
    SnmpError,
    SnmpTimeout,
    decode_oid,
    encode_oid,
    oid_key,
    tlv,
    read_tlv,
)


def poll_lab(jobs=1, sample_seconds=0.0, timeout=0.5, reboot_hours=24.0):
    network = default_lab()
    with network:
        entries = [InventoryEntry(**row) for row in network.entries()]
        return run_checks(
            entries,
            timeout=timeout,
            retries=0,
            reboot_hours=reboot_hours,
            sample_seconds=sample_seconds,
            jobs=jobs,
            inventory_label="simulator",
            simulated=True,
        )


def by_name(run, name):
    for switch in run.switches:
        if switch.name == name:
            return switch
    raise AssertionError("%s is not in the run" % name)


def healthy_network(alias="Reception PC"):
    switch = SimulatedSwitch(
        "TEST-SW",
        vendor="cisco",
        uptime_seconds=30 * 24 * 3600,
        ports=[SimulatedPort("Gi1/0/1", alias), SimulatedPort("Gi1/0/2", "Lobby AP")],
    )
    return SimulatedNetwork([switch])


class EncodingTests(unittest.TestCase):
    def test_oid_encodes_the_way_rfc_1157_says(self):
        self.assertEqual(
            encode_oid("1.3.6.1.2.1.1.1.0"),
            b"\x06\x08+\x06\x01\x02\x01\x01\x01\x00",
        )

    def test_oid_round_trips(self):
        for oid in (
            "1.3.6.1.2.1.1.5.0",
            "1.3.6.1.2.1.31.1.1.1.18.12",
            "1.3.6.1.4.1.14823.2.2.1.1.2.1.1.1",
            "2.999.3.4",
        ):
            self.assertEqual(decode_oid(encode_oid(oid)[2:]), oid)

    def test_tlv_round_trip_with_long_payload(self):
        payload = b"x" * 300
        tag, body, end = read_tlv(tlv(0x04, payload), 0)
        self.assertEqual(tag, 0x04)
        self.assertEqual(body, payload)
        self.assertEqual(end, len(tlv(0x04, payload)))

    def test_oid_sort_key_puts_index_10_after_index_9(self):
        self.assertLess(oid_key("1.3.6.1.2.1.2.2.1.2.9"), oid_key("1.3.6.1.2.1.2.2.1.2.10"))


class SimulatorProtocolTests(unittest.TestCase):
    def test_get_returns_scalars(self):
        network = default_lab()
        with network:
            core = network.entries("v2c")[0]
            with SnmpClient(core["host"], core["community"], core["port"], timeout=0.5, retries=0) as client:
                varbinds = client.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"])
            self.assertEqual(varbinds[0][2], "CORE-SW1")
            self.assertIsInstance(varbinds[1][2], int)
            self.assertGreater(varbinds[1][2], 3_000_000)

    def test_walk_returns_every_interface_and_stops_at_the_end(self):
        network = default_lab()
        with network:
            floor = network.entries("v2c")[1]
            with SnmpClient(floor["host"], floor["community"], floor["port"], timeout=0.5, retries=0) as client:
                rows = client.walk("1.3.6.1.2.1.2.2.1.2")
        self.assertEqual(len(rows), 12)
        self.assertEqual([value for _oid, _tag, value in rows][0], "1/1")

    def test_wrong_community_is_silence_not_an_error_page(self):
        network = default_lab()
        with network:
            core = network.entries("v2c")[0]
            client = SnmpClient(core["host"], "wrong-community", core["port"], timeout=0.3, retries=0)
            with self.assertRaises(SnmpTimeout):
                client.get(["1.3.6.1.2.1.1.5.0"])
            client.close()

    def test_dead_switch_times_out(self):
        network = default_lab()
        with network:
            pool = [row for row in network.entries("v2c") if row["name"] == "POOL-SW"][0]
            client = SnmpClient(pool["host"], pool["community"], pool["port"], timeout=0.3, retries=0)
            with self.assertRaises(SnmpTimeout):
                client.get(["1.3.6.1.2.1.1.5.0"])
            client.close()

    def test_a_switch_that_refuses_getbulk_still_gets_walked(self):
        switch = SimulatedSwitch(
            "OLD-SW",
            uptime_seconds=10 * 24 * 3600,
            ports=[SimulatedPort("1/1", "PC"), SimulatedPort("1/2", "AP")],
            supports_bulk=False,
        )
        with SimulatedNetwork([switch]) as network:
            row = network.entries()[0]
            entry = InventoryEntry(**row)
            result = poll_switch(entry, timeout=0.5, retries=0)
        self.assertTrue(result.reachable)
        self.assertEqual(len(result.ports), 2)
        self.assertEqual(result.ports[1].alias, "AP")


class PollingTests(unittest.TestCase):
    def test_the_whole_property(self):
        run = poll_lab()
        self.assertEqual(len(run.switches), 5)
        self.assertEqual(
            [switch.name for switch in run.reachable],
            ["CORE-SW1", "FLOOR2-SW", "SPA-SW", "BAR-SW"],
        )
        self.assertEqual([switch.name for switch in run.unreachable], ["POOL-SW"])
        self.assertIn("no answer", by_name(run, "POOL-SW").error)

    def test_a_dead_switch_does_not_stop_the_others(self):
        run = poll_lab(jobs=4)
        self.assertTrue(by_name(run, "CORE-SW1").reachable)
        self.assertFalse(by_name(run, "POOL-SW").reachable)

    def test_uptime_and_model_are_read(self):
        core = by_name(poll_lab(), "CORE-SW1")
        expected = 45 * 24 * 3600 + 3 * 3600 + 12 * 60
        self.assertAlmostEqual(core.uptime_seconds, expected, delta=120)
        self.assertEqual(core.model, "C2960X")
        self.assertEqual(core.sys_name, "CORE-SW1")

    def test_link_down_port_is_found_and_disabled_ports_are_not_called_faults(self):
        floor = by_name(poll_lab(), "FLOOR2-SW")
        self.assertEqual([port.name for port in floor.link_down_ports], ["1/6"])
        self.assertEqual(sorted(port.name for port in floor.disabled_ports), ["1/12", "1/5"])
        self.assertEqual(len(floor.up_ports), 9)

    def test_port_name_falls_back_to_ifdescr_when_the_switch_has_no_ifname(self):
        floor = by_name(poll_lab(), "FLOOR2-SW")
        port = [item for item in floor.ports if item.index == 9][0]
        self.assertEqual(port.name, "1/9")
        self.assertEqual(port.alias, "Elevator camera")

    def test_error_ports_are_found_and_ranked(self):
        floor = by_name(poll_lab(), "FLOOR2-SW")
        names = [port.name for port in floor.error_ports]
        self.assertEqual(names, ["1/7", "1/11"])
        self.assertEqual(floor.error_ports[1].total_errors, 42)

    def test_recent_reboot_is_flagged(self):
        run = poll_lab()
        self.assertEqual([switch.name for switch in run.rebooted], ["SPA-SW"])
        relaxed = poll_lab(reboot_hours=0.001)
        self.assertEqual(relaxed.rebooted, [])

    def test_sampling_shows_errors_arriving_now(self):
        run = poll_lab(sample_seconds=1.5)
        floor = by_name(run, "FLOOR2-SW")
        climbing = floor.climbing_ports
        self.assertEqual([port.name for port in climbing], ["1/7"])
        self.assertGreaterEqual(climbing[0].errors_in_sample, 10)
        self.assertEqual([(switch.name, port.name) for switch, port in run.climbing_ports],
                         [("FLOOR2-SW", "1/7")])

    def test_parallel_polling_gives_the_same_answer(self):
        one = poll_lab(jobs=1)
        many = poll_lab(jobs=4)
        self.assertEqual(one.problem_count, many.problem_count)
        self.assertEqual(one.total_ports, many.total_ports)
        self.assertEqual(len(one.link_down), len(many.link_down))

    def test_a_healthy_switch_has_nothing_to_report(self):
        with healthy_network() as network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            run = run_checks(entries, timeout=0.5, retries=0, inventory_label="lab")
        self.assertTrue(run.healthy)
        self.assertEqual(run.problem_count, 0)
        self.assertFalse(any(port.needs_attention for port in run.switches[0].ports))


class InventoryTests(unittest.TestCase):
    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_comments_blank_lines_and_optional_columns(self):
        path = self.write(
            "# switches at the property\n"
            "name,host,platform,credential,port\n"
            "CORE-SW1,10.20.0.11,cisco,CORE-SW1\n"
            "\n"
            "FLOOR2-SW,10.20.2.12,aruba,FLOOR2-SW,1161\n"
        )
        entries = load_inventory(path, self.credential_table())
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].port, 161)
        self.assertEqual(entries[0].credential, "CORE-SW1")
        self.assertEqual(entries[0].credentials.username, "swhealth-ro")
        self.assertEqual(entries[1].port, 1161)
        self.assertEqual(entries[1].platform, "aruba-procurve")

    def test_a_community_column_in_the_inventory_is_refused(self):
        path = self.write(
            "name,host,community\nCORE-SW1,10.20.0.11,hotelro\n"
        )
        with self.assertRaises(ValueError) as caught:
            load_inventory(path, self.credential_table())
        self.assertIn("never go in the inventory", str(caught.exception))

    def test_a_passphrase_column_in_the_inventory_is_refused(self):
        path = self.write(
            "name,host,auth_passphrase\nCORE-SW1,10.20.0.11,secret-value\n"
        )
        with self.assertRaises(ValueError) as caught:
            load_inventory(path, self.credential_table())
        self.assertIn("auth_passphrase", str(caught.exception))

    def test_a_row_with_no_credentials_says_which_name_to_add(self):
        path = self.write("name,host,platform\nGHOST-SW,10.20.9.9,cisco\n")
        with self.assertRaises(CredentialError) as caught:
            load_inventory(path, {})
        self.assertIn("GHOST-SW", str(caught.exception))

    def credential_table(self):
        return {
            "CORE-SW1": Credentials(username="swhealth-ro", auth_passphrase="lab-passphrase-1",
                                    priv_passphrase="lab-passphrase-2", source="test"),
            "FLOOR2-SW": Credentials(username="swhealth-ro", auth_passphrase="lab-passphrase-1",
                                     priv_passphrase="lab-passphrase-2", source="test"),
        }

    def test_missing_host_column_is_a_clear_error(self):
        path = self.write("name,platform\nSW1,cisco\n")
        with self.assertRaises(ValueError) as caught:
            load_inventory(path)
        self.assertIn("host", str(caught.exception))

    def test_an_unknown_platform_is_refused(self):
        path = self.write("name,host,platform\nSW1,10.0.0.1,netgear\n")
        with self.assertRaises(ValueError) as caught:
            load_inventory(path)
        self.assertIn("cisco", str(caught.exception))

    def test_the_same_address_twice_is_refused(self):
        path = self.write("name,host,platform\nSW1,10.0.0.1,cisco\nSW2,10.0.0.1,aruba\n")
        with self.assertRaises(ValueError) as caught:
            load_inventory(path)
        self.assertIn("twice", str(caught.exception))

    def test_simulator_can_write_a_usable_inventory(self):
        network = default_lab()
        with network:
            handle = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
            handle.close()
            self.addCleanup(os.unlink, handle.name)
            network.write_inventory(handle.name)
            written = open(handle.name, encoding="utf-8").read()
            entries = load_inventory(handle.name, network.credentials_table())
        self.assertEqual(len(entries), 5)
        self.assertNotEqual(entries[0].port, 161)
        self.assertNotIn("passphrase", written)
        self.assertNotIn("community", written)


class ConsoleReportTests(unittest.TestCase):
    def setUp(self):
        self.run = poll_lab()
        self.text = report.render_console(self.run, color=False)

    def test_it_is_pure_ascii_so_windows_console_cannot_choke(self):
        self.assertTrue(all(ord(char) < 128 for char in self.text))

    def test_problems_are_listed_before_the_summary(self):
        attention = self.text.index("NEEDS ATTENTION")
        summary = self.text.index("SUMMARY")
        self.assertLess(attention, summary)
        self.assertLess(self.text.index("link down"), summary)
        self.assertLess(self.text.index("POOL-SW"), summary)

    def test_the_faults_named_in_the_report_are_the_faults_found(self):
        self.assertIn("1/6", self.text)
        self.assertIn("Housekeeping AP", self.text)
        self.assertIn("1/7", self.text)
        self.assertIn("rebooted", self.text)
        self.assertIn("no answer", self.text)

    def test_it_ends_with_a_verdict(self):
        self.assertIn("PROBLEM(S) TO FIX", self.text)

    def test_a_clean_run_says_so(self):
        with healthy_network() as network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            run = run_checks(entries, timeout=0.5, retries=0, inventory_label="lab")
        text = report.render_console(run, color=False)
        self.assertIn("NO PROBLEMS FOUND", text)
        self.assertIn("nothing broken", text)

    def test_colour_is_optional(self):
        plain = report.render_console(self.run, color=False)
        painted = report.render_console(self.run, color=True)
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[", painted)


class FileReportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.run = poll_lab()

    def test_csv_has_a_row_per_port(self):
        path = os.path.join(self.directory, "report.csv")
        report.write_csv(path, self.run)
        with open(path, encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 9 + 12 + 4 + 3 + 1)
        down = [row for row in rows if row["state"] == "link down"]
        self.assertEqual(len(down), 1)
        self.assertEqual(down[0]["port"], "1/6")
        self.assertEqual(down[0]["switch"], "FLOOR2-SW")
        unreachable = [row for row in rows if row["switch"] == "POOL-SW"]
        self.assertEqual(unreachable[0]["reachable"], "no")

    def test_html_is_self_contained_and_shows_the_faults(self):
        path = os.path.join(self.directory, "report.html")
        report.write_html(path, self.run)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("FLOOR2-SW", text)
        self.assertIn("Elevator camera", text)
        self.assertIn("POOL-SW", text)
        self.assertIn("Simulated run", text)
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)
        self.assertNotIn("<link", text)
        self.assertNotIn("<script", text)

    def test_html_escapes_what_a_switch_says(self):
        with healthy_network(alias="<b>lobby</b> & co") as network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            run = run_checks(entries, timeout=0.5, retries=0, inventory_label="lab")
        path = os.path.join(self.directory, "escaped.html")
        report.write_html(path, run)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("&lt;b&gt;lobby&lt;/b&gt; &amp; co", text)
        self.assertNotIn("<b>lobby</b>", text)


class CommandLineTests(unittest.TestCase):
    def test_simulator_run_writes_both_reports_and_exits_non_zero(self):
        from swhealth.__main__ import main

        with tempfile.TemporaryDirectory() as directory:
            csv_path = os.path.join(directory, "out.csv")
            html_path = os.path.join(directory, "out.html")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(
                    [
                        "--simulate",
                        "--no-color",
                        "--timeout",
                        "0.4",
                        "--retries",
                        "0",
                        "--csv",
                        csv_path,
                        "--html",
                        html_path,
                    ]
                )
            self.assertEqual(code, 1)
            self.assertTrue(os.path.getsize(csv_path) > 0)
            self.assertTrue(os.path.getsize(html_path) > 0)
            self.assertIn("NEEDS ATTENTION", output.getvalue())

    def test_a_missing_inventory_is_a_clean_error_not_a_traceback(self):
        from swhealth.__main__ import main

        output = io.StringIO()
        error = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = main(["--inventory", "/no/such/file.csv", "--no-color"])
        self.assertEqual(code, 2)
        self.assertIn("error:", error.getvalue())


class LookupTests(unittest.TestCase):
    def lookup(self, name, **kwargs):
        network = default_lab()
        with network:
            row = [row for row in network.entries() if row["name"] == name][0]
            return lookup_device(InventoryEntry(**row), timeout=0.5, retries=0, **kwargs)

    def test_serial_and_model_come_from_the_entity_mib(self):
        info = self.lookup("CORE-SW1")
        self.assertTrue(info.reachable)
        self.assertEqual(info.serial, "FOC2411X0AB")
        self.assertEqual(info.serial_source, "ENTITY-MIB entPhysicalSerialNum")
        self.assertEqual(info.model, "WS-C2960X-24TS-L")
        self.assertEqual(info.model_source, "ENTITY-MIB entPhysicalModelName")
        self.assertEqual(info.entity_entries, 2)
        self.assertEqual(info.vendor, "cisco")
        self.assertEqual(info.vendor_source, "sysDescr")
        self.assertEqual(info.hardware_rev, "V03")
        self.assertEqual(len(info.ports), 9)

    def test_the_chassis_wins_over_a_power_supply_serial(self):
        info = self.lookup("CORE-SW1")
        self.assertFalse(info.serial.endswith("-PS1"))

    def test_a_device_without_entity_mib_says_not_reported(self):
        info = self.lookup("FLOOR2-SW")
        self.assertEqual(info.serial, "not reported")
        self.assertEqual(info.serial_source, "not reported")
        self.assertEqual(info.model, "J9727A")
        self.assertEqual(info.model_source, "sysDescr")
        self.assertEqual(info.vendor, "aruba")
        self.assertTrue(any("ENTITY-MIB" in note for note in info.notes))

    def test_an_unreachable_device_is_a_clean_answer(self):
        info = self.lookup("POOL-SW")
        self.assertFalse(info.reachable)
        self.assertIn("no answer", info.error)
        self.assertEqual(info.serial, "not reported")
        self.assertEqual(info.ports, [])

    def test_chassis_selection_ignores_a_module(self):
        entries = [
            {"index": "1001", "class": 9, "contained": 1, "serial": "PSU-1", "model": "",
             "name": "", "descr": "", "hardware": "", "software": "", "mfg": ""},
            {"index": "1", "class": 3, "contained": 0, "serial": "CHASSIS", "model": "M",
             "name": "", "descr": "", "hardware": "", "software": "", "mfg": ""},
        ]
        self.assertEqual(pick_chassis(entries)["serial"], "CHASSIS")

    def test_console_lookup_reads_well(self):
        info = self.lookup("FLOOR2-SW")
        text = report.render_lookup(info, color=False, simulated=True)
        self.assertTrue(all(ord(char) < 128 for char in text))
        self.assertIn("serial        not reported", text)
        self.assertIn("SIMULATOR RUN", text)
        self.assertIn("INTERFACES", text)
        self.assertIn("1/6", text)
        self.assertNotIn("\033[", text)

    def test_lookup_command_line_prints_the_serial(self):
        from swhealth.__main__ import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["lookup", "CORE-SW1", "--simulate", "--no-color"])
        self.assertEqual(code, 0)
        text = output.getvalue()
        self.assertIn("FOC2411X0AB", text)
        self.assertIn("WS-C2960X-24TS-L", text)

    def test_unknown_simulated_device_name_lists_the_real_ones(self):
        from swhealth.__main__ import main

        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            code = main(["lookup", "NOPE", "--simulate"])
        self.assertEqual(code, 2)
        self.assertIn("CORE-SW1", error.getvalue())


class DiscoveryTests(unittest.TestCase):
    def test_a_known_mac_prefix_gives_a_vendor(self):
        vendor, prefix = oui_vendor("3C:52:82:11:22:33")
        self.assertEqual(vendor, "Hewlett Packard")
        self.assertEqual(prefix, "3C5282")

    def test_an_unknown_prefix_is_said_to_be_unknown_not_guessed(self):
        vendor, prefix = oui_vendor("02:00:5E:00:53:01")
        self.assertIsNone(vendor)
        self.assertEqual(prefix, "02005E")

    def test_mac_normalisation_handles_dashes_and_dots(self):
        self.assertEqual(normalise_mac("3c-52-82-11-22-33"), "3C:52:82:11:22:33")
        self.assertEqual(normalise_mac("3c5282.112233"), "3C:52:82:11:22:33")

    def test_page_titles_are_cleaned(self):
        self.assertEqual(clean_title("<html><TITLE>\n  Lobby   Camera </TITLE>"), "Lobby Camera")
        self.assertEqual(clean_title("<html><body>no title here"), "")

    def test_a_camera_is_recognised_from_rtsp_and_its_own_name(self):
        verdict = identify({
            "tcp": {80: True, 554: True, 8000: True},
            "http": {80: {"status": 200, "server": "webs", "title": "Hikvision Network Camera - Login"}},
            "mac_vendor": "Hangzhou Hikvision",
        })
        self.assertEqual(verdict["type"], "IP camera")
        self.assertEqual(verdict["confidence"], "strong")
        self.assertTrue(any("554" in reason for reason in verdict["reasons"]))

    def test_a_printer_is_recognised_from_jetdirect(self):
        verdict = identify({
            "tcp": {80: True, 9100: True},
            "http": {80: {"status": 200, "server": "HP-ChaiSOE/1.0", "title": "HP LaserJet MFP"}},
        })
        self.assertEqual(verdict["type"], "Network printer")
        self.assertEqual(verdict["confidence"], "strong")

    def test_an_ip_phone_is_recognised_from_sip(self):
        verdict = identify({"tcp": {5060: True, 80: True}})
        self.assertEqual(verdict["type"], "IP phone")
        self.assertEqual(verdict["confidence"], "strong")

    def test_a_switch_is_recognised_from_snmp(self):
        verdict = identify({
            "tcp": {},
            "snmp": {"reachable": True, "sys_descr": "Cisco IOS Software, C2960X", "vendor": "cisco"},
        })
        self.assertEqual(verdict["type"], "Network switch")
        self.assertEqual(verdict["confidence"], "strong")

    def test_thin_evidence_is_reported_as_unidentified(self):
        verdict = identify({"tcp": {22: True}, "alive": True})
        self.assertEqual(verdict["type"], "unidentified")
        self.assertEqual(verdict["confidence"], "thin")
        self.assertTrue(verdict["reasons"])

    def test_nothing_answered_is_unidentified_not_a_guess(self):
        verdict = identify({"tcp": {22: False, 80: False, 443: False}, "alive": False})
        self.assertEqual(verdict["type"], "unidentified")
        self.assertTrue(any("nothing answered" in reason for reason in verdict["reasons"]))

    def test_a_simulated_camera_end_to_end(self):
        from swhealth.simulator import LookupLab

        lab = LookupLab()
        with lab:
            target = lab.targets["CAM-LOBBY"]
            entry = InventoryEntry(name="CAM-LOBBY", host=target["host"])
            info = investigate(entry, timeout=0.4, retries=0,
                               port_map=target["port_map"], simulate=True)
        self.assertEqual(info.open_ports, [80, 554, 8000])
        self.assertEqual(info.verdict["type"], "IP camera")
        self.assertEqual(info.verdict["confidence"], "strong")
        text = report.render_lookup(info, color=False)
        self.assertIn("CONCLUSION", text)
        self.assertIn("IP camera (strong)", text)
        self.assertTrue(all(ord(char) < 128 for char in text))

    def test_a_simulated_anonymous_device_stays_unidentified(self):
        from swhealth.simulator import LookupLab

        lab = LookupLab()
        with lab:
            target = lab.targets["UNKNOWN-DEVICE"]
            entry = InventoryEntry(name="UNKNOWN-DEVICE", host=target["host"])
            info = investigate(entry, timeout=0.4, retries=0,
                               port_map=target["port_map"], simulate=True)
        self.assertEqual(info.open_ports, [80])
        self.assertEqual(info.verdict["type"], "unidentified")
        text = report.render_lookup(info, color=False)
        self.assertIn("unidentified (thin)", text)

    def test_a_dead_address_comes_back_quickly(self):
        started = time.monotonic()
        info = investigate(
            InventoryEntry(name="dead", host="192.0.2.1"),
            timeout=0.3, retries=0, port_timeout=0.2, skip_snmp=True,
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 6.0)
        self.assertEqual(info.verdict["type"], "unidentified")


class WhereTests(unittest.TestCase):
    def test_a_mac_resolves_to_switch_port_and_vlan(self):
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            result = where("10.6.120.156", entries, mac_override="4419B61A2B3C",
                           timeout=0.5, retries=0, identify_device=False)
        answer = result.answer
        self.assertIsNotNone(answer)
        self.assertEqual(answer.switch, "FLOOR2-SW")
        self.assertEqual(answer.if_name, "1/9")
        self.assertTrue(answer.link_up)
        self.assertEqual(answer.vlan_id, "120")
        self.assertEqual(answer.vlan_name, "Guest-CCTV")
        self.assertEqual(answer.pvid, "120")
        self.assertEqual(answer.status, "learned")
        self.assertEqual(answer.source, "Q-BRIDGE dot1qTpFdbTable")

    def test_an_unknown_mac_is_reported_as_not_found_with_the_reason(self):
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            result = where("10.6.120.99", entries, mac_override="020000000001",
                           timeout=0.4, retries=0, identify_device=False)
        self.assertIsNone(result.answer)
        self.assertIn("not in the forwarding table", result.not_found_reason)
        self.assertIn("unmanaged switch", result.not_found_reason)
        self.assertTrue(any("POOL-SW" in error for error in result.errors))

    def test_the_router_arp_table_is_used_and_named(self):
        network = default_lab()
        with network:
            rows = network.entries()
            core = [row for row in rows if row["name"] == "CORE-SW1"][0]
            entries = [InventoryEntry(**row) for row in rows]
            result = where("10.6.120.156", entries, router=core["host"],
                           timeout=0.5, retries=0, identify_device=False)
        self.assertEqual(result.mac, "44:19:B6:1A:2B:3C")
        self.assertIn("router", result.mac_source)
        self.assertEqual(result.answer.switch, "FLOOR2-SW")

    def test_bridge_suffixes_are_parsed(self):
        self.assertEqual(mac_from_oid_suffix("68.25.182.26.43.60"), "4419B61A2B3C")
        self.assertEqual(mac_from_qbridge_suffix("120.68.25.182.26.43.60"), (120, "4419B61A2B3C"))
        self.assertEqual(mac_from_qbridge_suffix("nonsense"), ("", ""))

    def test_the_where_report_leads_with_the_answer(self):
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            result = where("10.6.120.156", entries, mac_override="4419B61A2B3C",
                           timeout=0.5, retries=0, identify_device=False)
        text = report.render_where(result, color=False)
        first = text.splitlines()[0]
        self.assertIn("10.6.120.156", first)
        self.assertIn("FLOOR2-SW port 1/9", text)
        self.assertIn("VLAN 120 Guest-CCTV", text)
        self.assertIn("EVIDENCE", text)
        self.assertTrue(all(ord(char) < 128 for char in text))

    def test_the_where_command_runs_end_to_end_in_the_simulator(self):
        from swhealth.__main__ import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["where", "CAM-LOBBY", "--simulate", "--no-color"])
        text = output.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("IP camera", text)
        self.assertIn("FLOOR2-SW port 1/9", text)
        self.assertIn("VLAN 120 Guest-CCTV", text)


class PlatformTests(unittest.TestCase):
    def test_the_three_platforms_are_recognised_from_sysdescr(self):
        self.assertEqual(detect_platform("Cisco IOS Software, C2960X")[0], "cisco")
        self.assertEqual(detect_platform("Cisco IOS-XE Software, Catalyst 9300")[0], "cisco")
        self.assertEqual(detect_platform("HP ProCurve J9773A 2530-24G")[0], "aruba-procurve")
        self.assertEqual(detect_platform("ArubaOS-CX FL.10.06.0010 on Aruba 6300M")[0], "aruba-cx")

    def test_an_unknown_description_detects_nothing_rather_than_guessing(self):
        self.assertEqual(detect_platform("Some Device 1.0")[0], "")

    def test_the_platform_column_accepts_the_old_vendor_words(self):
        self.assertEqual(normalise_platform("aruba"), "aruba-procurve")
        self.assertEqual(normalise_platform("ArubaOS-CX"), "aruba-cx")
        self.assertEqual(normalise_platform(""), "")
        self.assertEqual(normalise_platform("netgear"), "")

    def test_a_blank_platform_is_detected_and_reported(self):
        network = default_lab()
        with network:
            entries = [
                InventoryEntry(name=row["name"], host=row["host"], port=row["port"],
                               platform="", credentials=row.get("credentials"))
                for row in network.entries()
            ]
            run = run_checks(entries, timeout=0.5, retries=0, inventory_label="lab")
        by = {switch.name: switch for switch in run.switches}
        self.assertEqual(by["CORE-SW1"].platform_detected, "cisco")
        self.assertEqual(by["CORE-SW1"].platform, "cisco")
        self.assertEqual(by["SPA-SW"].platform_detected, "aruba-cx")
        self.assertIn("sysDescr", by["BAR-SW"].platform_source)


class PreflightTests(unittest.TestCase):
    def rows(self):
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            return {row.name: row for row in preflight(entries, timeout=0.4, retries=0)}

    def test_a_healthy_switch_is_ok_and_names_its_table(self):
        rows = self.rows()
        self.assertEqual(rows["CORE-SW1"].verdict, "OK")
        self.assertEqual(rows["CORE-SW1"].fdb_table, "Q-BRIDGE dot1qTpFdbTable")
        self.assertTrue(rows["CORE-SW1"].fdb_readable)

    def test_an_old_procurve_that_only_answers_dot1d_is_still_ok(self):
        rows = self.rows()
        self.assertEqual(rows["BAR-SW"].verdict, "OK")
        self.assertEqual(rows["BAR-SW"].fdb_table, "BRIDGE dot1dTpFdbTable")

    def test_a_switch_with_no_forwarding_table_warns(self):
        rows = self.rows()
        self.assertEqual(rows["SPA-SW"].verdict, "WARN")
        self.assertIn("no forwarding table", rows["SPA-SW"].error)

    def test_a_dead_switch_fails_with_a_reason(self):
        rows = self.rows()
        self.assertEqual(rows["POOL-SW"].verdict, "FAIL")
        self.assertIn("no answer", rows["POOL-SW"].error)

    def test_the_preflight_command_reports_and_exits_non_zero(self):
        from swhealth.__main__ import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["preflight", "--simulate", "--no-color"])
        text = output.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("FAIL", text)
        self.assertIn("3 OK, 1 warning, 1 failed", text)

    def test_where_falls_back_to_dot1d_on_the_old_procurve(self):
        network = default_lab()
        with network:
            entries = [InventoryEntry(**row) for row in network.entries()]
            result = where("10.6.1.5", entries, mac_override="AABBCC001122",
                           timeout=0.4, retries=0, identify_device=False)
        self.assertEqual(result.answer.switch, "BAR-SW")
        self.assertEqual(result.answer.if_name, "1/2")
        self.assertEqual(result.answer.source, "BRIDGE dot1dTpFdbTable")
        self.assertEqual(result.answer.vlan_id, "")


class HelperTests(unittest.TestCase):
    def test_duration_reads_like_a_person_wrote_it(self):
        self.assertEqual(human_duration(0), "0s")
        self.assertEqual(human_duration(38), "38s")
        self.assertEqual(human_duration(200), "3m 20s")
        self.assertEqual(human_duration(3 * 3600 + 12 * 60), "3h 12m")
        self.assertEqual(human_duration(45 * 86400 + 3 * 3600), "45d 3h")


if __name__ == "__main__":
    unittest.main()


class SnmpV3Tests(unittest.TestCase):
    """The v3 wire format, checked against the published test vectors."""

    def test_password_to_key_matches_rfc3414_md5(self):
        key = password_to_key("maplesyrup", "md5")
        self.assertEqual(key.hex(), "9faf3283884e92834ebc9847d8edd963")

    def test_localized_md5_key_matches_rfc3414(self):
        engine = bytes.fromhex("000000000000000000000002")
        localized = localize_key(password_to_key("maplesyrup", "md5"), engine, "md5")
        self.assertEqual(localized.hex(), "526f5eed9fcce26f8964c2930787d82b")

    def test_password_to_key_matches_rfc3414_sha1(self):
        key = password_to_key("maplesyrup", "sha1")
        self.assertEqual(key.hex(), "9fb5cc0381497b3793528939ff788d5d79145211")

    def test_localized_sha1_key_matches_rfc3414(self):
        engine = bytes.fromhex("000000000000000000000002")
        localized = localize_key(password_to_key("maplesyrup", "sha1"), engine, "sha1")
        self.assertEqual(localized.hex(), "6695febc9288e36282235fc7151f128497b38f3f")

    def test_aes128_block_matches_fips197(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(
            encrypt_block(expand_key(key), plain).hex(),
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        )

    def test_v3_get_and_walk_against_the_simulator(self):
        network = default_lab()
        with network:
            entry = InventoryEntry(**network.entries()[0])
            with entry.client(timeout=0.6, retries=0) as client:
                scalars = client.get(["1.3.6.1.2.1.1.5.0"])
                ports = client.walk_column("1.3.6.1.2.1.2.2.1.2")
        self.assertEqual(scalars[0][2], "CORE-SW1")
        self.assertIn("GigabitEthernet1/0/1", ports.values())

    def test_the_whole_health_check_runs_over_v3(self):
        run = poll_lab(jobs=2)
        self.assertEqual(len(run.switches), 5)
        self.assertTrue(any("authPriv" in switch.credential_label for switch in run.switches))
        text = report.render_console(run, color=False)
        self.assertIn("SNMPv3 authPriv", text)
        self.assertNotIn("passphrase", text.lower())

    def test_a_wrong_auth_passphrase_does_not_get_in(self):
        network = default_lab()
        with network:
            row = network.entries()[0]
            bad = Credentials(
                username=row["credentials"].username,
                auth_protocol="sha256", auth_passphrase="not-the-passphrase",
                priv_protocol="aes128", priv_passphrase=row["credentials"].priv_passphrase,
            )
            client = SnmpV3Client(row["host"], bad, row["port"], timeout=0.4, retries=0)
            try:
                with self.assertRaises((SnmpError, SnmpTimeout)):
                    client.get(["1.3.6.1.2.1.1.5.0"])
            finally:
                client.close()

    def test_an_unknown_v3_user_is_named_in_the_error(self):
        network = default_lab()
        with network:
            row = network.entries()[0]
            stranger = Credentials(
                username="nobody-here",
                auth_protocol="sha256", auth_passphrase="some-long-passphrase",
                priv_protocol="aes128", priv_passphrase="another-long-passphrase",
            )
            client = SnmpV3Client(row["host"], stranger, row["port"], timeout=0.4, retries=0)
            try:
                with self.assertRaises(SnmpError) as caught:
                    client.get(["1.3.6.1.2.1.1.5.0"])
            finally:
                client.close()
        self.assertIn("nobody-here", str(caught.exception))


class CredentialSafetyTests(unittest.TestCase):
    """Credentials never sit in the inventory, in a commit, or in the output."""

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def write(self, name, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=name, delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_the_example_credentials_file_has_placeholders_only(self):
        table = load_credentials(os.path.join(self.root, "credentials.example.json"))
        self.assertIn("*", table)
        for name, credentials in table.items():
            self.assertTrue(credentials.is_v3, name)
            self.assertEqual(credentials.security_level, "authPriv")
            self.assertTrue(looks_like_placeholder(credentials.auth_passphrase))
            self.assertTrue(looks_like_placeholder(credentials.priv_passphrase))
            self.assertNotIn(credentials.auth_passphrase, credentials.redacted())

    def test_placeholder_credentials_stop_the_run(self):
        table = load_credentials(os.path.join(self.root, "credentials.example.json"))
        with self.assertRaises(CredentialError) as caught:
            assert_usable(table["CORE-SW1"], "CORE-SW1")
        self.assertIn("placeholder", str(caught.exception))

    def test_the_example_file_is_allowed_even_though_git_tracks_it(self):
        # CI checks out the repository, so the example file is tracked there.
        # It must still load; only its placeholders stop a real run.
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = os.path.join(directory, "credentials.example.json")
        shutil.copy(os.path.join(self.root, "credentials.example.json"), path)
        subprocess.run(["git", "init", "-q"], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "add", "credentials.example.json"], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        table = load_credentials(path)
        self.assertIn("CORE-SW1", table)
        with self.assertRaises(CredentialError):
            assert_usable(table["CORE-SW1"], "CORE-SW1")

    def test_a_credentials_file_that_git_tracks_is_refused(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = os.path.join(directory, "snmp-credentials.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"switches": {"CORE-SW1": {"username": "swhealth-ro"}}}')
        run = lambda *args: subprocess.run(args, cwd=directory, check=True,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        run("git", "init", "-q")
        run("git", "add", "snmp-credentials.json")
        with self.assertRaises(CredentialError) as caught:
            load_credentials(path)
        message = str(caught.exception)
        self.assertIn("tracked by git", message)
        self.assertIn("git rm --cached", message)

    def test_an_untracked_credentials_file_is_accepted(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = os.path.join(directory, "snmp-credentials.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(
                '{"switches": {"CORE-SW1": {"username": "swhealth-ro", '
                '"auth_passphrase": "a-real-passphrase", "priv_passphrase": "another-passphrase"}}}'
            )
        subprocess.run(["git", "init", "-q"], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        table = load_credentials(path)
        self.assertEqual(table["CORE-SW1"].username, "swhealth-ro")
        self.assertNotIn("a-real-passphrase", table["CORE-SW1"].redacted())

    def test_an_unknown_security_level_is_refused(self):
        path = self.write(".json", '{"switches": {"SW1": {"security_level": "authMaybe"}}}')
        with self.assertRaises(CredentialError) as caught:
            load_credentials(path)
        self.assertIn("authMaybe", str(caught.exception))

    def test_the_sample_inventory_has_no_secret_column(self):
        path = os.path.join(self.root, "inventory.example.csv")
        self.assertEqual(inventory_has_secrets(path), [])
        text = open(path, encoding="utf-8").read()
        self.assertIn("credential", text)
        self.assertNotIn("community", text)

    def test_the_old_shared_name_is_gone_from_the_repository(self):
        # Spelled in two pieces so this file does not trip its own check.
        forbidden = "pub" + "lic"
        offenders = []
        for base, directories, files in os.walk(self.root):
            directories[:] = [d for d in directories if d not in (".git", "__pycache__", "docs")]
            for name in files:
                if not name.endswith((".py", ".csv", ".json", ".yml", ".yaml")):
                    continue
                full = os.path.join(base, name)
                text = open(full, encoding="utf-8", errors="replace").read().lower()
                if forbidden in text:
                    offenders.append(os.path.relpath(full, self.root))
        self.assertEqual(offenders, [], "the community name is gone from the repository")

    def test_check_creds_never_prints_a_passphrase(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = run_check_creds(["--simulate"])
        text = stream.getvalue()
        network = default_lab()
        for credentials in network.credentials_table().values():
            self.assertNotIn(credentials.auth_passphrase, text)
            self.assertNotIn(credentials.priv_passphrase, text)
        self.assertIn("authPriv", text)
        self.assertEqual(code, 1)  # POOL-SW is the deliberately dead switch
