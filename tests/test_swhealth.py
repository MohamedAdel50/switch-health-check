"""Tests for switch-health-check.

Everything here runs against the built-in simulator, because there is no
switch to point the tool at. The simulator answers real SNMP over UDP, so the
code under test is the same code that would run against a real Cisco or Aruba.
"""

import contextlib
import csv
import io
import os
import tempfile
import unittest

from swhealth import collect, report
from swhealth.collect import (
    InventoryEntry,
    load_inventory,
    poll_switch,
    run_checks,
    human_duration,
)
from swhealth.simulator import (
    ADMIN_DOWN,
    OPER_DOWN,
    SimulatedNetwork,
    SimulatedPort,
    SimulatedSwitch,
    default_lab,
)
from swhealth.snmp import (
    SnmpClient,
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
            core = network.entries()[0]
            with SnmpClient(core["host"], "public", core["port"], timeout=0.5, retries=0) as client:
                varbinds = client.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"])
            self.assertEqual(varbinds[0][2], "CORE-SW1")
            self.assertIsInstance(varbinds[1][2], int)
            self.assertGreater(varbinds[1][2], 3_000_000)

    def test_walk_returns_every_interface_and_stops_at_the_end(self):
        network = default_lab()
        with network:
            floor = network.entries()[1]
            with SnmpClient(floor["host"], "public", floor["port"], timeout=0.5, retries=0) as client:
                rows = client.walk("1.3.6.1.2.1.2.2.1.2")
        self.assertEqual(len(rows), 12)
        self.assertEqual([value for _oid, _tag, value in rows][0], "1/1")

    def test_wrong_community_is_silence_not_an_error_page(self):
        network = default_lab()
        with network:
            core = network.entries()[0]
            client = SnmpClient(core["host"], "wrong-community", core["port"], timeout=0.3, retries=0)
            with self.assertRaises(SnmpTimeout):
                client.get(["1.3.6.1.2.1.1.5.0"])
            client.close()

    def test_dead_switch_times_out(self):
        network = default_lab()
        with network:
            pool = [row for row in network.entries() if row["name"] == "POOL-SW"][0]
            client = SnmpClient(pool["host"], "public", pool["port"], timeout=0.3, retries=0)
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
        self.assertEqual(len(run.switches), 4)
        self.assertEqual([switch.name for switch in run.reachable], ["CORE-SW1", "FLOOR2-SW", "SPA-SW"])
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
        self.assertEqual([port.name for port in floor.link_down_ports], ["1/9"])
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
            "name,host,vendor,community,port\n"
            "CORE-SW1,10.20.0.11,cisco,public\n"
            "\n"
            "FLOOR2-SW,10.20.2.12,aruba,hotelro,1161\n"
        )
        entries = load_inventory(path)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].port, 161)
        self.assertEqual(entries[0].community, "public")
        self.assertEqual(entries[1].port, 1161)
        self.assertEqual(entries[1].community, "hotelro")
        self.assertEqual(entries[1].vendor, "aruba")

    def test_missing_host_column_is_a_clear_error(self):
        path = self.write("name,vendor\nSW1,cisco\n")
        with self.assertRaises(ValueError) as caught:
            load_inventory(path)
        self.assertIn("host", str(caught.exception))

    def test_unknown_vendor_is_refused(self):
        path = self.write("name,host,vendor\nSW1,10.0.0.1,hp\n")
        with self.assertRaises(ValueError) as caught:
            load_inventory(path)
        self.assertIn("cisco", str(caught.exception))

    def test_the_same_address_twice_is_refused(self):
        path = self.write("name,host,vendor\nSW1,10.0.0.1,cisco\nSW2,10.0.0.1,aruba\n")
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
            entries = load_inventory(handle.name)
        self.assertEqual(len(entries), 4)
        self.assertNotEqual(entries[0].port, 161)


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
        self.assertIn("1/9", self.text)
        self.assertIn("Elevator camera", self.text)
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
        self.assertEqual(len(rows), 9 + 12 + 4 + 1)
        down = [row for row in rows if row["state"] == "link down"]
        self.assertEqual(len(down), 1)
        self.assertEqual(down[0]["port"], "1/9")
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


class HelperTests(unittest.TestCase):
    def test_duration_reads_like_a_person_wrote_it(self):
        self.assertEqual(human_duration(0), "0s")
        self.assertEqual(human_duration(38), "38s")
        self.assertEqual(human_duration(200), "3m 20s")
        self.assertEqual(human_duration(3 * 3600 + 12 * 60), "3h 12m")
        self.assertEqual(human_duration(45 * 86400 + 3 * 3600), "45d 3h")


if __name__ == "__main__":
    unittest.main()
