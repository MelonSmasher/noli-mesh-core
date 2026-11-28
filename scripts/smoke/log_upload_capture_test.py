#!/usr/bin/env python3
"""Unit tests for log_upload_capture.py: python3 -m unittest discover -s scripts/smoke -p '*_test.py'"""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("log_upload_capture", Path(__file__).with_name("log_upload_capture.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)


def client_hello(server_name, session_id=b"", before=b""):
    """A minimal TLS ClientHello record whose extensions are `before` then SNI."""
    name = server_name.encode()
    sni = (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name
    extensions = before + b"\x00\x00" + len(sni).to_bytes(2, "big") + sni
    body = (b"\x03\x03" + bytes(32) + bytes([len(session_id)]) + session_id + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return (b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake).hex(":")


class CaptureReadinessTest(unittest.TestCase):
    def test_waits_past_probes_sent_before_capture_records(self):
        # A capture that only starts recording at probe 3: earlier probes are
        # lost, so returning after the banner (probe 0) would be too early.
        sent = []
        recorded = lambda: {n for n in sent if n >= 3}
        count, first = capture.wait_until_captured(sent.append, recorded, timeout=5, interval=0)
        self.assertEqual((count, first), (4, 3))

    def test_never_recording_capture_fails(self):
        with self.assertRaises(SystemExit):
            capture.wait_until_captured(lambda n: None, lambda: set(), timeout=0.05, interval=0.01)



class CaptureDropsTest(unittest.TestCase):
    def test_single_dropped_packet_counts(self):
        # tshark uses the singular for exactly one lost packet.
        self.assertEqual(capture.capture_drops("1 packet dropped from Wi-Fi: en0\n"), 1)

    def test_plural_and_multiple_interfaces_sum(self):
        stderr = "Capturing on 'Wi-Fi: en0' and 'Loopback: lo0'\n2 packets dropped from Wi-Fi: en0\n1 packet dropped from Loopback: lo0\n"
        self.assertEqual(capture.capture_drops(stderr), 3)

    def test_tcpdump_kernel_and_interface_drops(self):
        stderr = "28 packets captured\n30 packets received by filter\n1 packet dropped by kernel\n4 packets dropped by interface\n"
        self.assertEqual(capture.capture_drops(stderr), 5)

    def test_clean_capture_reports_zero(self):
        self.assertEqual(capture.capture_drops("2976 packets captured\n0 packets dropped by kernel\n"), 0)
        self.assertEqual(capture.capture_drops("Capturing on 'Loopback: lo0'\n95 packets captured\n"), 0)


class ClientHelloSNITest(unittest.TestCase):
    def test_reads_server_name_after_other_extensions(self):
        other = b"\x00\x2b\x00\x03\x02\x03\x04"  # supported_versions
        self.assertEqual(capture.client_hello_sni(client_hello(capture.LOG_HOST, b"\x07" * 32, other)), capture.LOG_HOST)

    def test_truncated_segment_without_server_name(self):
        # A first segment that ends before the server_name extension.
        hello = bytes.fromhex(client_hello(capture.LOG_HOST).replace(":", ""))
        cut = hello[: -(len(capture.LOG_HOST) + 9)]
        self.assertEqual(capture.client_hello_sni(cut.hex(":")), "")

    def test_non_client_hello_record(self):
        server_hello = "16:03:03:00:04:02:00:00:00"
        application_data = "17:03:03:00:02:aa:bb"
        self.assertEqual(capture.client_hello_sni(server_hello), "")
        self.assertEqual(capture.client_hello_sni(application_data), "")


if __name__ == "__main__":
    unittest.main()
