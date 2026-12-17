"""Tests for sim/natlab/natprobe.py. Run: python3 -m unittest discover -s sim/natlab/tests"""
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import natprobe as np

A = ("203.0.113.1", 40000)
B = ("203.0.113.1", 40001)


class ClassifyTest(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(np.classify_mapping(A, A, A), "EIM")
        self.assertEqual(np.classify_mapping(A, A, B), "ADM")
        self.assertEqual(np.classify_mapping(A, B, B), "APDM")
        self.assertEqual(np.classify_mapping(A, None, None), "APDM")

    def test_filtering(self):
        self.assertEqual(np.classify_filtering(True, True), "EIF")
        self.assertEqual(np.classify_filtering(False, True), "ADF")
        self.assertEqual(np.classify_filtering(False, False), "APDF")


class PortsTest(unittest.TestCase):
    def test_port_assignment(self):
        self.assertEqual(np.classify_ports([(5000, 5000), (5001, 5001)]), "preserved")
        self.assertEqual(np.classify_ports([(5000, 13192), (5001, 13193)]), "parity")
        self.assertEqual(np.classify_ports([(5000, 5000), (5002, 7001)]), "random")

    def test_nat64_endpoint_is_embedded_in_the_prefix(self):
        self.assertEqual(np.reachable(("198.51.100.1", 9), "2001:db8:64::c633:640a"),
                         ("2001:db8:64::c633:6401", 9))
        self.assertEqual(np.reachable(("198.51.100.1", 9), "198.51.100.10"), ("198.51.100.1", 9))


class LoopbackTest(unittest.TestCase):
    """Without a NAT every server sees the same endpoint, ports are kept, and
    every datagram arrives."""

    def test_no_nat_is_eim_eif(self):
        ports = (34780, 34781)
        t = threading.Thread(target=np.serve, args=(["127.0.0.1", "127.0.0.1"], ports), daemon=True)
        t.start()
        r = np.probe("127.0.0.1", "127.0.0.1", *ports)
        self.assertEqual(np.describe(r), "EIM/EIF port=preserved hairpin=yes")
        self.assertEqual(r["external"][0], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
