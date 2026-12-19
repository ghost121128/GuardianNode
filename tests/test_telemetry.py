import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

from sensor.telemetry import FlowCounter, read_pcap


class TelemetryTest(unittest.TestCase):
    def test_aggregate_and_discard_content(self):
        counter = FlowCounter()
        sample = Ether()/IP(src="10.1.0.2", dst="192.0.2.4")/TCP(dport=443)/b"payload"
        counter.add(sample)
        counter.add(sample)
        counter.add(Ether()/ARP())
        result = counter.flush(12)
        self.assertEqual(len(result.flows), 1)
        flow = result.flows[0]
        self.assertEqual((flow.direction, flow.protocol, flow.port), ("Outbound", "TCP", 443))
        self.assertEqual((flow.packets, flow.bytes), (2, 2 * len(sample[IP])))
        self.assertNotIn("payload", str(asdict(result)))
        self.assertEqual(counter.flush(17).flows, ())

    def test_bounded_and_dual_stack(self):
        counter = FlowCounter(limit=2)
        counter.add(IPv6(src="2001:db8::a", dst="fd00::1")/UDP(dport=53))
        counter.add(IP(src="10.0.0.4", dst="192.168.1.5")/ICMP())
        counter.add(IP(src="192.0.2.5", dst="192.0.2.6")/TCP())
        batch = counter.flush(1)
        self.assertEqual(batch.dropped, 1)
        self.assertEqual([f.direction for f in batch.flows], ["Inbound", "Internal"])
        self.assertEqual([f.protocol for f in batch.flows], ["UDP", "ICMP"])

    def test_capture_file_uses_original_times(self):
        packets = [IP(src="10.1.0.1", dst="192.0.2.7")/UDP(dport=53) for _ in range(3)]
        for packet, stamp in zip(packets, [100, 104, 111]):
            packet.time = stamp
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.pcap"
            wrpcap(str(path), packets)
            batches = list(read_pcap(path))
        self.assertEqual([(b.ts, b.flows[0].packets) for b in batches], [(100, 2), (111, 1)])
