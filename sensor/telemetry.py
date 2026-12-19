"""Bounded, payload-free IP metadata shared by the demo, pcap and sensor inputs."""
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from threading import Lock

BUCKET_SECONDS = 5
MAX_FLOWS = 512
LOCAL_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")


@dataclass(frozen=True, slots=True)
class Flow:
    src: str
    dst: str
    protocol: str
    port: int | None
    direction: str
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class Batch:
    ts: int
    flows: tuple[Flow, ...]
    dropped: int = 0


class FlowCounter:
    """Combine packets by source, destination, transport and destination port."""
    def __init__(self, ranges=LOCAL_RANGES, limit=MAX_FLOWS):
        self.networks = tuple(ip_network(cidr, strict=False) for cidr in ranges)
        self.limit = limit
        self.lock = Lock()
        self.counts = {}
        self.dropped = 0

    def local(self, address):
        ip = ip_address(address)
        return any(ip in network for network in self.networks)

    def add(self, packet):
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6, _ICMPv6

        # Inspect the outer IP header only. Do not classify an embedded error
        # report or tunnel as a second connection.
        header = packet
        while not isinstance(header, (IP, IPv6)):
            header = getattr(header, "payload", None)
            if not header:
                return
        body = header.payload
        if isinstance(body, (TCP, UDP)):
            protocol = "TCP" if isinstance(body, TCP) else "UDP"
            port = int(body.dport)
        else:
            protocol = "ICMP" if isinstance(body, (ICMP, _ICMPv6)) else "Other"
            port = None
        key = header.src, header.dst, protocol, port
        size = len(header)
        with self.lock:
            if len(self.counts) >= self.limit and key not in self.counts:
                self.dropped += 1
                return
            count = self.counts.setdefault(key, [0, 0])
            count[0] += 1
            count[1] += size

    def flush(self, ts):
        with self.lock:
            counts, self.counts = self.counts, {}
            dropped, self.dropped = self.dropped, 0
        flows = []
        for (src, dst, proto, port), (packets, size) in counts.items():
            here, there = self.local(src), self.local(dst)
            if here and there:
                direction = "Internal"
            elif here:
                direction = "Outbound"
            elif there:
                direction = "Inbound"
            else:
                direction = "Transit"
            flows.append(Flow(src, dst, proto, port, direction, packets, size))
        return Batch(ts, tuple(flows), dropped)


def read_pcap(path, ranges=LOCAL_RANGES):
    """Stream a saved capture in capture time, skipping idle intervals."""
    from scapy.utils import PcapReader

    counter = FlowCounter(ranges)
    start = None
    with PcapReader(str(path)) as reader:
        for packet in reader:
            ts = int(packet.time)
            if start is None:
                start = ts
            if ts >= start + BUCKET_SECONDS:
                yield counter.flush(start)
                start = ts
            counter.add(packet)
    if start is not None:
        yield counter.flush(start)
