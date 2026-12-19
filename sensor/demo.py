"""Deterministic sample flow summaries. This module never sends or sniffs packets."""
import math
import random

from .telemetry import Batch, Flow


def sample(ts):
    r = random.Random(ts)
    tick = ts // 5
    flows = []
    for index in range(9):
        host = f"10.0.0.{r.randrange(2, 37)}"
        peer = f"203.0.113.{r.randrange(1, 245)}"
        protocol, port = r.choice([("TCP", 443)] * 4 + [("UDP", 53), ("UDP", 443), ("ICMP", None)])
        packets = r.randint(1, 65)
        flows.append(Flow(host, peer, protocol, port, "Outbound", packets, packets*r.randint(62, 960)))
        flows.append(Flow(peer, host, protocol, r.randrange(49152, 65536) if port else None,
                          "Inbound", packets*2, packets*r.randint(172, 2910)))

    # Vary event frequency without assigning threat labels. The service decides
    # which samples match a rule, using the same rules as the capture inputs.
    weight = .42 + .22*math.sin(tick/23) + .18*math.cos(tick/9)
    if r.random() < weight:
        for _ in range(1 + int(r.random() < .2)):
            source = f"198.51.100.{r.choice([27, 27, 81, 42, 113, 97, r.randrange(1, 245)])}"
            host = f"10.0.0.{r.randrange(2, 37)}"
            kind = r.choices(["admin", "database", "dns", "legacy", "ports", "egress"],
                             weights=[26, 13, 19, 19, 17, 6])[0]
            if kind == "ports":
                for port in range(8100, 8114):
                    flows.append(Flow(source, host, "TCP", port, "Inbound", 1, 60))
            elif kind == "dns":
                flows.append(Flow(host, "192.0.2.53", "UDP", 53, "Outbound", 354, 28320))
            elif kind == "egress":
                flows.append(Flow(host, source, "TCP", 443, "Outbound", 24500, 30000000))
            else:
                port = r.choice({"admin": [22, 3389], "database": [3306, 5432, 27017],
                                 "legacy": [21, 23]}[kind])
                flows.append(Flow(source, host, "TCP", port, "Inbound", 4, 240))
    return Batch(ts, tuple(flows))
