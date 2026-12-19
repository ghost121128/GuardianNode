"""One-way sensor protocol. Only metadata goes to the local Node process."""
import argparse
from dataclasses import asdict
import json
import time

from .demo import sample
from .telemetry import BUCKET_SECONDS, FlowCounter, LOCAL_RANGES, read_pcap


def send(**data):
    print(json.dumps(data, separators=(",", ":")), flush=True)


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--pcap", help="Read a saved capture locally")
    group.add_argument("--interface", help="Passively observe a permitted local interface")
    parser.add_argument("--local", action="append", help="Local CIDR (repeatable)")
    parser.add_argument("--once", action="store_true", help="Emit a single demo history and exit")
    args = parser.parse_args()
    networks = args.local or LOCAL_RANGES
    if args.pcap:
        for batch in read_pcap(args.pcap, networks):
            send(batch=asdict(batch))
        send(ready=True)
        return
    if args.interface:
        from scapy.sendrecv import AsyncSniffer
        counter = FlowCounter(networks)
        sniffer = AsyncSniffer(iface=args.interface, store=False, promisc=False,
                               prn=counter.add, started_callback=lambda: send(ready=True))
        sniffer.start()
        try:
            while True:
                start = int(time.time())
                time.sleep(BUCKET_SECONDS)
                if not sniffer.running:
                    sniffer.join()
                    raise RuntimeError("Sensor stopped")
                send(batch=asdict(counter.flush(start)))
        finally:
            if sniffer.running:
                sniffer.stop()
    else:
        now = int(time.time()) // BUCKET_SECONDS * BUCKET_SECONDS
        for ts in range(now - 3600 + BUCKET_SECONDS, now + 1, BUCKET_SECONDS):
            send(batch=asdict(sample(ts)))
        send(ready=True)
        if not args.once:
            while True:
                time.sleep(max(.1, now + BUCKET_SECONDS - time.time()))
                new = int(time.time()) // BUCKET_SECONDS * BUCKET_SECONDS
                if new > now:
                    now = new
                    send(batch=asdict(sample(now)))


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
