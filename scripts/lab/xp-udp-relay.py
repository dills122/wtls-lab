#!/usr/bin/env python3
"""Record UTM host-only XP traffic forwarded to the loopback Rust gateway."""

import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
from pathlib import Path
import selectors
import socket
import time


BRIDGE = "192.168.128.1"
GUEST = "192.168.128.2"
LOOPBACK = "127.0.0.1"


def relay(port, trace_path, guest):
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        listener.bind((BRIDGE, port))
        selector = stack.enter_context(selectors.DefaultSelector())
        selector.register(listener, selectors.EVENT_READ)
        trace = stack.enter_context(trace_path.open("x", encoding="ascii", buffering=1))
        peers = {}
        started = time.monotonic_ns()
        print(f"ready udp={BRIDGE}:{port} guest={guest} target={LOOPBACK}:{port}", flush=True)

        def record(direction, payload):
            elapsed = (time.monotonic_ns() - started) // 1000
            print(f"{elapsed} {direction} datagram {payload.hex(' ')}", file=trace)

        while True:
            for key, _ in selector.select():
                if key.fileobj is listener:
                    payload, source = listener.recvfrom(65535)
                    if source[0] != guest or not payload:
                        continue
                    if source not in peers:
                        upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        upstream.bind((LOOPBACK, 0))
                        upstream.connect((LOOPBACK, port))
                        selector.register(upstream, selectors.EVENT_READ, source)
                        peers[source] = upstream
                        print(f"guest={source[0]}:{source[1]} upstream-port={upstream.getsockname()[1]}", flush=True)
                    record("client", payload)
                    peers[source].send(payload)
                else:
                    try:
                        payload = key.fileobj.recv(65535)
                    except ConnectionRefusedError:
                        # A one-shot gateway can stop between datagrams.
                        continue
                    if payload:
                        record("server", payload)
                        listener.sendto(payload, key.data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int, choices=(9202, 9203))
    parser.add_argument("trace", type=Path)
    parser.add_argument("--guest", default=GUEST, type=IPv4Address)
    args = parser.parse_args()
    try:
        relay(args.port, args.trace, str(args.guest))
    except KeyboardInterrupt:
        pass
    except OSError as error:
        raise SystemExit(f"xp-udp-relay: {error}") from error


if __name__ == "__main__":
    main()
