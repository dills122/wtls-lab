#!/usr/bin/env python3
"""Local QEMU monitor controls for the isolated XP lab container."""

import argparse
import json
import socket
import string
import time


class Monitor:
    def __init__(self, connection):
        self.connection = connection
        self.stream = connection.makefile("rb")
        greeting = json.loads(self.stream.readline())
        if "QMP" not in greeting:
            raise RuntimeError("missing QMP greeting")
        self.call("qmp_capabilities")

    def call(self, command, **arguments):
        request = {"execute": command, "arguments": arguments, "id": "lab"}
        self.connection.sendall(json.dumps(request).encode() + b"\n")
        for line in self.stream:
            response = json.loads(line)
            if response.get("id") != "lab":
                continue
            if "error" in response:
                raise RuntimeError(response["error"]["desc"])
            return response["return"]
        raise RuntimeError("QEMU closed the monitor")

    def keys(self, codes):
        self.call("send-key", keys=[{"type": "qcode", "data": code} for code in codes])
        time.sleep(0.12)


def characters(text):
    symbols = {
        " ": ["spc"],
        ".": ["dot"],
        ":": ["shift", "semicolon"],
        "/": ["slash"],
        "\\": ["backslash"],
        "-": ["minus"],
        "_": ["shift", "minus"],
        ";": ["semicolon"],
        "=": ["equal"],
        '"': ["shift", "apostrophe"],
    }
    for letter in text:
        if letter in string.ascii_lowercase + string.digits:
            yield [letter]
        elif letter in string.ascii_uppercase:
            yield ["shift", letter.lower()]
        elif letter in symbols:
            yield symbols[letter]
        else:
            raise ValueError(f"unsupported keyboard character {letter!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("status", "screen", "key", "type", "click", "shutdown"))
    parser.add_argument("value", nargs="*")
    args = parser.parse_args()
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(6)
        connection.connect("/scratch/xp-qmp.sock")
        monitor = Monitor(connection)
        if args.action == "status" and not args.value:
            print(json.dumps(monitor.call("query-status")))
        elif args.action == "screen" and not args.value:
            monitor.call("screendump", filename="/scratch/screen.ppm")
        elif args.action == "shutdown" and not args.value:
            monitor.call("system_powerdown")
        elif args.action == "key" and len(args.value) == 1:
            monitor.keys(args.value[0].split("-"))
        elif args.action == "type" and len(args.value) == 1:
            for codes in list(characters(args.value[0])):
                monitor.keys(codes)
        elif args.action == "click" and len(args.value) == 4:
            x, y, width, height = map(int, args.value)
            if not (0 <= x < width and 0 <= y < height and min(width, height) > 1):
                parser.error("click requires X Y WIDTH HEIGHT within the last screen")
            events = [
                {"type": "abs", "data": {"axis": "x", "value": round(x * 32767 / (width - 1))}},
                {"type": "abs", "data": {"axis": "y", "value": round(y * 32767 / (height - 1))}},
            ]
            monitor.call("input-send-event", events=events)
            time.sleep(0.05)
            for down in (True, False):
                monitor.call(
                    "input-send-event",
                    events=[{"type": "btn", "data": {"down": down, "button": "left"}}],
                )
                time.sleep(0.08)
        else:
            parser.error("invalid operands for action")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"xp-qmp: {error}") from error
