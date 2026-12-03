#!/usr/bin/env python3
"""Evaluate a fresh XP interoperability run from the Rust endpoint log."""

import argparse
import json
from pathlib import Path
import re


def blackberry(lines):
    established = re.compile(r"wtls=established remote=(\S+) handshake=(Full|Resumed) finished=verified")
    page = re.compile(r"wsp=page-(sent|ack) remote=(\S+) tid=([0-9a-f]{4})( protection=verified)?")
    close = re.compile(r"wtls=(close-requested|closed) remote=(\S+) scope=(Connection|Session)")
    expected = ("Full", "Resumed", "Full")
    completed = []
    remote = kind = pending = closing = None
    acked = False
    for line in lines:
        if match := established.fullmatch(line):
            if remote is not None or len(completed) >= len(expected):
                return {"state": "incomplete", "reason": "unexpected establishment", "stages": completed}
            remote, kind = match.groups()
            if kind != expected[len(completed)]:
                return {"state": "incomplete", "reason": "unexpected handshake kind", "stages": completed}
        elif match := page.fullmatch(line):
            action, sender, tid, verified = match.groups()
            if sender != remote or acked:
                continue
            if action == "sent":
                pending = tid
            elif verified and pending == tid and len(completed) < len(expected):
                completed.append({"handshake": kind, "page_ack": tid, "remote": remote})
                pending = None
                acked = True
                if len(completed) == len(expected):
                    return {"state": "pass", "stages": completed}
        elif match := close.fullmatch(line):
            action, sender, scope = match.groups()
            if not acked or sender != remote:
                continue
            wanted = ("Connection", "Session")[len(completed) - 1]
            if sender != completed[-1]["remote"] or kind != completed[-1]["handshake"] or scope != wanted:
                continue
            if action == "close-requested":
                closing = scope
            elif closing == scope:
                completed[-1]["close"] = scope
                remote = kind = pending = closing = None
                acked = False
    return {"state": "incomplete", "stages": completed}


def winwap(lines, rendered):
    completed = []
    next_line = 0
    for connection in (1, 2):
        prefix = f"connection={connection} "
        patterns = [
            r"wtls=client-hello peer=\S+ session-id=\[\]",
            r"wtls=established key-exchange=5 cipher=5 mac=3 refresh=2 peer-authentication=None",
            r"wsp=get-received tid=(\d+) bytes=\d+",
        ]
        stages = {}
        for line in lines[next_line:]:
            next_line += 1
            if not line.startswith(prefix):
                continue
            if match := re.fullmatch(patterns[0], line[len(prefix):]):
                patterns.pop(0)
                if match.groups():
                    stages["reply_tid"] = int(match[1])
                    patterns.append(rf"wsp=reply-sent tid={stages['reply_tid']} status=200 bytes=\d+")
                    if connection == 1:
                        patterns.append(r"wtls=connection-close-sent bytes=\d+")
                if not patterns:
                    completed.append(stages)
                    break
        if patterns:
            return {"state": "incomplete", "connections": completed}
    return {"state": "pass" if rendered else "needs-render-check", "connections": completed}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client", choices=("blackberry", "winwap"))
    parser.add_argument("endpoint_log", type=Path)
    parser.add_argument("--render-confirmed", action="store_true", help="operator observed both WinWAP pages")
    args = parser.parse_args()
    try:
        lines = args.endpoint_log.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        parser.error(str(error))
    report = blackberry(lines) if args.client == "blackberry" else winwap(lines, args.render_confirmed)
    print(json.dumps({"client": args.client, **report}, indent=2))
    return 0 if report["state"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
