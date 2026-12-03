import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("xp_report", Path(__file__).with_name("xp-report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

REMOTE = "127.0.0.1:49001"


def stage(kind, tid, observed_tid=None):
    return [
        f"wtls=established remote={REMOTE} handshake={kind} finished=verified",
        f"wsp=page-sent remote={REMOTE} tid={tid}",
        f"wsp=page-ack remote={REMOTE} tid={observed_tid or tid} protection=verified",
    ]


def close(scope):
    return [
        f"wtls=close-requested remote={REMOTE} scope={scope}",
        f"wtls=closed remote={REMOTE} scope={scope}",
    ]


def winwap(connection, get=7, reply=7, session="[]"):
    return [
        f"connection={connection} wtls=client-hello peer={REMOTE} session-id={session}",
        f"connection={connection} wtls=established key-exchange=5 cipher=5 mac=3 refresh=2 peer-authentication=None",
        f"connection={connection} wsp=get-received tid={get} bytes=25",
        f"connection={connection} wsp=reply-sent tid={reply} status=200 bytes=30",
    ]


class ReportTests(unittest.TestCase):
    def test_blackberry_requires_ordered_protected_acknowledgments(self):
        first = stage("Full", "0011")
        resumed = stage("Resumed", "0022")
        last = stage("Full", "0033")
        lines = first + close("Connection") + resumed + close("Session") + last
        self.assertEqual(report.blackberry(lines)["state"], "pass")
        self.assertEqual(report.blackberry(lines[:-1])["state"], "incomplete")
        self.assertEqual(report.blackberry(lines[:-1] + [stage("Full", "0033", "0011")[-1]])["state"], "incomplete")
        self.assertEqual(report.blackberry(first + resumed + last)["state"], "incomplete")
        self.assertEqual(report.blackberry(first + resumed[1:] + last[1:])["state"], "incomplete")

    def test_winwap_requires_empty_offers_matching_replies_and_visible_rendering(self):
        lines = winwap(1) + ["connection=1 wtls=connection-close-sent bytes=37"] + winwap(2)
        self.assertEqual(report.winwap(lines, rendered=False)["state"], "needs-render-check")
        self.assertEqual(report.winwap(lines, rendered=True)["state"], "pass")
        self.assertEqual(report.winwap(lines[:-1], rendered=True)["state"], "incomplete")
        self.assertEqual(report.winwap(lines[:-4] + winwap(2, reply=8), rendered=True)["state"], "incomplete")
        self.assertEqual(report.winwap(lines[:-4] + winwap(2, session="[01]"), rendered=True)["state"], "incomplete")


if __name__ == "__main__":
    unittest.main()
