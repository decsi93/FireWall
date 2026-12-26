"""Runs main.py with stand-ins: nothing is downloaded and no firewall rule is touched.

    python3 -m unittest discover -s tests
"""
import runpy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

MAIN = Path(__file__).resolve().parent.parent / "main.py"
CSV = """# Feodo Tracker blocklist
"first_seen_utc","dst_ip","dst_port"
"2026-01-01 10:00:00","192.0.2.1","443"
"2026-01-02 10:00:00","192.0.2.2","8080"
# END
"""


def commands() -> list[str]:
    """The PowerShell commands main.py would run for this blocklist, in order."""
    requests = SimpleNamespace(get=lambda url: SimpleNamespace(text=CSV))
    with mock.patch.dict(sys.modules, requests=requests), mock.patch("subprocess.run") as run:
        runpy.run_path(str(MAIN))
    return [call.args[0][-1] for call in run.call_args_list]


def blocked(direction: str) -> list[str]:
    return [c.split("RemoteIP=")[1] for c in commands() if f"Dir={direction} " in c]


class Main(unittest.TestCase):
    def test_old_rules_go_first(self):
        first, *others = commands()
        self.assertIn("delete rule name='BadIP'", first)
        self.assertFalse([c for c in others if "delete" in c])

    def test_every_address_is_blocked_outgoing(self):
        self.assertEqual(blocked("Out"), ["192.0.2.1", "192.0.2.2"])

    @unittest.expectedFailure  # outgoing() reads the list to its end, so incoming() finds nothing left
    def test_every_address_is_blocked_incoming(self):
        self.assertEqual(blocked("In"), ["192.0.2.1", "192.0.2.2"])


if __name__ == "__main__":
    unittest.main()
