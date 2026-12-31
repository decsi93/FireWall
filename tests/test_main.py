"""Runs main.py with stand-ins: nothing is downloaded and no firewall rule is touched.

python3 -m unittest discover -s tests
"""

import runpy
import subprocess
import sys
import unittest
from collections.abc import Callable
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


class DownloadError(Exception):
    """Stands in for the error that requests raises for a status such as 503."""


def works(_command: str) -> int:
    return 0


def stand_ins(
    csv: str = CSV, *, status_ok: bool = True, exit_code: Callable[[str], int] = works
) -> tuple[mock.Mock, mock.Mock]:
    """Stand-ins for requests.get and subprocess.run. exit_code gets each PowerShell command."""
    status = mock.Mock(side_effect=None if status_ok else DownloadError)
    get = mock.Mock(return_value=SimpleNamespace(text=csv, raise_for_status=status))

    def answer(command: list[str], **_options: object) -> SimpleNamespace:
        return SimpleNamespace(returncode=exit_code(command[-1]))

    return get, mock.Mock(side_effect=answer)


def start(get: mock.Mock, run: mock.Mock, name: str = "__main__") -> None:
    """Runs main.py with these stand-ins, or imports it if the name is another one."""
    with mock.patch.dict(sys.modules, requests=SimpleNamespace(get=get)), mock.patch("subprocess.run", run):
        runpy.run_path(str(MAIN), run_name=name)


def commands(run: mock.Mock) -> list[str]:
    """The PowerShell commands, in order."""
    return [call.args[0][-1] for call in run.call_args_list]


def blocked(direction: str) -> list[str]:
    get, run = stand_ins()
    start(get, run)
    return [c.split("RemoteIP=")[1] for c in commands(run) if f"Dir={direction} " in c]


class Main(unittest.TestCase):
    def test_importing_it_does_nothing(self) -> None:
        get, run = stand_ins()
        start(get, run, "main")
        get.assert_not_called()
        run.assert_not_called()

    def test_old_rules_go_first(self) -> None:
        get, run = stand_ins()
        start(get, run)
        first, *others = commands(run)
        self.assertIn("delete rule name='BadIP'", first)
        self.assertFalse([c for c in others if "delete" in c])

    def test_every_address_is_blocked_outgoing(self) -> None:
        self.assertEqual(blocked("Out"), ["192.0.2.1", "192.0.2.2"])

    def test_every_address_is_blocked_incoming(self) -> None:
        self.assertEqual(blocked("In"), ["192.0.2.1", "192.0.2.2"])

    def test_nothing_waits_for_ever(self) -> None:
        get, run = stand_ins()
        start(get, run)
        for call in [*get.call_args_list, *run.call_args_list]:
            self.assertEqual(call.kwargs["timeout"], 30)

    def test_powershell_is_started_by_its_full_path(self) -> None:
        get, run = stand_ins()
        start(get, run)
        for call in run.call_args_list:
            self.assertEqual(call.args[0][0], r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")


class Failures(unittest.TestCase):
    def test_a_failed_download_keeps_the_old_rules(self) -> None:
        get, run = stand_ins(status_ok=False)
        with self.assertRaises(DownloadError):
            start(get, run)
        run.assert_not_called()

    def test_something_else_than_an_address_keeps_the_old_rules(self) -> None:
        get, run = stand_ins(CSV.replace("192.0.2.2", "192.0.2.2; Remove-Item C:"))
        with self.assertRaises(ValueError):
            start(get, run)
        run.assert_not_called()

    def test_no_old_rules_is_no_failure(self) -> None:
        get, run = stand_ins(exit_code=lambda command: int("delete" in command))
        start(get, run)
        self.assertEqual(len(commands(run)), 5)

    def test_old_rules_that_take_too_long_do_not_stop_the_new_ones(self) -> None:
        def exit_code(command: str) -> int:
            if "delete" in command:
                raise subprocess.TimeoutExpired(command, 30)
            return 0

        get, run = stand_ins(exit_code=exit_code)
        with self.assertRaises(SystemExit) as stopped:
            start(get, run)
        self.assertIn("Some old rules may still be there.", str(stopped.exception))
        self.assertNotIn("Not blocked", str(stopped.exception))
        self.assertEqual(len(commands(run)), 5)

    def test_a_rule_that_fails_is_named_and_the_others_are_still_added(self) -> None:
        def exit_code(command: str) -> int:
            if "Dir=In" in command and "192.0.2.2" in command:
                raise subprocess.TimeoutExpired(command, 30)
            return int("Dir=Out" in command and "192.0.2.1" in command)

        get, run = stand_ins(exit_code=exit_code)
        with self.assertRaises(SystemExit) as stopped:
            start(get, run)
        self.assertIn("Not blocked: 192.0.2.1 Out, 192.0.2.2 In.", str(stopped.exception))
        self.assertEqual(len(commands(run)), 5)


if __name__ == "__main__":
    unittest.main()
