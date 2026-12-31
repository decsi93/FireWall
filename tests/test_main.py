"""Runs main.py with stand-ins: nothing is downloaded and no firewall rule is touched.

python3 -m unittest discover -s tests
"""

import ctypes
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


def works(command: str) -> int:
    """The exit code of netsh if all goes well. It is 1 for show, because no rules are left to show."""
    return int(" show " in command)


def stand_ins(
    csv: str | bytes = CSV, *, status_ok: bool = True, exit_code: Callable[[str], int] = works
) -> tuple[mock.Mock, mock.Mock]:
    """Stand-ins for requests.get and subprocess.run. exit_code gets each netsh command."""
    content = csv.encode() if isinstance(csv, str) else csv
    response = mock.MagicMock()
    response.__enter__.return_value = response
    response.iter_content.side_effect = lambda size: (
        content[start : start + size] for start in range(0, len(content), size)
    )
    response.raise_for_status.side_effect = None if status_ok else DownloadError
    get = mock.Mock(return_value=response)

    def answer(command: list[str], **_options: object) -> SimpleNamespace:
        return SimpleNamespace(returncode=exit_code(" ".join(command)))

    return get, mock.Mock(side_effect=answer)


def start(get: mock.Mock, run: mock.Mock, name: str = "__main__", folder: str = r"C:\Windows\System32") -> None:
    """Runs main.py with these stand-ins, or imports it if the name is another one. Windows names this folder."""

    def system_folder(buffer: ctypes.Array[ctypes.c_wchar], _size: int) -> int:
        buffer.value = folder
        return len(folder)

    windows = SimpleNamespace(kernel32=SimpleNamespace(GetSystemDirectoryW=system_folder))
    with (
        mock.patch.dict(sys.modules, requests=SimpleNamespace(get=get)),
        mock.patch("subprocess.run", run),
        mock.patch("ctypes.windll", windows, create=True),
    ):
        runpy.run_path(str(MAIN), run_name=name)


def commands(run: mock.Mock) -> list[str]:
    """The netsh commands, in order."""
    return [" ".join(call.args[0]) for call in run.call_args_list]


def blocked(direction: str) -> list[str]:
    get, run = stand_ins()
    start(get, run)
    return [c.split("remoteip=")[1] for c in commands(run) if f"dir={direction} action=block " in c]


class Main(unittest.TestCase):
    def test_importing_it_does_nothing(self) -> None:
        get, run = stand_ins()
        start(get, run, "main")
        get.assert_not_called()
        run.assert_not_called()

    def test_old_rules_go_first(self) -> None:
        get, run = stand_ins()
        start(get, run)
        first, second, *others = commands(run)
        self.assertTrue(first.endswith("advfirewall firewall delete rule name=BadIP"), first)
        self.assertTrue(second.endswith("advfirewall firewall show rule name=BadIP"), second)
        self.assertEqual(len([c for c in others if " add rule name=BadIP " in c]), len(others))

    def test_every_address_is_blocked_outgoing(self) -> None:
        self.assertEqual(blocked("out"), ["192.0.2.1", "192.0.2.2"])

    def test_every_address_is_blocked_incoming(self) -> None:
        self.assertEqual(blocked("in"), ["192.0.2.1", "192.0.2.2"])

    def test_nothing_waits_for_ever(self) -> None:
        get, run = stand_ins()
        start(get, run)
        for call in [*get.call_args_list, *run.call_args_list]:
            self.assertEqual(call.kwargs["timeout"], 30)

    def test_netsh_is_started_by_its_full_path_and_without_a_shell(self) -> None:
        get, run = stand_ins()
        start(get, run, folder=r"D:\Win\System32")
        for call in run.call_args_list:
            self.assertEqual(call.args[0][0], r"D:\Win\System32\netsh.exe")
            self.assertNotIn("shell", call.kwargs)

    def test_without_the_system_folder_nothing_is_started(self) -> None:
        get, run = stand_ins()
        with self.assertRaisesRegex(OSError, "system folder"):
            start(get, run, folder="")
        run.assert_not_called()

    def test_a_list_without_addresses_only_deletes_the_old_rules(self) -> None:
        get, run = stand_ins('"first_seen_utc","dst_ip","dst_port"\n# END\n')
        start(get, run)
        self.assertEqual(len(commands(run)), 2)

    def test_empty_lines_are_skipped_and_addresses_written_the_short_way(self) -> None:
        text = CSV.replace("192.0.2.1", "2001:DB8:0:0:0:0:0:1").replace('"8080"\n', '"8080"\n\n')
        get, run = stand_ins(text)
        start(get, run)
        self.assertEqual([c.split("remoteip=")[1] for c in commands(run)[2:4]], ["2001:db8::1", "192.0.2.2"])


class Failures(unittest.TestCase):
    def test_a_failed_download_keeps_the_old_rules(self) -> None:
        get, run = stand_ins(status_ok=False)
        with self.assertRaises(DownloadError):
            start(get, run)
        run.assert_not_called()

    def test_a_list_at_the_maximum_is_read_and_a_longer_one_keeps_the_old_rules(self) -> None:
        longest = CSV + "#" * (1_000_000 - len(CSV))
        get, run = stand_ins(longest)
        start(get, run)
        self.assertEqual(len(commands(run)), 6)
        get, run = stand_ins(longest + "#")
        with self.assertRaisesRegex(ValueError, "more than 1000000 bytes"):
            start(get, run)
        run.assert_not_called()

    def test_something_else_than_an_address_keeps_the_old_rules(self) -> None:
        for text in ("192.0.2.2; Remove-Item C:", "fe80::1%; Remove-Item C:", ""):
            with self.subTest(text=text), self.assertRaises(ValueError):
                get, run = stand_ins(CSV.replace("192.0.2.2", text))
                start(get, run)
            run.assert_not_called()

    def test_an_answer_that_is_no_blocklist_keeps_the_old_rules(self) -> None:
        for text in ("", "# only a comment\n", "<html>Try again later</html>"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "no column dst_ip"):
                get, run = stand_ins(text)
                start(get, run)
            run.assert_not_called()

    def test_text_that_is_not_utf_8_keeps_the_old_rules(self) -> None:
        get, run = stand_ins(CSV.encode() + b"# caf\xe9\n")
        with self.assertRaises(UnicodeDecodeError):
            start(get, run)
        run.assert_not_called()

    def test_no_old_rules_is_no_failure(self) -> None:
        get, run = stand_ins(exit_code=lambda command: int(" delete " in command or " show " in command))
        start(get, run)
        self.assertEqual(len(commands(run)), 6)

    def test_old_rules_that_cannot_be_deleted_are_reported_and_the_new_ones_added(self) -> None:
        get, run = stand_ins(exit_code=lambda command: int(" delete " in command))
        with self.assertRaises(SystemExit) as stopped:
            start(get, run)
        message = "Some old rules may still be there. Was this started as an administrator?"
        self.assertEqual(str(stopped.exception), message)
        self.assertEqual(len(commands(run)), 6)

    def test_old_rules_that_take_too_long_do_not_stop_the_new_ones(self) -> None:
        def exit_code(command: str) -> int:
            if "delete" in command:
                raise subprocess.TimeoutExpired(command, 30)
            return works(command)

        get, run = stand_ins(exit_code=exit_code)
        with self.assertRaises(SystemExit) as stopped:
            start(get, run)
        self.assertIn("Some old rules may still be there.", str(stopped.exception))
        self.assertNotIn("Not blocked", str(stopped.exception))
        self.assertEqual(len(commands(run)), 5)

    def test_a_rule_that_fails_is_named_and_the_others_are_still_added(self) -> None:
        def exit_code(command: str) -> int:
            if "dir=in" in command and "192.0.2.2" in command:
                raise subprocess.TimeoutExpired(command, 30)
            return works(command) or int("dir=out" in command and "192.0.2.1" in command)

        get, run = stand_ins(exit_code=exit_code)
        with self.assertRaises(SystemExit) as stopped:
            start(get, run)
        self.assertIn("Not blocked: 192.0.2.1 out, 192.0.2.2 in.", str(stopped.exception))
        self.assertEqual(len(commands(run)), 6)


if __name__ == "__main__":
    unittest.main()
