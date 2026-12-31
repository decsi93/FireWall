"""Block the addresses on Abuse.ch's IP blocklist in the Windows firewall."""

import ctypes
from csv import reader
from ipaddress import ip_address
from pathlib import PureWindowsPath
from subprocess import TimeoutExpired, run

from requests import get

# source = Abuse CH
URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
RULE = "name=BadIP"
TIMEOUT = 30  # seconds, for the download and for each firewall command
MAX_SIZE = 1_000_000  # bytes of the blocklist, which has some hundred bytes per address
CHUNK = 65_536  # bytes
MAX_PATH = 260  # the longest path that Windows gives


def download() -> str:
    """Return the text of the blocklist. Raise if the answer is an error or longer than the maximum."""
    content = b""
    with get(URL, timeout=TIMEOUT, stream=True) as response:
        response.raise_for_status()
        for chunk in response.iter_content(CHUNK):
            content += chunk
            if len(content) > MAX_SIZE:
                message = f"The blocklist has more than {MAX_SIZE} bytes"
                raise ValueError(message)
    return content.decode("utf-8")


def read_addresses(text: str) -> list[str]:
    """Return the addresses on the blocklist. Raise if it holds something else."""
    rows = list(reader(line for line in text.splitlines() if line and not line.startswith("#")))
    if not rows or "dst_ip" not in rows[0]:
        message = "The blocklist has no column dst_ip"
        raise ValueError(message)
    column = rows[0].index("dst_ip")
    addresses = [str(ip_address(row[column])) for row in rows[1:]]
    if any("%" in address for address in addresses):  # an IPv6 address can end in % and any text
        message = "The blocklist holds an address with a zone"
        raise ValueError(message)
    return addresses


def netsh() -> str:
    """Return the full path of netsh. The folder comes from Windows: anyone can change an environment variable."""
    folder = ctypes.create_unicode_buffer(MAX_PATH)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(folder, MAX_PATH):
        message = "Windows doesn't say where its system folder is"
        raise OSError(message)
    return str(PureWindowsPath(folder.value, "netsh.exe"))


def firewall(*arguments: str) -> int | None:
    """Run a command of Windows' firewall. Return its exit code, or None if it took too long."""
    try:
        return run([netsh(), "advfirewall", "firewall", *arguments], check=False, timeout=TIMEOUT).returncode
    except TimeoutExpired:
        return None


def delete_rules() -> bool:
    """Delete the rules of the last run. Return whether none are left.

    Deleting fails for any reason and also if there were no rules. Showing them fails only if there are none.
    """
    return firewall("delete", "rule", RULE) is not None and firewall("show", "rule", RULE) == 1


def block(address: str, direction: str) -> bool:
    """Add the rule for one address and one direction, "in" or "out". Return whether that worked."""
    return firewall("add", "rule", RULE, f"dir={direction}", "action=block", f"remoteip={address}") == 0


def main() -> None:
    """Replace the rules of the last run with one for each address and direction."""
    addresses = read_addresses(download())  # first, so that a failed download leaves the old rules in place
    problems = [] if delete_rules() else ["Some old rules may still be there."]
    failed = [
        f"{address} {direction}"
        for direction in ("out", "in")
        for address in addresses
        if not block(address, direction)
    ]
    if failed:
        problems.append(f"Not blocked: {', '.join(failed)}.")
    if problems:
        raise SystemExit(" ".join([*problems, "Was this started as an administrator?"]))


if __name__ == "__main__":
    main()
