"""Block the addresses on Abuse.ch's IP blocklist in the Windows firewall."""

from csv import reader
from ipaddress import ip_address
from subprocess import TimeoutExpired, run

from requests import get

# source = Abuse CH
URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
TIMEOUT = 30  # seconds, for the download and for each firewall command


def download() -> list[str]:
    """Return the addresses on the blocklist. Raise if the answer is an error or holds something else."""
    response = get(URL, timeout=TIMEOUT)
    response.raise_for_status()
    rows = reader(line for line in response.text.splitlines() if not line.startswith("#"))
    return [str(ip_address(row[1])) for row in rows if row[1] != "dst_ip"]


def firewall(command: str) -> int | None:
    """Run a command of Windows' firewall. Return its exit code, or None if it took too long."""
    arguments = [POWERSHELL, "-Command", f"netsh advfirewall firewall {command}"]
    try:
        return run(arguments, check=False, timeout=TIMEOUT).returncode
    except TimeoutExpired:
        return None


def delete_rules() -> bool:
    """Delete the rules of the last run. Return whether that ended in time.

    The exit code says nothing: it is also 1 if there were no rules.
    """
    return firewall("delete rule name='BadIP'") is not None


def block(address: str, direction: str) -> bool:
    """Add the rule for one address and one direction, "In" or "Out". Return whether that worked."""
    return firewall(f"add rule name='BadIP' Dir={direction} Action=Block RemoteIP={address}") == 0


def main() -> None:
    """Replace the rules of the last run with one for each address and direction."""
    addresses = download()  # first, so that a failed download leaves the old rules in place
    problems = [] if delete_rules() else ["Some old rules may still be there."]
    failed = [
        f"{address} {direction}"
        for direction in ("Out", "In")
        for address in addresses
        if not block(address, direction)
    ]
    if failed:
        problems.append(f"Not blocked: {', '.join(failed)}.")
    if problems:
        raise SystemExit(" ".join([*problems, "Was this started as an administrator?"]))


if __name__ == "__main__":
    main()
