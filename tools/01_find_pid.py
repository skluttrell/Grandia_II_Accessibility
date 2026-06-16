"""
Find the process ID (PID) of Grandia II.
Run this first before using any other tool.
The game must already be running.
"""

import subprocess
import sys


def find_grandia():
    result = subprocess.run(
        ['tasklist', '/FI', 'IMAGENAME eq grandia2.exe', '/FO', 'CSV'],
        capture_output=True, text=True
    )
    lines = [l for l in result.stdout.strip().splitlines()
             if 'grandia2' in l.lower()]

    if not lines:
        print("Grandia II is not running.")
        print("Start the game first, wait for the title screen, then run this again.")
        return None

    for line in lines:
        parts = line.strip('"').split('","')
        name, pid = parts[0], parts[1]
        print(f"Found process: {name}")
        print(f"PID: {pid}")
        return int(pid)


if __name__ == "__main__":
    pid = find_grandia()
    if pid:
        print()
        print(f"Use this PID with all other tools in this toolkit.")
        print(f"Example next step:")
        print(f"  python 02_trace_text.py {pid}")
