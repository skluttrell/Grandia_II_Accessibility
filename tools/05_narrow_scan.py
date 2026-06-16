"""
Narrow down a list of candidate addresses by re-reading them after the
game state changes and filtering to only those whose value matches the new
expected value.

This is the equivalent of Cheat Engine's "Next Scan" button.

Typical workflow for finding player X position:
  Round 1: Run 04_scan_number.py with your guessed X value -> 500 candidates
  Move character to a new position.
  Round 2: Run this tool with new X value -> 5 candidates
  Move again.
  Round 3: Run again -> 1 candidate. That is your address.

This tool can be run interactively (type values at the prompt) or non-
interactively (pass --addrs and value on the command line).
"""

import sys
import struct
import ctypes
import ctypes.wintypes
import json
from pathlib import Path


PROCESS_ALL_ACCESS = 0x1F0FFF
SESSION_FILE       = Path("narrow_session.json")


def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f"Cannot open PID {pid}. Run as Administrator.")
    return h


def read_float(handle, addr):
    buf = ctypes.create_string_buffer(4)
    if ctypes.windll.kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(addr), buf, 4, None):
        return struct.unpack('<f', buf.raw)[0]
    return None


def read_int(handle, addr):
    buf = ctypes.create_string_buffer(4)
    if ctypes.windll.kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(addr), buf, 4, None):
        return struct.unpack('<i', buf.raw)[0]
    return None


def read_str(handle, addr, length=64):
    buf = ctypes.create_string_buffer(length)
    if ctypes.windll.kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(addr), buf, length, None):
        raw  = buf.raw
        null = raw.find(b'\x00')
        s    = raw[:null].decode('ascii', errors='replace') if null >= 0 else raw.decode('ascii', errors='replace')
        return s
    return None


def read_value(handle, addr, scan_type):
    if scan_type == 'float':
        return read_float(handle, addr)
    elif scan_type == 'int':
        return read_int(handle, addr)
    else:
        return read_str(handle, addr)


def save_session(candidates, scan_type, pid):
    data = {'candidates': candidates, 'type': scan_type, 'pid': pid}
    SESSION_FILE.write_text(json.dumps(data, indent=2))
    print(f"Session saved to {SESSION_FILE}  ({len(candidates)} addresses)")


def load_session():
    if SESSION_FILE.exists():
        return json.loads(SESSION_FILE.read_text())
    return None


def show_candidates(handle, candidates, scan_type, limit=30):
    showing = candidates[:limit]
    for addr in showing:
        val = read_value(handle, addr, scan_type)
        print(f"  {hex(addr)}: {val}")
    if len(candidates) > limit:
        print(f"  ... and {len(candidates) - limit} more")


def filter_candidates(handle, candidates, scan_type, target, tolerance=1.0):
    kept = []
    for addr in candidates:
        val = read_value(handle, addr, scan_type)
        if val is None:
            continue
        if scan_type == 'float':
            if abs(val - float(target)) <= tolerance:
                kept.append(addr)
        elif scan_type == 'int':
            if val == int(target):
                kept.append(addr)
        elif scan_type == 'str':
            if str(target).lower() in str(val).lower():
                kept.append(addr)
    return kept


def interactive_mode(pid, scan_type, initial_candidates):
    handle     = open_process(pid)
    candidates = initial_candidates

    print(f"Starting with {len(candidates)} candidate(s), type={scan_type}")
    print()
    print("Commands:")
    print("  show              - print current values at all addresses")
    print("  filter <value>    - keep only addresses matching this value")
    print("  filter <value> <tolerance>  - float filter with custom tolerance")
    print("  save              - save session to disk")
    print("  done              - print final list and exit")
    print("  quit              - exit")
    print()

    while True:
        print(f"[{len(candidates)} candidates] > ", end='', flush=True)
        try:
            line = input().strip()
        except (KeyboardInterrupt, EOFError):
            break

        if not line:
            continue

        parts = line.split()
        cmd   = parts[0].lower()

        if cmd == 'show':
            show_candidates(handle, candidates, scan_type)

        elif cmd == 'filter':
            if len(parts) < 2:
                print("Usage: filter <value> [tolerance]")
                continue
            tol = float(parts[2]) if len(parts) > 2 else 1.0
            candidates = filter_candidates(handle, candidates, scan_type, parts[1], tol)
            print(f"Filtered to {len(candidates)} candidate(s).")
            show_candidates(handle, candidates, scan_type)
            save_session([a for a in candidates], scan_type, pid)

        elif cmd == 'save':
            save_session(candidates, scan_type, pid)

        elif cmd == 'done':
            print()
            print("Final addresses:")
            for addr in candidates:
                print(f"  {hex(addr)}")
            break

        elif cmd == 'quit':
            break

        else:
            print(f"Unknown command: {cmd!r}")

    ctypes.windll.kernel32.CloseHandle(handle)


def main():
    # Detect resume mode
    if '--resume' in sys.argv:
        session = load_session()
        if not session:
            print("No saved session found. Run 04_scan_number.py first.")
            sys.exit(1)
        pid        = session['pid']
        scan_type  = session['type']
        candidates = session['candidates']
        print(f"Resuming session: PID={pid}, type={scan_type}, {len(candidates)} candidates")
        interactive_mode(pid, scan_type, candidates)
        return

    if len(sys.argv) < 3:
        print("Usage:")
        print("  New session from addresses:")
        print("    python 05_narrow_scan.py <PID> <type> --addrs <hex1> <hex2> ...")
        print()
        print("  Resume a saved session:")
        print("    python 05_narrow_scan.py --resume")
        print()
        print("  type: float, int, or str")
        print()
        print("Example - narrowing player position:")
        print("  After 04_scan_number.py gives you addresses, copy them and run:")
        print("  python 05_narrow_scan.py 1234 float --addrs 0x1a2b3c 0x1a2b40 0x2c3d4e")
        print("  Then in-game: move character to new position.")
        print("  At the prompt type: filter <new_x_value>")
        print("  Repeat until 1-3 addresses remain.")
        sys.exit(1)

    pid       = int(sys.argv[1])
    scan_type = sys.argv[2].lower()

    if '--addrs' in sys.argv:
        idx        = sys.argv.index('--addrs')
        candidates = [int(a, 16) for a in sys.argv[idx + 1:]]
    else:
        print("No --addrs given. Enter addresses (hex, space-separated):")
        raw        = input("> ").strip()
        candidates = [int(a, 16) for a in raw.split()]

    save_session(candidates, scan_type, pid)
    interactive_mode(pid, scan_type, candidates)


if __name__ == '__main__':
    main()
