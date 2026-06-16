"""
Scan game memory for a numeric value (float or integer).

Use this to find player position coordinates, HP values, gold, or any
other number you can observe changing in the game.

For player position:
  - Float scan is almost always correct. Game engines store world coordinates
    as 32-bit floating-point numbers.
  - You won't know the exact value, so scan for a reasonable guess then use
    05_narrow_scan.py to narrow down by moving the character.

For HP, gold, level, etc.:
  - Use integer scan with the exact value shown on screen.

Output: A list of candidate addresses. Expect many results on the first scan.
The 05_narrow_scan.py tool is designed to narrow them down.
"""

import sys
import struct
import ctypes
import ctypes.wintypes


PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT         = 0x1000


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress",       ctypes.c_size_t),
        ("AllocationBase",    ctypes.c_size_t),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize",        ctypes.c_size_t),
        ("State",             ctypes.wintypes.DWORD),
        ("Protect",           ctypes.wintypes.DWORD),
        ("Type",              ctypes.wintypes.DWORD),
    ]


def is_readable(protect):
    return (protect & 0xEE) and not (protect & 0x301)


def walk_regions(handle):
    mbi  = MEMORY_BASIC_INFORMATION()
    addr = 0
    k32  = ctypes.windll.kernel32
    while True:
        if not k32.VirtualQueryEx(handle, ctypes.c_void_p(addr),
                                   ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        if mbi.State == MEM_COMMIT and is_readable(mbi.Protect):
            yield mbi.BaseAddress, mbi.RegionSize
        addr = mbi.BaseAddress + mbi.RegionSize
        if addr >= 0xFFFFFFFF:
            break


def read_region(handle, base, size):
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(base), buf, size, ctypes.byref(read))
    return buf.raw[:read.value] if ok else b''


def scan_float(handle, value, tolerance):
    results = []
    lo, hi  = value - tolerance, value + tolerance
    for base, size in walk_regions(handle):
        data = read_region(handle, base, size)
        for i in range(0, len(data) - 4, 4):
            try:
                f = struct.unpack_from('<f', data, i)[0]
                if lo <= f <= hi and -1e9 < f < 1e9 and f == f:
                    results.append((base + i, f))
            except struct.error:
                pass
    return results


def scan_int(handle, value):
    target  = struct.pack('<i', value)
    results = []
    for base, size in walk_regions(handle):
        data  = read_region(handle, base, size)
        start = 0
        while True:
            idx = data.find(target, start)
            if idx == -1:
                break
            results.append((base + idx, value))
            start = idx + 4
    return results


def print_results(results, limit=50):
    if not results:
        print("No matches found.")
        return
    print(f"Found {len(results)} candidate(s).")
    showing = results[:limit]
    for addr, val in showing:
        print(f"  {hex(addr)}: {val}")
    if len(results) > limit:
        print(f"  ... and {len(results) - limit} more (use 05_narrow_scan.py to filter).")


def main():
    if len(sys.argv) < 4:
        print("Usage: python 04_scan_number.py <PID> <type> <value> [tolerance]")
        print()
        print("  PID:       from 01_find_pid.py")
        print("  type:      float  or  int")
        print("  value:     the number you are looking for")
        print("  tolerance: (float only) acceptable difference from value (default: 1.0)")
        print()
        print("Examples:")
        print("  Find player X position (guessing it is around 100.0):")
        print("    python 04_scan_number.py 1234 float 100.0 5.0")
        print()
        print("  Find current HP of 350:")
        print("    python 04_scan_number.py 1234 int 350")
        print()
        print("  Find gold of 1500:")
        print("    python 04_scan_number.py 1234 int 1500")
        print()
        print("After this scan, use 05_narrow_scan.py to narrow the results.")
        sys.exit(1)

    pid       = int(sys.argv[1])
    scan_type = sys.argv[2].lower()
    raw_val   = sys.argv[3]
    tolerance = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0

    k32    = ctypes.windll.kernel32
    handle = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        print(f"Cannot open PID {pid}. Run as Administrator.")
        sys.exit(1)

    if scan_type == 'float':
        value = float(raw_val)
        print(f"Scanning for float {value} (tolerance ±{tolerance}) ...")
        results = scan_float(handle, value, tolerance)
        print_results(results)
        if results:
            addrs = ' '.join(hex(a) for a, _ in results[:200])
            print()
            print("To narrow down, move your character then run:")
            print(f"  python 05_narrow_scan.py {pid} float --addrs {addrs}")

    elif scan_type == 'int':
        value = int(raw_val)
        print(f"Scanning for integer {value} ...")
        results = scan_int(handle, value)
        print_results(results)
        if results:
            addrs = ' '.join(hex(a) for a, _ in results[:200])
            print()
            print("To narrow down, change the value in-game then run:")
            print(f"  python 05_narrow_scan.py {pid} int --addrs {addrs}")

    else:
        print(f"Unknown type: {scan_type!r}. Use 'float' or 'int'.")
        sys.exit(1)

    k32.CloseHandle(handle)


if __name__ == '__main__':
    main()
