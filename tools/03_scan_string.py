"""
Scan all game memory for a text string you can see on screen right now.

Use this when you know a string is currently displayed in the game and you
want to find its memory address. Works by searching every readable memory
region for the byte pattern of that string.

Searches both ASCII and UTF-16 LE encodings because the game may use either.

Example workflow:
  1. Open a dialogue box in-game showing a line you recognise.
  2. Run: python 03_scan_string.py 1234 "Ryudo"
  3. Note the addresses printed.
  4. If there are many results, use 05_narrow_scan.py to filter further.
"""

import sys
import ctypes
import ctypes.wintypes


PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT         = 0x1000
READABLE_PROTECT   = {0x02, 0x04, 0x20, 0x40, 0x08, 0x10}  # R, RW, CW, RC, etc.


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
    readable_flags = (0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80)
    no_access      = (0x01 | 0x100 | 0x200)
    return (protect & readable_flags) and not (protect & no_access)


def walk_regions(handle):
    k32  = ctypes.windll.kernel32
    mbi  = MEMORY_BASIC_INFORMATION()
    addr = 0
    while True:
        n = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr),
                               ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not n:
            break
        if mbi.State == MEM_COMMIT and is_readable(mbi.Protect):
            yield mbi.BaseAddress, mbi.RegionSize
        addr = mbi.BaseAddress + mbi.RegionSize
        if addr >= 0xFFFFFFFF:
            break


def read_region(handle, base, size):
    buf       = ctypes.create_string_buffer(size)
    read      = ctypes.c_size_t(0)
    ok        = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(base), buf, size, ctypes.byref(read))
    return buf.raw[:read.value] if ok else b''


def scan_for_pattern(handle, pattern):
    results = []
    for base, size in walk_regions(handle):
        data  = read_region(handle, base, size)
        start = 0
        while True:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            results.append(base + idx)
            start = idx + 1
    return results


def main():
    if len(sys.argv) < 3:
        print("Usage: python 03_scan_string.py <PID> <text>")
        print()
        print("The text must currently be visible in-game (in a dialogue box,")
        print("menu, or HUD). The scan searches for that exact byte sequence.")
        print()
        print("Examples:")
        print('  python 03_scan_string.py 1234 "Ryudo"')
        print('  python 03_scan_string.py 1234 "Items"')
        print('  python 03_scan_string.py 1234 "Attack"')
        sys.exit(1)

    pid  = int(sys.argv[1])
    text = sys.argv[2]

    k32    = ctypes.windll.kernel32
    handle = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        print(f"Cannot open PID {pid}. Run as Administrator.")
        sys.exit(1)

    print(f"Scanning PID {pid} for: {text!r}")
    print()

    patterns = [
        ("ASCII / UTF-8",  text.encode('ascii', errors='replace')),
        ("UTF-16 LE",       text.encode('utf-16-le')),
    ]

    any_found = False
    for enc_name, pattern in patterns:
        if not pattern:
            continue
        print(f"Trying {enc_name} encoding ...")
        results = scan_for_pattern(handle, pattern)
        if results:
            any_found = True
            print(f"  Found {len(results)} match(es):")
            for addr in results:
                print(f"    {hex(addr)}")
        else:
            print(f"  No matches.")
        print()

    k32.CloseHandle(handle)

    if not any_found:
        print("No results found.")
        print()
        print("Possible reasons:")
        print("  - The text uses a custom font encoding, not plain ASCII.")
        print("    (Grandia II's font table maps characters to non-standard bytes.)")
        print("  - The dialogue box closed before the scan ran.")
        print("  - Try a shorter substring, e.g. the first 4 characters only.")
    else:
        print("Next steps:")
        print("  - If only 1-2 addresses found, those are your targets.")
        print("  - If many found, use 05_narrow_scan.py to filter further.")
        print("  - Use 06_watch_address.py to monitor a candidate address.")


if __name__ == '__main__':
    main()
