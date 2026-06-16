"""
Monitor a memory address and print a notification whenever its value changes.
Also prints nearby values to help identify struct layout.

Use this after finding a candidate address to:
  - Confirm the address is actually what you think it is.
  - Discover related values stored near it (e.g. if X is at 0x1000,
    Y might be at 0x1004 and Z at 0x1008).
  - Verify the address is stable across reloads (it won't be unless it is
    in a fixed location -- pointer chasing comes later).

Press Ctrl+C to stop.
"""

import sys
import struct
import ctypes
import ctypes.wintypes
import time


PROCESS_ALL_ACCESS = 0x1F0FFF


def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f"Cannot open PID {pid}. Run as Administrator.")
    return h


def read_bytes(handle, addr, n):
    buf  = ctypes.create_string_buffer(n)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, n, ctypes.byref(read))
    return buf.raw[:read.value] if ok else None


def interpret(data):
    """Return a human-readable interpretation of 4 bytes."""
    parts = []
    if len(data) >= 4:
        f = struct.unpack('<f', data[:4])[0]
        i = struct.unpack('<i', data[:4])[0]
        u = struct.unpack('<I', data[:4])[0]
        if -1e9 < f < 1e9 and f == f:
            parts.append(f"float={f:.4f}")
        parts.append(f"int={i}")
        parts.append(f"uint={u}")
        parts.append(f"hex={data[:4].hex()}")
        null = data.find(b'\x00')
        s = data[:null if null >= 0 else 8].decode('ascii', errors='replace')
        if any(c.isprintable() and not c.isspace() for c in s):
            parts.append(f"str={s!r}")
    return "  ".join(parts)


def nearby_floats(data, center_offset, context_size):
    """Find all plausible floats in the context window and show their offsets."""
    results = []
    for i in range(0, len(data) - 4, 4):
        try:
            f = struct.unpack_from('<f', data, i)[0]
            if -1e9 < f < 1e9 and f == f and abs(f) > 0.001:
                rel = i - center_offset
                results.append(f"[{rel:+d}]={f:.3f}")
        except struct.error:
            pass
    return results


def watch(pid, addr, interval_ms=100, context=32):
    handle = open_process(pid)
    pad    = context // 2
    prev   = None

    print(f"Watching {hex(addr)}")
    print(f"Context window: {context} bytes around that address")
    print(f"Poll interval:  {interval_ms} ms")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            block = read_bytes(handle, addr - pad, context + 4)
            if block is None:
                time.sleep(interval_ms / 1000)
                continue

            center = block[pad:pad + 4]

            if center != prev:
                print(f"CHANGED: {interpret(center)}")
                floats = nearby_floats(block, pad, context)
                if floats:
                    print(f"  Nearby floats: {', '.join(floats)}")
                print(f"  Raw context:   {block.hex()}")
                print()
                prev = center

            time.sleep(interval_ms / 1000)

    except KeyboardInterrupt:
        print("Stopped.")

    ctypes.windll.kernel32.CloseHandle(handle)


def main():
    if len(sys.argv) < 3:
        print("Usage: python 06_watch_address.py <PID> <hex_address> [interval_ms] [context_bytes]")
        print()
        print("  interval_ms:    how often to check, in milliseconds (default: 100)")
        print("  context_bytes:  how many nearby bytes to show (default: 32)")
        print()
        print("Examples:")
        print("  python 06_watch_address.py 1234 0x00ABCD12")
        print("  python 06_watch_address.py 1234 0x00ABCD12 50 64")
        print()
        print("When the value at that address changes, this tool prints:")
        print("  - The new value as float, int, and string")
        print("  - All plausible floats in the nearby context window")
        print("  - The raw hex bytes around the address")
        print()
        print("The 'nearby floats' line is useful for finding X/Y/Z coordinates")
        print("stored together in a struct. If X is at your address, Y and Z")
        print("will show up at [+4] and [+8] respectively.")
        sys.exit(1)

    pid      = int(sys.argv[1])
    addr     = int(sys.argv[2], 16)
    interval = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    context  = int(sys.argv[4]) if len(sys.argv) > 4 else 32

    watch(pid, addr, interval, context)


if __name__ == '__main__':
    main()
