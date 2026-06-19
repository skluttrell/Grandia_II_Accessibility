"""
Tool 45: Wheel menu — step-by-step cursor scan.

Takes a snapshot at each wheel position as you navigate, then prints the
value of every address that changed across the full sequence.  Looking for
an address whose values form a clean integer sequence (0,1,2,3...) or a
consistent angular pattern we can map to category names.

Scan: 0x006b8000 – 0x006be000 (24 KB, centred on the ring-menu geometry
      region identified in tool 44) + 0x00591800 – 0x00592000 (2 KB,
      the state block that changed at menu open).

Steps:
  1. Open the menu wheel.  Navigate to the FIRST icon (any starting point).
  2. Press Enter — snapshot 0 taken.
  3. Move to the NEXT icon.  Press Enter — snapshot 1 taken.
  4. Repeat for each remaining icon.  Press Enter after each.
  5. Type 'done' and press Enter when you have stepped through all icons
     (or press Ctrl-C).

Beep on each snapshot so you can keep your eyes on the game.

Usage:
  python 45_wheel_steps.py <PID>
"""

import sys
import struct
import ctypes
import os
import time
import winsound

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '45_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT    = 0x1000
PAGE_GUARD    = 0x100
PAGE_NOACCESS = 0x01

SCAN_REGIONS = [
    (0x006b8000, 0x6000),   # 24 KB — ring menu geometry neighbourhood
    (0x00591800, 0x0800),   # 2 KB  — menu-open state block
]

def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'OpenProcess failed for PID {pid}.')
    return h

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress',       ctypes.c_void_p),
        ('AllocationBase',    ctypes.c_void_p),
        ('AllocationProtect', ctypes.c_ulong),
        ('RegionSize',        ctypes.c_size_t),
        ('State',             ctypes.c_ulong),
        ('Protect',           ctypes.c_ulong),
        ('Type',              ctypes.c_ulong),
    ]

def snapshot(handle):
    result = {}
    buf  = ctypes.create_string_buffer(4096)
    read = ctypes.c_size_t(0)
    for base, size in SCAN_REGIONS:
        offset = 0
        while offset < size:
            chunk = min(4096, size - offset)
            ok = ctypes.windll.kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(base + offset),
                buf, chunk, ctypes.byref(read))
            if ok and read.value >= 4:
                n = (read.value) & ~3
                for i in range(0, n, 4):
                    addr = base + offset + i
                    v = struct.unpack_from('<I', buf, i)[0]
                    result[addr] = v
            offset += chunk
    return result

def beep():
    winsound.Beep(1320, 200)

def main():
    if len(sys.argv) < 2:
        print('Usage: python 45_wheel_steps.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)
    print('Attached.')
    print()
    print('Open the wheel menu and navigate to the FIRST icon.')
    print("Press Enter to snapshot, then move to the next icon and press Enter again.")
    print("Type 'done' (or Ctrl-C) when finished.\n")

    snapshots = []
    step = 0
    while True:
        try:
            raw = input(f'Position {step} — press Enter to snapshot (or type done): ').strip().lower()
        except KeyboardInterrupt:
            print()
            break
        if raw == 'done':
            break
        snap = snapshot(handle)
        snapshots.append(snap)
        beep()
        print(f'  Snapshot {step} taken ({len(snap)} DWORDs).')
        step += 1

    ctypes.windll.kernel32.CloseHandle(handle)

    if len(snapshots) < 2:
        print('Need at least 2 snapshots.  Exiting.')
        return

    # Find all addresses that changed at least once across all snapshots.
    all_addrs = set(snapshots[0].keys())
    for s in snapshots[1:]:
        all_addrs &= set(s.keys())

    changed = [
        addr for addr in sorted(all_addrs)
        if len(set(s[addr] for s in snapshots)) > 1
    ]

    lines = []
    def log(s=''):
        print(s)
        lines.append(s)

    log('Tool 45: Wheel menu step-by-step cursor scan')
    log('=' * 70)
    log(f'Snapshots taken: {len(snapshots)}')
    log(f'Addresses that changed across all steps: {len(changed)}')
    log()

    # Table header
    hdr = f'{"Address":12s}' + ''.join(f'  Step{i:<6}' for i in range(len(snapshots)))
    log(hdr)
    log('-' * len(hdr))

    # Separate clean small-integer sequences from float geometry
    small_int_rows = []
    other_rows     = []

    for addr in changed:
        vals = [s[addr] for s in snapshots]
        # Heuristic: all values are small integers (< 256)
        if all(v < 256 for v in vals):
            small_int_rows.append((addr, vals))
        else:
            other_rows.append((addr, vals))

    log()
    log('── Small-integer addresses (< 256) — most likely cursor candidates ──')
    if small_int_rows:
        for addr, vals in small_int_rows:
            row = f'0x{addr:08x}  ' + '  '.join(f'{v:<10}' for v in vals)
            log(row)
    else:
        log('  (none — cursor may be encoded differently)')
    log()

    log('── All other changed addresses ──')
    for addr, vals in other_rows:
        hex_vals = '  '.join(f'0x{v:08x}' for v in vals)
        row = f'0x{addr:08x}  {hex_vals}'
        log(row)
    log()

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f'\nSaved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
