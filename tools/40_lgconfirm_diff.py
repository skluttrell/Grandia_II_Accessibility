"""
Tool 40: Load Game confirmation dialog — snapshot diff.

Takes three timed snapshots of a broad region of module static data and
reports which DWORDs change when the confirmation dialog opens/closes.

Timing (seconds from when you press Enter to begin):

  t=0          Snapshot A  — slots screen, cursor on slot, NO dialog
  t=0 – t=10   [you open the confirmation dialog and hold still on Yes]
  t=10         Snapshot B  — dialog OPEN, cursor on Yes (don't move yet)
  t=10 – t=12  [navigate to No and back to Yes if you like]
  t=12         Snapshot C  — dialog still OPEN or just closed / back on slots

The diff A→B shows what changed when the dialog opened.
The diff B→C shows what the cursor move changed (if any).

Regions scanned (module static data where game UI state lives):
  0x5f8000 – 0x600000   (slot / load-game state neighbourhood)
  0x7a4000 – 0x7a8000   (frame counter / game state neighbourhood)

Usage:
  python 40_lgconfirm_diff.py <PID>
"""

import sys
import struct
import ctypes
import os
import time

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '40_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

SCAN_REGIONS = [
    (0x005f8000, 0x8000),   # 32 KB around slot / LG state
    (0x007a4000, 0x4000),   # 16 KB around frame counter / game state
]

def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'OpenProcess failed for PID {pid}. Run as administrator.')
    return h

def read_region(handle, base, size):
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(base), buf, size, ctypes.byref(read))
    return bytes(buf[:read.value])

def snapshot(handle):
    result = {}
    for base, size in SCAN_REGIONS:
        data = read_region(handle, base, size)
        for i in range(0, len(data) - 3, 4):
            addr = base + i
            v = struct.unpack_from('<I', data, i)[0]
            result[addr] = v
    return result

def diff(a, b):
    return [(addr, a[addr], b[addr]) for addr in a if addr in b and a[addr] != b[addr]]

def countdown(label, secs):
    print(f'\n  >>> {label}')
    for i in range(secs, 0, -1):
        print(f'      {i}s...', end='\r', flush=True)
        time.sleep(1)
    print(f'  *** SNAPSHOT NOW ***        ')

def main():
    if len(sys.argv) < 2:
        print('Usage: python 40_lgconfirm_diff.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)
    print('Attached.')
    print()
    print('Stand by on the Load Game SLOTS screen (cursor on a slot, NO dialog open).')
    input('Press Enter to begin the timed sequence...')
    print()

    print('=== Snapshot A — slots screen, no dialog ===')
    snap_a = snapshot(handle)

    countdown('Open the confirmation dialog on any slot (press Select/Confirm).', 10)
    print('Hold still on Yes — do NOT navigate yet.')
    snap_b = snapshot(handle)

    countdown('Navigate Yes→No→Yes (or just hold still).', 5)
    print('Taking snapshot C.')
    snap_c = snapshot(handle)

    ctypes.windll.kernel32.CloseHandle(handle)

    ab = diff(snap_a, snap_b)
    bc = diff(snap_b, snap_c)
    ac = diff(snap_a, snap_c)

    # Addresses that changed A→B and reverted B→C (dialog-open-only changes)
    bc_dict  = {addr: (old, new) for addr, old, new in bc}
    revert   = [(addr, old, new) for addr, old, new in ab if addr in bc_dict and bc_dict[addr][1] == old]
    persist  = [(addr, old, new) for addr, old, new in ab if addr not in bc_dict]
    cursor   = [(addr, old, new) for addr, old, new in bc]

    lines = []
    def log(s=''):
        print(s)
        lines.append(s)

    log('Tool 40: Load Game confirmation dialog diff')
    log('=' * 60)
    log()

    log(f'Total DWORDs changed A→B (dialog open): {len(ab)}')
    log(f'Total DWORDs changed B→C (cursor move / close): {len(bc)}')
    log()

    log('── Changes A→B that REVERTED B→C (best candidates: dialog open/close flag) ──')
    if revert:
        for addr, old, new in sorted(revert):
            log(f'  0x{addr:08x}  {old:>12} → {new:>12}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none)')
    log()

    log('── Changes A→B that PERSISTED through C (cursor or persistent state) ──')
    if persist:
        for addr, old, new in sorted(persist)[:60]:
            log(f'  0x{addr:08x}  {old:>12} → {new:>12}  (0x{old:08x} → 0x{new:08x})')
        if len(persist) > 60:
            log(f'  ... {len(persist)-60} more')
    else:
        log('  (none)')
    log()

    log('── Changes B→C (cursor movement / dialog close) ──')
    if cursor:
        for addr, old, new in sorted(cursor):
            log(f'  0x{addr:08x}  {old:>12} → {new:>12}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none)')
    log()

    log('── Full A→B diff (all changed addresses) ──')
    for addr, old, new in sorted(ab):
        log(f'  0x{addr:08x}  {old:>12} → {new:>12}')
    log()

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))

    print(f'\nResults saved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
