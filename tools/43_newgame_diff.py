"""
Tool 43: New Game difficulty dialog — snapshot diff.

Three timed snapshots to isolate the dialog-open flag and cursor address.

  Snapshot A  — title menu, cursor on New Game (NO dialog)
  Snapshot B  — difficulty dialog OPEN, cursor on Normal Mode (default)
  Snapshot C  — difficulty dialog OPEN, cursor on Hard Mode

A→B: everything that changed when the dialog opened.
B→C: ONLY the Normal/Hard cursor (should be 1-2 addresses).

Scan range: 0x005f0000 – 0x006fffff  (same 1.75 MB as tool 42)

Audio cues (same as tool 42):
  Two short beeps  — 3 s warning before snapshot
  Long high beep   — snapshot just fired, do the next action
  Descending tone  — all done

Steps:
  1. Run the tool.
  2. Get to the title menu with cursor on New Game.
  3. Press Enter in the terminal — Snapshot A taken.
  4. You have 12 s: select New Game and land on Normal Mode (default).
     Long beep = Snapshot B captured.
  5. You have 8 s: move cursor to Hard Mode and hold.
     Descending tone = Snapshot C captured, done.

Usage:
  python 43_newgame_diff.py <PID>
"""

import sys
import struct
import ctypes
import os
import time
import winsound

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '43_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT    = 0x1000
PAGE_GUARD    = 0x100
PAGE_NOACCESS = 0x01

SCAN_START = 0x005f0000
SCAN_END   = 0x00700000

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

def readable_regions(handle, start, end):
    addr = start
    mbi  = MEMORY_BASIC_INFORMATION()
    while addr < end:
        ret = ctypes.windll.kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr),
            ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not ret:
            break
        rend = min(addr + mbi.RegionSize, end)
        if (mbi.State == MEM_COMMIT and
                not (mbi.Protect & PAGE_NOACCESS) and
                not (mbi.Protect & PAGE_GUARD)):
            yield (addr, rend - addr)
        addr = max(addr + mbi.RegionSize, addr + 1)

def snapshot(handle):
    result = {}
    buf  = ctypes.create_string_buffer(4096)
    read = ctypes.c_size_t(0)
    for base, size in readable_regions(handle, SCAN_START, SCAN_END):
        offset = 0
        while offset < size:
            chunk = min(4096, size - offset)
            ctypes.windll.kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(base + offset),
                buf, chunk, ctypes.byref(read))
            n = read.value & ~3
            for i in range(0, n, 4):
                addr = base + offset + i
                v = struct.unpack_from('<I', buf, i)[0]
                result[addr] = v
            offset += chunk
    return result

def diff(a, b):
    return sorted(
        [(addr, a[addr], b[addr]) for addr in a if addr in b and a[addr] != b[addr]])

def beep_ready():
    winsound.Beep(880, 120)
    time.sleep(0.08)
    winsound.Beep(880, 120)

def beep_snapshot():
    winsound.Beep(1320, 400)

def beep_done():
    winsound.Beep(1320, 200)
    time.sleep(0.05)
    winsound.Beep(880, 300)

def countdown(label, secs, warn_at=3):
    print(f'\n>>> {label}')
    for i in range(secs, 0, -1):
        print(f'    {i}s...', end='\r', flush=True)
        if i == warn_at:
            beep_ready()
        time.sleep(1)
    print(f'                           ', end='\r')

def main():
    if len(sys.argv) < 2:
        print('Usage: python 43_newgame_diff.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)
    print('Attached.  Discovering readable pages...')
    regions = list(readable_regions(handle, SCAN_START, SCAN_END))
    total_kb = sum(s for _, s in regions) // 1024
    print(f'Readable: {total_kb} KB across {len(regions)} region(s)')

    print()
    print('Get to the title menu with cursor on New Game (NO dialog open).')
    input('Press Enter — Snapshot A taken immediately.')
    snap_a = snapshot(handle)
    print(f'A: {len(snap_a)} DWORDs.')

    countdown('Select New Game and land on Normal Mode (default).', 12)
    snap_b = snapshot(handle)
    print(f'B: {len(snap_b)} DWORDs.')
    beep_snapshot()   # [bong] = "B captured, move to Hard Mode now"

    countdown('Move cursor to Hard Mode and hold.', 8)
    snap_c = snapshot(handle)
    print(f'C: {len(snap_c)} DWORDs.')
    beep_done()

    ctypes.windll.kernel32.CloseHandle(handle)

    ab = diff(snap_a, snap_b)
    bc = diff(snap_b, snap_c)
    ab_set = {addr for addr, _, _ in ab}

    # B→C changes not present in A→B = pure cursor candidates
    cursor_candidates = [(addr, old, new) for addr, old, new in bc if addr not in ab_set]

    lines = []
    def log(s=''):
        print(s)
        lines.append(s)

    log('Tool 43: New Game difficulty dialog diff')
    log('=' * 60)
    log()
    log(f'A→B changes (dialog opened):          {len(ab)}')
    log(f'B→C changes (cursor → Hard Mode):     {len(bc)}')
    log()

    log('── B→C changes NOT in A→B (cursor candidates) ──')
    if cursor_candidates:
        for addr, old, new in cursor_candidates:
            log(f'  0x{addr:08x}  {old}  →  {new}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none — cursor candidates overlap with A→B)')
    log()

    log('── All B→C changes (cursor moved to Hard) ──')
    for addr, old, new in bc:
        log(f'  0x{addr:08x}  {old:>12}  →  {new:>12}  (0x{old:08x} → 0x{new:08x})')
    log()

    log('── A→B changes (dialog opened) ──')
    for addr, old, new in ab:
        log(f'  0x{addr:08x}  {old:>12}  →  {new:>12}  (0x{old:08x} → 0x{new:08x})')
    log()

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f'\nSaved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
