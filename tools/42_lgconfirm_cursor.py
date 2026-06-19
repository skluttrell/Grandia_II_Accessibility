"""
Tool 42: Find the Yes/No cursor in the LG confirmation dialog.

Takes three timed snapshots over a 1.75 MB scan of module static data.
The three states are deliberately separated so we can isolate the cursor:

  Snapshot A  — slots screen, cursor on a slot, NO dialog
  Snapshot B  — confirmation dialog OPEN, cursor resting on YES (default)
  Snapshot C  — confirmation dialog OPEN, cursor moved to NO

A→B diff: everything that changed when the dialog opened.
B→C diff: only the Yes/No cursor (nothing else should change in those 5s).

Scan range: 0x005f0000 – 0x006fffff  (1.75 MB, covers all known UI state)

Steps:
  1. Run the tool.
  2. When prompted, switch to the game:
       • Be on the Load Game SLOTS screen, cursor on ANY slot.
  3. Switch back to the terminal and press Enter — Snapshot A is taken.
  4. You have 12 s to open the confirmation dialog and land on YES.
     (Press Select on a slot, default cursor = Yes.)
  5. Snapshot B is taken automatically. Hold YES for 1 s.
  6. You have 8 s to move the cursor to NO and hold it there.
  7. Snapshot C is taken.  Results printed.

Usage:
  python 42_lgconfirm_cursor.py <PID>
"""

import sys
import struct
import ctypes
import os
import time
import winsound

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '42_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT  = 0x1000
PAGE_GUARD  = 0x100
PAGE_NOACCESS = 0x01

SCAN_START = 0x005f0000
SCAN_END   = 0x00700000   # 1.75 MB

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
    """Yield (base, size) tuples for all committed, readable pages in range."""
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
    """Two short high beeps: 'get ready, snapshot coming'."""
    winsound.Beep(880, 120)
    time.sleep(0.08)
    winsound.Beep(880, 120)

def beep_snapshot():
    """One long high beep: 'snapshot just fired — do the next action now'."""
    winsound.Beep(1320, 400)

def beep_done():
    """Descending two-tone: 'all done'."""
    winsound.Beep(1320, 200)
    time.sleep(0.05)
    winsound.Beep(880, 300)

def countdown(label, secs, warn_at=3):
    """Count down secs seconds, playing a warning beep at warn_at seconds remaining."""
    print(f'\n>>> {label}')
    for i in range(secs, 0, -1):
        print(f'    {i}s...', end='\r', flush=True)
        if i == warn_at:
            beep_ready()
        time.sleep(1)
    print(f'                           ', end='\r')

def main():
    if len(sys.argv) < 2:
        print('Usage: python 42_lgconfirm_cursor.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)
    print('Attached.  Scanning readable pages...')

    # Pre-warm: discover readable regions once
    regions = list(readable_regions(handle, SCAN_START, SCAN_END))
    total_kb = sum(s for _, s in regions) // 1024
    print(f'Readable: {total_kb} KB across {len(regions)} region(s)')

    print()
    print('Get to the Load Game SLOTS screen (cursor on a slot, NO dialog).')
    input('Press Enter when ready — Snapshot A taken immediately.')
    snap_a = snapshot(handle)
    print(f'A: {len(snap_a)} DWORDs captured.')

    # Snapshot B: dialog open, cursor on Yes
    # Long beep fires AFTER snapshot — means "got B, now move cursor to No"
    countdown('Open the confirmation dialog and land on YES (press Select on a slot).', 12)
    snap_b = snapshot(handle)
    print(f'B: {len(snap_b)} DWORDs captured.')
    beep_snapshot()   # [bong] = "B captured — move cursor to No now"

    # Snapshot C: dialog open, cursor on No
    # Long beep fires AFTER snapshot — means "got C, all done"
    countdown('Move the cursor to NO and hold it there.', 8)
    snap_c = snapshot(handle)
    print(f'C: {len(snap_c)} DWORDs captured.')
    beep_done()       # descending = "all done"

    ctypes.windll.kernel32.CloseHandle(handle)

    ab = diff(snap_a, snap_b)
    bc = diff(snap_b, snap_c)

    # Addresses that changed in BOTH diffs (changed on dialog open AND on cursor move)
    bc_set = {addr for addr, _, _ in bc}
    ab_set = {addr for addr, _, _ in ab}
    cursor_candidates = [(addr, old, new) for addr, old, new in bc if addr not in ab_set]

    lines = []
    def log(s=''):
        print(s)
        lines.append(s)

    log('Tool 42: LG confirmation dialog — Yes/No cursor search')
    log('=' * 60)
    log()
    log(f'A→B changes (dialog opened):        {len(ab)}')
    log(f'B→C changes (cursor moved to No):   {len(bc)}')
    log()

    log('── B→C changes NOT in A→B (pure cursor-move candidates) ──')
    log('   These changed when cursor moved Yes→No but NOT when dialog opened.')
    log('   Best candidates for the Yes/No cursor address.')
    if cursor_candidates:
        for addr, old, new in cursor_candidates:
            log(f'  0x{addr:08x}  {old}  →  {new}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none — cursor candidates may also appear in A→B)')
    log()

    log('── All B→C changes (cursor moved to No) ──')
    if bc:
        for addr, old, new in bc:
            log(f'  0x{addr:08x}  {old:>12}  →  {new:>12}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none)')
    log()

    log('── A→B changes (dialog opened) ──')
    if ab:
        for addr, old, new in ab:
            log(f'  0x{addr:08x}  {old:>12}  →  {new:>12}  (0x{old:08x} → 0x{new:08x})')
    else:
        log('  (none)')
    log()

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f'\nResults saved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
