"""
Tool 38: Save slot structure deep-dive.

Goals:
  1. Follow two static pointer candidates to the heap-allocated save data:
       - 0x005fc240: heap ptr stored just before slot_count (0x5fc244)
       - 0x005fa7c8: heap ptr found in tool 37 pointing 12 bytes before
                     "WITT FOREST PATH" in the previous session
  2. Read a large window (2 KB) at each resolved heap address so we can see
     all 6 slot records, identify record stride, and find every field offset.
  3. Search for character name ("Ryudo" / "RYUDO") in the surrounding 8 KB
     of each candidate heap block.
  4. Scan the module static data (0x90000 – 0x800000) for any DWORD equal to
     the slot-1 data address (found by following 0x5fc240) ±256 bytes, to
     confirm or discover additional stable pointer paths.
  5. Dump the static neighbourhood: 0x5fc200 – 0x5fc400 (cursor/slot area)
     and 0x5fa780 – 0x5fa830 (the region where 0x5fa7c8 lives).

Known from tool 37:
  - 0x5fc244 = slot_count  (was 7)
  - 0x5fc24c = slot cursor (0-indexed)
  - "WITT FOREST PATH" was at heap addr 0x2e0e0e4c  (session-specific!)
  - Static addr 0x5fa7c8 held heap ptr 0x2e0e0e40 (12 bytes before the string)
  - Static addr 0x5fc240 held heap ptr 0x1a0867b8
  - Empty-slot marker "05 ff ff ff" appeared at +0x3C, +0x6C, +0xAC from
    0x2e0e0e40 (though the dump was cut off — stride still unclear)

Run while on the Load Game slots screen with slot 1 populated.

Usage:
  python 38_savedata_struct.py <PID>
"""

import sys
import struct
import ctypes
import os

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '38_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

# Known stable static addresses from prior sessions (module base 0x90000, ASLR disabled)
STATIC_PTR_A = 0x005fc240   # heap ptr just before slot_count at 0x5fc244
STATIC_PTR_B = 0x005fa7c8   # heap ptr found in tool-37 scan: was 0x2e0e0e40
SLOT_COUNT_ADDR  = 0x005fc244
SLOT_CURSOR_ADDR = 0x005fc24c

# Known module static data bounds
MODULE_BASE = 0x90000
MODULE_END  = 0x800000

# ── Windows helpers ────────────────────────────────────────────────────────────

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress',       ctypes.c_size_t),
        ('AllocationBase',    ctypes.c_size_t),
        ('AllocationProtect', ctypes.c_ulong),
        ('RegionSize',        ctypes.c_size_t),
        ('State',             ctypes.c_ulong),
        ('Protect',           ctypes.c_ulong),
        ('Type',              ctypes.c_ulong),
    ]

MEM_COMMIT    = 0x1000
PAGE_GUARD    = 0x100
PAGE_NOACCESS = 0x01

def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'OpenProcess failed for PID {pid}. Run as administrator.')
    return h

def read_mem(handle, addr, size):
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(read))
    return bytes(buf[:read.value]) if (ok and read.value) else None

def read_dword(handle, addr):
    data = read_mem(handle, addr, 4)
    if data and len(data) == 4:
        return struct.unpack_from('<I', data)[0]
    return None

def enumerate_module_pages(handle):
    """Yield (base, size) for committed, readable pages in the module range."""
    mbi  = MEMORY_BASIC_INFORMATION()
    addr = MODULE_BASE
    while addr < MODULE_END:
        ret = ctypes.windll.kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr), ctypes.byref(mbi),
            ctypes.sizeof(mbi))
        if ret == 0:
            break
        protect = mbi.Protect & 0xFF
        readable = protect in (0x02, 0x04, 0x20, 0x40, 0x10)
        if (mbi.State == MEM_COMMIT
                and readable
                and not (mbi.Protect & PAGE_GUARD)
                and mbi.Protect != PAGE_NOACCESS):
            yield mbi.BaseAddress, mbi.RegionSize
        next_addr = mbi.BaseAddress + mbi.RegionSize
        if next_addr <= addr:
            break
        addr = next_addr

# ── Formatting ─────────────────────────────────────────────────────────────────

def hex_dump(data, base_addr, width=16):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part  = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'  {base_addr+i:08x}  {hex_part:<{width*3}}  |{ascii_part}|')
    return '\n'.join(lines)

def annotate_dwords(data, base_addr):
    lines = []
    for i in range(0, len(data) - 3, 4):
        v    = struct.unpack_from('<I', data, i)[0]
        addr = base_addr + i
        note = ''
        if v == 0:
            note = '(zero)'
        elif 1 <= v <= 500:
            note = f'(small int: {v})'
        elif v == 0xFFFFFFFF:
            note = '(FFFFFFFF)'
        elif MODULE_BASE <= v < MODULE_END + 0x100000:
            note = f'(module ptr, RVA 0x{v - MODULE_BASE:06x})'
        elif 0x1000000 <= v <= 0x7FFFFFFF:
            note = f'(heap ptr)'
        lines.append(f'  {addr:08x}  {v:08x}  {v:>12}  {note}')
    return '\n'.join(lines)

def find_pattern_offsets(data, pattern):
    """Return list of byte offsets where pattern occurs in data."""
    offsets = []
    pos = 0
    while True:
        idx = data.find(pattern, pos)
        if idx == -1:
            break
        offsets.append(idx)
        pos = idx + 1
    return offsets

def scan_module_for_value(handle, target, radius=256):
    """Scan the module static data for DWORDs in range [target-radius, target+radius]."""
    hits = []
    chunk = 0x10000
    for base, size in enumerate_module_pages(handle):
        off = 0
        while off < size:
            to_read = min(chunk, size - off)
            data = read_mem(handle, base + off, to_read)
            if data is None:
                off += to_read
                continue
            for i in range(0, len(data) - 3, 4):
                v = struct.unpack_from('<I', data, i)[0]
                if target - radius <= v <= target + radius:
                    hits.append((base + off + i, v))
            off += to_read
    return hits

# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print('Usage: python 38_savedata_struct.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        def log(s=''):
            print(s)
            fh.write(s + '\n')
            fh.flush()

        log('Tool 38: Save slot structure deep-dive')
        log('=' * 60)
        log()

        # ── Read known static values ─────────────────────────────────────────
        slot_count  = read_dword(handle, SLOT_COUNT_ADDR)
        slot_cursor = read_dword(handle, SLOT_CURSOR_ADDR)
        ptr_a       = read_dword(handle, STATIC_PTR_A)
        ptr_b       = read_dword(handle, STATIC_PTR_B)

        log(f'slot_count  @ 0x{SLOT_COUNT_ADDR:08x}  = {slot_count}')
        log(f'slot_cursor @ 0x{SLOT_CURSOR_ADDR:08x}  = {slot_cursor}')
        log(f'STATIC_PTR_A (0x{STATIC_PTR_A:08x}) → 0x{ptr_a:08x}' if ptr_a else f'STATIC_PTR_A read failed')
        log(f'STATIC_PTR_B (0x{STATIC_PTR_B:08x}) → 0x{ptr_b:08x}' if ptr_b else f'STATIC_PTR_B read failed')
        log()

        # ── Static neighbourhood dumps ───────────────────────────────────────
        for label, dump_addr, dump_size in [
            ('0x5fc200-0x5fc400 (cursor / slot static area)',   0x005fc200, 0x200),
            ('0x5fa780-0x5fa840 (ptr_b neighbourhood)',         0x005fa780, 0xC0),
        ]:
            log(f'── Static region: {label} ──')
            data = read_mem(handle, dump_addr, dump_size)
            if data:
                log(hex_dump(data, dump_addr))
                log()
                log('  (as DWORDs:)')
                log(annotate_dwords(data, dump_addr))
            else:
                log('  (read failed)')
            log()

        # ── Follow STATIC_PTR_A ──────────────────────────────────────────────
        log(f'── Following STATIC_PTR_A: 0x{STATIC_PTR_A:08x} → 0x{ptr_a:08x} ──')
        if ptr_a:
            # Read 2 KB starting 256 bytes before the pointer (to catch earlier slot data)
            win_start = ptr_a - 256 if ptr_a > 256 else 0
            win_size  = 2560  # 256 before + 2304 after = covers ≥6 slots at any reasonable stride
            data_a = read_mem(handle, win_start, win_size)
            if data_a:
                log(f'  Window: 0x{win_start:08x} – 0x{win_start+win_size:08x}  ({win_size} bytes)')
                log(hex_dump(data_a, win_start))
                log()
                log('  (as DWORDs:)')
                log(annotate_dwords(data_a, win_start))
                log()
                # Look for "WITT" / "Ryudo" / "RYUDO" in this window
                for needle, label2 in [(b'WITT', 'WITT'), (b'Ryudo', 'Ryudo'),
                                       (b'RYUDO', 'RYUDO'), (b'\x05\xff\xff\xff', 'empty-marker 05FFFFFF')]:
                    offs = find_pattern_offsets(data_a, needle)
                    if offs:
                        log(f'  Pattern {label2!r} at offsets (from win_start): {[hex(o) for o in offs]}')
                        log(f'    → absolute addrs: {[hex(win_start+o) for o in offs]}')
            else:
                log('  (read failed)')
        else:
            log('  (ptr_a is None, skipping)')
        log()

        # ── Follow STATIC_PTR_B ──────────────────────────────────────────────
        log(f'── Following STATIC_PTR_B: 0x{STATIC_PTR_B:08x} → 0x{ptr_b:08x} ──')
        if ptr_b:
            win_start = ptr_b - 64 if ptr_b > 64 else 0
            win_size  = 2048
            data_b = read_mem(handle, win_start, win_size)
            if data_b:
                log(f'  Window: 0x{win_start:08x} – 0x{win_start+win_size:08x}  ({win_size} bytes)')
                log(hex_dump(data_b, win_start))
                log()
                log('  (as DWORDs:)')
                log(annotate_dwords(data_b, win_start))
                log()
                for needle, label2 in [(b'WITT', 'WITT'), (b'Ryudo', 'Ryudo'),
                                       (b'RYUDO', 'RYUDO'), (b'\x05\xff\xff\xff', 'empty-marker 05FFFFFF')]:
                    offs = find_pattern_offsets(data_b, needle)
                    if offs:
                        log(f'  Pattern {label2!r} at offsets (from win_start): {[hex(o) for o in offs]}')
                        log(f'    → absolute addrs: {[hex(win_start+o) for o in offs]}')
            else:
                log('  (read failed)')
        else:
            log('  (ptr_b is None, skipping)')
        log()

        # ── Scan module for pointers to ptr_a ± 256 ─────────────────────────
        if ptr_a:
            log(f'── Scanning module 0x{MODULE_BASE:x}–0x{MODULE_END:x} for DWORDs near ptr_a (0x{ptr_a:08x} ± 256) ──')
            hits = scan_module_for_value(handle, ptr_a, radius=256)
            if hits:
                for addr, val in hits[:80]:
                    delta = val - ptr_a
                    sign  = '+' if delta >= 0 else '-'
                    log(f'  0x{addr:08x}  →  0x{val:08x}  (ptr_a {sign} {abs(delta)})')
            else:
                log('  (no hits)')
            log()

        # ── Scan module for pointers to ptr_b ± 256 ─────────────────────────
        if ptr_b:
            log(f'── Scanning module 0x{MODULE_BASE:x}–0x{MODULE_END:x} for DWORDs near ptr_b (0x{ptr_b:08x} ± 256) ──')
            hits = scan_module_for_value(handle, ptr_b, radius=256)
            if hits:
                for addr, val in hits[:80]:
                    delta = val - ptr_b
                    sign  = '+' if delta >= 0 else '-'
                    log(f'  0x{addr:08x}  →  0x{val:08x}  (ptr_b {sign} {abs(delta)})')
            else:
                log('  (no hits)')
            log()

        # ── Extra: peek at more candidate static pointers near 0x5fc240 ─────
        log('── Candidate static DWORDs near slot area (0x5fc238 – 0x5fc2b0) ──')
        data_slot = read_mem(handle, 0x5fc238, 0x80)
        if data_slot:
            log(hex_dump(data_slot, 0x5fc238))
            log()
            log('  (as DWORDs:)')
            log(annotate_dwords(data_slot, 0x5fc238))
        log()

    ctypes.windll.kernel32.CloseHandle(handle)
    print(f'\nResults saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
