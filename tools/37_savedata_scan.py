"""
Tool 37: Save slot data structure finder.

Scans game memory to locate save slot records.

Known slot 1 data (from user):
  Location:  "WITT FOREST PATH"
  Character: "Ryudo"
  Level:     10
  Time:      9:12

Strategy:
  1. Scan the full grandia2.exe module (writable pages) for "WITT" as ASCII.
  2. For each hit, dump ±128 bytes to understand surrounding structure.
  3. Dump the 0x5fad00 - 0x5fc400 region (save neighbourhood from prior research).
  4. Also search for "Ryudo" and the empty-slot marker (look for pattern near empty slots).

Run while on the Load Game slots screen with slot 1 populated.

Usage:
  python 37_savedata_scan.py <PID>
"""

import sys
import struct
import ctypes
import os

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '37_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

# Search terms (ASCII bytes)
SEARCH_TERMS = [
    b'WITT FOREST PATH',
    b'WITT',
    b'Ryudo',
    b'RYUDO',
    b'ryudo',
]

# Broad region dump: from lg_screen address outward
DUMP_REGIONS = [
    (0x005fa000, 0x3000, "0x5fa000 - 0x5fd000 (save neighbourhood)"),
    (0x005fc000, 0x1000, "0x5fc000 - 0x5fd000 (cursor / slot area)"),
]

# ── Windows helpers ───────────────────────────────────────────────────────────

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

MEM_COMMIT  = 0x1000
PAGE_GUARD  = 0x100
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

def enumerate_writable(handle):
    """Yield (base, size) for every committed, readable, non-guarded page."""
    mbi  = MEMORY_BASIC_INFORMATION()
    addr = 0
    while addr < 0x80000000:
        ret = ctypes.windll.kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr), ctypes.byref(mbi),
            ctypes.sizeof(mbi))
        if ret == 0:
            break
        protect = mbi.Protect & 0xFF
        readable = protect in (0x02, 0x04, 0x20, 0x40, 0x10)  # R, RW, ER, ERW, E
        if (mbi.State == MEM_COMMIT
                and readable
                and not (mbi.Protect & PAGE_GUARD)
                and mbi.Protect != PAGE_NOACCESS):
            yield mbi.BaseAddress, mbi.RegionSize
        next_addr = mbi.BaseAddress + mbi.RegionSize
        if next_addr <= addr:
            break
        addr = next_addr

# ── Formatting ────────────────────────────────────────────────────────────────

def hex_dump(data, base_addr, width=16):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part  = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'  {base_addr+i:08x}  {hex_part:<{width*3}}  |{ascii_part}|')
    return '\n'.join(lines)

def annotate_dwords(data, base_addr):
    """Print a region as DWORDs with guesses at values."""
    lines = []
    for i in range(0, len(data) - 3, 4):
        v = struct.unpack_from('<I', data, i)[0]
        addr = base_addr + i
        note = ''
        if v == 0:
            note = '(zero)'
        elif 1 <= v <= 200:
            note = f'(small int: {v})'
        elif v == 0xFFFFFFFF:
            note = '(FFFFFFFF)'
        lines.append(f'  {addr:08x}  {v:08x}  {v:>12}  {note}')
    return '\n'.join(lines)

# ── Scanner ───────────────────────────────────────────────────────────────────

def scan_all(handle, pattern, chunk=0x10000):
    """Search all readable pages for pattern. Returns list of (addr, page_data)."""
    results = []
    overlap = len(pattern) - 1
    for base, size in enumerate_writable(handle):
        off = 0
        prev_tail = b''
        while off < size:
            to_read = min(chunk, size - off)
            data = read_mem(handle, base + off, to_read)
            if data is None:
                off += to_read
                prev_tail = b''
                continue
            search_buf = prev_tail + data
            pos = 0
            while True:
                idx = search_buf.find(pattern, pos)
                if idx == -1:
                    break
                real_addr = base + off - len(prev_tail) + idx
                results.append((real_addr, search_buf))
                pos = idx + 1
            prev_tail = data[-overlap:] if overlap else b''
            off += to_read
    return results

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print('Usage: python 37_savedata_scan.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    results_by_addr = {}  # addr -> list of terms found there

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        def log(s=''):
            print(s)
            fh.write(s + '\n')
            fh.flush()

        log('Tool 37: Save slot data structure finder')
        log('=' * 60)
        log()

        # ── String search ────────────────────────────────────────────────────
        for term in SEARCH_TERMS:
            hits = scan_all(handle, term)
            log(f'Search: {term!r}  →  {len(hits)} hit(s)')
            for addr, page_data in hits:
                rva = addr - 0x90000
                log(f'  0x{addr:08x}  (RVA 0x{rva:06x})')
                results_by_addr.setdefault(addr, []).append(term)

                # Context dump: 64 bytes before, 192 bytes after
                ctx_start = max(0, addr - 64)
                # Read fresh from process for accuracy
                ctx_data = read_mem(handle, ctx_start, 256)
                if ctx_data:
                    log(hex_dump(ctx_data, ctx_start))
                log()
            log()

        # ── Deduplicated unique hit summary ─────────────────────────────────
        if results_by_addr:
            log('── Unique addresses with any match ──')
            for addr in sorted(results_by_addr):
                terms = [t.decode('ascii', errors='replace') for t in results_by_addr[addr]]
                log(f'  0x{addr:08x}  (RVA 0x{addr-0x90000:06x})  {terms}')
            log()

        # ── Broad region dumps ───────────────────────────────────────────────
        for dump_addr, dump_size, label in DUMP_REGIONS:
            log(f'── Region dump: {label} ──')
            data = read_mem(handle, dump_addr, dump_size)
            if data:
                log(hex_dump(data, dump_addr))
                log()
                log(f'  (same region as DWORDs with small-value annotation:)')
                log(annotate_dwords(data, dump_addr))
            else:
                log('  (could not read)')
            log()

    ctypes.windll.kernel32.CloseHandle(handle)
    print(f'\nResults saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
