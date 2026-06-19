"""
Tool 41: LG confirmation dialog — targeted live watcher.

Watches three addresses in real time:
  slot_cursor   0x005fc24c  — our Yes/No cursor candidate
  title_cursor  0x005fc27c  — ruled out by tool 40 but verify
  confirm_flag  0x005fd374  — changed +16 when dialog opened (tool 40)

Run from the Load Game slots screen.
  1. Start this tool.
  2. Navigate between slots — observe which addresses change.
  3. Press Select on a slot to open the Yes/No dialog.
  4. Navigate Yes → No → Yes inside the dialog.
  5. Cancel (press Back / No to close).
  6. Press Ctrl-C to stop.

Usage:
  python 41_lgconfirm_watch2.py <PID>
"""

import sys
import struct
import ctypes
import os
import time

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '41_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

WATCH = {
    'slot_cursor':  0x005fc24c,
    'title_cursor': 0x005fc27c,
    'confirm_flag': 0x005fd374,
}

def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'OpenProcess failed for PID {pid}.')
    return h

def read_dword(handle, addr):
    buf  = ctypes.create_string_buffer(4)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(read))
    if ok and read.value == 4:
        return struct.unpack_from('<I', buf)[0]
    return None

def main():
    if len(sys.argv) < 2:
        print('Usage: python 41_lgconfirm_watch2.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    prev = {k: read_dword(handle, v) for k, v in WATCH.items()}
    t0   = time.time()
    lines = []

    def log(s):
        print(s)
        lines.append(s)

    log('=== CAPTURE START ===')
    log('Initial:')
    for k, v in prev.items():
        log(f'  {k:15s} = {v}  (0x{v:08x})')
    log('')
    print()
    print('Interact with the game.  Ctrl-C to stop.')

    try:
        while True:
            time.sleep(0.02)  # 20ms poll — fast enough to catch cursor moves
            cur  = {k: read_dword(handle, v) for k, v in WATCH.items()}
            t    = time.time() - t0
            diff = [(k, prev[k], cur[k]) for k in cur if cur[k] != prev[k]]
            if diff:
                log(f't={t:7.3f}s')
                for k, old, new in diff:
                    log(f'  {k:15s}: {old}  →  {new}  (0x{old:08x} → 0x{new:08x})')
                log('')
                prev = cur
    except KeyboardInterrupt:
        log('=== CAPTURE END ===')

    ctypes.windll.kernel32.CloseHandle(handle)
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f'\nSaved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
