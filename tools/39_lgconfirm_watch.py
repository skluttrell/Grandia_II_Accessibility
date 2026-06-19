"""
Tool 39: Load Game confirmation dialog watcher.

Watches a broad set of addresses and records exactly what changes when the
user presses Select on a save slot (triggering the Yes/No confirmation dialog)
and then navigates / confirms / cancels.

Run while on the Load Game slots screen (cursor already on a slot).

Steps to follow:
  1. Run this tool.  It will print "READY — press Enter to begin capture."
  2. Press Enter here, then immediately press Select/Confirm on the slot.
  3. Navigate the Yes/No cursor a couple of times.
  4. Either confirm (Yes) or cancel (Back/No).
  5. Press Ctrl-C to stop.  Output saved to 39_output.txt.

Usage:
  python 39_lgconfirm_watch.py <PID>
"""

import sys
import struct
import ctypes
import os
import time

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '39_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

# All addresses we care about
ADDRS = {
    'title_cursor':  0x005fc27c,   # 0=New Game, 1=Load Game, 2=Exit; or Yes=0/No=1 in dialogs
    'slot_cursor':   0x005fc24c,   # Load Game slot index
    'slot_count':    0x005fc244,
    'slot_ready':    0x007a53fc,
    'lg_screen':     0x005fad20,   # screen state machine
    'lg_state':      0x007a6060,
    'frame_counter': 0x007a6068,   # freezes during Exit dialog on title screen
    # Extra candidates for the confirmation dialog cursor:
    'lg_extra_1':    0x005fc280,   # heap ptr near title cursor
    'lg_extra_2':    0x005fc284,
    'lg_extra_3':    0x005fc2a4,   # = 6 (display count) in session 38
    'lg_extra_4':    0x005fc27c,   # same as title_cursor — listed for clarity
}

# Deduplicate (title_cursor and lg_extra_4 are same addr)
WATCH = {k: v for k, v in ADDRS.items() if k != 'lg_extra_4'}

def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'OpenProcess failed for PID {pid}. Run as administrator.')
    return h

def read_dword(handle, addr):
    buf  = ctypes.create_string_buffer(4)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(read))
    if ok and read.value == 4:
        return struct.unpack_from('<I', buf)[0]
    return None

def snapshot(handle):
    return {k: read_dword(handle, v) for k, v in WATCH.items()}

def main():
    if len(sys.argv) < 2:
        print('Usage: python 39_lgconfirm_watch.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    print('Attached. Capturing now — interact with the game at any time.')
    print('Press Ctrl-C when done.')
    print()

    t0 = time.time()
    prev = snapshot(handle)
    lines = []

    def log(s):
        print(s)
        lines.append(s)

    log(f'=== CAPTURE START at t=0.000 ===')
    log(f'Initial state:')
    for k, v in prev.items():
        log(f'  {k:20s} = {v}  (0x{v:08x})')
    log('')

    print()
    print('Capturing — navigate the dialog then press Ctrl-C to stop.')

    try:
        while True:
            time.sleep(0.05)
            cur = snapshot(handle)
            t = time.time() - t0
            changed = [(k, prev[k], cur[k]) for k in cur if cur[k] != prev[k]]
            if changed:
                # Check if frame counter is frozen
                fc_frozen = (cur['frame_counter'] == prev['frame_counter'])
                log(f't={t:6.3f}s  frame_counter_frozen={fc_frozen}')
                for k, old, new in changed:
                    log(f'  {k:20s}: {old} → {new}  (0x{old:08x} → 0x{new:08x})')
                log('')
                prev = cur

    except KeyboardInterrupt:
        log('=== CAPTURE END ===')

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))

    ctypes.windll.kernel32.CloseHandle(handle)
    print(f'\nResults saved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
