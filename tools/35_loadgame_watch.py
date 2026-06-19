"""
Tool 35: Load Game slot cursor watcher.

Watches 5 candidate addresses simultaneously while you navigate every slot
in the Load Game sub-screen, then return to the title menu.

Goal:
  - Confirm which address tracks 0, 1, 2, ... as cursor moves through slots
  - Find the maximum slot index (= total slots - 1)
  - Understand the 0x7a53f8 address (went 0→2→1 in tool 34)
  - Check for any signal that distinguishes Load Game sub-screen from title

Session steps (no rush — take your time):
  1. Sit at the TITLE MENU (do not enter Load Game yet)
  2. Enter Load Game, wait for slots to appear
  3. Move cursor DOWN through every slot slowly (one press at a time)
  4. Move cursor UP through every slot back to the first
  5. Press Back/Cancel to return to the title menu
  6. Ctrl+C to stop

Output written to 35_output.txt.

Usage:
  python 35_loadgame_watch.py <PID>
"""

import sys
import struct
import ctypes
import time
import os

WATCH_ADDRS = {
    0x005fc24c: 'slot_cand_A',   # 0→1 on first cursor move (near title cursor)
    0x007a4c78: 'slot_cand_B',   # 0→1 on first cursor move (different region)
    0x007a53f8: 'slot_cand_C',   # 0→2 on slots ready, then 2→1 on move (unusual)
    0x007a53fc: 'ready_flag',    # 0→1 when searching completes
    0x005fc244: 'slot_count',    # 0→7 when slots load (suspected total count)
}

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '35_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF


def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f'Cannot open PID {pid}. Run as Administrator.')
    return h


def read_dword(handle, addr):
    buf  = ctypes.create_string_buffer(4)
    read = ctypes.c_size_t(0)
    ok   = ctypes.windll.kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(read))
    if ok and read.value == 4:
        return struct.unpack('<I', buf.raw)[0]
    return None


def main():
    if len(sys.argv) < 2:
        print('Usage: python 35_loadgame_watch.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    addrs = sorted(WATCH_ADDRS.keys())
    names = [WATCH_ADDRS[a] for a in addrs]

    prev = {a: read_dword(handle, a) for a in addrs}

    header = '  '.join(f'{n}({v})' for n, v in zip(names, [prev[a] for a in addrs]))
    print(f'Watching {len(addrs)} addresses')
    print(f'Initial: {header}')
    print('Navigate the Load Game menu. Ctrl+C to stop.\n')

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('Tool 35: Load Game slot cursor watcher\n')
        fh.write('Addresses: ' + '  '.join(f'0x{a:08x}={n}' for a, n in zip(addrs, names)) + '\n\n')
        fh.write(f'Initial: {header}\n\n')

        try:
            while True:
                cur = {a: read_dword(handle, a) for a in addrs}

                if any(cur[a] != prev[a] for a in addrs):
                    changes = []
                    for a, n in zip(addrs, names):
                        if cur[a] != prev[a]:
                            changes.append(f'{n}: {prev[a]}->{cur[a]}')
                    vals = '  '.join(f'{n}={cur[a]}' for a, n in zip(addrs, names))
                    line = f'[{vals}]  CHANGED: {", ".join(changes)}'
                    print(line)
                    fh.write(line + '\n')
                    fh.flush()
                    prev = dict(cur)

                time.sleep(0.05)

        except KeyboardInterrupt:
            print('\nStopped.')
            fh.write('\n[stopped]\n')

    ctypes.windll.kernel32.CloseHandle(handle)
    print(f'Log saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
