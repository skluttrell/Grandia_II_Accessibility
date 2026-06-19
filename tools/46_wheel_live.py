"""
Tool 46: Wheel menu live state watcher.

Reads two float addresses every 100ms and prints the derived wheel state
(A/B/C/D) whenever it changes.  Also watches lg_screen and the render-list
count for menu open/close detection.

State discriminator (from tool-45 analysis):
  0x006bbc38 sign  +  0x006bbd48 sign  →  State
  +  /  -  (d48 = -1.0)               →  A
  -  /  -  (d48 = -1.0)               →  B
  -  /  +  (d48 = +1.0)               →  C
  +  /  +  (d48 = +1.0)               →  D

Procedure:
  1. Run the tool.
  2. Open the wheel menu.  Navigate to each icon slowly.
  3. For each icon, note which State letter prints and what category text
     is displayed in-game.  Relay that to the terminal.
  4. Also navigate BACK to the field (close the menu) to observe the state.
  5. Ctrl-C when done.

Usage:
  python 46_wheel_live.py <PID>
"""

import sys
import struct
import ctypes
import time
import os

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '46_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF

# Float pair that encodes wheel position
FLOAT_SIN  = 0x006bbc38   # sign tells half of position
FLOAT_YDIR = 0x006bbd48   # -1.0 or +1.0 tells other half

# Other state to watch
LG_SCREEN     = 0x005fad20
RENDER_COUNT  = 0x00591844  # went 380→2 when menu opened (tool-44)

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

def dword_to_float(v):
    return struct.unpack('<f', struct.pack('<I', v))[0]

def wheel_state(sin_raw, ydir_raw):
    """Return A/B/C/D or '?' from sign bits of the two floats."""
    f_sin  = dword_to_float(sin_raw)
    f_ydir = dword_to_float(ydir_raw)
    if f_ydir < 0:
        return 'A' if f_sin >= 0 else 'B'
    else:
        return 'C' if f_sin < 0 else 'D'

def main():
    if len(sys.argv) < 2:
        print('Usage: python 46_wheel_live.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    sin_raw  = read_dword(handle, FLOAT_SIN)
    ydir_raw = read_dword(handle, FLOAT_YDIR)
    lg_scr   = read_dword(handle, LG_SCREEN)
    rcount   = read_dword(handle, RENDER_COUNT)

    prev_state  = wheel_state(sin_raw, ydir_raw)
    prev_lg     = lg_scr
    prev_rcount = rcount

    lines = []
    t0 = time.time()

    def log(s):
        ts = time.time() - t0
        line = f't={ts:7.3f}s  {s}'
        print(line)
        lines.append(line)

    log(f'START  state={prev_state}  lg_screen={prev_lg:#010x}  render_count={prev_rcount}')
    print()
    print('Open the wheel menu and navigate.  Ctrl-C to stop.')

    try:
        while True:
            time.sleep(0.10)

            sin_raw  = read_dword(handle, FLOAT_SIN)
            ydir_raw = read_dword(handle, FLOAT_YDIR)
            lg_scr   = read_dword(handle, LG_SCREEN)
            rcount   = read_dword(handle, RENDER_COUNT)

            if sin_raw is None or ydir_raw is None:
                continue

            state = wheel_state(sin_raw, ydir_raw)

            changed = []
            if state != prev_state:
                changed.append(f'state: {prev_state} → {state}')
                prev_state = state
            if lg_scr != prev_lg:
                changed.append(f'lg_screen: {prev_lg:#010x} → {lg_scr:#010x}')
                prev_lg = lg_scr
            if rcount != prev_rcount:
                changed.append(f'render_count: {prev_rcount} → {rcount}')
                prev_rcount = rcount

            if changed:
                log('  |  '.join(changed))

    except KeyboardInterrupt:
        log('END')

    ctypes.windll.kernel32.CloseHandle(handle)
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f'\nSaved to: {OUTPUT_FILE}')

if __name__ == '__main__':
    main()
