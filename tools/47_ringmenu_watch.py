"""
Tool 47: Ring menu live diagnostic watcher.

Watches rcount (MENU_OPEN_ADDR), wheel_sin, wheel_ydir, and lg_screen
every 100ms and prints any change.  Use this to confirm what value rcount
actually holds while the ring menu is open, and to verify the wheel state
discriminator still works.

Procedure:
  1. Run tool with PID.
  2. Walk around in the field — note rcount at rest.
  3. Open the ring menu — note rcount change.
  4. Navigate through icons — note wheel state changes.
  5. Close the menu — note rcount change.
  6. Ctrl-C when done.

Usage:
  python 47_ringmenu_watch.py <PID>
"""

import sys
import struct
import ctypes
import time

PROCESS_ALL_ACCESS = 0x1F0FFF

MENU_OPEN_ADDR = 0x00591844
WHEEL_SIN_ADDR = 0x006bbc38
WHEEL_YDIR_ADDR = 0x006bbd48
LG_SCREEN_ADDR  = 0x005fad20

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
    sin_neg  = (sin_raw  & 0x80000000) != 0
    ydir_neg = (ydir_raw & 0x80000000) != 0
    if not sin_neg and     ydir_neg: return 'A=Items'
    if     sin_neg and     ydir_neg: return 'B=Skill'
    if     sin_neg and not ydir_neg: return 'C=System'
    return 'D=Status'

def main():
    if len(sys.argv) < 2:
        print('Usage: python 47_ringmenu_watch.py <PID>')
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)
    print(f'Attached to PID {pid}.')
    print('Open/close the ring menu and navigate. Ctrl-C to stop.\n')

    prev_rcount   = read_dword(handle, MENU_OPEN_ADDR)
    prev_sin      = read_dword(handle, WHEEL_SIN_ADDR)
    prev_ydir     = read_dword(handle, WHEEL_YDIR_ADDR)
    prev_lg       = read_dword(handle, LG_SCREEN_ADDR)
    prev_state    = wheel_state(prev_sin, prev_ydir)

    t0 = time.time()
    print(f't=0.000s  START  rcount={prev_rcount}  wheel={prev_state}  lg_screen={prev_lg:#010x}')

    try:
        while True:
            time.sleep(0.10)
            rcount = read_dword(handle, MENU_OPEN_ADDR)
            sin    = read_dword(handle, WHEEL_SIN_ADDR)
            ydir   = read_dword(handle, WHEEL_YDIR_ADDR)
            lg     = read_dword(handle, LG_SCREEN_ADDR)

            if None in (rcount, sin, ydir, lg):
                continue

            state = wheel_state(sin, ydir)
            ts = time.time() - t0

            changes = []
            if rcount != prev_rcount:
                changes.append(f'rcount: {prev_rcount} -> {rcount}')
                prev_rcount = rcount
            if state != prev_state:
                changes.append(f'wheel: {prev_state} -> {state}')
                prev_state = state
            if lg != prev_lg:
                changes.append(f'lg_screen: {prev_lg:#010x} -> {lg:#010x}')
                prev_lg = lg

            if changes:
                print(f't={ts:7.3f}s  ' + '  |  '.join(changes))

    except KeyboardInterrupt:
        pass

    ctypes.windll.kernel32.CloseHandle(handle)
    print('\nDone.')

if __name__ == '__main__':
    main()
