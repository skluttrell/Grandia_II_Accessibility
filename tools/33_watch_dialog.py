"""
Tool 33: Watch cursor + candidate dialog-state address simultaneously.
Logs every change to a file so you can navigate the game freely.

Usage:
  python 33_watch_dialog.py <PID>

Navigate: title menu → Exit → dialog → back → repeat.
Press Ctrl+C when done. Read 33_output.txt for results.
"""

import sys
import struct
import ctypes
import time
import os

CURSOR_ADDR = 0x005fc27c
WATCH_ADDR  = 0x007a6068

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '33_output.txt')
PROCESS_ALL_ACCESS = 0x1F0FFF


def open_process(pid):
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        raise RuntimeError(f"Cannot open PID {pid}. Run as Administrator.")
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
        print("Usage: python 33_watch_dialog.py <PID>")
        sys.exit(1)

    pid    = int(sys.argv[1])
    handle = open_process(pid)

    prev_cursor = None
    prev_watch  = None

    print(f"Watching cursor=0x{CURSOR_ADDR:08x}  dialog_cand=0x{WATCH_ADDR:08x}")
    print(f"Logging to: {OUTPUT_FILE}")
    print("Navigate the game. Ctrl+C to stop.\n")

    with open(OUTPUT_FILE, 'w') as fh:
        fh.write(f"cursor_addr=0x{CURSOR_ADDR:08x}  watch_addr=0x{WATCH_ADDR:08x}\n\n")

        try:
            while True:
                cursor = read_dword(handle, CURSOR_ADDR)
                watch  = read_dword(handle, WATCH_ADDR)

                if cursor != prev_cursor or watch != prev_watch:
                    line = f"cursor={cursor}  watch={watch}"
                    print(line)
                    fh.write(line + '\n')
                    fh.flush()
                    prev_cursor = cursor
                    prev_watch  = watch

                time.sleep(0.05)

        except KeyboardInterrupt:
            print("\nStopped.")
            fh.write("\n[stopped]\n")

    ctypes.windll.kernel32.CloseHandle(handle)
    print(f"Log saved to: {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
