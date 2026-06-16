"""
Tool 32: One-shot read of the screen context candidate and cursor variable.
Run this at any game state to see their current values.

Usage:
  python 32_read_context.py <PID>

Run it at:
  - The loading screen (before the title menu appears)
  - The title screen main menu
  - The Yes/No exit confirmation dialog
  - In-game (once you have started a new game)
"""

import sys
import threading
import frida

ADDRS = {
    'title_cursor':  0x005fc27c,  # 0=New Game, 1=Load Game, 2=Exit
    'ctx_0x56a670':  0x005fa670,  # 4=title menu, 20=yes/no dialog
    'ctx_0x56a674':  0x005fa674,  # adjacent field in same struct
    'ctx_0x716068':  0x007a6068,  # counter-like; included for reference
}

SCRIPT = r"""
'use strict';
(function() {
    var addrs = __ADDRS__;
    var out = {};
    addrs.forEach(function(a) {
        var key = ptr(a).toString();   // e.g. "0x5fc27c" — stable hex string key
        try { out[key] = ptr(a).readU32(); }
        catch(e) { out[key] = -1; }
    });
    send(out);
})();
""".replace('__ADDRS__', '[' + ','.join(hex(a) for a in ADDRS.values()) + ']')


def main():
    if len(sys.argv) < 2:
        print('Usage: python 32_read_context.py <PID>')
        sys.exit(1)

    pid = int(sys.argv[1])
    try:
        session = frida.attach(pid)
    except Exception as e:
        print(f'Attach failed: {e}')
        sys.exit(1)

    result = [None]
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            result[0] = message['payload']
        done.set()

    s = session.create_script(SCRIPT)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=10)
    s.unload()
    session.detach()

    if result[0]:
        vals = result[0]
        print()
        for name, addr in ADDRS.items():
            key = hex(addr)   # matches ptr(a).toString() in Frida
            v = vals.get(key, '?')
            print(f'  {name:<20s}  0x{addr:08x}  =  {v}')
        print()


if __name__ == '__main__':
    main()
