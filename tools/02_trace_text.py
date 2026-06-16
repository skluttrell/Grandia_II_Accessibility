"""
Hook all Windows text-drawing APIs and print every string the game renders.

For each string this prints:
  - The text itself
  - The memory address of the string buffer (str_addr)
  - The RVA (offset from grandia2.exe base) of the code that drew it (caller_rva)

The caller_rva is the most important output. It tells you exactly which function
in the game executable is responsible for drawing that text. This RVA becomes
the hook target in the mod DLL.

Run this, then trigger dialogue or open a menu in-game.
Press Ctrl+C or Enter to stop.
"""

import sys
import frida


FRIDA_SCRIPT = r"""
'use strict';

var gameBase = Process.getModuleByName('grandia2.exe').base;
var seen = {};

var apis = [
    { lib: 'gdi32.dll',  fn: 'TextOutA',    strArg: 2, lenArg: 3, enc: 'ansi'    },
    { lib: 'gdi32.dll',  fn: 'TextOutW',    strArg: 2, lenArg: 3, enc: 'utf16le' },
    { lib: 'gdi32.dll',  fn: 'ExtTextOutA', strArg: 4, lenArg: 5, enc: 'ansi'    },
    { lib: 'gdi32.dll',  fn: 'ExtTextOutW', strArg: 4, lenArg: 5, enc: 'utf16le' },
    { lib: 'gdi32.dll',  fn: 'DrawTextA',   strArg: 1, lenArg: 2, enc: 'ansi'    },
    { lib: 'gdi32.dll',  fn: 'DrawTextW',   strArg: 1, lenArg: 2, enc: 'utf16le' },
    { lib: 'gdi32.dll',  fn: 'DrawTextExA', strArg: 1, lenArg: 2, enc: 'ansi'    },
    { lib: 'gdi32.dll',  fn: 'DrawTextExW', strArg: 1, lenArg: 2, enc: 'utf16le' },
];

apis.forEach(function(api) {
    var libMod = Process.findModuleByName(api.lib);
    if (!libMod) return;
    var addr = libMod.findExportByName(api.fn);
    if (!addr) return;

    Interceptor.attach(addr, {
        onEnter: function(args) {
            try {
                var strPtr = args[api.strArg];
                if (strPtr.isNull()) return;

                var lenRaw = args[api.lenArg].toInt32();
                var len = (lenRaw > 0 && lenRaw < 4096) ? lenRaw : undefined;

                var text;
                if (api.enc === 'utf16le') {
                    text = strPtr.readUtf16String(len);
                } else {
                    text = strPtr.readAnsiString(len);
                }

                if (!text || text.trim().length < 2) return;

                var callerAbs = this.returnAddress;
                var callerRva = callerAbs.sub(gameBase);
                var key = callerRva.toString() + '|' + text.trim();

                // Deduplicate: same text from same address within 3 seconds
                if (seen[key]) return;
                seen[key] = true;
                var k = key;
                setTimeout(function() { delete seen[k]; }, 3000);

                send({
                    api:        api.fn,
                    text:       text.trim(),
                    str_addr:   strPtr.toString(),
                    caller_abs: callerAbs.toString(),
                    caller_rva: '0x' + callerRva.toString(16),
                });
            } catch(e) {}
        }
    });
});

send({ type: 'ready' });
"""


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if isinstance(p, dict) and p.get('type') == 'ready':
            print("Hooks installed. Trigger dialogue or open a menu in-game now.")
            print("Text will appear below as it is drawn. Press Enter to stop.\n")
            return
        if isinstance(p, dict) and 'text' in p:
            print(f"Text:       {p['text']!r}")
            print(f"API:        {p['api']}")
            print(f"Str addr:   {p['str_addr']}")
            print(f"Caller RVA: {p['caller_rva']}  <-- use this as your hook offset")
            print()
    elif message['type'] == 'error':
        print(f"[Frida error] {message['stack']}", file=sys.stderr)


def main():
    if len(sys.argv) < 2:
        print("Usage: python 02_trace_text.py <PID>")
        print("Get PID from: python 01_find_pid.py")
        sys.exit(1)

    pid = int(sys.argv[1])
    print(f"Attaching to PID {pid} ...")

    try:
        session = frida.attach(pid)
    except frida.ProcessNotFoundError:
        print(f"No process with PID {pid}. Is Grandia II running?")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run this script as Administrator.")
        print("Right-click your terminal and choose 'Run as administrator', then try again.")
        sys.exit(1)

    script = session.create_script(FRIDA_SCRIPT)
    script.on('message', on_message)
    script.load()

    try:
        input()
    except KeyboardInterrupt:
        pass

    session.detach()
    print("Detached.")


if __name__ == '__main__':
    main()
