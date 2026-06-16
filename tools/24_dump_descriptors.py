"""
Tool 24: Dereference glyph descriptor pointers to find character codes.

From tool 23:
  glyph_array[i].field0  = pointer to a 44-byte glyph descriptor struct
  glyph_array[i].field4  = 0x40800000 = 4.0f (scale)
  glyph_array[i].field8  = 0x89?????? (packed slot index)

The character code must be INSIDE the 44-byte descriptor.  This tool dumps
all 44 bytes of each descriptor and tries to interpret every DWORD as:
  - a printable ASCII char (0x20..0x7E)
  - a Unicode codepoint (0x20..0xD7FF)
  - a custom font index (small integer 0..8000)

Block #2 from tool 23 had count=19 at this=0x348014 — likely a menu row.
We want to see what distinguishes descriptor[0] from descriptor[1], etc.

Usage:
  python 24_dump_descriptors.py <PID>

Navigate menus. Each [DESC] block shows the 44-byte descriptor contents.
Look for a DWORD that changes predictably across glyphs (0,1,2,... or
character codes like 0x4e=N, 0x65=e, 0x77=w...).
"""

import sys
import time
import threading
import frida

RVA_FUNC    = 0x001d33c0
MAX_CALLS   = 5          # only first 5 invocations (reduce noise)
GAME_MODULE = 'grandia2.exe'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var funcAddr  = gameBase.add(__RVA_FUNC__);
var callCount = 0;
var MAX       = __MAX_CALLS__;

function readU32(p, off) {
    try { return p.add(off).readU32(); } catch(e) { return 0xDEAD; }
}

function hexLine(p, off, n) {
    var hex = '', asc = '';
    try {
        var b = new Uint8Array(p.add(off).readByteArray(n));
        for (var i = 0; i < n; i++) {
            hex += ('00' + b[i].toString(16)).slice(-2) + ' ';
            asc += (b[i] >= 0x20 && b[i] < 0x7F) ? String.fromCharCode(b[i]) : '.';
        }
    } catch(e) { hex = '(err)'; }
    return hex + ' |' + asc + '|';
}

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        callCount++;
        if (callCount > MAX) return;
        var n = callCount;

        var thisPtr = this.context.ecx;
        var glyphArrayPtr, glyphCount;
        try {
            glyphArrayPtr = thisPtr.readPointer();
            glyphCount    = thisPtr.add(4).readU32();
        } catch(e) {
            send({ type: 'err', n: n, msg: e.message }); return;
        }

        if (glyphArrayPtr.isNull() || glyphCount === 0 || glyphCount > 200) {
            send({ type: 'skip', n: n, count: glyphCount }); return;
        }

        // For each glyph entry: read the descriptor pointer (field0 of 12-byte entry)
        // and dump the full 44-byte descriptor.
        var glyphs = [];
        var limit = Math.min(glyphCount, 30);
        for (var i = 0; i < limit; i++) {
            var entry   = glyphArrayPtr.add(i * 12);
            var descPtr = entry.readPointer();   // field0 = 44-byte descriptor ptr

            // Dump 44 bytes of descriptor as DWORDs + hex
            var dwords = [];
            for (var d = 0; d < 44; d += 4) {
                dwords.push(readU32(descPtr, d));
            }

            // Also dump as raw hex (44 bytes = 2 rows of 16 + 1 row of 12)
            var hexLines = [];
            for (var row = 0; row < 44; row += 16) {
                var sz = Math.min(16, 44 - row);
                hexLines.push(hexLine(descPtr, row, sz));
            }

            // Try to find any interesting field
            var interesting = [];
            dwords.forEach(function(dw, di) {
                // printable ASCII single char
                if (dw >= 0x20 && dw <= 0x7E) {
                    interesting.push({ off: di*4, val: dw,
                        note: 'ASCII: "' + String.fromCharCode(dw) + '"' });
                }
                // Unicode BMP printable
                else if (dw > 0x7E && dw <= 0xD7FF) {
                    interesting.push({ off: di*4, val: dw,
                        note: 'UCS2: "' + String.fromCharCode(dw) + '"' });
                }
                // Small integer (font glyph index?)
                else if (dw <= 8000 && dw > 0) {
                    interesting.push({ off: di*4, val: dw,
                        note: 'int: ' + dw });
                }
            });

            glyphs.push({
                i: i, desc_ptr: descPtr.toString(),
                dwords: dwords, hex_lines: hexLines, interesting: interesting
            });
        }

        send({ type: 'desc', n: n,
               this_ptr: thisPtr.toString(),
               glyph_array: glyphArrayPtr.toString(),
               glyph_count: glyphCount,
               glyphs: glyphs });
    }
});

send({ type: 'ready' });

})();
"""


def make_script():
    return (FRIDA_SCRIPT
            .replace('__RVA_FUNC__', hex(RVA_FUNC))
            .replace('__MAX_CALLS__', str(MAX_CALLS)))


stop_event = threading.Event()


def on_message(message, data):
    if message['type'] != 'send':
        if message['type'] == 'error':
            print(f"[Frida error] {message.get('stack', message)}")
        return
    p = message['payload']
    if not isinstance(p, dict):
        return
    t = p.get('type', '')

    if t == 'ready':
        print("[READY] fn=0x001d33c0 hooked. Navigate menus — descriptor dumps will appear.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'err':
        print(f"[ERR #{p['n']}] {p['msg']}")

    elif t == 'skip':
        print(f"[SKIP #{p['n']}] count={p['count']}")

    elif t == 'desc':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[DESC block #{n}]  this={p['this_ptr']}  "
              f"glyph_array={p['glyph_array']}  count={p['glyph_count']}")

        for g in p['glyphs']:
            i       = g['i']
            dwords  = g['dwords']
            dw_hex  = ' '.join(f'{d:08x}' for d in dwords)
            print(f"\n  glyph[{i:2d}] desc @ {g['desc_ptr']}")
            print(f"    DWORDs: {dw_hex}")
            for row in g['hex_lines']:
                print(f"    {row}")
            if g['interesting']:
                for h in g['interesting']:
                    print(f"    !! off=0x{h['off']:02x}  val=0x{h['val']:08x}  {h['note']}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 24_dump_descriptors.py <PID>")
        sys.exit(1)

    pid = int(sys.argv[1])
    print(f"Attaching to PID {pid} ...")

    try:
        session = frida.attach(pid)
    except frida.ProcessNotFoundError:
        print("Process not found.")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run as Administrator.")
        sys.exit(1)
    except Exception as e:
        print(f"Attach failed: {e}")
        sys.exit(1)

    script = session.create_script(make_script())
    script.on('message', on_message)

    try:
        script.load()
    except Exception as e:
        print(f"Script load failed: {e}")
        sys.exit(1)

    t = threading.Thread(target=input_loop, daemon=True)
    t.start()

    print("Press Enter to stop.\n")
    try:
        while not stop_event.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

    try:
        session.detach()
    except Exception:
        pass
    print("\nDetached.")


if __name__ == '__main__':
    main()
