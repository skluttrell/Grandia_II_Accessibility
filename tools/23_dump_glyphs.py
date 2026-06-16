"""
Tool 23: Dump glyph codes from the glyph struct at fn=0x001d33c0 entry.

From tools 21-22 disassembly:
  fn=0x001d33c0 receives ECX = "this" (glyph struct).
  fn=0x254900 (the per-glyph renderer) does:
    glyph_array = this->field0          ; first dword of struct
    entry = glyph_array + index * 12    ; each entry is 12 bytes
    glyph_code = entry[0]               ; first dword of each entry

Goal: hook fn=0x001d33c0, read glyph_array from this->field0, dump
glyph_code (entry[0]) for each glyph slot.  If codes match Unicode
codepoints for 'N','e','w',' ','G','a','m','e' etc., we've found the
string→glyph pipeline entry point.

Usage:
  python 23_dump_glyphs.py <PID>

Navigate to title screen and menus. Each call to fn=0x001d33c0 produces a
[GLYPHS] line. Press Enter to stop.
"""

import sys
import time
import threading
import frida

RVA_FUNC    = 0x001d33c0
MAX_CALLS   = 40
GAME_MODULE = 'grandia2.exe'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var funcAddr = gameBase.add(__RVA_FUNC__);
var callCount = 0;
var MAX = __MAX_CALLS__;

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        callCount++;
        if (callCount > MAX) return;
        var n = callCount;

        var thisPtr = this.context.ecx;   // 'this' (glyph struct)

        // Read this->field0 (glyph array ptr) and this->field4 (glyph count)
        var glyphArrayPtr, glyphCount;
        try {
            glyphArrayPtr = thisPtr.readPointer();      // this+0
            glyphCount    = thisPtr.add(4).readU32();   // this+4
        } catch(e) {
            send({ type: 'err', n: n, msg: 'cannot read struct: ' + e.message,
                   this_ptr: thisPtr.toString() });
            return;
        }

        if (glyphArrayPtr.isNull() || glyphCount === 0 || glyphCount > 200) {
            send({ type: 'skip', n: n,
                   this_ptr: thisPtr.toString(),
                   glyph_array: glyphArrayPtr.toString(),
                   glyph_count: glyphCount });
            return;
        }

        // Read glyph codes: entry[i] = glyph_array + i*12; code = entry[i].field0
        var codes = [];
        var raw   = [];
        var maxRead = Math.min(glyphCount, 40);
        for (var i = 0; i < maxRead; i++) {
            try {
                var entry = glyphArrayPtr.add(i * 12);
                var f0 = entry.readU32();   // glyph code (field0)
                var f4 = entry.add(4).readU32();
                var f8 = entry.add(8).readU32();
                codes.push(f0);
                raw.push([f0, f4, f8]);
            } catch(e) {
                codes.push(-1);
                raw.push([-1, -1, -1]);
            }
        }

        // Try to read as UTF-16 string directly from glyph array base
        // (in case each code is a UTF-16 codepoint)
        var utf16str = '';
        codes.forEach(function(c) {
            if (c > 0 && c < 0xD800) utf16str += String.fromCharCode(c);
            else utf16str += '?';
        });

        // Also try treating field0 as a pointer to a char/wchar
        var ptrStrings = [];
        codes.forEach(function(c, i) {
            if (c < 0x10000 || c > 0x7f000000) return;
            var p = ptr(c);
            // try UTF-16
            var w = '';
            try {
                var b = new Uint8Array(p.readByteArray(4));
                var cp = b[0] | (b[1] << 8);
                if (cp >= 0x20 && cp < 0xD800) w = String.fromCharCode(cp);
            } catch(e) {}
            if (w) ptrStrings.push({ i: i, ptr: p.toString(), ch: w });
        });

        send({ type: 'glyphs', n: n,
               this_ptr: thisPtr.toString(),
               glyph_array: glyphArrayPtr.toString(),
               glyph_count: glyphCount,
               codes: codes,
               raw: raw,
               utf16str: utf16str,
               ptr_strings: ptrStrings });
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
        print("[READY] fn=0x001d33c0 hooked. Navigate menus — glyph data will appear.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'err':
        print(f"[ERR #{p['n']}] {p['msg']}  this={p['this_ptr']}")

    elif t == 'skip':
        print(f"[SKIP #{p['n']}] this={p['this_ptr']}  "
              f"glyph_array={p['glyph_array']}  count={p['glyph_count']}")

    elif t == 'glyphs':
        n     = p['n']
        codes = p['codes']
        raw   = p['raw']
        print(f"\n{'='*70}")
        print(f"[GLYPHS #{n}]  this={p['this_ptr']}  "
              f"glyph_array={p['glyph_array']}  count={p['glyph_count']}")

        # Hex codes
        hex_codes = ' '.join(f'{c:08x}' for c in codes[:20])
        print(f"  codes[0..{min(len(codes),20)-1}]: {hex_codes}")

        # Low-byte of each code as ASCII/unicode guess
        low_bytes = ''.join(
            chr(c & 0xFF) if 0x20 <= (c & 0xFF) < 0x7F else '.'
            for c in codes[:40]
        )
        print(f"  low-byte chars : {low_bytes!r}")

        # Interpreted as direct UTF-16 codepoints
        print(f"  as UTF-16      : {p['utf16str']!r}")

        # Full raw entries (first 8)
        print(f"  raw entries (f0/f4/f8):")
        for i, (f0, f4, f8) in enumerate(raw[:8]):
            print(f"    [{i}] f0=0x{f0:08x}  f4=0x{f4:08x}  f8=0x{f8:08x}")

        # Pointer strings
        if p.get('ptr_strings'):
            print(f"  codes-as-ptrs (readable chars):")
            for h in p['ptr_strings']:
                print(f"    [{h['i']}] code=ptr {h['ptr']} -> char {h['ch']!r}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 23_dump_glyphs.py <PID>")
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
