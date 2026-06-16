"""
Tool 28: Dump the full glyph struct to find if it contains a string back-pointer.

Prior tools read only this->field0 (glyph_array ptr) and this->field4 (count).
The struct could be much larger and might contain:
  - A pointer to the original UTF-16 string (field8 or later)
  - The string length
  - Other useful metadata

This tool:
  1. Hooks fn=0x001d33c0 (ECX = 'this' = glyph struct ptr)
  2. Dumps 256 bytes from the struct
  3. For each DWORD that looks like a heap pointer, tries to read it as UTF-16 or ASCII
  4. Reports anything readable

Run from the title screen menu. Press Enter to stop.

Usage:
  python 28_dump_glyph_struct.py <PID>
"""

import os
import sys
import time
import threading
import frida

RVA_FUNC    = 0x001d33c0
MAX_CALLS   = 6
GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '28_output.txt')

FRIDA_SCRIPT = r"""
'use strict';

var gm = Process.findModuleByName('grandia2.exe');
if (!gm) { send({ type: 'error', msg: 'grandia2.exe not found' }); }
else {

var gameBase = gm.base;
var gameEnd  = gameBase.add(gm.size);
send({ type: 'info', msg: 'gameBase=' + gameBase });

var funcAddr  = gameBase.add(__RVA_FUNC__);
var callCount = 0;
var MAX       = __MAX_CALLS__;
var seenThis  = {};

function tryReadString(p) {
    if (!p || p.isNull()) return null;
    var v = p.toInt32() >>> 0;
    if (v < 0x1000 || v > 0x7f000000) return null;
    try {
        var b = new Uint8Array(p.readByteArray(128));
        // UTF-16LE: printable ASCII-range only, min 3 chars
        var w = '', ws = 0;
        for (var i = 0; i + 1 < 128; i += 2) {
            var cp = b[i] | (b[i+1] << 8);
            if (cp === 0) break;
            if (cp >= 0x20 && cp < 0xD800) w += String.fromCharCode(cp);
            else break;
        }
        if (w.length >= 3) return { enc: 'UTF16', text: w };
        // ASCII: printable only, min 4 chars
        var a = '';
        for (var i = 0; i < 64; i++) {
            if (b[i] === 0) break;
            if (b[i] >= 0x20 && b[i] < 0x7f) a += String.fromCharCode(b[i]);
            else break;
        }
        if (a.length >= 4) return { enc: 'ASCII', text: a };
    } catch(e) {}
    return null;
}

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        callCount++;
        if (callCount > MAX) return;
        var thisPtr = this.context.ecx;
        var key = thisPtr.toString();
        if (seenThis[key]) return;
        seenThis[key] = true;

        var glyphCount = 0;
        try { glyphCount = thisPtr.add(4).readU32(); } catch(e) {}

        // Dump 256 bytes of the struct as DWORDs
        var dwords = [];
        var strings = [];
        try {
            var b = new Uint8Array(thisPtr.readByteArray(256));
            for (var i = 0; i + 3 < 256; i += 4) {
                var dw = (b[i] | (b[i+1]<<8) | (b[i+2]<<16) | (b[i+3]<<24)) >>> 0;
                dwords.push(dw);
                // Try each DWORD as a pointer
                var s = tryReadString(ptr(dw));
                if (s) strings.push({ off: i, dw: dw, enc: s.enc, text: s.text });
                // Also try one deref
                if (dw >= 0x1000 && dw <= 0x7f000000) {
                    try {
                        var inner = ptr(dw).readU32() >>> 0;
                        if (inner >= 0x1000 && inner <= 0x7f000000) {
                            var s2 = tryReadString(ptr(inner));
                            if (s2) strings.push({ off: i, dw: dw, via: inner,
                                                   enc: s2.enc, text: s2.text });
                        }
                    } catch(e2) {}
                }
            }
        } catch(e) {}

        send({ type: 'struct', this_ptr: thisPtr.toString(),
               count: glyphCount, dwords: dwords, strings: strings });
    }
});

send({ type: 'ready' });

}
"""


stop_event = threading.Event()
_log_fh = None


def safe(s):
    return s.encode('ascii', errors='backslashreplace').decode('ascii')


def log(line=''):
    print(safe(line))
    if _log_fh:
        _log_fh.write(line + '\n')
        _log_fh.flush()


def on_message(message, data):
    if message['type'] != 'send':
        if message['type'] == 'error':
            log(f"[Frida error] {message.get('stack', message)}")
        return
    p = message['payload']
    if not isinstance(p, dict):
        return
    t = p.get('type', '')

    if t == 'ready':
        log("[READY] fn=0x001d33c0 hooked. Navigate menus -- struct dumps will appear.")

    elif t == 'info':
        log(f"[i] {p['msg']}")

    elif t == 'error':
        log(f"[!] {p['msg']}")

    elif t == 'struct':
        log(f"\n{'='*70}")
        log(f"[STRUCT]  this={p['this_ptr']}  count={p['count']}")

        # Print dwords in rows of 8
        dw = p['dwords']
        log(f"  Struct dump (256 bytes as DWORDs):")
        for row in range(0, len(dw), 8):
            chunk = dw[row:row+8]
            offs = ' '.join(f'+0x{(row+i)*4:03x}' for i in range(len(chunk)))
            vals = ' '.join(f'0x{v:08x}' for v in chunk)
            log(f"  off +0x{row*4:03x}: {vals}")

        strs = p.get('strings', [])
        if strs:
            log(f"\n  Readable strings found via struct fields:")
            for s in strs:
                via = f" -> via 0x{s['via']:08x}" if 'via' in s else ''
                log(f"    off=+0x{s['off']:03x}  dw=0x{s['dw']:08x}{via}  [{s['enc']}] {s['text']!r}")
        else:
            log(f"\n  No readable strings found in struct fields.")

        if len(p.get('dwords', [])) > 0 and \
           sum(1 for _, _, c in [(r, s, t) for r in [p] for s in r.get('strings', []) for t in [s.get('text', '')]]) == 0:
            pass  # already printed "none"


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    global _log_fh

    if len(sys.argv) < 2:
        print("Usage: python 28_dump_glyph_struct.py <PID>")
        sys.exit(1)

    pid = int(sys.argv[1])

    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')
    print(f"Output will be saved to: {OUTPUT_FILE}")
    print(f"Attaching to PID {pid} ...")

    try:
        session = frida.attach(pid)
    except Exception as e:
        print(f"Attach failed: {e}")
        sys.exit(1)

    script_src = (FRIDA_SCRIPT
                  .replace('__RVA_FUNC__', hex(RVA_FUNC))
                  .replace('__MAX_CALLS__', str(MAX_CALLS)))
    script = session.create_script(script_src)
    script.on('message', on_message)

    try:
        script.load()
    except Exception as e:
        print(f"Script load failed: {e}")
        sys.exit(1)

    t = threading.Thread(target=input_loop, daemon=True)
    t.start()

    print("Navigate menus. Press Enter to stop.\n")
    try:
        while not stop_event.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

    try:
        session.detach()
    except Exception:
        pass

    if _log_fh:
        _log_fh.close()
    print(f"\nDetached. Output saved to: {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
