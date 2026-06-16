"""
Tool 25: Capture call stack at fn=0x001d33c0 to find the glyph-array builder.

From tools 23-24 the 44-byte glyph descriptors contain only texture UV/atlas data
(no character codes). The string→glyph conversion happened in a caller of
fn=0x001d33c0, which built the glyph_array before handing it down.

This tool:
  1. Hooks fn=0x001d33c0 and captures a full backtrace (FUZZY + ACCURATE).
  2. For each frame in the stack, scans 128 bytes at that frame's ESP region
     for readable ASCII or UTF-16LE strings, to find which frame still holds
     the text that was converted.
  3. Also dumps ECX, all registers, and the glyph_array ptr so we can
     cross-reference with the disasm we already have.

Only the first 3 unique call chains are printed (deduplicated by caller address).

Usage:
  python 25_backtrace.py <PID>

Navigate to any screen with text. Paste the [CHAIN] blocks here.
The direct caller (frame [1]) is the function that built the glyph_array.
"""

import sys
import time
import threading
import frida

RVA_FUNC    = 0x001d33c0
MAX_CHAINS  = 3
GAME_MODULE = 'grandia2.exe'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var funcAddr  = gameBase.add(__RVA_FUNC__);
var chainCount = 0;
var MAX        = __MAX_CHAINS__;
var seenCallers = {};

function tryRead(p, n) {
    var out = [];
    try {
        var b = new Uint8Array(p.readByteArray(n));
        // ASCII runs >= 4 chars
        var run = '', start = -1;
        for (var i = 0; i <= n; i++) {
            var c = i < n ? b[i] : 0;
            if (c >= 0x20 && c < 0x7F) { if (!run) start = i; run += String.fromCharCode(c); }
            else { if (run.length >= 4) out.push({ off: start, enc: 'ASCII', s: run.slice(0,60) }); run = ''; }
        }
        // UTF-16LE runs >= 3 chars
        var wrun = '', ws = -1;
        for (var i = 0; i + 1 < n; i += 2) {
            var cp = b[i] | (b[i+1] << 8);
            if (cp >= 0x20 && cp < 0xD800) { if (!wrun) ws = i; wrun += String.fromCharCode(cp); }
            else { if (wrun.length >= 3) out.push({ off: ws, enc: 'UTF16', s: wrun.slice(0,60) }); wrun = ''; }
        }
    } catch(e) {}
    return out;
}

function modRva(a) {
    var m = Process.findModuleByAddress(a);
    return m ? m.name + '+0x' + a.sub(m.base).toString(16) : a.toString();
}

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        if (chainCount >= MAX) return;

        var ctx      = this.context;
        var thisPtr  = ctx.ecx;
        var sp       = ctx.esp;

        // Backtrace — try ACCURATE first, fall back to FUZZY
        var frames = [];
        try { frames = Thread.backtrace(ctx, Backtracer.ACCURATE); } catch(e) {}
        if (frames.length < 2) {
            try { frames = Thread.backtrace(ctx, Backtracer.FUZZY); } catch(e) {}
        }

        // Deduplicate by direct caller (frame[0] = inside hook = funcAddr itself,
        // frame[1] = direct caller).
        var callerKey = frames.length > 0 ? frames[0].toString() : 'unknown';
        if (seenCallers[callerKey]) return;
        seenCallers[callerKey] = true;
        chainCount++;

        // glyph_array ptr
        var glyphArray = '?', glyphCount = '?';
        try {
            glyphArray = thisPtr.readPointer().toString();
            glyphCount = thisPtr.add(4).readU32().toString();
        } catch(e) {}

        // For each frame, scan 256 bytes around that address for strings
        var frameData = frames.slice(0, 12).map(function(a) {
            var loc    = modRva(a);
            var strs   = tryRead(a.sub(128), 256);  // scan 256 bytes centered on return addr
            return { addr: a.toString(), loc: loc, strs: strs };
        });

        // Also scan stack region (2 KB from ESP)
        var stackStrs = tryRead(sp, 2048);

        var regDump = ['eax','ebx','ecx','edx','esi','edi','ebp','esp']
            .map(function(r) { return r.toUpperCase() + '=' + ctx[r]; }).join('  ');

        send({
            type: 'chain', n: chainCount,
            reg_dump: regDump,
            glyph_array: glyphArray,
            glyph_count: glyphCount,
            frames: frameData,
            stack_strs: stackStrs
        });
    }
});

send({ type: 'ready' });

})();
"""


def make_script():
    return (FRIDA_SCRIPT
            .replace('__RVA_FUNC__', hex(RVA_FUNC))
            .replace('__MAX_CHAINS__', str(MAX_CHAINS)))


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
        print("[READY] fn=0x001d33c0 hooked. Navigate menus — call chains will appear.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'chain':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[CHAIN #{n}]  glyph_array={p['glyph_array']}  count={p['glyph_count']}")
        print(f"  {p['reg_dump']}")
        print(f"\n  Call stack:")
        for i, f in enumerate(p['frames']):
            print(f"    [{i:2d}] {f['loc']}  ({f['addr']})")
            for s in f['strs']:
                print(f"         {s['enc']} off=0x{s['off']:03x}: {s['s']!r}")

        stk = p.get('stack_strs', [])
        if stk:
            print(f"\n  Strings on stack (2 KB from ESP):")
            for s in stk[:20]:
                print(f"    {s['enc']} off=0x{s['off']:04x}: {s['s']!r}")
        else:
            print(f"\n  No readable strings on stack.")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 25_backtrace.py <PID>")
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
