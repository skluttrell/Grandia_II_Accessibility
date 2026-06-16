"""
Tool 16: Dump memory context around known text string locations.

Tool 15 found game text in two places:
  IN grandia2.exe (ASCII, data section):
    'Quit'     abs 0x340f86  RVA 0x2b0f86
    'Ryudo'    abs 0x343234  RVA 0x2b3234
    'Elena'    abs 0x3422f0  RVA 0x2b22f0
    'Millenia' abs 0x342484  RVA 0x2b2484
    'Grandia'  abs 0x330d34  RVA 0x2a0d34
  IN heap/mapped memory:
    'Options'  abs 0x1112c29
    'New Game' abs 0x2fb36bc  (UTF-16)
    'Continue' abs 0x2e708f2

This tool:
  1. Passively reads and dumps 256 bytes around each address. Safe, no hooking.
  2. Hooks fn=0x00254900 (the glyph renderer) and snapshots the glyph buffer
     each call. When buffer content changes, prints a [CHANGE] with a backtrace.
     This avoids MemoryAccessMonitor (which crashed the game).

Usage:
  python 16_dump_text_regions.py <PID>
"""

import sys
import time
import threading
import frida

DUMP_ADDRS = [
    (0x340f86,  'grandia2.exe+0x2b0f86  "Quit"     ASCII  EXE'),
    (0x343234,  'grandia2.exe+0x2b3234  "Ryudo"    ASCII  EXE'),
    (0x3422f0,  'grandia2.exe+0x2b22f0  "Elena"    ASCII  EXE'),
    (0x342484,  'grandia2.exe+0x2b2484  "Millenia" ASCII  EXE'),
    (0x330d34,  'grandia2.exe+0x2a0d34  "Grandia"  ASCII  EXE'),
    (0x1112c29, '0x1112c29  "Options"  ASCII  heap/mapped'),
    (0x2fb36bc, '0x2fb36bc  "New Game" UTF-16 heap/mapped'),
    (0x2e708f2, '0x2e708f2  "Continue" ASCII  heap/mapped'),
]

GLYPH_BUF_ABS  = 0x34800c
GLYPH_BUF_SIZE = 64   # snapshot this many bytes per call
RVA_RENDER     = 0x00254900

FRIDA_SCRIPT_TEMPLATE = r"""
'use strict';

(function() {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) {
    send({ type: 'error', msg: 'grandia2.exe not found' });
    return;
}

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase +
       '  size=0x' + gameModule.size.toString(16) });

// ── Safe hex dump ─────────────────────────────────────────────────────────────
// Reads nBytes forward from ptrVal. Never reads before ptrVal.
// Returns { lines, strings_ascii, strings_utf16, error }.

function safeHexDump(ptrVal, nBytes) {
    var result = { lines: [], strings_ascii: [], strings_utf16: [] };
    try {
        var buf   = ptrVal.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        var line  = '', asc = '';

        for (var i = 0; i < bytes.length; i++) {
            if (i % 16 === 0) {
                if (i > 0) {
                    result.lines.push(
                        ptrVal.add(i - 16).toString() + '  ' + line + ' |' + asc + '|');
                }
                line = ''; asc = '';
            }
            var b = bytes[i];
            line += ('00' + b.toString(16)).slice(-2) + ' ';
            asc  += (b >= 0x20 && b < 0x7F) ? String.fromCharCode(b) : '.';
        }
        if (line) {
            var rem = bytes.length % 16 || 16;
            result.lines.push(
                ptrVal.add(bytes.length - rem).toString() +
                '  ' + line + ' |' + asc + '|');
        }

        // ASCII runs >= 4 chars
        var run = '', startOff = -1;
        for (var i = 0; i <= bytes.length; i++) {
            var b = (i < bytes.length) ? bytes[i] : 0;
            if (b >= 0x20 && b < 0x7F) {
                if (!run) startOff = i;
                run += String.fromCharCode(b);
            } else {
                if (run.length >= 4)
                    result.strings_ascii.push({ off: startOff, str: run.slice(0, 200) });
                run = '';
            }
        }

        // UTF-16LE runs >= 3 chars
        var wrun = '', wstart = -1;
        for (var i = 0; i + 1 < bytes.length; i += 2) {
            var cp = bytes[i] | (bytes[i + 1] << 8);
            if (cp >= 0x20 && cp < 0xFFFE) {
                if (!wrun) wstart = i;
                wrun += String.fromCharCode(cp);
            } else {
                if (wrun.length >= 3)
                    result.strings_utf16.push({ off: wstart, str: wrun.slice(0, 200) });
                wrun = '';
            }
        }
    } catch (e) {
        result.error = e.message;
    }
    return result;
}

// Also try reading 64 bytes BEFORE the address (for EXE data section only).
// Wrapped in try so a read-before-map failure is silently skipped.
function safeDumpBefore(ptrVal, nBefore) {
    try {
        return safeHexDump(ptrVal.sub(nBefore), nBefore);
    } catch (e) {
        return { lines: [], strings_ascii: [], strings_utf16: [],
                 error: '(unreadable before: ' + e.message + ')' };
    }
}

// ── Phase 1: passive memory dumps ─────────────────────────────────────────────

var DUMP_ADDRS = __DUMP_ADDRS__;
var EXE_BASE   = gameModule.base.toUInt32();
var EXE_END    = EXE_BASE + gameModule.size;

setTimeout(function () {
    DUMP_ADDRS.forEach(function (entry) {
        var absAddr = entry[0];
        var label   = entry[1];
        var p       = ptr(absAddr);

        // For EXE addresses, also show 64 bytes before so we can see table headers.
        var inExe   = (absAddr >= EXE_BASE && absAddr < EXE_END);
        var before  = inExe ? safeDumpBefore(p, 64) : null;
        var after   = safeHexDump(p, 256);

        send({ type: 'dump', abs: '0x' + absAddr.toString(16),
               label: label, inExe: inExe, before: before, after: after });
    });
    send({ type: 'dumps_done' });
}, 300);

// ── Phase 2: glyph-buffer change detector ─────────────────────────────────────
// Hook fn=0x00254900. On each call take a 64-byte snapshot of the glyph buffer.
// When the snapshot differs from the previous one, emit a [CHANGE] event with
// the new buffer contents and a backtrace.
// This is much lighter than MemoryAccessMonitor and won't crash the game.

var GLYPH_BUF    = ptr(__GLYPH_BUF_ABS__);
var GLYPH_SIZE   = __GLYPH_BUF_SIZE__;
var lastSnapshot = null;
var changeCount  = 0;

function snapshot() {
    try {
        var buf = GLYPH_BUF.readByteArray(GLYPH_SIZE);
        return Array.from(new Uint8Array(buf))
                    .map(function (b) { return ('00' + b.toString(16)).slice(-2); })
                    .join(' ');
    } catch (e) {
        return null;
    }
}

var renderAddr = gameBase.add(__RVA_RENDER__);
Interceptor.attach(renderAddr, {
    onEnter: function (args) {
        var snap = snapshot();
        if (!snap) return;
        if (snap === lastSnapshot) return;
        lastSnapshot = snap;

        changeCount++;
        if (changeCount > 50) return;

        // Backtrace (best-effort).
        var frames = [];
        try {
            var bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
            bt.forEach(function (a) {
                var m = Process.findModuleByAddress(a);
                frames.push(m ? m.name + '+0x' + a.sub(m.base).toString(16)
                               : a.toString());
            });
        } catch (e) {}

        // First 8 DWORDS of the glyph buffer (pointers + counts).
        var dwords = [];
        try {
            for (var i = 0; i < 8; i++) {
                var dw = GLYPH_BUF.add(i * 4).readU32();
                dwords.push('0x' + ('00000000' + dw.toString(16)).slice(-8));
            }
        } catch (e) {}

        // Try to dereference each even DWORD (pointer) and read a string.
        var ptrstrs = [];
        try {
            for (var i = 0; i < 8; i += 2) {
                var dwp = GLYPH_BUF.add(i * 4).readU32();
                if (dwp > 0x10000 && dwp < 0x7FFFFFFF) {
                    try {
                        var s = ptr(dwp).readCString(64);
                        if (s && s.length >= 2) ptrstrs.push('[' + i + '] -> ' + JSON.stringify(s));
                    } catch (e) {}
                }
            }
        } catch (e) {}

        send({ type: 'change', n: changeCount,
               arg0: args[0].toString(), arg1: args[1].toString(),
               arg2: args[2].toString(), arg3: args[3].toString(),
               snap: snap, dwords: dwords, ptrstrs: ptrstrs, frames: frames });
    }
});

send({ type: 'ready' });

})();
"""


def make_script():
    addrs_js = '[' + ', '.join(
        '[0x{:x}, {}]'.format(a, repr(lbl))
        for a, lbl in DUMP_ADDRS
    ) + ']'
    return (FRIDA_SCRIPT_TEMPLATE
            .replace('__DUMP_ADDRS__', addrs_js)
            .replace('__GLYPH_BUF_ABS__', hex(GLYPH_BUF_ABS))
            .replace('__GLYPH_BUF_SIZE__', str(GLYPH_BUF_SIZE))
            .replace('__RVA_RENDER__', hex(RVA_RENDER)))


# ── Python side ───────────────────────────────────────────────────────────────

stop_event = threading.Event()


def print_dump_section(title, d, indent='  '):
    if not d:
        return
    if d.get('error'):
        print(f"{indent}[{title}] ERROR: {d['error']}")
        return
    print(f"{indent}[{title}]")
    for line in d.get('lines', []):
        print(f"{indent}  {line}")
    for s in d.get('strings_ascii', []):
        print(f"{indent}  ASCII off=0x{s['off']:03x}  {s['str']!r}")
    for s in d.get('strings_utf16', []):
        print(f"{indent}  UTF16 off=0x{s['off']:03x}  {s['str']!r}")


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
        print("[READY] Passive dumps queued. Glyph-change hook armed on fn=0x00254900.\n"
              "Navigate to new menus or dialogue for [CHANGE] events.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'dump':
        print(f"\n{'='*72}")
        print(f"[DUMP] {p['label']}")
        print(f"       abs={p['abs']}  inExe={p['inExe']}")
        if p.get('inExe') and p.get('before'):
            print_dump_section('-64 bytes before', p['before'])
        print_dump_section('+0 .. +255 bytes', p['after'])

    elif t == 'dumps_done':
        print(f"\n{'='*72}")
        print("[DUMPS DONE] Now navigate the game to trigger [CHANGE] events.")

    elif t == 'change':
        n = p['n']
        print(f"\n[CHANGE #{n}]  fn=0x00254900")
        print(f"  args: {p['arg0']} {p['arg1']} {p['arg2']} {p['arg3']}")
        print(f"  glyph buf: {p['snap']}")
        if p.get('dwords'):
            print(f"  dwords:  {' '.join(p['dwords'])}")
        for s in p.get('ptrstrs', []):
            print(f"  ptr-str: {s}")
        for i, f in enumerate(p.get('frames', [])[:10]):
            print(f"    [{i:2d}] {f}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 16_dump_text_regions.py <PID>")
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
