"""
Tool 18: Link the string table to the glyph render pipeline.

Tool 17 found that all UI strings live as UTF-16 in a heap/mapped
allocation clustered around 0x34a2000–0x34a8000 (outside grandia2.exe
module range). They are ALIVE when fn=0x001d33c0 fires.

Goal: find the pointer/index that connects the currently-rendered string
to fn=0x001d33c0's invocation.

Strategy:
1. Dump 256 bytes around each known string address to understand the
   table structure (fixed header? pointer array? null-separated?).
2. Hook fn=0x001d33c0: capture full backtrace + scan the ENTIRE CALL
   STACK for any pointer that falls in the string-table range
   (0x34900000..0x34C00000). If a pointer exists in any stack frame it
   means the caller (or its caller) holds the string address.
3. Dump 512 bytes of the ECX object (glyph struct at 0x34800c) to see
   if a string pointer is stored as a member.
4. For each stack frame address, also dump 64 bytes of that frame's
   arg area to find string pointers passed as arguments.

Usage:
  python 18_string_table_link.py <PID>

After [READY], navigate every menu you can reach. Each new text event
should produce a [SETUP] block. Look for [STKPTR] lines — those are
pointers from the call stack into the string table.
"""

import sys
import time
import threading
import frida

RVA_SETUP   = 0x001d33c0
GAME_MODULE = 'grandia2.exe'

# Known string table addresses (from tool 17)
STRING_TABLE_ENTRIES = [
    (0x34a282a, 'System'),
    (0x34a2c16, 'Magic'),
    (0x34a36bc, 'New Game'),
    (0x34a4cd6, 'Quit'),
    (0x34a6b3a, 'Status'),
    (0x34a6db6, 'Continue'),
]

# String table address range (scan stack pointers within this window).
# All found string addresses are 0x34a2xxx..0x34a7xxx (7-digit hex, ~55 MB).
# STR_LO/STR_HI bound that region; hex() of these gives '0x3490000'/'0x34b0000'.
STR_LO = 0x3490000   # 55,115,776  — just below 0x34a2...
STR_HI = 0x34b0000   # 55,246,848  — above highest found string (0x34a7...)

FRIDA_SCRIPT = r"""
'use strict';

(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) {
    send({ type: 'error', msg: 'grandia2.exe not found' });
    return;
}

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase +
       '  size=0x' + gameModule.size.toString(16) });

var STR_LO = ptr(__STR_LO__);
var STR_HI = ptr(__STR_HI__);

// ── Helpers ───────────────────────────────────────────────────────────────────

function hexDump16(ptrVal, nBytes) {
    try {
        var buf   = ptrVal.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        var lines = [];
        var line = '', asc = '';
        for (var i = 0; i < bytes.length; i++) {
            if (i % 16 === 0 && i > 0) {
                lines.push(ptrVal.add(i - 16).toString() + '  ' + line + ' |' + asc + '|');
                line = ''; asc = '';
            }
            var b = bytes[i];
            line += ('00' + b.toString(16)).slice(-2) + ' ';
            asc  += (b >= 0x20 && b < 0x7F) ? String.fromCharCode(b) : '.';
        }
        if (line) {
            var rem = bytes.length % 16 || 16;
            lines.push(ptrVal.add(bytes.length - rem).toString() + '  ' + line + ' |' + asc + '|');
        }
        return lines;
    } catch (e) { return ['(read error: ' + e.message + ')']; }
}

function extractStrings(ptrVal, nBytes) {
    var out = [];
    try {
        var buf   = ptrVal.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        var run = '', start = -1;
        for (var i = 0; i <= bytes.length; i++) {
            var b = i < bytes.length ? bytes[i] : 0;
            if (b >= 0x20 && b < 0x7F) {
                if (!run) start = i;
                run += String.fromCharCode(b);
            } else {
                if (run.length >= 3) out.push({ off: start, enc: 'ASCII', s: run.slice(0, 80) });
                run = '';
            }
        }
        var wrun = '', ws = -1;
        for (var i = 0; i + 1 < bytes.length; i += 2) {
            var cp = bytes[i] | (bytes[i + 1] << 8);
            if (cp >= 0x20 && cp < 0xD800) {
                if (!wrun) ws = i;
                wrun += String.fromCharCode(cp);
            } else {
                if (wrun.length >= 3) out.push({ off: ws, enc: 'UTF16', s: wrun.slice(0, 80) });
                wrun = '';
            }
        }
    } catch (e) {}
    return out;
}

// Scan a byte array for DWORD values that fall in [STR_LO, STR_HI]
function findStrTablePtrs(ptrVal, nBytes) {
    var hits = [];
    try {
        var buf   = ptrVal.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        for (var i = 0; i + 3 < bytes.length; i += 4) {
            var dw = bytes[i] | (bytes[i+1]<<8) | (bytes[i+2]<<16) | (bytes[i+3]<<24);
            var p  = ptr(dw >>> 0);   // unsigned
            if (p.compare(STR_LO) >= 0 && p.compare(STR_HI) < 0) {
                // Try to read the pointed-to string
                var s = '?';
                try {
                    var sb = p.readByteArray(64);
                    var sb8 = new Uint8Array(sb);
                    // try utf16
                    var wr = '';
                    for (var j = 0; j + 1 < 64; j += 2) {
                        var cp = sb8[j] | (sb8[j+1] << 8);
                        if (cp === 0) break;
                        if (cp >= 0x20 && cp < 0xD800) wr += String.fromCharCode(cp); else break;
                    }
                    if (wr.length >= 2) { s = 'UTF16:"' + wr.slice(0,40) + '"'; }
                    else {
                        // try ascii
                        var ar = '';
                        for (var j = 0; j < 40; j++) {
                            if (sb8[j] === 0) break;
                            if (sb8[j] >= 0x20 && sb8[j] < 0x7F) ar += String.fromCharCode(sb8[j]); else break;
                        }
                        if (ar.length >= 2) s = 'ASCII:"' + ar + '"';
                    }
                } catch(e) { s = '(unreadable)'; }
                hits.push({ off: i, ptr: p.toString(), str: s });
            }
        }
    } catch (e) {}
    return hits;
}

// ── Phase 1: dump string table entries at startup ─────────────────────────────

var STRING_ADDRS = __STRING_ADDRS__;

setTimeout(function () {
    STRING_ADDRS.forEach(function (entry) {
        var addr  = ptr(entry[0]);
        var label = entry[1];
        var lines = hexDump16(addr.sub(16), 128);  // -16 bytes before to see header
        var strs  = extractStrings(addr.sub(16), 128);
        send({ type: 'strdump', addr: addr.toString(), label: label,
               lines: lines, strs: strs });
    });
    send({ type: 'strdump_done' });
}, 300);

// ── Phase 2: hook fn=0x001d33c0 ──────────────────────────────────────────────

var setupAddr = gameBase.add(__RVA_SETUP__);
var callCount = 0;

Interceptor.attach(setupAddr, {
    onEnter: function (args) {
        callCount++;
        var n = callCount;

        var ecx = this.context.ecx;
        var sp  = this.context.sp;
        var a0  = args[0], a1 = args[1], a2 = args[2], a3 = args[3];

        // Full backtrace
        var frames = [];
        try {
            var bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
            bt.forEach(function (a) {
                var m = Process.findModuleByAddress(a);
                frames.push(m ? m.name + '+0x' + a.sub(m.base).toString(16) : a.toString());
            });
        } catch (e) {}

        // Scan stack (1024 bytes) for string-table pointers
        var stkPtrs = findStrTablePtrs(sp, 1024);

        // Dump ECX object: 512 bytes from ECX (glyph struct)
        var ecxDump  = hexDump16(ecx, 512);
        var ecxStrs  = extractStrings(ecx, 512);
        var ecxPtrs  = findStrTablePtrs(ecx, 512);

        // Also scan 256 bytes BEFORE ecx (to catch object header)
        var ecxPrePtrs = [];
        try {
            ecxPrePtrs = findStrTablePtrs(ecx.sub(256), 256);
        } catch (e) {}

        send({
            type: 'setup', n: n,
            ecx: ecx.toString(), sp: sp.toString(),
            a0: a0.toString(), a1: a1.toString(),
            a2: a2.toString(), a3: a3.toString(),
            frames: frames,
            stk_ptrs: stkPtrs,
            ecx_dump: ecxDump,
            ecx_strs: ecxStrs,
            ecx_ptrs: ecxPtrs,
            ecx_pre_ptrs: ecxPrePtrs
        });
    }
});

send({ type: 'ready' });

})();
"""


def make_script():
    addrs_js = '[' + ', '.join(
        '[0x{:x}, {}]'.format(addr, repr(lbl))
        for addr, lbl in STRING_TABLE_ENTRIES
    ) + ']'
    return (FRIDA_SCRIPT
            .replace('__STR_LO__', hex(STR_LO))
            .replace('__STR_HI__', hex(STR_HI))
            .replace('__STRING_ADDRS__', addrs_js)
            .replace('__RVA_SETUP__', hex(RVA_SETUP)))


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
        print("[READY] String table dumps queued; fn=0x001d33c0 hooked.\n"
              "Navigate ALL menus you can reach (title, options, in-game).\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'strdump':
        print(f"\n{'='*70}")
        print(f"[STR TABLE] {p['label']!r} @ {p['addr']}")
        print(f"  (showing 16 bytes before address + 112 bytes after)")
        for line in p['lines']:
            print(f"  {line}")
        if p['strs']:
            print(f"  Strings found:")
            for s in p['strs']:
                print(f"    {s['enc']} off=0x{s['off']:03x}: {s['s']!r}")

    elif t == 'strdump_done':
        print(f"\n[STR TABLE DONE] — navigate menus now for [SETUP] events.\n")

    elif t == 'setup':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[SETUP #{n}]  fn=0x001d33c0")
        print(f"  ECX={p['ecx']}  SP={p['sp']}")
        print(f"  arg0={p['a0']}  arg1={p['a1']}  arg2={p['a2']}  arg3={p['a3']}")

        if p.get('frames'):
            print(f"  Backtrace:")
            for i, f in enumerate(p['frames'][:12]):
                print(f"    [{i:2d}] {f}")

        stkp = p.get('stk_ptrs', [])
        if stkp:
            print(f"\n  [STKPTR] {len(stkp)} string-table pointer(s) ON THE STACK:")
            for h in stkp:
                print(f"    SP+0x{h['off']:03x}  -> {h['ptr']}  {h['str']}")
        else:
            print(f"\n  [STKPTR] No string-table pointers found on stack.")

        ep = p.get('ecx_ptrs', [])
        if ep:
            print(f"\n  [ECXPTR] String-table pointer(s) IN ECX OBJECT:")
            for h in ep:
                print(f"    ECX+0x{h['off']:03x} -> {h['ptr']}  {h['str']}")

        epp = p.get('ecx_pre_ptrs', [])
        if epp:
            print(f"\n  [ECXPRE] String-table pointer(s) BEFORE ECX (-256 bytes):")
            for h in epp:
                print(f"    ECX-0x{256-h['off']:03x} -> {h['ptr']}  {h['str']}")

        es = p.get('ecx_strs', [])
        if es:
            print(f"\n  [ECXSTR] Embedded strings in ECX object:")
            for s in es:
                print(f"    {s['enc']} off=0x{s['off']:03x}: {s['s']!r}")

        # Abbreviated ECX dump (first 8 lines)
        edump = p.get('ecx_dump', [])
        if edump:
            print(f"\n  ECX dump (first 128 bytes):")
            for line in edump[:8]:
                print(f"    {line}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 18_string_table_link.py <PID>")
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
