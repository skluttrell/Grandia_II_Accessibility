"""
Tool 17: Live memory scan for text strings at the moment fn=0x001d33c0 fires.

Background
----------
Tool 16 confirmed that:
  - All known game strings in grandia2.exe are SDL2 import table entries or
    Steam achievement text — NOT title-screen UI strings.
  - "New Game", "Options", "Continue" were in transient heap allocations
    (now freed). They exist only briefly while being converted to glyph bitmaps.
  - fn=0x001d33c0 calls fn=0x00254900 at offset 0x5b within itself.
    Return address 0x1d341b confirms this.

Strategy
--------
Hook fn=0x001d33c0 (text setup / dispatch). INSIDE the hook, before any text
processing begins, scan ALL readable memory for the known UI strings. If the
text string is still alive at this point, we'll find it and know its location
and encoding.

Also captures:
  - ECX register (this.context.ecx) — often the 'this' pointer for __thiscall
  - args[0..5] from stack ([ESP+4]..[ESP+28])
  - Hex dump of each readable arg (256 bytes)
  - Stack scan (first 512 bytes above ESP) for string pointers

If the strings are found nowhere at hook time, the conversion happened even
earlier (at archive-load time) and we'll need to hook the file/archive loader
instead. The absence of a hit is itself a definitive answer.

Usage:
  python 17_scan_at_render.py <PID>

Run with the game on the title screen. Watch for [SCAN HIT] events.
Then navigate to dialogue / new menus for more hits.
Limit: 20 calls of fn=0x001d33c0 are logged.
"""

import sys
import time
import threading
import frida

RVA_SETUP    = 0x001d33c0
GAME_MODULE  = 'grandia2.exe'

# Known UI strings to scan for at hook time.
SCAN_STRINGS = [
    "New Game",
    "Continue",
    "Load Game",
    "Options",
    "Quit",
    "Gallery",
    "Save",
    "Status",
    "Items",
    "Magic",
    "System",
    "Ryudo",
    "Millenia",
    "Elena",
    "Roan",
    "Tio",
    "Mareg",
    "Zera",
]

FRIDA_SCRIPT_TEMPLATE = r"""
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

// ── Pattern bytes for each scan string (ASCII and UTF-16LE) ───────────────────

var SCAN_PATTERNS = __SCAN_PATTERNS__;

// Enumerate readable/writable memory ranges ONCE, then re-use.
// We refresh on every call of fn=0x001d33c0 to catch new allocations.
function getRanges() {
    var out = [];
    Process.enumerateRanges('r--').forEach(function (r) { out.push(r); });
    Process.enumerateRanges('rw-').forEach(function (r) { out.push(r); });
    return out;
}

function scanForStrings(ranges) {
    var hits = [];
    ranges.forEach(function (r) {
        SCAN_PATTERNS.forEach(function (sp) {
            try {
                var found = Memory.scanSync(r.base, r.size, sp.pattern);
                found.forEach(function (h) {
                    var mod = Process.findModuleByAddress(h.address);
                    var loc = mod ?
                        mod.name + '+0x' + h.address.sub(mod.base).toString(16) :
                        h.address.toString();
                    hits.push({ str: sp.str, enc: sp.enc,
                                addr: h.address.toString(), loc: loc });
                });
            } catch (e) {}
        });
    });
    return hits;
}

// ── Safe hex dump helper ──────────────────────────────────────────────────────

function hexDump16(ptrVal, nBytes) {
    try {
        var buf   = ptrVal.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        var lines = [];
        var line = '', asc = '';
        for (var i = 0; i < bytes.length; i++) {
            if (i % 16 === 0) {
                if (i > 0) lines.push(ptrVal.add(i - 16).toString() +
                    '  ' + line + ' |' + asc + '|');
                line = ''; asc = '';
            }
            var b = bytes[i];
            line += ('00' + b.toString(16)).slice(-2) + ' ';
            asc  += (b >= 0x20 && b < 0x7F) ? String.fromCharCode(b) : '.';
        }
        if (line) {
            var rem = bytes.length % 16 || 16;
            lines.push(ptrVal.add(bytes.length - rem).toString() +
                '  ' + line + ' |' + asc + '|');
        }
        return lines;
    } catch (e) { return ['(read error: ' + e.message + ')']; }
}

// Extract ASCII / UTF-16 runs from a region.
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
                if (run.length >= 4) out.push({ off: start, enc: 'ASCII', s: run.slice(0, 120) });
                run = '';
            }
        }
        var wrun = '', ws = -1;
        for (var i = 0; i + 1 < bytes.length; i += 2) {
            var cp = bytes[i] | (bytes[i + 1] << 8);
            if (cp >= 0x20 && cp < 0xFFFE) {
                if (!wrun) ws = i;
                wrun += String.fromCharCode(cp);
            } else {
                if (wrun.length >= 3) out.push({ off: ws, enc: 'UTF16', s: wrun.slice(0, 120) });
                wrun = '';
            }
        }
    } catch (e) {}
    return out;
}

// ── Hook fn=0x001d33c0 ────────────────────────────────────────────────────────

var setupAddr = gameBase.add(__RVA_SETUP__);
var callCount = 0;
var MAX_CALLS = 20;

Interceptor.attach(setupAddr, {
    onEnter: function (args) {
        callCount++;
        if (callCount > MAX_CALLS) return;
        var n = callCount;

        // 1. Capture ECX register and stack args.
        var ecx = this.context.ecx;
        var a0  = args[0], a1 = args[1], a2 = args[2],
            a3  = args[3], a4 = args[4], a5 = args[5];

        // 2. Dump readable args (256 bytes each).
        var ptrDumps = [];
        [[ecx, 'ECX'], [a0, 'arg0'], [a1, 'arg1'],
         [a2, 'arg2'], [a3, 'arg3'], [a4, 'arg4'], [a5, 'arg5']
        ].forEach(function (pair) {
            var p = pair[0], label = pair[1];
            try {
                p.readU8(); // readable?
                if (p.isNull()) return;
                var lines = hexDump16(p, 256);
                var strs  = extractStrings(p, 256);
                ptrDumps.push({ label: label, addr: p.toString(), lines: lines, strs: strs });
            } catch (e) {}
        });

        // 3. Scan stack (first 512 bytes above ESP) for string pointers.
        var sp = this.context.sp;
        var stackHex = hexDump16(sp, 128);
        var stackStrs = extractStrings(sp, 512);

        // 4. Full memory scan for known strings.
        var ranges   = getRanges();
        var scanHits = scanForStrings(ranges);

        send({ type: 'setup', n: n,
               ecx: ecx.toString(), sp: sp.toString(),
               a0: a0.toString(), a1: a1.toString(), a2: a2.toString(),
               a3: a3.toString(), a4: a4.toString(), a5: a5.toString(),
               ptr_dumps: ptrDumps, stack_hex: stackHex, stack_strs: stackStrs,
               scan_hits: scanHits });
    }
});

send({ type: 'ready' });

})();
"""


def make_scan_patterns():
    """Return a JavaScript array literal of scan patterns."""
    entries = []
    for s in SCAN_STRINGS:
        # ASCII
        ascii_bytes = ' '.join('{:02x}'.format(ord(c)) for c in s)
        entries.append('{str:%s,enc:"ASCII",pattern:%s}' % (
            repr(s), repr(ascii_bytes)))
        # UTF-16LE
        utf16_bytes = ' '.join(
            '{:02x} {:02x}'.format(ord(c) & 0xFF, ord(c) >> 8) for c in s)
        entries.append('{str:%s,enc:"UTF16",pattern:%s}' % (
            repr(s), repr(utf16_bytes)))
    return '[' + ','.join(entries) + ']'


def make_script():
    return (FRIDA_SCRIPT_TEMPLATE
            .replace('__SCAN_PATTERNS__', make_scan_patterns())
            .replace('__RVA_SETUP__', hex(RVA_SETUP)))


# ── Python side ───────────────────────────────────────────────────────────────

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
        print("[READY] fn=0x001d33c0 hooked. Navigate menus / dialogue.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'setup':
        n = p['n']
        print(f"\n{'='*72}")
        print(f"[SETUP #{n}]  fn=0x001d33c0")
        print(f"  ECX={p['ecx']}  SP={p['sp']}")
        print(f"  arg0={p['a0']}  arg1={p['a1']}  arg2={p['a2']}")
        print(f"  arg3={p['a3']}  arg4={p['a4']}  arg5={p['a5']}")

        # Pointer dumps
        for d in p.get('ptr_dumps', []):
            print(f"\n  [{d['label']}] @ {d['addr']}")
            for line in d.get('lines', [])[:8]:
                print(f"    {line}")
            for s in d.get('strs', []):
                print(f"    {s['enc']} off=0x{s['off']:03x}: {s['s']!r}")

        # Stack strings
        if p.get('stack_strs'):
            print(f"\n  Stack ASCII/UTF-16 at entry:")
            for s in p['stack_strs']:
                print(f"    {s['enc']} off=0x{s['off']:03x}: {s['s']!r}")

        # Live memory scan hits
        hits = p.get('scan_hits', [])
        if hits:
            print(f"\n  [SCAN HITS] {len(hits)} string(s) found in memory right now:")
            seen = set()
            for h in hits:
                key = (h['str'], h['enc'], h['loc'])
                if key in seen:
                    continue
                seen.add(key)
                print(f"    {h['str']!r} [{h['enc']}] at {h['addr']}  ({h['loc']})")
        else:
            print(f"\n  [SCAN] No known strings found in memory at this moment.")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 17_scan_at_render.py <PID>")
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
