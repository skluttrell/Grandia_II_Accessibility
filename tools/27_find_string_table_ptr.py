"""
Tool 27: Find the global pointer to the string table in grandia2.exe.

Key finding from prior tools + CDB experiment:
  - Strings ("New Game", "Continue", etc.) are loaded ONCE at startup into a
    heap allocation and never re-written during gameplay.
  - The render pipeline (fn=0x001d33c0 etc.) works from pre-built glyph arrays
    and never re-reads the original strings.
  - Therefore: intercepting the renderer cannot recover the text.

Correct approach for the accessibility mod:
  Find the global variable (fixed RVA in grandia2.exe's .data section) that
  holds the pointer to the string table heap block.  Once found, the mod can
  read any string at any time by dereferencing that global + known offsets.

Strategy:
  1. Scan non-module memory for known menu strings (UTF-16LE, validated).
  2. From the found addresses, compute the string table range.
  3. Scan the ENTIRE game module for any DWORD value that falls inside
     [table_lo - 0x10000 .. table_hi + 0x1000].
  4. For each hit: report RVA, absolute address, what it points to.

Hits at a consistent RVA across sessions are string table global pointers.
Run this tool in two different game sessions and compare RVAs — stable ones
are the globals we need.

Usage:
  python 27_find_string_table_ptr.py <PID>

No navigation needed — run from any screen (strings are always in memory).
"""

import os
import sys
import time
import threading
import frida

GAME_MODULE = 'grandia2.exe'

KNOWN_STRINGS = [
    ("New Game",  "4e 00 65 00 77 00 20 00 47 00 61 00 6d 00 65 00"),
    ("Continue",  "43 00 6f 00 6e 00 74 00 69 00 6e 00 75 00 65 00"),
    ("Load Game", "4c 00 6f 00 61 00 64 00 20 00 47 00 61 00 6d 00 65 00"),
    ("Status",    "53 00 74 00 61 00 74 00 75 00 73 00"),
    ("Options",   "4f 00 70 00 74 00 69 00 6f 00 6e 00 73 00"),
    ("System",    "53 00 79 00 73 00 74 00 65 00 6d 00"),
    ("Magic",     "4d 00 61 00 67 00 69 00 63 00"),
    ("Quit",      "51 00 75 00 69 00 74 00"),
    ("Items",     "49 00 74 00 65 00 6d 00 73 00"),
    ("Save",      "53 00 61 00 76 00 65 00"),
]

FRIDA_SCRIPT = r"""
'use strict';

var gm = Process.findModuleByName('grandia2.exe');
if (!gm) { send({ type: 'error', msg: 'grandia2.exe not found' }); }
else {

var gameBase = gm.base;
var gameSize = gm.size;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameSize.toString(16) });

var modLo = gameBase;
var modHi = gameBase.add(gameSize);
function inModule(p) { return p.compare(modLo) >= 0 && p.compare(modHi) < 0; }

function validate(addr, patBytes) {
    try {
        var b = new Uint8Array(addr.readByteArray(patBytes.length));
        for (var i = 0; i < patBytes.length; i++) if (b[i] !== patBytes[i]) return false;
        return true;
    } catch(e) { return false; }
}

function readUtf16(addr, maxChars) {
    try {
        var b = new Uint8Array(addr.readByteArray(maxChars * 2));
        var s = '';
        for (var i = 0; i + 1 < b.length; i += 2) {
            var cp = b[i] | (b[i+1] << 8);
            if (cp === 0) break;
            if (cp >= 0x20 && cp < 0xD800) s += String.fromCharCode(cp); else break;
        }
        return s;
    } catch(e) { return ''; }
}

var PATTERNS = __PATTERNS__;

// Defer all scanning until after script.load() returns
setTimeout(function() {

// ── Phase 1: find known strings in non-module memory ─────────────────────────

var found = [];
var ranges = [];
Process.enumerateRanges('r--').forEach(function(r){ ranges.push(r); });
Process.enumerateRanges('rw-').forEach(function(r){ ranges.push(r); });

ranges.forEach(function(r) {
    if (inModule(r.base)) return;
    PATTERNS.forEach(function(p) {
        try {
            Memory.scanSync(r.base, r.size, p.pattern).forEach(function(h) {
                if (validate(h.address, p.bytes)) {
                    found.push({ name: p.name, addr: h.address,
                                 addrVal: h.address.toInt32() >>> 0 });
                }
            });
        } catch(e) {}
    });
});

if (found.length === 0) {
    send({ type: 'no_strings' }); return;
}

// Deduplicate by name (keep first hit)
var seen = {}, uniq = [];
found.forEach(function(f) {
    if (!seen[f.name]) { seen[f.name] = true; uniq.push(f); }
});
found = uniq;

var lo = found.reduce(function(m,f){ return Math.min(m, f.addrVal); }, 0xFFFFFFFF);
var hi = found.reduce(function(m,f){ return Math.max(m, f.addrVal); }, 0);

send({ type: 'strings_found',
       items: found.map(function(f){ return { name: f.name, addr: f.addr.toString() }; }),
       range_lo: ptr(lo).toString(), range_hi: ptr(hi).toString() });

// ── Phase 2: scan game module for DWORDs in [lo-0x10000 .. hi+0x1000] ────────

var scanLo = (lo - 0x10000) >>> 0;
var scanHi = (hi + 0x1000) >>> 0;
var hits = [];

try {
    var moduleBytes = new Uint8Array(gameBase.readByteArray(gameSize));
    for (var i = 0; i + 3 < gameSize; i += 4) {
        var dw = (moduleBytes[i]         |
                  (moduleBytes[i+1] << 8)  |
                  (moduleBytes[i+2] << 16) |
                  (moduleBytes[i+3] << 24)) >>> 0;
        if (dw >= scanLo && dw <= scanHi) {
            var absAddr = gameBase.add(i);
            var pointsTo = ptr(dw);
            var snippet = readUtf16(pointsTo, 32);
            var nearSnippets = [];
            for (var off = 0; off <= 0x8000; off += 0x100) {
                var s = readUtf16(ptr((dw + off) >>> 0), 20);
                if (s.length >= 3) { nearSnippets.push({ off: off, s: s }); break; }
            }
            hits.push({
                rva:       i,
                abs:       absAddr.toString(),
                points_to: pointsTo.toString(),
                delta:     dw - lo,
                snippet:   snippet,
                near:      nearSnippets
            });
        }
    }
} catch(e) {
    send({ type: 'scan_error', msg: e.message });
    return;
}

send({ type: 'hits', count: hits.length, hits: hits });

}, 0);  // end setTimeout

}  // end else
"""


def make_patterns_js():
    entries = []
    for name, pat_str in KNOWN_STRINGS:
        pat_bytes = [int(b, 16) for b in pat_str.split()]
        js_bytes = '[' + ','.join(str(b) for b in pat_bytes) + ']'
        entries.append('{name:%s, pattern:%s, bytes:%s}' % (
            repr(name), repr(pat_str), js_bytes))
    return '[' + ','.join(entries) + ']'


stop_event = threading.Event()

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '27_output.txt')
_log_fh = None


def safe(s):
    """Encode a string so it's safe for both cp1252 console and utf-8 file."""
    return s.encode('ascii', errors='backslashreplace').decode('ascii')


def log(line=''):
    """Print to stdout (safe ASCII) and write to utf-8 output file."""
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

    if t == 'info':
        log(f"[i] {p['msg']}")

    elif t == 'error':
        log(f"[!] {p['msg']}")
        stop_event.set()

    elif t == 'no_strings':
        log("[!] No known strings found in non-module memory.")
        log("    Make sure the game is on the title screen or in-game menu.")
        stop_event.set()

    elif t == 'scan_error':
        log(f"[!] Module scan error: {p['msg']}")
        stop_event.set()

    elif t == 'strings_found':
        log(f"\n[STRINGS FOUND]")
        for item in p['items']:
            log(f"  {item['name']!r:12s} @ {item['addr']}")
        log(f"  Table range: {p['range_lo']} .. {p['range_hi']}")

    elif t == 'hits':
        n = p['count']
        hits = p['hits']
        log(f"\n[MODULE SCAN] {n} DWORD(s) in grandia2.exe point into the string table range:\n")
        if n == 0:
            log("  (none -- try widening the range or check that strings were found)")
        for h in hits:
            delta = h['delta']
            delta_s = f"+0x{delta:x}" if delta >= 0 else f"-0x{-delta:x}"
            snippet = f'  -> {h["snippet"]!r}' if h['snippet'] else ''
            log(f"  RVA=0x{h['rva']:08x}  abs={h['abs']}  points_to={h['points_to']}({delta_s}){snippet}")
            for near in h.get('near', []):
                log(f"    near +0x{near['off']:04x}: {near['s']!r}")
        stop_event.set()


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    global _log_fh

    if len(sys.argv) < 2:
        print("Usage: python 27_find_string_table_ptr.py <PID>")
        sys.exit(1)

    pid = int(sys.argv[1])

    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')
    print(f"Output will be saved to: {OUTPUT_FILE}")
    print(f"Attaching to PID {pid} ...")
    _log_fh.write(f"PID: {pid}\n")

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

    script_src = FRIDA_SCRIPT.replace('__PATTERNS__', make_patterns_js())
    script = session.create_script(script_src)
    script.on('message', on_message)

    try:
        script.load()
    except Exception as e:
        print(f"Script load failed: {e}")
        sys.exit(1)

    t = threading.Thread(target=input_loop, daemon=True)
    t.start()

    print("Scanning -- this may take a few seconds...\n")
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
    print(f"\nDetached. Full output saved to: {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
