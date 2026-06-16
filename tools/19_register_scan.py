"""
Tool 19: Find string-table reference via register scan at fn=0x001d33c0.

Tools 17-18 confirmed:
  - UI strings live as UTF-16 in a heap allocation (~0x34a2000-0x34a8000)
    when fn=0x001d33c0 fires.
  - The pointer is NOT on the call stack at entry to fn=0x001d33c0
    (tool 18: [STKPTR] No string-table pointers found on stack).

New strategy:
  1. Dynamically discover current string-table range at attach time
     (heap base can shift between sessions).
  2. At fn=0x001d33c0 entry, scan ALL x86 GPRs (EAX EBX ECX EDX ESI EDI EBP)
     as direct pointers into the string range.
  3. For each register, also dereference once (*reg) to catch pointer-to-pointer.
  4. Scan 4 KB of stack (wider than tool 18's 1 KB).
  5. Print a compact register dump every call so non-zero ESI/EDI values
     are visible even when outside the discovered range.

Usage:
  python 19_register_scan.py <PID>

After [READY] and [RANGE], navigate every menu you can reach.
Look for [REGPTR] and [DEREF] lines — those are the link we want.
"""

import sys
import time
import threading
import frida

RVA_SETUP   = 0x001d33c0
GAME_MODULE = 'grandia2.exe'

KNOWN_STRINGS = [
    "New Game", "Continue", "Status", "Magic", "System", "Quit",
    "Options", "Items", "Save", "Load",
]

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

// ── Known UTF-16LE patterns for dynamic string discovery ──────────────────────

var KNOWN_PATTERNS = __KNOWN_PATTERNS__;

// ── Dynamic range state (refreshed once at startup) ───────────────────────────

var STR_LO = ptr(__FALLBACK_LO__);
var STR_HI = ptr(__FALLBACK_HI__);

function discoverRange() {
    var lo = 0xFFFFFFFF >>> 0;
    var hi = 0;
    var hitCount = 0;
    var ranges = [];
    Process.enumerateRanges('r--').forEach(function(r) { ranges.push(r); });
    Process.enumerateRanges('rw-').forEach(function(r) { ranges.push(r); });

    ranges.forEach(function(r) {
        KNOWN_PATTERNS.forEach(function(pat) {
            try {
                Memory.scanSync(r.base, r.size, pat).forEach(function(h) {
                    var v = h.address.toInt32() >>> 0;
                    if (v < lo) lo = v;
                    if (v > hi) hi = v;
                    hitCount++;
                });
            } catch(e) {}
        });
    });

    var fallback = (hitCount < 2);
    if (!fallback) {
        STR_LO = ptr((lo - 0x10000) >>> 0);
        STR_HI = ptr((hi + 0x10000) >>> 0);
    }
    send({ type: 'range', lo: STR_LO.toString(), hi: STR_HI.toString(),
           hits: hitCount, fallback: fallback });
}

function inRange(p) {
    return p.compare(STR_LO) >= 0 && p.compare(STR_HI) < 0;
}

// ── Try to read a human-readable string at p (UTF-16LE then ASCII) ────────────

function readStr(p) {
    if (p.isNull()) return null;
    try {
        var b = new Uint8Array(p.readByteArray(80));
        var w = '';
        for (var i = 0; i + 1 < 80; i += 2) {
            var cp = b[i] | (b[i + 1] << 8);
            if (cp === 0) break;
            if (cp >= 0x20 && cp < 0xD800) w += String.fromCharCode(cp); else { w = ''; break; }
        }
        if (w.length >= 2) return 'UTF16:"' + w.slice(0, 40) + '"';
        var a = '';
        for (var i = 0; i < 40; i++) {
            if (b[i] === 0) break;
            if (b[i] >= 0x20 && b[i] < 0x7F) a += String.fromCharCode(b[i]); else break;
        }
        if (a.length >= 2) return 'ASCII:"' + a + '"';
    } catch(e) {}
    return null;
}

// ── Scan a memory region for DWORD values that fall in [STR_LO, STR_HI] ──────

function findRangePtrs(base, nBytes) {
    var hits = [];
    try {
        var b = new Uint8Array(base.readByteArray(nBytes));
        for (var i = 0; i + 3 < nBytes; i += 4) {
            var dw = (b[i] | (b[i+1]<<8) | (b[i+2]<<16) | (b[i+3]<<24)) >>> 0;
            var p = ptr(dw);
            if (inRange(p)) {
                hits.push({ off: i, ptr: p.toString(), str: readStr(p) || '?' });
            }
        }
    } catch(e) {}
    return hits;
}

// ── Hook ──────────────────────────────────────────────────────────────────────

setTimeout(discoverRange, 400);

var setupAddr = gameBase.add(__RVA_SETUP__);
var callCount = 0;
var MAX_CALLS = 30;

Interceptor.attach(setupAddr, {
    onEnter: function(args) {
        callCount++;
        if (callCount > MAX_CALLS) return;
        var n = callCount;
        var ctx = this.context;

        var REG_NAMES = ['eax','ebx','ecx','edx','esi','edi','ebp','esp'];
        var regVals = {};
        REG_NAMES.forEach(function(r) { regVals[r] = ctx[r]; });

        // 1. Register -> string range (direct)
        var regPtrs = [];
        REG_NAMES.forEach(function(r) {
            var p = regVals[r];
            if (!p.isNull() && inRange(p)) {
                regPtrs.push({ reg: r, val: p.toString(), str: readStr(p) || '?' });
            }
        });

        // 2. *register -> string range (one deref)
        var derefPtrs = [];
        REG_NAMES.forEach(function(r) {
            var p = regVals[r];
            if (p.isNull()) return;
            try {
                var inner = p.readPointer();
                if (!inner.isNull() && inRange(inner)) {
                    derefPtrs.push({ reg: r, regval: p.toString(),
                                     inner: inner.toString(), str: readStr(inner) || '?' });
                }
            } catch(e) {}
        });

        // 3. Stack scan (4 KB)
        var stkPtrs = findRangePtrs(ctx.esp, 4096);

        // 4. ECX object scan (512 bytes)
        var ecxPtrs = [];
        try { ecxPtrs = findRangePtrs(ctx.ecx, 512); } catch(e) {}

        var regDump = REG_NAMES.map(function(r) {
            return r.toUpperCase() + '=' + regVals[r];
        }).join('  ');

        send({
            type: 'hit', n: n,
            reg_dump: regDump,
            reg_ptrs: regPtrs,
            deref_ptrs: derefPtrs,
            stk_ptrs: stkPtrs,
            ecx_ptrs: ecxPtrs,
            range_lo: STR_LO.toString(),
            range_hi: STR_HI.toString()
        });
    }
});

send({ type: 'ready' });

})();
"""


def make_patterns_js():
    entries = []
    for s in KNOWN_STRINGS:
        pat = ' '.join('{:02x} {:02x}'.format(ord(c) & 0xFF, ord(c) >> 8) for c in s)
        entries.append(repr(pat))
    return '[' + ', '.join(entries) + ']'


def make_script():
    return (FRIDA_SCRIPT
            .replace('__KNOWN_PATTERNS__', make_patterns_js())
            .replace('__FALLBACK_LO__', hex(0x3490000))
            .replace('__FALLBACK_HI__', hex(0x34C0000))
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
        print("[READY] Hook armed. String discovery fires in 400 ms.\n"
              "Navigate ALL menus you can reach. Look for [REGPTR] and [DEREF] lines.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'range':
        fb = " (FALLBACK — strings not found in memory yet)" if p.get('fallback') else ""
        print(f"[RANGE] STR_LO={p['lo']}  STR_HI={p['hi']}  hits={p['hits']}{fb}\n")

    elif t == 'hit':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[HIT #{n}]  range {p['range_lo']}..{p['range_hi']}")
        print(f"  {p['reg_dump']}")

        rp = p.get('reg_ptrs', [])
        if rp:
            print(f"  [REGPTR] Register(s) pointing INTO string table:")
            for h in rp:
                print(f"    {h['reg'].upper()} = {h['val']}  =>  {h['str']}")
        else:
            print(f"  [REGPTR] No register points directly into string table.")

        dp = p.get('deref_ptrs', [])
        if dp:
            print(f"  [DEREF] *register points INTO string table:")
            for h in dp:
                print(f"    *{h['reg'].upper()} ({h['regval']}) -> {h['inner']}  =>  {h['str']}")

        sp = p.get('stk_ptrs', [])
        if sp:
            print(f"  [STKPTR] {len(sp)} string-table pointer(s) on stack (4 KB):")
            for h in sp[:20]:
                print(f"    ESP+0x{h['off']:04x} -> {h['ptr']}  {h['str']}")
        else:
            print(f"  [STKPTR] None on stack.")

        ep = p.get('ecx_ptrs', [])
        if ep:
            print(f"  [ECXPTR] String-table pointer(s) in ECX object:")
            for h in ep:
                print(f"    ECX+0x{h['off']:03x} -> {h['ptr']}  {h['str']}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 19_register_scan.py <PID>")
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
