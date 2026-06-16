"""
Tool 20: Memory watchpoint on UI string pages — find who reads the strings.

The register scan (tool 19) was defeated by a broken range that covered nearly
the entire 32-bit address space (2943 spurious pattern hits). Switching strategy:
instead of hooking fn=0x001d33c0 and hunting for a string reference, put a
MemoryAccessMonitor watchpoint on the page(s) containing 'New Game' UTF-16LE
and catch every unique caller that reads those pages.

Strategy:
  1. Scan heap memory (excluding module ranges) for 'New Game' UTF-16LE and
     validate each hit byte-by-byte.  If none found, retry every 2 s.
  2. MemoryAccessMonitor.enable() on the 4 KB page(s) containing those strings.
  3. On each access: log instruction address (module+RVA), operation type,
     all registers, and a backtrace.  Deduplicate by caller address.
  4. Disable monitor after 20 unique callers.

Usage:
  python 20_watchpoint.py <PID>

IMPORTANT: Be on the TITLE SCREEN (showing 'New Game') before running, so the
string is already in memory when the initial scan fires.  If the initial scan
finds nothing, the tool will retry every 2 s — navigate there quickly.
"""

import sys
import time
import threading
import frida

GAME_MODULE = 'grandia2.exe'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

// ── Module range map (to exclude DLL/exe addresses from heap search) ──────────

var moduleRanges = [];
Process.enumerateModules().forEach(function(m) {
    moduleRanges.push({ base: m.base, end: m.base.add(m.size), name: m.name });
});

function moduleAt(p) {
    for (var i = 0; i < moduleRanges.length; i++) {
        var r = moduleRanges[i];
        if (p.compare(r.base) >= 0 && p.compare(r.end) < 0) return r.name;
    }
    return null;
}

// ── "New Game" UTF-16LE bytes (validated match) ───────────────────────────────

var NG_BYTES = [0x4e,0x00,0x65,0x00,0x77,0x00,0x20,0x00,
                0x47,0x00,0x61,0x00,0x6d,0x00,0x65,0x00];
var NG_PATTERN = '4e 00 65 00 77 00 20 00 47 00 61 00 6d 00 65 00';

function validateHit(addr) {
    try {
        var b = new Uint8Array(addr.readByteArray(NG_BYTES.length));
        for (var i = 0; i < NG_BYTES.length; i++) {
            if (b[i] !== NG_BYTES[i]) return false;
        }
        return true;
    } catch(e) { return false; }
}

// ── String at address (for logging) ──────────────────────────────────────────

function readUtf16(addr, maxChars) {
    try {
        var b = new Uint8Array(addr.readByteArray(maxChars * 2));
        var s = '';
        for (var i = 0; i + 1 < b.length; i += 2) {
            var cp = b[i] | (b[i+1] << 8);
            if (cp === 0 || cp < 0x20 || cp > 0xD7FF) break;
            s += String.fromCharCode(cp);
        }
        return s;
    } catch(e) { return ''; }
}

// ── Scan heap for validated "New Game" ───────────────────────────────────────

function findStringAddresses() {
    var hits = [];
    var ranges = [];
    Process.enumerateRanges('r--').forEach(function(r) { ranges.push(r); });
    Process.enumerateRanges('rw-').forEach(function(r) { ranges.push(r); });

    ranges.forEach(function(r) {
        if (moduleAt(r.base)) return;       // skip module pages
        try {
            Memory.scanSync(r.base, r.size, NG_PATTERN).forEach(function(h) {
                if (validateHit(h.address)) hits.push(h.address);
            });
        } catch(e) {}
    });
    return hits;
}

// ── Arm the watchpoint (called once we have addresses) ───────────────────────

var monitorArmed = false;

function armMonitor(addrs) {
    if (monitorArmed) return;
    monitorArmed = true;

    // Build unique page set (page = 4096 bytes)
    var pageMap = {};
    addrs.forEach(function(a) {
        var v = a.toInt32() >>> 0;
        var pageBase = ptr(v & ~0xFFF);
        pageMap[pageBase.toString()] = pageBase;
    });

    var watchRanges = [];
    Object.keys(pageMap).forEach(function(k) {
        watchRanges.push({ base: pageMap[k], size: 4096 });
    });

    send({
        type: 'watching',
        addrs: addrs.map(function(a) { return a.toString(); }),
        pages: watchRanges.map(function(r) { return r.base.toString(); })
    });

    var seen      = {};
    var uniqCount = 0;
    var MAX_UNIQ  = 20;

    MemoryAccessMonitor.enable(watchRanges, {
        onAccess: function(details) {
            var key = details.from.toString();
            if (seen[key]) return;
            seen[key] = true;
            uniqCount++;

            var ctx  = details.context;
            var from = details.from;
            var mod  = Process.findModuleByAddress(from);
            var loc  = mod
                ? mod.name + '+0x' + from.sub(mod.base).toString(16)
                : from.toString();

            // What string is near the accessed address?
            var snippet = readUtf16(details.address, 20);

            // Backtrace
            var frames = [];
            try {
                Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, 10)
                    .forEach(function(a) {
                        var m = Process.findModuleByAddress(a);
                        frames.push(m
                            ? m.name + '+0x' + a.sub(m.base).toString(16)
                            : a.toString());
                    });
            } catch(e) {}

            var regDump = ['eax','ebx','ecx','edx','esi','edi','ebp','esp']
                .map(function(r) { return r.toUpperCase() + '=' + ctx[r]; })
                .join('  ');

            send({
                type: 'access',
                n: uniqCount,
                op: details.operation,
                from: from.toString(),
                loc: loc,
                addr: details.address.toString(),
                snippet: snippet,
                reg_dump: regDump,
                frames: frames
            });

            if (uniqCount >= MAX_UNIQ) {
                MemoryAccessMonitor.disable();
                send({ type: 'done', msg: 'MAX_UNIQ reached, monitor disabled.' });
            }
        }
    });
}

// ── Initial scan + retry loop ─────────────────────────────────────────────────

function tryScan() {
    var addrs = findStringAddresses();
    if (addrs.length > 0) {
        armMonitor(addrs);
    } else {
        send({ type: 'retry', msg: '"New Game" not found in heap yet — retrying in 2 s. Navigate to title screen.' });
        setTimeout(tryScan, 2000);
    }
}

setTimeout(tryScan, 400);

send({ type: 'ready' });

})();
"""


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
        print("[READY] Initial scan fires in 400 ms.\n"
              "Be on the TITLE SCREEN so 'New Game' is in memory.\n"
              "Navigate menus after [WATCHING] appears.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")
        stop_event.set()

    elif t == 'retry':
        print(f"[~] {p['msg']}")

    elif t == 'watching':
        print(f"\n[WATCHING] Found 'New Game' at: {', '.join(p['addrs'])}")
        print(f"           Monitoring page(s): {', '.join(p['pages'])}")
        print(f"           Navigate menus now — each unique caller appears as [ACCESS].\n")

    elif t == 'access':
        n   = p['n']
        op  = p['op'].upper()
        print(f"\n{'='*70}")
        print(f"[ACCESS #{n}]  {op}  from {p['loc']}  ({p['from']})")
        print(f"  Accessed addr: {p['addr']}  string near: {p['snippet']!r}")
        print(f"  {p['reg_dump']}")
        if p.get('frames'):
            print(f"  Backtrace:")
            for i, f in enumerate(p['frames']):
                print(f"    [{i:2d}] {f}")

    elif t == 'done':
        print(f"\n[DONE] {p['msg']}")
        stop_event.set()


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 20_watchpoint.py <PID>")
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

    script = session.create_script(FRIDA_SCRIPT)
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
