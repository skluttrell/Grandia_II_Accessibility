"""
Tool 15: Watch the static glyph buffer at RVA 0x2B800C for writes.

Background
----------
Tool 14 identified that fn=0x00254900 reads from a static buffer in grandia2.exe's
data section at absolute address 0x34800c (RVA 0x2B800C, gameBase=0x00090000).
That buffer holds (pointer, count) pairs describing pre-processed glyph arrays —
the text string was already converted to glyphs before fn=0x00254900 runs.

This tool watches that buffer for WRITES. Any function that WRITES into the glyph
buffer is the text-to-glyph converter, and its call stack will lead us to the
function that received the original text string as an argument.

Also does a one-time memory scan for English text strings ("New Game", "Continue",
etc.) to find where Grandia II stores its source text in memory, regardless of
what the glyph pipeline looks like.

Usage:
  python 15_watch_glyph_buf.py <PID>

Then navigate to a new menu screen or trigger new dialogue.

Output:
  [STRING FOUND] — scan found a known text string in memory.
  [WRITE] — something wrote to the glyph buffer; call stack printed.
  [READ]  — something read from the buffer (less interesting but logged).
"""

import sys
import time
import threading
import frida

# Known English title-screen / menu strings in Grandia II.
# We scan for these in ASCII and UTF-16LE to find where text lives in memory.
SCAN_STRINGS = [
    "New Game",
    "Continue",
    "Load Game",
    "Options",
    "Quit",
    "Gallery",
    "Ryudo",
    "Millenia",
    "Elena",
    "Grandia",
]

# The static glyph buffer address (absolute) from tool 14.
# gameBase=0x00090000 was inferred from comparing absolute return addresses
# on the stack with known RVAs from the verified stack walk.
GLYPH_BUF_ABS = 0x34800c
GLYPH_BUF_SIZE = 256   # watch this many bytes

FRIDA_SCRIPT_TEMPLATE = r"""
'use strict';

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); }
else {

var gameBase = gameModule.base;

// ── Infer gameBase from known RVA ─────────────────────────────────────────────
// We know fn=0x0028b6cb (absolute) has RVA ~0x0028b6cb from the verified stack.
// But gameBase could differ between sessions. Use the module base directly.

send({ type: 'info', msg: 'gameBase=' + gameBase.toString() +
       '  gameModule.size=0x' + gameModule.size.toString(16) });

// ── One-time memory scan for known English strings ────────────────────────────
var SCAN_TARGETS = __SCAN_TARGETS__;

function scanFor(str, enc) {
    var bytes;
    if (enc === 'ascii') {
        bytes = [];
        for (var i = 0; i < str.length; i++) bytes.push(str.charCodeAt(i));
    } else {
        bytes = [];
        for (var i = 0; i < str.length; i++) {
            bytes.push(str.charCodeAt(i) & 0xFF);
            bytes.push(0);
        }
    }
    var pattern = bytes.map(function(b) { return ('00' + b.toString(16)).slice(-2); }).join(' ');

    var ranges = Process.enumerateRanges('r--').concat(Process.enumerateRanges('rw-'));
    ranges.forEach(function(r) {
        try {
            var hits = Memory.scanSync(r.base, r.size, pattern);
            hits.forEach(function(h) {
                var mod = Process.findModuleByAddress(h.address);
                var loc = mod ? mod.name + '+0x' + h.address.sub(mod.base).toString(16) :
                                h.address.toString();
                send({ type: 'string_found', str: str, enc: enc,
                       addr: h.address.toString(), loc: loc });
            });
        } catch(e) {}
    });
}

setTimeout(function() {
    send({ type: 'info', msg: 'Scanning for ' + SCAN_TARGETS.length +
           ' known text strings (ASCII + UTF-16)...' });
    SCAN_TARGETS.forEach(function(s) {
        scanFor(s, 'ascii');
        scanFor(s, 'utf16');
    });
    send({ type: 'scan_done' });
}, 500);

// ── Glyph-buffer write watcher ────────────────────────────────────────────────
// Watch GLYPH_BUF_SIZE bytes starting at GLYPH_BUF_ABS for reads/writes.
// The address is absolute (not relative to gameBase) because it was read
// from the stack as a raw value.

var GLYPH_BUF_ABS = ptr(__GLYPH_BUF_ABS__);
var GLYPH_BUF_END = GLYPH_BUF_ABS.add(__GLYPH_BUF_SIZE__);

// Align to page.
var PAGE_MASK = 0xFFF;
var pageBase  = ptr(GLYPH_BUF_ABS.toUInt32() & ~PAGE_MASK);

send({ type: 'info', msg: 'Watching glyph buffer: ' + GLYPH_BUF_ABS +
       ' .. ' + GLYPH_BUF_END + '  (page ' + pageBase + ')' });

var writeCount = 0;
var readCount  = 0;
var lastCaller = null;

function arm() {
    try {
        MemoryAccessMonitor.enable([{ base: pageBase, size: 0x1000 }], {
            onAccess: function(details) {
                var op   = details.operation;
                var addr = details.address;
                var from = details.from;

                // Re-arm immediately so we don't miss subsequent accesses.
                try { arm(); } catch(e) {}

                // Filter: only care about accesses within the glyph buffer.
                if (addr.compare(GLYPH_BUF_ABS) < 0 ||
                    addr.compare(GLYPH_BUF_END) >= 0) return;

                if (op === 'write') {
                    writeCount++;
                    var n = writeCount;
                    if (n > 20) return;   // cap at 20 distinct events

                    var mod = Process.findModuleByAddress(from);
                    var callerStr = mod ? mod.name + '+0x' +
                                         from.sub(mod.base).toString(16) :
                                         from.toString();

                    // Deduplicate same caller.
                    if (callerStr === lastCaller) return;
                    lastCaller = callerStr;

                    // Capture call stack.
                    var frames = [];
                    try {
                        var bt = Thread.backtrace(details.context, Backtracer.ACCURATE);
                        bt.forEach(function(a) {
                            var m = Process.findModuleByAddress(a);
                            frames.push(m ? m.name + '+0x' + a.sub(m.base).toString(16) :
                                           a.toString());
                        });
                    } catch(e) { frames = ['(backtrace failed: ' + e.message + ')']; }

                    // Read the current value at the written address.
                    var newVal = '?';
                    try { newVal = '0x' + addr.readU32().toString(16); } catch(e) {}

                    // Dump the glyph buffer (first 64 bytes).
                    var bufHex = '?';
                    try {
                        var buf = GLYPH_BUF_ABS.readByteArray(64);
                        var bytes = new Uint8Array(buf);
                        bufHex = Array.from(bytes).map(function(b) {
                            return ('00' + b.toString(16)).slice(-2);
                        }).join(' ');
                    } catch(e) {}

                    // Dump callee-saved registers (what was in use when write happened).
                    var regs = {};
                    try {
                        regs.eax = details.context.eax.toString();
                        regs.ecx = details.context.ecx.toString();
                        regs.edx = details.context.edx.toString();
                        regs.ebx = details.context.ebx.toString();
                        regs.esi = details.context.esi.toString();
                        regs.edi = details.context.edi.toString();
                        regs.esp = details.context.esp.toString();
                        regs.ebp = details.context.ebp.toString();
                    } catch(e) {}

                    send({ type: 'write', n: n,
                           addr: addr.toString(), offset: addr.sub(GLYPH_BUF_ABS).toUInt32(),
                           caller: callerStr, new_val: newVal,
                           buf_hex: bufHex, regs: regs, frames: frames });
                }
            }
        });
    } catch(e) {
        send({ type: 'warn', msg: 'MemoryAccessMonitor arm failed: ' + e.message });
    }
}

setTimeout(function() { arm(); }, 1500);

send({ type: 'ready' });

} // end if gameModule
"""

def make_script():
    scan_targets_js = '[' + ', '.join(repr(s) for s in SCAN_STRINGS) + ']'
    return (FRIDA_SCRIPT_TEMPLATE
            .replace('__SCAN_TARGETS__', scan_targets_js)
            .replace('__GLYPH_BUF_ABS__', hex(GLYPH_BUF_ABS))
            .replace('__GLYPH_BUF_SIZE__', str(GLYPH_BUF_SIZE)))


# ── Python side ───────────────────────────────────────────────────────────────

stop_event = threading.Event()


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("[READY] Memory scan queued. Glyph buffer watch arms in 1.5s.\n")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'error':
            print(f"[!] {p['msg']}")

        elif t == 'warn':
            print(f"[?] {p['msg']}")

        elif t == 'scan_done':
            print("[i] String scan complete.\n")

        elif t == 'string_found':
            print(f"[STRING FOUND] {p['str']!r}  enc={p['enc']}"
                  f"  addr={p['addr']}  loc={p['loc']}")

        elif t == 'write':
            n = p['n']
            regs = p.get('regs', {})
            print(f"\n{'='*70}")
            print(f"[WRITE #{n}]  addr={p['addr']}  +0x{p['offset']:02x} in glyph buf"
                  f"  new_val={p['new_val']}")
            print(f"  caller={p['caller']}")
            if regs:
                print(f"  EAX={regs.get('eax')}  ECX={regs.get('ecx')}"
                      f"  EDX={regs.get('edx')}  EBX={regs.get('ebx')}")
                print(f"  ESI={regs.get('esi')}  EDI={regs.get('edi')}"
                      f"  ESP={regs.get('esp')}  EBP={regs.get('ebp')}")
            print(f"  Glyph buf (first 64 bytes): {p['buf_hex']}")
            frames = p.get('frames', [])
            if frames:
                print("  Call stack:")
                for i, f in enumerate(frames[:12]):
                    print(f"    [{i:2d}] {f}")

    elif message['type'] == 'error':
        print(f"[Frida error] {message.get('stack', message)}")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 15_watch_glyph_buf.py <PID>")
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
