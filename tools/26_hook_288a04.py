"""
Tool 26: Hook fn=0x288a04 (text render dispatcher, 2 frames above fn=0x001d33c0).

From tool 25 backtrace both render chains share:
  CHAIN #1: 0x28a58e -> 0x1d33c0 (6-glyph block)
  CHAIN #2: 0x28b6cb -> 0x1d33c0 (19-glyph block)
  Both: ... -> 0x288a04 -> [above callers] -> 0x1d33c0

0x288a04 is 2 levels above the glyph dispatcher — it should still have
the string source (or a pointer to it) in registers or on its stack.

Strategy:
  - Hook fn=0x288a04 at entry.
  - Capture all registers.
  - For each register that looks like a heap pointer, try reading it as:
      * A UTF-16 string directly
      * A pointer to a UTF-16 string (*reg)
      * A struct: dump first 64 bytes, scan for string pointers inside
  - Scan 4 KB of stack for printable UTF-16 strings (min 5 ASCII-range chars).
  - Only log first 5 unique ECX values (deduplicate).

Usage:
  python 26_hook_288a04.py <PID>

Navigate menus. Look for [REGS] lines showing readable strings.
"""

import sys
import time
import threading
import frida

RVA_FUNC    = 0x288a04
MAX_CALLS   = 5
GAME_MODULE = 'grandia2.exe'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var funcAddr  = gameBase.add(__RVA_FUNC__);
var callCount = 0;
var MAX       = __MAX_CALLS__;
var seenKeys  = {};

// ── Try to read a meaningful string at address p ──────────────────────────────
// Returns null if nothing readable, else { enc, text }
function tryString(p) {
    if (!p || p.isNull()) return null;
    try {
        var b = new Uint8Array(p.readByteArray(120));
        // UTF-16LE: codepoints 0x20..0x7E only, min 5 chars
        var w = '';
        for (var i = 0; i + 1 < 120; i += 2) {
            var cp = b[i] | (b[i+1] << 8);
            if (cp === 0) break;
            if (cp >= 0x20 && cp <= 0x7E) w += String.fromCharCode(cp);
            else break;
        }
        if (w.length >= 5) return { enc: 'UTF16', text: w };
        // ASCII: 0x20..0x7E only, min 5 chars
        var a = '';
        for (var i = 0; i < 60; i++) {
            if (b[i] === 0) break;
            if (b[i] >= 0x20 && b[i] <= 0x7E) a += String.fromCharCode(b[i]);
            else break;
        }
        if (a.length >= 5) return { enc: 'ASCII', text: a };
    } catch(e) {}
    return null;
}

// ── Scan a memory block for readable strings ─────────────────────────────────
function scanStrings(base, nBytes, minLen) {
    var results = [];
    try {
        var b = new Uint8Array(base.readByteArray(nBytes));
        // UTF-16LE: codepoints 0x20..0x7E
        var w = '', ws = -1;
        for (var i = 0; i + 1 <= nBytes; i += 2) {
            var cp = (i + 1 < nBytes) ? (b[i] | (b[i+1] << 8)) : 0;
            if (cp >= 0x20 && cp <= 0x7E) { if (!w) ws = i; w += String.fromCharCode(cp); }
            else { if (w.length >= minLen) results.push({ off: ws, enc: 'UTF16', s: w }); w = ''; }
        }
        if (w.length >= minLen) results.push({ off: ws, enc: 'UTF16', s: w });
        // ASCII
        var a = '', as_ = -1;
        for (var i = 0; i < nBytes; i++) {
            var c = b[i];
            if (c >= 0x20 && c <= 0x7E) { if (!a) as_ = i; a += String.fromCharCode(c); }
            else { if (a.length >= minLen) results.push({ off: as_, enc: 'ASCII', s: a }); a = ''; }
        }
        if (a.length >= minLen) results.push({ off: as_, enc: 'ASCII', s: a });
    } catch(e) {}
    return results;
}

// ── Check a register value for string content ─────────────────────────────────
function probeReg(name, val) {
    var findings = [];
    if (val.isNull()) return findings;
    var v = val.toInt32() >>> 0;
    if (v < 0x10000 || v > 0x7F000000) return findings;  // skip tiny/kernel addrs

    // Direct string
    var s = tryString(val);
    if (s) findings.push({ reg: name, via: 'direct', enc: s.enc, text: s.text });

    // One deref: *val as string
    try {
        var inner = val.readPointer();
        if (!inner.isNull()) {
            var s2 = tryString(inner);
            if (s2) findings.push({ reg: name, via: '*' + name, ptr: inner.toString(),
                                     enc: s2.enc, text: s2.text });
        }
    } catch(e) {}

    // Scan 64 bytes of val for string pointers
    try {
        var b = new Uint8Array(val.readByteArray(64));
        for (var i = 0; i + 3 < 64; i += 4) {
            var dw = (b[i] | (b[i+1]<<8) | (b[i+2]<<16) | (b[i+3]<<24)) >>> 0;
            if (dw < 0x10000 || dw > 0x7F000000) continue;
            var pp = ptr(dw);
            var s3 = tryString(pp);
            if (s3) findings.push({ reg: name, via: name + '[0x' + (i).toString(16) + ']',
                                     ptr: pp.toString(), enc: s3.enc, text: s3.text });
        }
    } catch(e) {}

    return findings;
}

// ── Hook ─────────────────────────────────────────────────────────────────────

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        callCount++;
        if (callCount > MAX) return;

        var ctx = this.context;
        var key = ctx.ecx.toString() + '_' + callCount;
        if (seenKeys[key]) return;
        seenKeys[key] = true;

        var regs = { eax: ctx.eax, ebx: ctx.ebx, ecx: ctx.ecx, edx: ctx.edx,
                     esi: ctx.esi, edi: ctx.edi, ebp: ctx.ebp };

        // Probe each register
        var regFindings = [];
        Object.keys(regs).forEach(function(r) {
            probeReg(r, regs[r]).forEach(function(f) { regFindings.push(f); });
        });

        // Also probe args[0..3] (stack args)
        for (var i = 0; i < 4; i++) {
            try {
                probeReg('arg' + i, args[i]).forEach(function(f) { regFindings.push(f); });
            } catch(e) {}
        }

        // Stack scan (4 KB, min 5 printable chars)
        var stackStrs = scanStrings(ctx.esp, 4096, 5);

        var regDump = Object.keys(regs).map(function(r) {
            return r.toUpperCase() + '=' + regs[r];
        }).join('  ');

        send({ type: 'hit', n: callCount,
               reg_dump: regDump,
               findings: regFindings,
               stack_strs: stackStrs });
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
        print("[READY] fn=0x288a04 hooked. Navigate menus — hits will appear.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'hit':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[HIT #{n}]  fn=0x288a04")
        print(f"  {p['reg_dump']}")

        findings = p.get('findings', [])
        if findings:
            print(f"\n  [STRINGS via registers/args]:")
            for f in findings:
                ptr_s = f'  ptr={f["ptr"]}' if 'ptr' in f else ''
                print(f"    {f['via']:20s} [{f['enc']}] {f['text']!r}{ptr_s}")
        else:
            print(f"\n  [STRINGS] No readable strings found via registers.")

        stk = [s for s in p.get('stack_strs', [])
               if s['enc'] == 'UTF16' or len(s['s']) >= 6]
        if stk:
            print(f"\n  [STACK strings (min 5 printable chars)]:")
            for s in stk[:30]:
                print(f"    {s['enc']} off=0x{s['off']:04x}: {s['s']!r}")
        else:
            print(f"\n  [STACK] No clean strings on stack.")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 26_hook_288a04.py <PID>")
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
