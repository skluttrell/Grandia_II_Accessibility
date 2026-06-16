"""
Tool 22: Disassemble fn=0x254900 + live hook to expose glyph struct.

From tool 21 disassembly of fn=0x001d33c0:
  - It stores ECX ("this" glyph struct) into global g=[0x6bbb4c]
  - It calls fn=0x254900(ecx=glyph_index) for each glyph slot 0..N-1
  - fn=0x254900 is the actual glyph renderer — it reads [0x6bbb4c] to get
    the struct and uses ECX as the slot index

This tool does two things simultaneously:
  1. DISASM: Walk fn=0x254900 and emit all [MEM]/[GLB]/[CALL]/[RET] lines,
     saved to disasm_00254900.txt.
  2. HOOK: At fn=0x254900 entry, capture:
       - ECX (glyph slot index)
       - value of [0x6bbb4c] (the glyph struct pointer)
       - hex dump of first 128 bytes of the struct
       - all registers
     Print every UNIQUE struct pointer seen (max 5), so we see the struct
     layout for different calls without flooding output.

Usage:
  python 22_disasm_254900.py <PID>

Run from any screen showing text. Look for [STRUCT] sections — each shows
128 bytes of the glyph struct.  A pointer field in that struct that lands in
a mapped/heap range is likely the string or glyph-array link we want.
"""

import sys
import time
import threading
import frida

RVA_TARGET   = 0x254900
RVA_GLOBAL   = 0x6bbb4c   # g_current_glyph_struct
MAX_INSTRS   = 600
MAX_STRUCTS  = 5
GAME_MODULE  = 'grandia2.exe'
OUT_FILE     = 'disasm_00254900.txt'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
var gameEnd  = gameBase.add(gameModule.size);
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var target    = gameBase.add(__RVA_TARGET__);
var globalPtr = ptr(__ABS_GLOBAL__);  // absolute addr from disasm session

// ── Part 1: disassemble fn=0x254900 ──────────────────────────────────────────

var instrs = [];
var cur    = target;
var done   = false;
var MAX    = __MAX_INSTRS__;

for (var i = 0; i < MAX && !done; i++) {
    try {
        var ins  = Instruction.parse(cur);
        var mnem = ins.mnemonic;
        var ops  = ins.opStr;

        var tag = '';
        if (ops.indexOf('[') !== -1) {
            var stackRef  = ops.indexOf('[esp') !== -1 || ops.indexOf('[ebp') !== -1;
            var globalRef = /\[0x[0-9a-f]+\]/i.test(ops);
            if (globalRef)       tag = 'GLB';
            else if (!stackRef)  tag = 'MEM';
        }
        if (mnem === 'call')                         tag = 'CALL';
        if (mnem === 'ret' || mnem === 'retn')       { tag = 'RET'; done = true; }

        var callDest = null;
        if (mnem === 'call') {
            var m = ops.match(/^(0x[0-9a-f]+)$/i);
            if (m) {
                var d = ptr(m[1]);
                var mod = Process.findModuleByAddress(d);
                callDest = mod
                    ? mod.name + '+0x' + d.sub(mod.base).toString(16)
                    : d.toString();
            }
        }

        instrs.push({ a: cur.toString(), m: mnem, o: ops,
                      s: ins.size, tag: tag, cd: callDest });
        cur = ins.next;
    } catch (e) {
        instrs.push({ a: cur.toString(), err: e.message });
        done = true;
    }
}

send({ type: 'disasm', base: gameBase.toString(), target: target.toString(),
       instrs: instrs });

// ── Part 2: hook fn=0x254900 ─────────────────────────────────────────────────

function hexDump(p, n) {
    var lines = [];
    try {
        var b = new Uint8Array(p.readByteArray(n));
        for (var i = 0; i < n; i += 16) {
            var hex = '', asc = '';
            for (var j = i; j < i + 16 && j < n; j++) {
                hex += ('00' + b[j].toString(16)).slice(-2) + ' ';
                asc += (b[j] >= 0x20 && b[j] < 0x7F) ? String.fromCharCode(b[j]) : '.';
            }
            lines.push(p.add(i).toString() + '  ' + hex + ' |' + asc + '|');
        }
    } catch(e) { lines.push('(read error: ' + e.message + ')'); }
    return lines;
}

// Also try to read pointer fields from struct as UTF-16 or ASCII
function sniffPtrs(p, n) {
    var hits = [];
    try {
        var b = new Uint8Array(p.readByteArray(n));
        for (var i = 0; i + 3 < n; i += 4) {
            var dw = (b[i] | (b[i+1]<<8) | (b[i+2]<<16) | (b[i+3]<<24)) >>> 0;
            if (dw < 0x10000 || dw > 0x7f000000) continue;  // skip tiny/huge
            var dp = ptr(dw);
            // try UTF-16
            var w = '';
            try {
                var db = new Uint8Array(dp.readByteArray(40));
                for (var j = 0; j + 1 < 40; j += 2) {
                    var cp = db[j] | (db[j+1] << 8);
                    if (cp === 0) break;
                    if (cp >= 0x20 && cp < 0xD800) w += String.fromCharCode(cp); else { w = ''; break; }
                }
            } catch(e) {}
            // try ASCII
            var a = '';
            if (!w) {
                try {
                    var ab = new Uint8Array(dp.readByteArray(40));
                    for (var j = 0; j < 40; j++) {
                        if (ab[j] === 0) break;
                        if (ab[j] >= 0x20 && ab[j] < 0x7F) a += String.fromCharCode(ab[j]); else break;
                    }
                } catch(e) {}
            }
            var str = w.length >= 3 ? 'UTF16:"' + w.slice(0,30) + '"'
                    : a.length >= 3 ? 'ASCII:"' + a.slice(0,30) + '"'
                    : null;
            if (str) hits.push({ off: i, ptr: dp.toString(), str: str });
        }
    } catch(e) {}
    return hits;
}

var seenStructs = {};
var structCount = 0;
var MAX_S = __MAX_STRUCTS__;

Interceptor.attach(target, {
    onEnter: function(args) {
        if (structCount >= MAX_S) return;

        var ecxVal  = this.context.ecx;   // glyph index
        var gPtr    = globalPtr;          // ptr to the global variable
        var structP;
        try { structP = gPtr.readPointer(); } catch(e) { return; }

        var key = structP.toString();
        if (seenStructs[key]) {
            // Already dumped this struct — just log the index
            send({ type: 'call_brief', ecx: ecxVal.toString(),
                   struct_ptr: structP.toString() });
            return;
        }
        seenStructs[key] = true;
        structCount++;

        var dump  = hexDump(structP, 128);
        var ptrs  = sniffPtrs(structP, 128);

        var regDump = ['eax','ebx','ecx','edx','esi','edi','ebp','esp']
            .map(function(r) { return r.toUpperCase() + '=' + this.context[r]; }, this)
            .join('  ');

        send({ type: 'struct', n: structCount,
               ecx: ecxVal.toString(),
               struct_ptr: structP.toString(),
               global_addr: gPtr.toString(),
               reg_dump: regDump,
               dump: dump,
               ptrs: ptrs });
    }
});

send({ type: 'ready' });

})();
"""


def make_script():
    return (FRIDA_SCRIPT
            .replace('__RVA_TARGET__', hex(RVA_TARGET))
            .replace('__ABS_GLOBAL__', hex(RVA_GLOBAL))  # absolute addr; matches gameBase=0x90000
            .replace('__MAX_INSTRS__', str(MAX_INSTRS))
            .replace('__MAX_STRUCTS__', str(MAX_STRUCTS)))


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
        print("[READY] Disasm done; fn=0x254900 hooked.\n"
              "Navigate menus/dialogue — [STRUCT] blocks will appear for each new glyph struct.\n")

    elif t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")

    elif t == 'disasm':
        instrs = p['instrs']
        base   = p['base']

        lines      = []
        highlights = []
        for ins in instrs:
            if 'err' in ins:
                line = f"  {ins['a']}  *** parse error: {ins['err']} ***"
                lines.append(line)
                highlights.append(line)
                break
            try:
                rva = int(ins['a'], 16) - int(base, 16)
                rva_s = f'0x{rva:08x}'
            except Exception:
                rva_s = '????????'
            tag  = ins.get('tag', '')
            cd   = f"  -> {ins['cd']}" if ins.get('cd') else ''
            line = f"  {ins['a']} ({rva_s})  {ins['m']:<8s} {ins['o']}{cd}"
            if tag:
                line = f"[{tag:<4s}] {line}"
                highlights.append(line)
            else:
                line = f"       {line}"
            lines.append(line)

        with open(OUT_FILE, 'w', encoding='utf-8') as f:
            f.write(f"Disassembly of grandia2.exe fn=0x254900\n")
            f.write(f"gameBase={base}  target={p['target']}\n")
            f.write('=' * 72 + '\n')
            for l in lines:
                f.write(l + '\n')

        print(f"[DISASM] {len(instrs)} instructions walked. Full output -> {OUT_FILE}")
        print(f"\n--- Highlighted lines ---\n")
        for l in highlights:
            print(l)
        print()

    elif t == 'call_brief':
        print(f"  [call] ecx(index)={p['ecx']}  struct={p['struct_ptr']} (already dumped)")

    elif t == 'struct':
        n = p['n']
        print(f"\n{'='*70}")
        print(f"[STRUCT #{n}]  fn=0x254900 called")
        print(f"  ECX (glyph index) = {p['ecx']}")
        print(f"  [0x6bbb4c] = {p['struct_ptr']}  (global @ {p['global_addr']})")
        print(f"  {p['reg_dump']}")
        print(f"\n  Struct hex dump (128 bytes):")
        for line in p['dump']:
            print(f"    {line}")
        ptrs = p.get('ptrs', [])
        if ptrs:
            print(f"\n  Readable string pointer(s) inside struct:")
            for h in ptrs:
                print(f"    struct+0x{h['off']:03x} -> {h['ptr']}  {h['str']}")
        else:
            print(f"\n  No readable string pointers found in struct.")


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 22_disasm_254900.py <PID>")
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
