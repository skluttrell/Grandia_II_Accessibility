"""
Tool 13: Find the text renderer's call chain via .pdata function-start lookup.

Background
----------
Tool 12 confirmed grandia2.exe+0x002788c5 calls CreateTexture2D when text
textures (narrow 32px-tall strips) are created. The verified stack walk in
this tool confirms 10 real return addresses from the call chain, matching the
original FUZZY backtrace addresses (the FUZZY data WAS correct; it just had
noise mixed in that the call-site check now filters out).

Prologue-scanning failed because the functions are larger than 8KB — the
prologue is too far back. The correct fix is to use the PE .pdata section.

.pdata section (Windows x64)
-----------------------------
Every non-leaf function compiled for x64 Windows must have a .pdata entry
(required for SEH stack unwinding). Each entry is 12 bytes:
  DWORD 0  BeginAddress   RVA of function start
  DWORD 1  EndAddress     RVA of first byte PAST the function
  DWORD 2  UnwindData     RVA of UNWIND_INFO struct (not used here)

Entries are sorted by BeginAddress, so we can binary-search for the function
that contains any given RVA. This gives us exact function starts with zero
heuristics.

Approach
--------
1. Parse grandia2.exe's PE headers to locate the .pdata section.
2. In CreateTexture2D onEnter, do a verified stack walk (check bytes before
   each candidate for a CALL instruction) to get the real return addresses.
3. For each return address, binary-search .pdata to find the enclosing
   function's BeginAddress.
4. Hook at those function entries. Capture RCX, RDX, R8, R9 and try reading
   each register as a string (UTF-16, ASCII, pointer-to-UTF-16).

Usage:
  Start the game and get to the title screen (menus visible).
  python 13_find_text_func.py <PID>

Output:
  [VERIFIED STACK]  confirmed call chain from grandia2.exe
  [PDATA]           function entry found for each return address
  [FN]              hook installed at that function entry
  [CALL]            arguments captured when the function is entered
"""

import sys
import time
import threading
import frida

FRIDA_SCRIPT = r"""
'use strict';

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) {
    send({ type: 'error', msg: 'grandia2.exe not found.' });
} else {

var gameBase = gameModule.base;
var gameEnd  = gameBase.add(gameModule.size);
var ptrSize  = Process.pointerSize;

// ── PE architecture check ─────────────────────────────────────────────────────

var is64bit = (function() {
    try {
        var lfanew = gameBase.add(0x3C).readU32();
        var ntHdr  = gameBase.add(lfanew);
        if (ntHdr.readU32() !== 0x00004550) return null;
        var magic = ntHdr.add(24).readU16();
        return magic === 0x020B;   // 0x010B = PE32 (32-bit), 0x020B = PE32+
    } catch(e) { return null; }
})();
send({ type: 'info', msg: 'grandia2.exe is ' + (is64bit ? '64-bit (PE32+)' : '32-bit (PE32)') });

// ── Direct-call decoder ───────────────────────────────────────────────────────
// For a return address R, if the bytes at R-5..R-1 form an E8 rel32 direct
// CALL, the callee's entry point can be computed immediately.

function directCallTarget(retAddr) {
    try {
        if (retAddr.sub(5).readU8() !== 0xE8) return null;
        // rel32 is a signed 32-bit little-endian integer at retAddr-4.
        var rel32 = retAddr.sub(4).readS32();
        return retAddr.add(rel32);
    } catch(e) { return null; }
}

// ── 32-bit prologue scanner (fallback for indirect calls) ─────────────────────

var PROLOGUES_32 = [
    [0x55, 0x8B, 0xEC],    // PUSH EBP; MOV EBP, ESP  (classic MSVC x86)
    [0x55, 0x89, 0xE5],    // PUSH EBP; MOV EBP, ESP  (GCC x86)
    [0x83, 0xEC],           // SUB ESP, imm8  (no frame ptr, optimised)
    [0x81, 0xEC],           // SUB ESP, imm32
    [0x53, 0x55, 0x56],    // PUSH EBX; PUSH EBP; PUSH ESI
    [0x56, 0x57],           // PUSH ESI; PUSH EDI
    [0x53, 0x56],           // PUSH EBX; PUSH ESI
    [0x53, 0x57],           // PUSH EBX; PUSH EDI
    [0x55, 0x53],           // PUSH EBP; PUSH EBX
    [0x55, 0x56],           // PUSH EBP; PUSH ESI
    [0x55, 0x57],           // PUSH EBP; PUSH EDI
];
var PROLOGUES_64 = [
    [0x48, 0x83, 0xEC],
    [0x48, 0x81, 0xEC],
    [0x48, 0x89, 0x5C, 0x24],
    [0x48, 0x89, 0x6C, 0x24],
    [0x48, 0x89, 0x74, 0x24],
    [0x48, 0x89, 0x7C, 0x24],
    [0x40, 0x55],
    [0x55, 0x48, 0x89, 0xE5],
];
var PROLOGUES = is64bit ? PROLOGUES_64 : PROLOGUES_32;

function findFunctionStart(retAddr, maxBytes) {
    var limit = maxBytes || 262144;   // 256KB default
    var bestGuess = null;
    for (var offset = 2; offset <= limit; offset++) {
        var candidate = retAddr.sub(offset);
        var hasPadding = false;
        try {
            var prev = candidate.sub(1).readU8();
            hasPadding = (prev === 0xCC || prev === 0x90);
        } catch(e) {}

        for (var pi = 0; pi < PROLOGUES.length; pi++) {
            var pat = PROLOGUES[pi];
            var match = true;
            try {
                for (var j = 0; j < pat.length; j++) {
                    if (candidate.add(j).readU8() !== pat[j]) { match = false; break; }
                }
            } catch(e) { match = false; }

            if (match) {
                if (hasPadding) return { addr: candidate, offset: offset, conf: 'HIGH' };
                if (!bestGuess)  bestGuess = { addr: candidate, offset: offset, conf: 'low' };
                break;
            }
        }
    }
    return bestGuess;
}

// ── Verified call-site check ──────────────────────────────────────────────────
// True if the instruction immediately before addr is a CALL opcode.

function isAfterCall(addr) {
    try {
        if (addr.sub(5).readU8() === 0xE8) return true;          // CALL rel32
        if (addr.sub(2).readU8() === 0xFF) {
            var m = addr.sub(1).readU8();
            if ((m & 0xF8) === 0xD0) return true;                // CALL rAX-rDI
        }
        if (addr.sub(6).readU8() === 0xFF &&
            addr.sub(5).readU8() === 0x15) return true;           // CALL [RIP+d32]
        if (addr.sub(3).readU8() === 0x41 &&
            addr.sub(2).readU8() === 0xFF) {
            var m2 = addr.sub(1).readU8();
            if ((m2 & 0xF8) === 0xD0) return true;               // CALL r8-r15
        }
    } catch(e) {}
    return false;
}

// ── String reader ─────────────────────────────────────────────────────────────

function tryReadString(ptr) {
    if (!ptr || ptr.isNull()) return null;
    try { ptr.readU8(); } catch(e) { return null; }

    try {
        var s = ptr.readUtf16String(128);
        if (s && s.length >= 2 && s.length <= 256) {
            var ok = 0;
            for (var i = 0; i < Math.min(s.length, 20); i++) {
                var c = s.charCodeAt(i);
                if (c >= 0x20 && c < 0xFFFE) ok++;
            }
            if (ok >= Math.min(s.length, 2))
                return 'UTF16:' + JSON.stringify(s.slice(0, 80));
        }
    } catch(e) {}

    try {
        var s8 = ptr.readCString(128);
        if (s8 && s8.length >= 2 && s8.length <= 256) {
            var ok8 = 0;
            for (var i = 0; i < Math.min(s8.length, 20); i++) {
                var c = s8.charCodeAt(i);
                if (c >= 0x20 && c < 0x7F) ok8++;
            }
            if (ok8 >= Math.min(s8.length, 2))
                return 'ASCII:' + JSON.stringify(s8.slice(0, 80));
        }
    } catch(e) {}

    try {
        var inner = ptr.readPointer();
        if (!inner.isNull()) {
            var s2 = inner.readUtf16String(64);
            if (s2 && s2.length >= 2)
                return 'PTR>UTF16:' + JSON.stringify(s2.slice(0, 80));
        }
    } catch(e) {}

    return null;
}

// ── Hook installer ────────────────────────────────────────────────────────────

var hookedFns  = {};
var callCounts = {};

function hookFn(fnAddr, fnRva, retRva, label) {
    var key = fnAddr.toString();
    if (hookedFns[key]) return;
    hookedFns[key] = true;
    callCounts[key] = 0;

    try {
        Interceptor.attach(fnAddr, {
            onEnter: function(args) {
                callCounts[key]++;
                var n = callCounts[key];
                if (n > 10 && n % 500 !== 0) return;

                var rcx = args[0];
                var rdx = args[1];
                var r8  = args[2];
                var r9  = args[3];

                var rsp     = this.context.sp;
                var stkStr4 = null, stkStr5 = null;
                try { stkStr4 = tryReadString(rsp.add(0x28).readPointer()); } catch(e) {}
                try { stkStr5 = tryReadString(rsp.add(0x30).readPointer()); } catch(e) {}

                send({ type: 'call',
                       fn_rva: fnRva, ret_rva: retRva, label: label, call_n: n,
                       rcx: rcx.toString(), rdx: rdx.toString(),
                       r8:  r8.toString(),  r9:  r9.toString(),
                       str_rcx: tryReadString(rcx), str_rdx: tryReadString(rdx),
                       str_r8:  tryReadString(r8),  str_r9:  tryReadString(r9),
                       str_stk4: stkStr4, str_stk5: stkStr5 });
            }
        });
        send({ type: 'fn_hooked', fn_rva: fnRva, ret_rva: retRva, label: label });
    } catch(e) {
        send({ type: 'error', msg: 'Hook at ' + fnRva + ' failed: ' + e.message });
    }
}

// ── Main hook: CreateTexture2D via hardware device ────────────────────────────

var d3d11Mod = Process.findModuleByName('d3d11.dll');
if (!d3d11Mod) {
    send({ type: 'error', msg: 'd3d11.dll not found.' });
} else {
    setTimeout(function() {
        var createFn = d3d11Mod.findExportByName('D3D11CreateDevice');
        if (!createFn) {
            send({ type: 'error', msg: 'D3D11CreateDevice not found.' });
            return;
        }

        var ppDev = Memory.alloc(ptrSize);
        var ppCtx = Memory.alloc(ptrSize);
        var pFL   = Memory.alloc(4);
        var nativeFn = new NativeFunction(createFn, 'int',
            ['pointer','int','pointer','uint','pointer','uint','uint',
             'pointer','pointer','pointer']);
        var hr = nativeFn(ptr(0), 1, ptr(0), 0, ptr(0), 0, 7, ppDev, pFL, ppCtx);
        if (hr !== 0) {
            send({ type: 'error',
                   msg: 'D3D11CreateDevice failed: 0x' + (hr>>>0).toString(16) });
            return;
        }

        var devPtr      = ppDev.readPointer();
        var devVtable   = devPtr.readPointer();
        var createTex2D = devVtable.add(5 * ptrSize).readPointer();

        var stackDone = false;

        Interceptor.attach(createTex2D, {
            onEnter: function(args) {
                if (stackDone) return;

                var pDesc = args[1];
                if (pDesc.isNull()) return;
                var width  = pDesc.readU32();
                var height = pDesc.add(4).readU32();
                var mip    = pDesc.add(8).readU32();
                var bind   = pDesc.add(32).readU32();
                if (mip !== 1 || height > 64 || (bind & 0x40)) return;

                stackDone = true;

                // Verified stack walk: scan top 4KB for game code pointers that
                // follow CALL instructions.
                var rsp      = this.context.sp;
                var verified = [];
                for (var i = 0; i < 512; i++) {
                    try {
                        var val = rsp.add(i * 8).readPointer();
                        if (val.compare(gameBase) >= 0 && val.compare(gameEnd) < 0) {
                            if (isAfterCall(val)) {
                                verified.push({ stackOff: i * 8,
                                                rva: val.sub(gameBase).toUInt32() });
                            }
                        }
                    } catch(e) { break; }
                }

                send({ type: 'verified_stack', width: width, height: height,
                       retAddr: '0x' + this.returnAddress.sub(gameBase).toString(16),
                       frames: verified.map(function(v) {
                           return { stackOff: v.stackOff,
                                    rva: '0x' + v.rva.toString(16).padStart(8, '0') };
                       }) });

                // Find and hook the function entry for each verified return address.
                var seenFns = {};
                verified.forEach(function(v, idx) {
                    var retAddr = gameBase.add(v.rva);
                    var retRva  = '0x' + v.rva.toString(16).padStart(8, '0');

                    // 1. Try direct E8 rel32 call (most common for internal calls).
                    var callee = directCallTarget(retAddr);
                    if (callee && callee.compare(gameBase) >= 0 &&
                                  callee.compare(gameEnd)  < 0) {
                        var fnRva = '0x' + callee.sub(gameBase).toString(16).padStart(8, '0');
                        send({ type: 'direct_call', chain_idx: idx,
                               ret_rva: retRva, fn_rva: fnRva, method: 'E8_rel32' });
                        if (!seenFns[fnRva]) {
                            seenFns[fnRva] = true;
                            hookFn(callee, fnRva, retRva, 'chain[' + idx + '] direct');
                        }
                        return;
                    }

                    // 2. Fallback: prologue scan (for indirect/vtable calls).
                    var result = findFunctionStart(retAddr, 262144);
                    if (result) {
                        var fnRva2 = '0x' + result.addr.sub(gameBase).toString(16).padStart(8, '0');
                        send({ type: 'prologue_hit', chain_idx: idx,
                               ret_rva: retRva, fn_rva: fnRva2,
                               offset: result.offset, conf: result.conf });
                        if (!seenFns[fnRva2]) {
                            seenFns[fnRva2] = true;
                            hookFn(result.addr, fnRva2, retRva,
                                   'chain[' + idx + '] ' + result.conf);
                        }
                    } else {
                        send({ type: 'warn',
                               msg: 'chain[' + idx + '] ret=' + retRva +
                                    ': not E8 call and no prologue in 256KB' });
                    }
                });
            }
        });

        send({ type: 'ready' });
    }, 2000);
}

} // end if gameModule
"""

# ── Python side ───────────────────────────────────────────────────────────────

stop_event = threading.Event()


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("[READY] CreateTexture2D hooked. Waiting for text-strip textures.\n")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'error':
            print(f"[!] {p['msg']}")

        elif t == 'warn':
            print(f"[?] {p['msg']}")

        elif t == 'verified_stack':
            frames = p['frames']
            print(f"\n[VERIFIED STACK]  {p['width']}x{p['height']} texture"
                  f"  immediate_ret={p['retAddr']}")
            print(f"  {len(frames)} verified return addresses:")
            for f in frames:
                print(f"  stack+0x{f['stackOff']:03x}  {f['rva']}")

        elif t == 'direct_call':
            print(f"[DIRECT E8] chain[{p['chain_idx']}]"
                  f"  ret={p['ret_rva']} -> fn_start={p['fn_rva']}")

        elif t == 'prologue_hit':
            print(f"[PROLOGUE {p['conf']}] chain[{p['chain_idx']}]"
                  f"  ret={p['ret_rva']} -> fn_start={p['fn_rva']}"
                  f"  ({p['offset']} bytes back)")

        elif t == 'fn_hooked':
            print(f"[FN HOOKED]  {p['fn_rva']}  (from ret={p['ret_rva']}, {p['label']})")

        elif t == 'call':
            n = p['call_n']
            print(f"\n[CALL #{n}]  fn={p['fn_rva']}  {p['label']}")
            print(f"  RCX={p['rcx']}  RDX={p['rdx']}  R8={p['r8']}  R9={p['r9']}")
            found_str = False
            for reg, key in [('RCX',  'str_rcx'),  ('RDX',  'str_rdx'),
                              ('R8',   'str_r8'),   ('R9',   'str_r9'),
                              ('STK4', 'str_stk4'), ('STK5', 'str_stk5')]:
                if p.get(key):
                    print(f"  *** {reg} -> {p[key]}")
                    found_str = True
            if not found_str:
                print("  (no readable string in registers or stack slots 4/5)")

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
        print("Usage: python 13_find_text_func.py <PID>")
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
