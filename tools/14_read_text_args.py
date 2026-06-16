"""
Tool 14: Capture arguments of the text-setup function fn=0x001d33c0.

Background
----------
Tool 13 identified the call chain for text texture creation and hooked all
key function entries. fn=0x001d33c0 (RVA 0x001d33c0) is the "begin text"
function — called once when new text is prepared for display (e.g. entering
a new menu or starting a new dialogue). It was on the stack at the first
texture creation (title screen) but didn't fire again while the same screen
was shown.

fn=0x00254900 (RVA 0x00254900) is the per-frame text renderer, called
repeatedly with constant args. Its arg2=0x348014 might be a struct/object
pointer where the text string lives at some offset — we'll hex-dump it.

This tool:
  1. Hooks fn=0x001d33c0 — the prime accessibility hook candidate.
  2. Hooks fn=0x00254900 — dumps raw bytes around its constant args to find
     the actual text encoding and struct layout.
  3. Dumps full hex of any argument that's a pointer into grandia2.exe or a
     read/write heap region, so we can find the string regardless of encoding.

Usage:
  python 14_read_text_args.py <PID>

Then navigate to a NEW menu, dialogue, or screen in the game. Each time new
text is about to be displayed, fn=0x001d33c0 fires and its arguments are
printed with hex dumps. Use this to identify which argument carries the text
string and what encoding it uses.

The game is 32-bit (__thiscall calling convention):
  args[0] = ECX  = 'this' pointer
  args[1] = first stack argument
  args[2] = second stack argument
  args[3] = third stack argument
  args[4] = fourth stack argument

Note: the labels RCX/RDX/R8/R9 from tool 13 were wrong for 32-bit; this
tool uses ECX/arg1/arg2/arg3/arg4.
"""

import sys
import time
import threading
import frida

# RVAs from tool 13.
RVA_TEXT_SETUP   = 0x001d33c0   # fn called once when new text is prepared
RVA_TEXT_RENDER  = 0x00254900   # fn called per-frame to render text

FRIDA_SCRIPT = r"""
'use strict';

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); }
else {

var gameBase = gameModule.base;
var gameEnd  = gameBase.add(gameModule.size);

// ── Helpers ───────────────────────────────────────────────────────────────────

function hexDump(ptr, nBytes) {
    try {
        var buf = ptr.readByteArray(nBytes);
        if (!buf) return '(null)';
        var bytes = new Uint8Array(buf);
        var hex  = [], asc = [];
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i];
            hex.push(('00' + b.toString(16)).slice(-2));
            asc.push((b >= 0x20 && b < 0x7F) ? String.fromCharCode(b) : '.');
        }
        return hex.join(' ') + '  |' + asc.join('') + '|';
    } catch(e) { return '(unreadable: ' + e.message + ')'; }
}

// Scan a region for printable ASCII or UTF-16 sequences.
function findStrings(ptr, nBytes) {
    var result = [];
    try {
        var buf   = ptr.readByteArray(nBytes);
        var bytes = new Uint8Array(buf);
        // ASCII scan
        var run = '', startOff = -1;
        for (var i = 0; i <= bytes.length; i++) {
            var b = (i < bytes.length) ? bytes[i] : 0;
            if (b >= 0x20 && b < 0x7F) {
                if (run.length === 0) startOff = i;
                run += String.fromCharCode(b);
            } else {
                if (run.length >= 4) {
                    result.push({ off: startOff, enc: 'ASCII', str: run.slice(0, 128) });
                }
                run = '';
            }
        }
        // UTF-16LE scan
        var wrun = '', wstart = -1;
        for (var i = 0; i + 1 < bytes.length; i += 2) {
            var cp = bytes[i] | (bytes[i+1] << 8);
            if (cp >= 0x20 && cp < 0xFFFE) {
                if (wrun.length === 0) wstart = i;
                wrun += String.fromCharCode(cp);
            } else {
                if (wrun.length >= 3) {
                    result.push({ off: wstart, enc: 'UTF16', str: wrun.slice(0, 128) });
                }
                wrun = '';
            }
        }
    } catch(e) {}
    return result;
}

function describePtr(ptr, label) {
    // Read 96 bytes at ptr, hex-dump them, and scan for strings.
    var info = { label: label, addr: ptr.toString() };
    info.hex = hexDump(ptr, 96);
    info.strings = findStrings(ptr, 256);
    // Also try reading as if it's a struct: read the first 8 DWORDs and
    // treat each as a potential pointer, then recursively dump.
    info.dwords = [];
    try {
        for (var i = 0; i < 8; i++) {
            var dw = ptr.add(i * 4).readU32();
            var hex4 = ('00000000' + dw.toString(16)).slice(-8);
            var strHint = '';
            try {
                // Check if this DWORD looks like a pointer to readable text.
                var p2 = ptr.add(i * 4).readPointer();
                var s = p2.readCString(32);
                if (s && s.length >= 3) {
                    var ok = 0;
                    for (var j = 0; j < s.length; j++) {
                        var c = s.charCodeAt(j);
                        if (c >= 0x20 && c < 0x7F) ok++;
                    }
                    if (ok >= 3) strHint = ' -> ASCII: ' + JSON.stringify(s);
                }
            } catch(e) {}
            try {
                if (!strHint) {
                    var p2 = ptr.add(i * 4).readPointer();
                    var s2 = p2.readUtf16String(32);
                    if (s2 && s2.length >= 3) strHint = ' -> UTF16: ' + JSON.stringify(s2);
                }
            } catch(e) {}
            info.dwords.push('  [+0x' + (i*4).toString(16).padStart(2,'0') + '] 0x' + hex4 + strHint);
        }
    } catch(e) {}
    return info;
}

// Returns true if ptr looks like a pointer into a readable region.
function isReadablePtr(ptr) {
    try {
        ptr.readU8();
        return !ptr.isNull();
    } catch(e) { return false; }
}

// ── Function hooks ────────────────────────────────────────────────────────────

var setupCallCount  = 0;
var renderCallCount = 0;
var renderDumpDone  = false;

// Hook fn=0x001d33c0 — text setup (fires when new text is about to display).
var setupAddr = gameBase.add(0x001d33c0);
Interceptor.attach(setupAddr, {
    onEnter: function(args) {
        setupCallCount++;
        var n = setupCallCount;

        var ecx  = args[0];
        var arg1 = args[1];
        var arg2 = args[2];
        var arg3 = args[3];
        var arg4 = args[4];

        var rsp    = this.context.sp;
        var stackHex = hexDump(rsp, 80);

        // Dump each arg that looks like a readable pointer.
        var ptrDumps = [];
        [[ecx, 'ECX(this)'], [arg1, 'arg1'], [arg2, 'arg2'],
         [arg3, 'arg3'], [arg4, 'arg4']].forEach(function(pair) {
            if (isReadablePtr(pair[0])) {
                ptrDumps.push(describePtr(pair[0], pair[1]));
            }
        });

        send({ type: 'setup_call', n: n,
               ecx:  ecx.toString(),  arg1: arg1.toString(),
               arg2: arg2.toString(), arg3: arg3.toString(), arg4: arg4.toString(),
               stack_hex: stackHex, ptr_dumps: ptrDumps });
    }
});

// Hook fn=0x00254900 — per-frame text renderer (to map its arg2=0x348014 struct).
var renderAddr = gameBase.add(0x00254900);
Interceptor.attach(renderAddr, {
    onEnter: function(args) {
        renderCallCount++;
        if (renderDumpDone) return;    // dump only once
        renderDumpDone = true;

        var arg2 = args[2];   // the constant 0x348014-ish value

        var ptrDumps = [];
        [[args[0], 'ECX(this)'], [args[1], 'arg1'], [arg2, 'arg2'],
         [args[3], 'arg3']].forEach(function(pair) {
            if (isReadablePtr(pair[0])) {
                ptrDumps.push(describePtr(pair[0], pair[1]));
            }
        });

        send({ type: 'render_snapshot',
               ecx:  args[0].toString(), arg1: args[1].toString(),
               arg2: arg2.toString(),    arg3: args[3].toString(),
               ptr_dumps: ptrDumps });
    }
});

send({ type: 'ready',
       msg: 'Hooked fn=0x001d33c0 (text setup) and fn=0x00254900 (text render). ' +
            'Navigate to a new menu or dialogue to trigger the setup hook.' });

} // end if gameModule
"""

# ── Python side ───────────────────────────────────────────────────────────────

stop_event = threading.Event()


def print_ptr_dump(d, indent='  '):
    print(f"{indent}[{d['label']}] @ {d['addr']}")
    print(f"{indent}  hex: {d['hex']}")
    if d.get('dwords'):
        print(f"{indent}  struct-view (first 8 DWORDs with pointer hints):")
        for line in d['dwords']:
            print(f"{indent}  {line}")
    if d.get('strings'):
        print(f"{indent}  embedded strings:")
        for s in d['strings']:
            print(f"{indent}    off=0x{s['off']:02x} [{s['enc']}] {s['str']!r}")


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print(f"\n[READY] {p['msg']}\n")

        elif t == 'error':
            print(f"[!] {p['msg']}")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'setup_call':
            n = p['n']
            print(f"\n{'='*70}")
            print(f"[TEXT SETUP #{n}]  fn=0x001d33c0")
            print(f"  ECX={p['ecx']}  arg1={p['arg1']}  arg2={p['arg2']}"
                  f"  arg3={p['arg3']}  arg4={p['arg4']}")
            print(f"  Stack at entry (first 80 bytes):")
            print(f"    {p['stack_hex']}")
            if p.get('ptr_dumps'):
                print(f"  Argument pointer dumps:")
                for d in p['ptr_dumps']:
                    print_ptr_dump(d)

        elif t == 'render_snapshot':
            print(f"\n{'='*70}")
            print(f"[RENDER SNAPSHOT]  fn=0x00254900  (one-time struct dump)")
            print(f"  ECX={p['ecx']}  arg1={p['arg1']}  arg2={p['arg2']}  arg3={p['arg3']}")
            if p.get('ptr_dumps'):
                print(f"  Argument pointer dumps:")
                for d in p['ptr_dumps']:
                    print_ptr_dump(d)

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
        print("Usage: python 14_read_text_args.py <PID>")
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
