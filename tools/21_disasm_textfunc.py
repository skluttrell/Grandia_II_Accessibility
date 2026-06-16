"""
Tool 21: Disassemble fn=0x001d33c0 to find how it accesses text data.

MemoryAccessMonitor (tool 20) produced zero hits — the string page is likely in
a read-only memory-mapped region where VirtualProtect(PAGE_GUARD) is refused.

New strategy: use Frida's Instruction.parse() (Capstone) to walk fn=0x001d33c0
and emit every instruction. We look for:
  [MEM]  reads via non-stack registers (e.g. mov eax,[ecx+0x10]) — object fields
  [GLB]  reads from a hard-coded address (e.g. mov eax,[0x6c70000]) — global ptr
  [CALL] direct/indirect call targets — sub-functions that might fetch the string
  [RET]  end of function body

No game state needed — this works from any screen.

Usage:
  python 21_disasm_textfunc.py <PID>

Output is written to disasm_001d33c0.txt in the current directory as well as
printed to the terminal (abbreviated for [MEM]/[GLB]/[CALL] focus).
"""

import sys
import time
import threading
import frida

RVA_TARGET  = 0x001d33c0
MAX_INSTRS  = 500
GAME_MODULE = 'grandia2.exe'
OUT_FILE    = 'disasm_001d33c0.txt'

FRIDA_SCRIPT = r"""
'use strict';
(function () {

var gameModule = Process.findModuleByName('grandia2.exe');
if (!gameModule) { send({ type: 'error', msg: 'grandia2.exe not found' }); return; }

var gameBase = gameModule.base;
var gameEnd  = gameBase.add(gameModule.size);
send({ type: 'info', msg: 'gameBase=' + gameBase + '  size=0x' + gameModule.size.toString(16) });

var target = gameBase.add(__RVA_TARGET__);
var MAX    = __MAX_INSTRS__;

// Walk instructions from target. Stop at RET or after MAX instructions.
// For conditional jumps and calls, keep walking the fall-through path.
// We do a simple linear walk (not a full CFG) — enough to see the main body.

var instrs  = [];
var cur     = target;
var done    = false;

for (var i = 0; i < MAX && !done; i++) {
    try {
        var ins   = Instruction.parse(cur);
        var mnem  = ins.mnemonic;
        var ops   = ins.opStr;
        var sz    = ins.size;
        var addrS = cur.toString();

        var tag = '';

        // Memory access: operand contains '[' but not '[esp' or '[ebp'
        if (ops.indexOf('[') !== -1) {
            var stackRef = ops.indexOf('[esp') !== -1 || ops.indexOf('[ebp') !== -1;
            // Detect hard-coded global address: '[0x...' pattern
            var globalRef = /\[0x[0-9a-f]+\]/i.test(ops);
            if (globalRef) {
                tag = 'GLB';
            } else if (!stackRef) {
                tag = 'MEM';
            }
        }

        if (mnem === 'call') tag = 'CALL';
        if (mnem === 'ret' || mnem === 'retn') { tag = 'RET'; done = true; }

        // Resolve call target for direct calls
        var callDest = null;
        if (mnem === 'call') {
            // Direct call: operand is like '0x1d33c0' (absolute) or relative imm
            var m = ops.match(/^(0x[0-9a-f]+)$/i);
            if (m) {
                var destAddr = ptr(m[1]);
                var mod = Process.findModuleByAddress(destAddr);
                if (mod) {
                    callDest = mod.name + '+0x' + destAddr.sub(mod.base).toString(16);
                } else {
                    callDest = destAddr.toString();
                }
            }
        }

        instrs.push({
            a: addrS,
            m: mnem,
            o: ops,
            s: sz,
            tag: tag,
            cd: callDest
        });

        cur = ins.next;
    } catch (e) {
        instrs.push({ a: cur.toString(), err: e.message });
        done = true;
    }
}

send({ type: 'disasm', base: gameBase.toString(), target: target.toString(),
       instrs: instrs });

})();
"""


def make_script():
    return (FRIDA_SCRIPT
            .replace('__RVA_TARGET__', hex(RVA_TARGET))
            .replace('__MAX_INSTRS__', str(MAX_INSTRS)))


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

    if t == 'info':
        print(f"[i] {p['msg']}")

    elif t == 'error':
        print(f"[!] {p['msg']}")
        stop_event.set()

    elif t == 'disasm':
        instrs  = p['instrs']
        base    = p['base']
        target  = p['target']

        lines = []
        highlights = []

        for ins in instrs:
            if 'err' in ins:
                line = f"  {ins['a']}  *** parse error: {ins['err']} ***"
                lines.append(line)
                highlights.append(line)
                break

            # Compute RVA relative to gameBase
            try:
                rva = int(ins['a'], 16) - int(base, 16)
                rva_s = f'0x{rva:08x}'
            except Exception:
                rva_s = '????????'

            tag = ins.get('tag', '')
            cd  = ins.get('cd') or ''
            cd_s = f'  -> {cd}' if cd else ''

            line = f"  {ins['a']} ({rva_s})  {ins['m']:<8s} {ins['o']}{cd_s}"
            if tag:
                line = f"[{tag:<4s}] {line}"
            else:
                line = f"       {line}"
            lines.append(line)
            if tag:
                highlights.append(line)

        # Write full disassembly to file
        with open(OUT_FILE, 'w', encoding='utf-8') as f:
            f.write(f"Disassembly of grandia2.exe fn=0x001d33c0\n")
            f.write(f"gameBase={base}  target={target}\n")
            f.write(f"{'='*72}\n")
            for l in lines:
                f.write(l + '\n')

        print(f"\n[DISASM] {len(instrs)} instructions walked.")
        print(f"Full output written to: {OUT_FILE}")
        print(f"\n--- Highlighted lines ([MEM] [GLB] [CALL] [RET]) ---\n")
        for l in highlights:
            print(l)

        stop_event.set()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 21_disasm_textfunc.py <PID>")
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

    print("Press Enter to stop early.\n")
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


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


if __name__ == '__main__':
    main()
