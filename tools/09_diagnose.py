"""
Tool 09: Frida injection diagnostic.

Answers three questions before we build any more specialised hooks:

  1. Does Frida injection work at all?
     Hooks SDL_PollEvent (the game's event loop pump — called every frame).
     If you see poll-count messages, Frida is alive.

  2. What does grandia2.exe import from SDL2, D3D11, and DXGI?
     Enumerates the Import Address Table and prints every function name.
     This tells us definitively which APIs the game uses.

  3. Which of those imported functions are actually called during gameplay?
     Hooks every imported rendering-related function and reports the first
     call from each unique caller address, with its RVA in grandia2.exe.

Usage:
  Start the game via Steam and wait for the title screen.
  Get the PID:  python 01_find_pid.py
  Then run:     python 09_diagnose.py <PID>

Open menus and walk around while it runs. Press Enter to stop.
"""

import sys
import time
import threading
import frida

FRIDA_SCRIPT = r"""
'use strict';

// ── helpers ──────────────────────────────────────────────────────────────────

function callerInfo(addr) {
    try {
        var mod = Process.findModuleByAddress(addr);
        if (mod) {
            var rva = '0x' + addr.sub(mod.base).toString(16).padStart(8, '0');
            return { key: mod.name + '+' + rva, module: mod.name, rva: rva };
        }
    } catch(e) {}
    return { key: addr.toString(), module: '?', rva: addr.toString() };
}

// ── Step 1: Confirm Frida injection by hooking SDL_PollEvent ─────────────────
//
// SDL_PollEvent is called every frame in the game's main loop (SDL_PollEvent
// or SDL_WaitEvent). If this fires, Frida is injected and hooks work.

var sdl2Mod = Process.findModuleByName('SDL2.dll');
var pollCount = 0;

if (sdl2Mod) {
    var sdl2Base = sdl2Mod.base;

    ['SDL_PollEvent', 'SDL_WaitEvent', 'SDL_WaitEventTimeout'].forEach(function(name) {
        var fn = sdl2Mod.findExportByName(name);
        if (!fn) return;
        Interceptor.attach(fn, {
            onEnter: function(args) {
                pollCount++;
                if (pollCount === 1 || pollCount % 200 === 0) {
                    send({ type: 'poll', fn: name, count: pollCount });
                }
            }
        });
        send({ type: 'info', msg: 'Hooked ' + name + ' for injection check.' });
    });

    // Also hook SDL_RenderPresent to check if SDL2 renderer is used at all.
    var presentFn = sdl2Mod.findExportByName('SDL_RenderPresent');
    if (presentFn) {
        var frameCount = 0;
        Interceptor.attach(presentFn, {
            onEnter: function(args) {
                frameCount++;
                if (frameCount === 1 || frameCount % 300 === 0) {
                    send({ type: 'sdl_present', count: frameCount });
                }
            }
        });
        send({ type: 'info', msg: 'Hooked SDL_RenderPresent. If you see sdl_present messages, SDL2 renderer is active.' });
    }
} else {
    send({ type: 'warn', msg: 'SDL2.dll not found in process at script load time.' });
}

// ── Step 2: Enumerate grandia2.exe imports ───────────────────────────────────
//
// Print every function the game imports from SDL2, D3D11, and DXGI.
// This tells us definitively which graphics and input APIs the game uses.

var gameModule = Process.getModuleByName('grandia2.exe');
if (!gameModule) {
    send({ type: 'error_msg', msg: 'grandia2.exe not found!' });
} else {
    var imports = gameModule.enumerateImports();

    var sdl2Imps  = [];
    var d3d11Imps = [];
    var dxgiImps  = [];
    var otherImps = [];

    imports.forEach(function(imp) {
        var mod = (imp.moduleName || '').toLowerCase();
        if (mod.includes('sdl2'))  sdl2Imps.push(imp.name);
        else if (mod.includes('d3d11')) d3d11Imps.push(imp.name);
        else if (mod.includes('dxgi'))  dxgiImps.push(imp.name);
        // Collect any other interesting runtime APIs
        else if (mod.includes('winmm') || mod.includes('xaudio') ||
                 mod.includes('kernel32') || mod.includes('user32')) {
            otherImps.push((imp.moduleName || '?') + '!' + imp.name);
        }
    });

    send({ type: 'imports',
           sdl2:  sdl2Imps,
           d3d11: d3d11Imps,
           dxgi:  dxgiImps,
           total: imports.length });
}

// ── Step 3: Hook all imported rendering functions and log callers ─────────────
//
// For every rendering-related function actually imported by grandia2.exe,
// install a hook and report the first call from each unique RVA in the game.
// This shows us exactly which game code calls which graphics API.

var hookedImps = {};

function hookImport(impObj) {
    if (!impObj.address || hookedImps[impObj.name]) return;
    hookedImps[impObj.name] = true;

    try {
        // impObj.address in Frida is the IAT slot (a pointer to the function).
        // Dereference it to get the actual function address.
        var fnAddr = ptr(impObj.address).readPointer();
        if (fnAddr.isNull()) return;

        Interceptor.attach(fnAddr, {
            onEnter: function(args) {
                var info = callerInfo(this.returnAddress);
                send({ type: 'import_call',
                       fn: impObj.name,
                       caller_module: info.module,
                       caller_rva: info.rva,
                       caller_key: info.key });
            }
        });
    } catch(e) {
        send({ type: 'warn', msg: 'Could not hook import ' + impObj.name + ': ' + e.message });
    }
}

// Keywords for rendering-related imports we care about
var renderKeywords = [
    'render', 'draw', 'blit', 'texture', 'present', 'swap',
    'create', 'device', 'context', 'buffer', 'shader', 'pipeline',
    'Render', 'Draw', 'Blit', 'Texture', 'Present', 'Swap',
    'Create', 'Device', 'Context', 'Buffer', 'Shader', 'Pipeline'
];

function isRenderRelated(name) {
    for (var i = 0; i < renderKeywords.length; i++) {
        if (name.indexOf(renderKeywords[i]) !== -1) return true;
    }
    return false;
}

if (gameModule) {
    var hookCount = 0;
    gameModule.enumerateImports().forEach(function(imp) {
        var mod = (imp.moduleName || '').toLowerCase();
        if ((mod.includes('sdl2') || mod.includes('d3d11') || mod.includes('dxgi')) &&
            isRenderRelated(imp.name)) {
            hookImport(imp);
            hookCount++;
        }
    });
    send({ type: 'info', msg: 'Hooked ' + hookCount + ' rendering-related imports. Open menus now.' });
}

// ── Step 4: D3D11 hardware vtable fallback (same as tool 07) ─────────────────
//
// Even if D3D11 is not in grandia2.exe's IAT (because SDL2.dll uses D3D11
// internally), the hardware vtable approach reaches the same draw functions.
// We create our own hardware D3D11 device to get the vtable, then hook it.

var d3d11Mod = Process.findModuleByName('d3d11.dll');
var ctxHooked = false;

function hookD3D11Context(ctxPtr, label) {
    if (ctxHooked) return;
    ctxHooked = true;

    var ptrSize = Process.pointerSize;
    var vtable  = ctxPtr.readPointer();

    // ID3D11DeviceContext vtable offsets (64-bit, 8 bytes per slot):
    //   [12] DrawIndexed   [13] Draw
    //   [20] DrawIndexedInstanced  [21] DrawInstanced
    var drawFns = [
        { idx: 12, name: 'DrawIndexed' },
        { idx: 13, name: 'Draw' },
        { idx: 20, name: 'DrawIndexedInstanced' },
        { idx: 21, name: 'DrawInstanced' },
    ];

    var drawCallers = {};
    var drawErrors  = 0;

    drawFns.forEach(function(entry) {
        try {
            var fn = vtable.add(entry.idx * ptrSize).readPointer();
            Interceptor.attach(fn, {
                onEnter: function(a) {
                    var info = callerInfo(this.returnAddress);
                    var key  = entry.name + '|' + info.key;
                    if (!drawCallers[key]) {
                        drawCallers[key] = 0;
                        // Report first occurrence immediately
                        send({ type: 'd3d11_draw',
                               api: entry.name,
                               caller_module: info.module,
                               caller_rva: info.rva,
                               prim_count: a[1].toInt32() });
                    }
                    drawCallers[key]++;
                }
            });
        } catch(e) {
            drawErrors++;
            send({ type: 'warn', msg: 'Could not hook D3D11 ' + entry.name + ': ' + e.message });
        }
    });

    send({ type: 'hooked', msg: 'D3D11 context hooked via ' + label +
           ' — Draw/DrawIndexed active. Draw calls will appear below.' });
}

setTimeout(function() {
    if (!d3d11Mod) {
        send({ type: 'warn', msg: 'D3D11 vtable fallback: d3d11.dll not loaded.' });
        return;
    }

    if (ctxHooked) {
        // Already hooked from a creation hook earlier
        return;
    }

    send({ type: 'info', msg: 'D3D11 creation hook did not fire. Trying hardware vtable fallback...' });

    var fn = d3d11Mod.findExportByName('D3D11CreateDevice');
    if (!fn) {
        send({ type: 'warn', msg: 'D3D11CreateDevice export not found.' });
        return;
    }

    var pSize = Process.pointerSize;
    var ppDev = Memory.alloc(pSize);
    var ppCtx = Memory.alloc(pSize);
    var pFL   = Memory.alloc(4);

    var createFn = new NativeFunction(fn, 'int',
        ['pointer','int','pointer','uint','pointer','uint','uint','pointer','pointer','pointer']);

    send({ type: 'info', msg: 'Calling D3D11CreateDevice(HARDWARE) for vtable...' });
    var hr = createFn(ptr(0), 1, ptr(0), 0, ptr(0), 0, 7, ppDev, pFL, ppCtx);

    if (hr !== 0) {
        send({ type: 'warn', msg: 'D3D11CreateDevice failed: hr=0x' + (hr >>> 0).toString(16) +
               '. This could mean no GPU is available or the game is blocking device creation.' });
        return;
    }

    send({ type: 'info', msg: 'D3D11CreateDevice(HARDWARE) succeeded. Hooking vtable...' });
    try {
        hookD3D11Context(ppCtx.readPointer(), 'hardware vtable fallback');
    } catch(e) {
        send({ type: 'error_msg', msg: 'vtable hook failed: ' + e.message });
    }
}, 2000);

// Also hook D3D11CreateDevice and D3D11CreateDeviceAndSwapChain to catch
// if/when the game (or SDL2) calls them and capture the device context.
if (d3d11Mod) {
    ['D3D11CreateDevice', 'D3D11CreateDeviceAndSwapChain'].forEach(function(fname) {
        var f = d3d11Mod.findExportByName(fname);
        if (!f) return;

        var devType = [0], ppCtxArg = [null];
        Interceptor.attach(f, {
            onEnter: function(a) {
                devType[0]  = a[1].toInt32();
                // ppImmediateContext: arg 9 for CreateDevice, 11 for CreateDeviceAndSwapChain
                ppCtxArg[0] = (fname === 'D3D11CreateDevice') ? a[9] : a[11];
                var caller  = callerInfo(this.returnAddress);
                send({ type: 'info',
                       msg: fname + ' called — DriverType=' + devType[0] +
                            ' from ' + caller.module + ' ' + caller.rva });
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0) return;
                if (devType[0] === 5 || devType[0] === 4) return; // skip WARP/SOFTWARE
                try {
                    if (!ctxHooked && ppCtxArg[0]) {
                        hookD3D11Context(ppCtxArg[0].readPointer(), fname);
                    }
                } catch(e) {
                    send({ type: 'warn', msg: 'ctxHook from ' + fname + ' failed: ' + e.message });
                }
            }
        });
        send({ type: 'info', msg: 'Watching ' + fname + ' for device creation.' });
    });
}

send({ type: 'ready' });
"""

# ── Python side ───────────────────────────────────────────────────────────────

import_callers  = {}  # fn -> set of caller_keys seen
d3d11_callers  = {}  # api -> set of caller_keys seen
data_lock = threading.Lock()


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("\n[READY] Script loaded. Frida is injected.")
            print("        You should see poll messages within 1-2 seconds if hooks work.\n")

        elif t == 'poll':
            print(f"[CHECK 1 OK] Frida hooks work — {p['fn']} fired {p['count']} times.")

        elif t == 'sdl_present':
            print(f"[SDL2 RENDERER] SDL_RenderPresent has been called {p['count']} times.")
            print("                SDL2's renderer IS being used for drawing.")

        elif t == 'imports':
            print(f"\n[CHECK 2: IMPORTS] grandia2.exe imports ({p['total']} total):")
            print(f"  SDL2.dll:   {p['sdl2'] or '(none)'}")
            print(f"  d3d11.dll:  {p['d3d11'] or '(none)'}")
            print(f"  dxgi.dll:   {p['dxgi'] or '(none)'}")
            print()

        elif t == 'hooked':
            print(f"\n[D3D11 HOOKED] {p['msg']}")
            print("               Draw calls will appear below as they occur.\n")

        elif t == 'import_call':
            fn, caller = p['fn'], p['caller_key']
            with data_lock:
                if fn not in import_callers:
                    import_callers[fn] = set()
                if caller not in import_callers[fn]:
                    import_callers[fn].add(caller)
                    print(f"[IMPORT CALL] {fn}  ← {p['caller_module']} {p['caller_rva']}")

        elif t == 'd3d11_draw':
            api, caller = p['api'], p['caller_rva']
            with data_lock:
                if api not in d3d11_callers:
                    d3d11_callers[api] = set()
                if caller not in d3d11_callers[api]:
                    d3d11_callers[api].add(caller)
                    print(f"[D3D11 DRAW] {p['api']:<24}  ← {p['caller_module']} {p['caller_rva']}"
                          f"  (prim_count={p['prim_count']})")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'warn':
            print(f"[!] {p['msg']}", file=sys.stderr)

        elif t == 'error_msg':
            print(f"[ERROR] {p['msg']}", file=sys.stderr)

    elif message['type'] == 'error':
        print(f"[Frida error] {message.get('stack', message)}", file=sys.stderr)


def input_loop(stop_event):
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    pid = int(sys.argv[1])
    print(f"Attaching to PID {pid} ...")

    try:
        session = frida.attach(pid)
    except frida.ProcessNotFoundError:
        print("Process not found. Is the game running?")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run this terminal as Administrator.")
        sys.exit(1)
    except Exception as e:
        print(f"Error attaching: {e}")
        sys.exit(1)

    print("Attached. Loading script...")
    script = session.create_script(FRIDA_SCRIPT)
    script.on('message', on_message)

    try:
        script.load()
    except Exception as e:
        print(f"Script load failed: {e}")
        sys.exit(1)

    print("Press Enter to stop.\n")

    stop_event = threading.Event()
    t = threading.Thread(target=input_loop, args=(stop_event,), daemon=True)
    t.start()

    try:
        while not stop_event.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

    print("\n--- Summary ---")
    with data_lock:
        if import_callers:
            print("Imported functions called from grandia2.exe:")
            for fn, callers in sorted(import_callers.items()):
                print(f"  {fn}")
                for c in sorted(callers):
                    print(f"    from {c}")
        else:
            print("No imported rendering functions were observed being called.")
            print("This suggests either the game was idle, or the hooks didn't fire.")

        if d3d11_callers:
            print("\nD3D11 draw callers:")
            for api, callers in sorted(d3d11_callers.items()):
                for c in sorted(callers):
                    print(f"  {api:<24} ← {c}")
        else:
            print("No D3D11 draw calls captured.")
            print("See [!] warnings above for details.")

    try:
        session.detach()
    except Exception:
        pass
    print("\nDetached.")


if __name__ == '__main__':
    main()
