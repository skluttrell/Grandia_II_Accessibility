"""
Tool 07: Trace D3D11 draw calls to identify the text renderer.

Grandia II HD Remaster renders all text via Direct3D 11 using a custom
bitmap font. GDI is not used. Text is not stored as ASCII in memory. To
find the text rendering code, this tool hooks the D3D11 device context's
DrawIndexed and Draw methods and reports which addresses inside grandia2.exe
issue small primitive draws. Small draws (few triangles) match per-character
or per-string font rendering. Large draws match world geometry and can be
ignored.

RECOMMENDED: Use --spawn to start the game fresh with hooks already in place.
If the D3D11 device is created before this script attaches, nothing will be
captured in attach mode.

Usage:

  Start the game fresh (Steam must already be running):
    python 07_trace_d3d11.py --spawn

  Attach to a game already running (only works if attached during load,
  before the D3D11 device is created):
    python 07_trace_d3d11.py <PID>

While running:
  Open menus and trigger dialogue in-game.
  The tool prints a frequency table every few seconds showing which code
  addresses are issuing small draws. Watch for callers whose count rises
  when text appears on screen -- those are the text renderers.

  Press Enter or Ctrl+C to stop and print the full sorted summary.
"""

import sys
import time
import threading
import frida

GAME_EXE = (
    r"C:\Program Files (x86)\Steam\steamapps\common"
    r"\Grandia II Anniversary Edition\grandia2.exe"
)

FRIDA_SCRIPT = r"""
'use strict';

/*
 * IMPORTANT: This script must be loaded before the game creates its D3D11
 * device. Use --spawn mode. Attach mode will not work because the device
 * is created at startup and can't be captured after the fact.
 *
 * Previous attempts used a WARP software-renderer fallback to get the vtable.
 * This does NOT work: WARP and hardware D3D11 use different implementations
 * of DrawIndexed (different function pointers in the vtable). Hooking WARP's
 * DrawIndexed never intercepts the game's hardware draw calls.
 *
 * The only reliable approach is spawn mode: Frida suspends the process before
 * any code runs, we install hooks on D3D11CreateDevice, then resume. When the
 * game calls D3D11CreateDevice (hardware, DriverType != 5), we capture the
 * real device context and hook its vtable.
 *
 * D3D_DRIVER_TYPE values: UNKNOWN=0, HARDWARE=1, REFERENCE=2, NULL=3,
 *                         SOFTWARE=4, WARP=5
 */

var ctxHooked = false;

function callerInfo(addr) {
    try {
        var mod = Process.findModuleByAddress(addr);
        if (mod) {
            var rva = '0x' + addr.sub(mod.base).toString(16).padStart(8, '0');
            return { key: mod.name + '+' + rva, module: mod.name, rva: rva };
        }
    } catch (e) {}
    return { key: addr.toString(), module: '?', rva: addr.toString() };
}

function hookDeviceContext(ctxPtr, label) {
    if (ctxHooked) return;
    ctxHooked = true;
    try {
        var vtable  = ctxPtr.readPointer();
        var ptrSize = Process.pointerSize;

        // ID3D11DeviceContext vtable (64-bit, 8 bytes per slot):
        // [12] DrawIndexed   [13] Draw
        // [20] DrawIndexedInstanced  [21] DrawInstanced
        var fns = {
            DrawIndexed:          vtable.add(12 * ptrSize).readPointer(),
            Draw:                 vtable.add(13 * ptrSize).readPointer(),
            DrawIndexedInstanced: vtable.add(20 * ptrSize).readPointer(),
            DrawInstanced:        vtable.add(21 * ptrSize).readPointer(),
        };

        var callers = {};
        Object.keys(fns).forEach(function(name) {
            var fn = fns[name];
            Interceptor.attach(fn, {
                onEnter: function(a) {
                    var info = callerInfo(this.returnAddress);
                    var key  = info.key;
                    if (!callers[key]) callers[key] = { count: 0, module: info.module, rva: info.rva };
                    callers[key].count++;
                    var n = callers[key].count;
                    if (n <= 3 || n % 500 === 0) {
                        send({ type: 'draw', api: name, caller_key: key,
                               caller_module: info.module, caller_rva: info.rva,
                               prim_count: a[1].toInt32(), total_calls: n });
                    }
                }
            });
        });

        send({ type: 'hooked',
               msg: 'D3D11 context hooked via ' + label +
                    ' — DrawIndexed, Draw, DrawIndexedInstanced, DrawInstanced active.' });
    } catch(e) {
        send({ type: 'error_msg', msg: 'hookDeviceContext failed: ' + e.message });
    }
}

// Print all loaded modules so we can see what is available at script-load time.
var loadedModules = Process.enumerateModules().map(function(m) { return m.name; });
send({ type: 'modules', list: loadedModules });

var d3d11Mod = Process.findModuleByName('d3d11.dll');

function installCreationHooks(mod) {
    var fnDev = mod.findExportByName('D3D11CreateDevice');
    if (fnDev) {
        var devType = [0], devPpCtx = [null];
        Interceptor.attach(fnDev, {
            onEnter: function(a) {
                devType[0]  = a[1].toInt32();
                devPpCtx[0] = a[9];
                send({ type: 'info', msg: 'D3D11CreateDevice called — DriverType=' + devType[0] +
                       (devType[0] === 5 ? ' (WARP, skipping)' :
                        devType[0] === 4 ? ' (SOFTWARE, skipping)' : ' (hardware, capturing)') });
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0 || devType[0] === 5 || devType[0] === 4) return;
                try { hookDeviceContext(devPpCtx[0].readPointer(), 'D3D11CreateDevice'); } catch(e) {}
            }
        });
        send({ type: 'info', msg: 'Hook installed: D3D11CreateDevice at ' + fnDev });
    }

    var fnSC = mod.findExportByName('D3D11CreateDeviceAndSwapChain');
    if (fnSC) {
        var scType = [0], scPpCtx = [null];
        Interceptor.attach(fnSC, {
            onEnter: function(a) {
                scType[0]  = a[1].toInt32();
                scPpCtx[0] = a[11];
                send({ type: 'info', msg: 'D3D11CreateDeviceAndSwapChain called — DriverType=' + scType[0] });
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0 || scType[0] === 5 || scType[0] === 4) return;
                try { hookDeviceContext(scPpCtx[0].readPointer(), 'D3D11CreateDeviceAndSwapChain'); } catch(e) {}
            }
        });
        send({ type: 'info', msg: 'Hook installed: D3D11CreateDeviceAndSwapChain at ' + fnSC });
    }
}

if (d3d11Mod) {
    send({ type: 'info', msg: 'd3d11.dll loaded at ' + d3d11Mod.base + '. Installing creation hooks.' });
    installCreationHooks(d3d11Mod);
} else {
    send({ type: 'info', msg: 'd3d11.dll not loaded at script start — waiting for LoadLibrary.' });
    var k32 = Process.findModuleByName('kernel32.dll');
    if (k32) {
        ['LoadLibraryA','LoadLibraryW','LoadLibraryExA','LoadLibraryExW'].forEach(function(name) {
            var fn = k32.findExportByName(name);
            if (!fn) return;
            Interceptor.attach(fn, { onLeave: function() {
                if (d3d11Mod) return;
                d3d11Mod = Process.findModuleByName('d3d11.dll');
                if (d3d11Mod) {
                    send({ type: 'info', msg: 'd3d11.dll loaded via ' + name + '. Installing hooks.' });
                    installCreationHooks(d3d11Mod);
                }
            }});
        });
    }
}

// Hardware vtable fallback.
//
// Problem: Frida injects after DLL DllMains have already run. If the game's
// D3D11 device is created during DLL initialization (e.g. inside SDL2's
// SDL_CreateWindow → SDL_CreateRenderer chain, called from a global C++
// constructor), the creation hook above never fires.
//
// Solution: create our OWN hardware D3D11 device. All hardware D3D11 device
// contexts share the same vtable function pointers in d3d11.dll — the vtable
// is a static array in .rdata, shared by every instance of the same type.
// So hooking DrawIndexed from OUR context intercepts the GAME'S calls too.
//
// This is NOT the same as WARP: WARP has different vtable pointers (its own
// software implementation). Two hardware contexts always share vtable pointers.
setTimeout(function() {
    if (ctxHooked) return;
    if (!d3d11Mod) {
        send({ type: 'error_msg', msg: 'Hardware fallback: d3d11.dll still not loaded.' });
        return;
    }

    send({ type: 'info', msg: 'Creation hook did not fire — using hardware vtable fallback.' });

    var fn = d3d11Mod.findExportByName('D3D11CreateDevice');
    if (!fn) {
        send({ type: 'error_msg', msg: 'Hardware fallback: D3D11CreateDevice export not found.' });
        return;
    }

    var pSize = Process.pointerSize;
    var ppDev = Memory.alloc(pSize);
    var ppCtx = Memory.alloc(pSize);
    var pFL   = Memory.alloc(4);

    // Call D3D11CreateDevice(HARDWARE=1). This goes through our creation hook
    // (which will call hookDeviceContext on the onLeave), OR we call it directly
    // below if the hook somehow doesn't capture it.
    var createFn = new NativeFunction(fn, 'int',
        ['pointer','int','pointer','uint','pointer','uint','uint','pointer','pointer','pointer']);
    var hr = createFn(ptr(0), 1, ptr(0), 0, ptr(0), 0, 7, ppDev, pFL, ppCtx);

    if (hr !== 0) {
        send({ type: 'error_msg', msg: 'Hardware fallback D3D11CreateDevice failed: hr=0x' + (hr>>>0).toString(16) });
        return;
    }

    // If the creation hook already called hookDeviceContext, ctxHooked is true.
    // Otherwise call it directly from here.
    if (!ctxHooked) {
        hookDeviceContext(ppCtx.readPointer(), 'hardware vtable fallback');
    }
}, 1500);

send({ type: 'ready' });
"""

# Accumulated data: rva -> {'count': int, 'apis': set(), 'prims': set()}
callers = {}
callers_lock = threading.Lock()
baseline_rvas = set()  # callers seen before the user marks a baseline
baseline_marked = [False]
last_print_time = [0.0]
PRINT_INTERVAL = 3.0  # seconds between automatic updates


def record(key, module, rva, api, prim_count, total_calls):
    with callers_lock:
        if key not in callers:
            callers[key] = {'count': 0, 'module': module, 'rva': rva, 'apis': set(), 'prims': set()}
        rec = callers[key]
        rec['count'] = total_calls
        rec['apis'].add(api)
        rec['prims'].add(prim_count)


def print_table(final=False):
    with callers_lock:
        if not callers:
            print("  (no D3D11 draw calls captured yet)")
            print("  If hooks are active, open a menu — draw calls should appear immediately.")
            print("  If nothing appears, try --spawn mode.")
            return
        sorted_c = sorted(callers.items(), key=lambda x: x[1]['count'], reverse=True)
        limit = len(sorted_c) if final else min(20, len(sorted_c))
        label = "Full summary" if final else "Top draw callers so far"
        print(f"\n{label} — {len(callers)} unique callers across all modules")
        for key, info in sorted_c[:limit]:
            apis  = '/'.join(sorted(info['apis']))
            prims = sorted(info['prims'])[:6]
            new   = ' [NEW SINCE MARK]' if baseline_marked[0] and key not in baseline_rvas else ''
            print(f"  {info['module']:<16} {info['rva']}  calls={info['count']:>8}  {apis:<22}  prims={prims}{new}")
        if not final and len(sorted_c) > limit:
            print(f"  ... and {len(sorted_c) - limit} more (shown in full summary at exit)")


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("Script loaded — waiting for D3D11 device creation.")
            print("Do NOT press Enter yet. Let the game load to the title screen, then navigate menus.")
            print("Press M then Enter to mark a baseline. Press Enter alone to stop.\n")

        elif t == 'modules':
            names = p.get('list', [])
            d3d = [n for n in names if 'd3d' in n.lower() or 'dxgi' in n.lower()]
            print(f"[i] Modules at script load: {len(names)} total. D3D/DXGI: {d3d or '(none)'}")

        elif t == 'hooked':
            print(f"\n[+] {p['msg']}")
            print("    Open menus and trigger dialogue. Results will appear below.\n")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'draw':
            record(p['caller_key'], p['caller_module'], p['caller_rva'],
                   p['api'], p['prim_count'], p['total_calls'])
            now = time.time()
            if now - last_print_time[0] > PRINT_INTERVAL:
                last_print_time[0] = now
                print_table(final=False)

        elif t == 'error_msg':
            print(f"[!] {p['msg']}", file=sys.stderr)

    elif message['type'] == 'error':
        print(f"[Frida error] {message['stack']}", file=sys.stderr)


def input_loop(stop_event):
    """Runs in a separate thread to handle keyboard commands while Frida runs."""
    while not stop_event.is_set():
        try:
            line = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            stop_event.set()
            return
        if line == 'm':
            with callers_lock:
                baseline_rvas.clear()
                baseline_rvas.update(callers.keys())
                baseline_marked[0] = True
            print(f"[Baseline marked — {len(baseline_rvas)} callers recorded. "
                  f"New callers after this will be tagged [NEW SINCE MARK]]")
        else:
            stop_event.set()
            return


def main():
    args = sys.argv[1:]
    spawn_mode = '--spawn' in args
    pid_args   = [a for a in args if not a.startswith('-')]

    if not spawn_mode and not pid_args:
        print(__doc__)
        print("Usage:")
        print("  python 07_trace_d3d11.py --spawn")
        print("  python 07_trace_d3d11.py <PID>")
        sys.exit(1)

    try:
        if spawn_mode:
            print(f"Spawning game: {GAME_EXE}")
            print("Steam must be running. The game window will appear in a moment...")
            pid = frida.spawn([GAME_EXE])
            session = frida.attach(pid)
        else:
            pid = int(pid_args[0])
            print(f"Attaching to PID {pid} ...")
            session = frida.attach(pid)

    except frida.ProcessNotFoundError:
        print("Process not found. Is the game running?")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run this terminal as Administrator.")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

    script = session.create_script(FRIDA_SCRIPT)
    script.on('message', on_message)
    script.load()

    if spawn_mode:
        frida.resume(pid)

    stop_event = threading.Event()
    t = threading.Thread(target=input_loop, args=(stop_event,), daemon=True)
    t.start()

    try:
        while not stop_event.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

    print_table(final=True)

    try:
        session.detach()
    except Exception:
        pass
    print("\nDetached.")


if __name__ == '__main__':
    main()
