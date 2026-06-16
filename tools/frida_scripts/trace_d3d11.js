/*
 * trace_d3d11.js
 *
 * Hooks D3D11 draw calls to find the bitmap-font text renderer.
 * REQUIRES spawn mode — the D3D11 device must be created after this script
 * loads. In attach mode the creation hooks cannot fire for an already-created
 * device and nothing will be captured.
 *
 * Previous WARP fallback was REMOVED. WARP (D3D_DRIVER_TYPE_WARP=5) and
 * hardware D3D11 have different vtable function pointers for DrawIndexed etc.
 * Hooking WARP's vtable does NOT intercept hardware draw calls.
 *
 * Usage (from 07_trace_d3d11.py or standalone frida CLI):
 *   frida -f "C:\...\grandia2.exe" --no-pause -l trace_d3d11.js
 *
 * Vtable indices for ID3D11DeviceContext (64-bit, 8 bytes per slot):
 *   [12] DrawIndexed          [13] Draw
 *   [20] DrawIndexedInstanced [21] DrawInstanced
 *
 * D3D_DRIVER_TYPE values:
 *   0=UNKNOWN  1=HARDWARE  2=REFERENCE  3=NULL  4=SOFTWARE  5=WARP
 */

'use strict';

var gameBase = Process.getModuleByName('grandia2.exe').base;
var d3d11Mod = Process.findModuleByName('d3d11.dll');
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
               msg: 'Hardware D3D11 context hooked via ' + label +
                    ' — DrawIndexed, Draw, DrawIndexedInstanced, DrawInstanced active.' });
    } catch(e) {
        send({ type: 'error_msg', msg: 'hookDeviceContext failed: ' + e.message });
    }
}

if (!d3d11Mod) {
    send({ type: 'error_msg', msg: 'd3d11.dll not found in process.' });
} else {
    // Hook D3D11CreateDevice — skip WARP (type 5) and SOFTWARE (type 4) calls.
    var fnDev = d3d11Mod.findExportByName('D3D11CreateDevice');
    if (fnDev) {
        var devType = [0], devPpCtx = [null];
        Interceptor.attach(fnDev, {
            onEnter: function(a) {
                devType[0]  = a[1].toInt32();
                devPpCtx[0] = a[9];
                send({ type: 'info',
                       msg: 'D3D11CreateDevice — DriverType=' + devType[0] +
                            (devType[0] === 5 ? ' (WARP, skipping)' : ' (hardware, capturing)') });
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0 || devType[0] === 5 || devType[0] === 4) return;
                try { hookDeviceContext(devPpCtx[0].readPointer(), 'D3D11CreateDevice'); } catch(e) {}
            }
        });
    }

    // Hook D3D11CreateDeviceAndSwapChain (same logic).
    var fnSC = d3d11Mod.findExportByName('D3D11CreateDeviceAndSwapChain');
    if (fnSC) {
        var scType = [0], scPpCtx = [null];
        Interceptor.attach(fnSC, {
            onEnter: function(a) {
                scType[0]  = a[1].toInt32();
                scPpCtx[0] = a[11];
                send({ type: 'info',
                       msg: 'D3D11CreateDeviceAndSwapChain — DriverType=' + scType[0] +
                            (scType[0] === 5 ? ' (WARP, skipping)' : ' (hardware, capturing)') });
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0 || scType[0] === 5 || scType[0] === 4) return;
                try { hookDeviceContext(scPpCtx[0].readPointer(), 'D3D11CreateDeviceAndSwapChain'); } catch(e) {}
            }
        });
    }

    // 10-second diagnostic: if no device was captured, the game was already
    // running when this script loaded. Stop and rerun with --spawn.
    setTimeout(function() {
        if (!ctxHooked) {
            send({ type: 'error_msg',
                   msg: 'No hardware D3D11 device captured after 10 seconds. ' +
                        'The game was already running when this script loaded. ' +
                        'Stop, then rerun with --spawn: py 07_trace_d3d11.py --spawn' });
        }
    }, 10000);
}

send({ type: 'ready' });
