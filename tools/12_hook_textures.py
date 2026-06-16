"""
Tool 12: Hook D3D11 CreateTexture2D and PSSetShaderResources.

Research confirms Grandia II HD Remaster renders text using D3D11 textures
that have NO mipmaps (MipLevels=1) — font atlas bitmaps. Special K's modding
framework successfully hooks D3D11 texture operations in this game, proving
the approach works.

This tool hooks three D3D11 functions via hardware vtable fallback:

  ID3D11Device::CreateTexture2D       (device vtable index 5)
    Fires when ANY 2D texture is created. We filter for MipLevels=1 (no
    mipmaps) — the characteristic of font atlases. Records caller address
    and texture dimensions. This hook is on the DEVICE vtable, which is
    unaffected by deferred context rendering or nvspcap.dll patching.

  ID3D11Device::CreateDeferredContext (device vtable index 27)
    If the game creates deferred contexts (pre-recorded command lists), this
    fires. We immediately hook PSSetShaderResources on THAT context's vtable
    too, so we catch texture bindings whether they go through an immediate
    or deferred context.

  ID3D11DeviceContext::PSSetShaderResources  (context vtable index 8)
    Fires when a texture is bound to the pixel shader — right before any
    draw using that texture. The callers from grandia2.exe that appear when
    text is visible are the text renderer.

Usage:
  1. Start the game via Steam and wait for the title screen.
  2. Get the PID:  python 01_find_pid.py
  3. Run:          python 12_hook_textures.py <PID>
  4. Wait for "[HOOKED]" messages (about 2 seconds after attach).
  5. Navigate menus and trigger dialogue.
  6. Press M + Enter to mark a baseline while NO text is on screen.
     Then show text — new [NEW] callers are the text renderer candidates.
  7. Press Enter alone to stop and see the full summary.

Reading the output:
  [CREATE]  MipLevels=1 texture created — candidate font atlas.
            Width x Height and Format help identify it (grayscale = R8,
            RGBA = R8G8B8A8_UNORM). Caller RVA is where it was allocated.
  [BIND]    PSSetShaderResources called. High-frequency callers that appear
            only after your baseline mark are the text render path.
  [DEFERRED] Game is using deferred context rendering — hooks applied there too.
"""

import sys
import time
import threading
import frida

FRIDA_SCRIPT = r"""
'use strict';

// ── Helpers ───────────────────────────────────────────────────────────────────

var ptrSize = Process.pointerSize;  // 8 on 64-bit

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

// DXGI_FORMAT → human name for the most common texture formats.
var FORMAT_NAMES = {
    2:  'R32G32B32A32_FLOAT', 10: 'R16G16B16A16_FLOAT',
    28: 'R8G8B8A8_UNORM',    29: 'R8G8B8A8_UNORM_SRGB',
    41: 'R32_UINT',          49: 'R8_UNORM',
    56: 'R8_UINT',           61: 'D24_UNORM_S8_UINT',
    71: 'BC1_UNORM',         77: 'BC3_UNORM',
    83: 'BC5_UNORM',         87: 'B8G8R8A8_UNORM',
    88: 'B8G8R8X8_UNORM',   91: 'B8G8R8A8_UNORM_SRGB'
};

function fmtName(f) { return FORMAT_NAMES[f] || ('DXGI_FORMAT_' + f); }

// ── State ─────────────────────────────────────────────────────────────────────

var createCallers = {};  // caller_key -> { count, module, rva, dims[] }
var bindCallers   = {};  // caller_key -> { count, module, rva }
var baselineCreate = null;  // Set of caller_keys at baseline mark
var baselineBind   = null;
var dataLock = false;  // not truly needed in JS single-thread but good practice

// Re-hook support: track by function ADDRESS (not context ptr) to avoid
// calling Interceptor.attach on the same underlying function twice.
var _hookedFnAddrs = {};
// Game context pointers saved for delayed vtable inspection.
var _gameCtxPtrs = [];

// ── Hook: ID3D11Device::CreateTexture2D  (device vtable[5]) ──────────────────

var hookedDevices = {};   // device ptr -> true (avoid double-hooking)

function hookDevice(devPtr, label) {
    var key = devPtr.toString();
    if (hookedDevices[key]) return;
    hookedDevices[key] = true;

    try {
        var vtable = devPtr.readPointer();

        // CreateTexture2D is at slot 5 of the ID3D11Device vtable.
        var createTex2DFn = vtable.add(5 * ptrSize).readPointer();

        Interceptor.attach(createTex2DFn, {
            onEnter: function(args) {
                // args[1] = D3D11_TEXTURE2D_DESC* (pDesc)
                // struct layout (all UINT, tightly packed):
                //   +0  Width
                //   +4  Height
                //   +8  MipLevels
                //   +12 ArraySize
                //   +16 Format (DXGI_FORMAT)
                //   +20 SampleDesc.Count
                //   +24 SampleDesc.Quality
                //   +28 Usage
                //   +32 BindFlags
                //   +36 CPUAccessFlags
                //   +40 MiscFlags
                var pDesc = args[1];
                if (pDesc.isNull()) return;
                this._width     = pDesc.readU32();
                this._height    = pDesc.add(4).readU32();
                this._mip       = pDesc.add(8).readU32();
                this._fmt       = pDesc.add(16).readU32();
                this._bind      = pDesc.add(32).readU32();
                this._ppOut     = args[3];  // ppTexture2D (output)

                // Capture call stack NOW (onEnter) while the caller's stack frame
                // is intact. onLeave has a partially-unwound stack that only gives
                // one frame. FUZZY backtrace uses heuristics — much better for
                // optimized x64 code that drops frame pointers.
                if (this._mip === 1 && this._height <= 64 && !(this._bind & 0x40)) {
                    try {
                        var bt = Thread.backtrace(this.context, Backtracer.FUZZY);
                        this._bt = bt.map(function(a) { return callerInfo(a); });
                    } catch(e) { this._bt = null; }
                }
            },
            onLeave: function() {
                // Only report MipLevels=1 — no mipmaps — the font atlas signature.
                if (this._mip !== 1) return;
                // Skip depth/stencil and render targets — they're not font atlases.
                // D3D11_BIND_DEPTH_STENCIL=0x40, D3D11_BIND_RENDER_TARGET=0x20
                if (this._bind & 0x40) return;

                var info = callerInfo(this.returnAddress);
                var ck = info.key;
                if (!createCallers[ck]) {
                    createCallers[ck] = { count: 0, module: info.module, rva: info.rva,
                                          dims: [] };
                }
                createCallers[ck].count++;
                var dim = this._width + 'x' + this._height + ' ' + fmtName(this._fmt);
                if (createCallers[ck].dims.indexOf(dim) === -1 &&
                    createCallers[ck].dims.length < 8) {
                    createCallers[ck].dims.push(dim);
                }

                var n = createCallers[ck].count;
                if (n <= 5 || n % 100 === 0) {
                    send({ type: 'create',
                           caller_key: ck, caller_module: info.module, caller_rva: info.rva,
                           width: this._width, height: this._height,
                           fmt: fmtName(this._fmt), bind: this._bind,
                           total: n });
                }

                // Emit call stack for narrow-strip textures (captured in onEnter).
                if (this._height <= 64 && n <= 3 && this._bt) {
                    send({ type: 'create_stack',
                           caller_key: ck, caller_rva: info.rva, caller_module: info.module,
                           width: this._width, height: this._height,
                           fmt: fmtName(this._fmt), occurrence: n,
                           frames: this._bt });
                }
            }
        });

        // Also hook CreateDeferredContext (device vtable[27]) so we can intercept
        // any deferred context the game creates and hook its PSSetShaderResources.
        var createDCFn = vtable.add(27 * ptrSize).readPointer();
        Interceptor.attach(createDCFn, {
            onLeave: function() {
                // args[2] = ppDeferredContext (output)
                // We saved args[2] in onEnter; here the context is ready.
                var ppDC = this._ppDC;
                if (!ppDC || ppDC.isNull()) return;
                try {
                    var dc = ppDC.readPointer();
                    if (!dc.isNull()) {
                        send({ type: 'deferred_ctx',
                               msg: 'Deferred context created — hooking PSSetShaderResources on it.' });
                        hookContext(dc, 'CreateDeferredContext');
                        // Also schedule delayed re-hook for this context
                        // in case nvspcap patches ITS vtable too.
                        _gameCtxPtrs.push(dc);
                        rehookDelayed(dc, 300);
                    }
                } catch(e) {}
            },
            onEnter: function(args) {
                this._ppDC = args[2];
            }
        });

        send({ type: 'hooked_device',
               msg: label + ' — CreateTexture2D (vtable[5]) and CreateDeferredContext (vtable[27]) hooked.' });
    } catch(e) {
        send({ type: 'error', msg: 'hookDevice failed (' + label + '): ' + e.message });
    }
}

// ── Hook: ID3D11DeviceContext::PSSetShaderResources  (context vtable[8]) ─────

var hookedContexts = {};   // context ptr -> true

function hookContext(ctxPtr, label) {
    var key = ctxPtr.toString();
    if (hookedContexts[key]) return;
    hookedContexts[key] = true;

    try {
        var vtable = ctxPtr.readPointer();

        // PSSetShaderResources is at slot 8 of the ID3D11DeviceContext vtable.
        // (IUnknown: 0-2, ID3D11DeviceChild: 3-6, VSSetConstantBuffers: 7)
        var psSetSRVFn = vtable.add(8 * ptrSize).readPointer();

        // Register so the delayed re-hook pass knows this address is already covered.
        _hookedFnAddrs[psSetSRVFn.toString()] = true;

        Interceptor.attach(psSetSRVFn, {
            onEnter: function(args) {
                var info = callerInfo(this.returnAddress);
                var ck = info.key;
                if (!bindCallers[ck]) {
                    bindCallers[ck] = { count: 0, module: info.module, rva: info.rva };
                }
                bindCallers[ck].count++;
                var n = bindCallers[ck].count;
                if (n <= 3 || n % 2000 === 0) {
                    send({ type: 'bind',
                           caller_key: ck, caller_module: info.module, caller_rva: info.rva,
                           total: n });
                }
            }
        });

        send({ type: 'hooked_ctx',
               msg: label + ' — PSSetShaderResources (vtable[8]) hooked.' });
    } catch(e) {
        send({ type: 'error', msg: 'hookContext failed (' + label + '): ' + e.message });
    }
}

// ── Delayed re-hook pass ──────────────────────────────────────────────────────
//
// nvspcap.dll (NVIDIA ShadowPlay) patches the game's D3D11 CONTEXT vtable after
// D3D11CreateDeviceAndSwapChain returns. Our initial hookContext reads the vtable
// during the onLeave of that call — before nvspcap patches it — so we end up
// hooking d3d11.dll's original function. nvspcap then replaces vtable[8] to
// point to its own wrapper, which stores a trampoline that calls into d3d11.dll
// PAST our hook's entry-point patch, bypassing us entirely.
//
// Fix: wait 300ms (after nvspcap finishes patching), re-read the CURRENT
// vtable, and hook whatever it points to NOW. We also dump all context vtable
// slots 7-25 so the operator can see exactly what nvspcap has patched.

function rehookDelayed(ctxPtr, delayMs) {
    setTimeout(function() {
        try {
            var vtable = ctxPtr.readPointer();

            // Dump slots 7-25: show which module each function pointer is in.
            var slots = [];
            for (var i = 7; i <= 25; i++) {
                var fn = vtable.add(i * ptrSize).readPointer();
                var mod = Process.findModuleByAddress(fn);
                slots.push({ slot: i, addr: fn.toString(),
                             module: mod ? mod.name : '?' });
            }
            send({ type: 'vtable_dump', ctx: ctxPtr.toString(), slots: slots });

            // Re-hook PSSetShaderResources (slot 8) and DrawIndexed (slot 12).
            rehookSlot(vtable, 8);
            rehookSlot(vtable, 12);
        } catch(e) {
            send({ type: 'error', msg: 'rehookDelayed failed: ' + e.message });
        }
    }, delayMs);
}

var SLOT_LABELS = { 8: 'PSSetShaderResources', 12: 'DrawIndexed' };
var diagCounts = {};  // slotFnAddr -> count

function rehookSlot(vtable, slotIdx) {
    var fn = vtable.add(slotIdx * ptrSize).readPointer();
    var addrKey = fn.toString();
    if (_hookedFnAddrs[addrKey]) {
        // Already hooked (from initial hookContext or a previous re-hook pass).
        return;
    }
    _hookedFnAddrs[addrKey] = true;

    var mod = Process.findModuleByAddress(fn);
    var modName = mod ? mod.name : '?';
    var label = SLOT_LABELS[slotIdx] || ('vtable[' + slotIdx + ']');

    try {
        if (slotIdx === 8) {
            // PSSetShaderResources — full bind tracking
            Interceptor.attach(fn, {
                onEnter: function(args) {
                    var info = callerInfo(this.returnAddress);
                    var ck = info.key;
                    if (!bindCallers[ck]) {
                        bindCallers[ck] = { count: 0, module: info.module, rva: info.rva };
                    }
                    bindCallers[ck].count++;
                    var n = bindCallers[ck].count;
                    if (n <= 3 || n % 2000 === 0) {
                        send({ type: 'bind', caller_key: ck, caller_module: info.module,
                               caller_rva: info.rva, total: n });
                    }
                }
            });
        } else {
            // Diagnostic hook — just count calls
            diagCounts[addrKey] = 0;
            Interceptor.attach(fn, {
                onEnter: function() {
                    diagCounts[addrKey]++;
                    var n = diagCounts[addrKey];
                    if (n <= 5 || n % 10000 === 0) {
                        send({ type: 'diag_call', slot: slotIdx, label: label,
                               module: modName, count: n });
                    }
                }
            });
        }
        send({ type: 'rehook_ok', slot: slotIdx, label: label,
               module: modName, addr: addrKey });
    } catch(e) {
        send({ type: 'error', msg: 'rehookSlot[' + slotIdx + '] failed at ' +
               addrKey + ': ' + e.message });
    }
}

// ── Hook: ExecuteCommandList diagnostic (immediate context vtable[58]) ────────
// If this fires, the game is confirmed to use deferred rendering, which explains
// why PSSetShaderResources never fired when only the immediate context was hooked.

function hookExecuteCommandList(ctxPtr, label) {
    try {
        var vtable = ctxPtr.readPointer();
        // ExecuteCommandList order in ID3D11DeviceContext (after IUnknown + DeviceChild = 7):
        // 7 VSSetConstantBuffers, 8 PSSetShaderResources, ..., 12 DrawIndexed, 13 Draw,
        // 14 Map, 15 Unmap, ..., 57 ResolveSubresource, 58 ExecuteCommandList
        var execFn = vtable.add(58 * ptrSize).readPointer();
        var eclCount = [0];
        Interceptor.attach(execFn, {
            onEnter: function() {
                eclCount[0]++;
                var n = eclCount[0];
                if (n <= 5 || n % 1000 === 0) {
                    send({ type: 'exec_cmd_list', count: n });
                }
            }
        });
        send({ type: 'info', msg: label + ' — ExecuteCommandList (vtable[58]) hooked for diagnostics.' });
    } catch(e) {
        send({ type: 'error', msg: 'hookExecuteCommandList failed: ' + e.message });
    }
}

// ── Hardware vtable fallback ──────────────────────────────────────────────────
//
// The game's D3D11 device and context were created before we attached.
// Creating our OWN hardware device gives us the vtable pointers — all hardware
// D3D11 devices share the same function implementations. Hooks installed on
// vtable function addresses intercept ALL callers in the process.
//
// This is the same approach confirmed working in tool 09, which successfully
// installed hooks and received the "[D3D11 HOOKED]" confirmation.

var d3d11Mod = Process.findModuleByName('d3d11.dll');
if (!d3d11Mod) {
    send({ type: 'error', msg: 'd3d11.dll not loaded — attach failed.' });
} else {
    // Also try to hook D3D11CreateDevice for any future device creation.
    ['D3D11CreateDevice', 'D3D11CreateDeviceAndSwapChain'].forEach(function(fname) {
        var f = d3d11Mod.findExportByName(fname);
        if (!f) return;
        var type_ = [0]; var ppDev_ = [null]; var ppCtx_ = [null];
        Interceptor.attach(f, {
            onEnter: function(a) {
                type_[0]  = a[1].toInt32();
                // D3D11CreateDevice:             ppDevice=a[7], ppCtx=a[9]
                // D3D11CreateDeviceAndSwapChain: ppDevice=a[9], ppCtx=a[11]
                //   (a[7]=pSwapChainDesc, a[8]=ppSwapChain in the AndSwapChain variant)
                ppDev_[0] = (fname === 'D3D11CreateDevice') ? a[7] : a[9];
                ppCtx_[0] = (fname === 'D3D11CreateDevice') ? a[9] : a[11];
            },
            onLeave: function(rv) {
                if (rv.toInt32() !== 0) return;
                if (type_[0] === 5 || type_[0] === 4) return;
                try {
                    if (ppDev_[0]) hookDevice(ppDev_[0].readPointer(), fname);
                    if (ppCtx_[0]) {
                        var ctx = ppCtx_[0].readPointer();
                        hookContext(ctx, fname);
                        // Schedule a delayed re-hook: nvspcap patches the vtable
                        // after D3D11CreateDeviceAndSwapChain returns, so we read
                        // vtable[8] again 300ms later to catch nvspcap's wrapper.
                        _gameCtxPtrs.push(ctx);
                        rehookDelayed(ctx, 300);
                    }
                } catch(e) {}
            }
        });
    });

    // Hardware vtable fallback: create our own device, hook from its vtable.
    setTimeout(function() {
        var fn = d3d11Mod.findExportByName('D3D11CreateDevice');
        if (!fn) {
            send({ type: 'error', msg: 'D3D11CreateDevice not found.' });
            return;
        }

        var ppDev = Memory.alloc(ptrSize);
        var ppCtx = Memory.alloc(ptrSize);
        var pFL   = Memory.alloc(4);

        var createFn = new NativeFunction(fn, 'int',
            ['pointer','int','pointer','uint','pointer','uint','uint',
             'pointer','pointer','pointer']);

        send({ type: 'info', msg: 'Creating hardware D3D11 device for vtable...' });
        var hr = createFn(ptr(0), 1, ptr(0), 0, ptr(0), 0, 7, ppDev, pFL, ppCtx);

        if (hr !== 0) {
            send({ type: 'error',
                   msg: 'D3D11CreateDevice(HARDWARE) failed: hr=0x' + (hr>>>0).toString(16) +
                        '. Cannot obtain vtable. Try disabling ShadowPlay (GeForce Experience).' });
            return;
        }

        send({ type: 'info', msg: 'Hardware device created (hr=0). Installing hooks...' });

        var devPtr = ppDev.readPointer();
        var ctxPtr = ppCtx.readPointer();

        try { hookDevice(devPtr, 'hardware vtable fallback'); } catch(e) {
            send({ type: 'error', msg: 'hookDevice error: ' + e.message });
        }
        // Hook the immediate context vtable.
        try { hookContext(ctxPtr, 'immediate context vtable'); } catch(e) {
            send({ type: 'error', msg: 'hookContext (immediate) error: ' + e.message });
        }

        // Create our OWN deferred context to get its vtable, then hook that.
        // Deferred contexts have a COMPLETELY DIFFERENT vtable implementation in
        // d3d11.dll — that is why PSSetShaderResources fires zero times on the
        // immediate context even when textures are clearly being bound.
        // All deferred contexts in the process share the same vtable, so hooking
        // one covers all of them (including the game's contexts created at startup).
        try {
            var devVtable = devPtr.readPointer();
            var createDCNative = new NativeFunction(
                devVtable.add(27 * ptrSize).readPointer(),
                'int', ['pointer', 'uint', 'pointer']
            );
            var ppDC = Memory.alloc(ptrSize);
            var dcHr = createDCNative(devPtr, 0, ppDC);
            if (dcHr === 0) {
                hookContext(ppDC.readPointer(), 'deferred context vtable');
            } else {
                send({ type: 'warn',
                       msg: 'CreateDeferredContext failed: hr=0x' + (dcHr>>>0).toString(16) +
                            ' — PSSetShaderResources may not fire on deferred contexts.' });
            }
        } catch(e) {
            send({ type: 'error', msg: 'hookContext (deferred) error: ' + e.message });
        }

        // Diagnostic: confirm whether game uses deferred rendering.
        hookExecuteCommandList(ctxPtr, 'hardware vtable fallback');
    }, 2000);
}

// ── Baseline command ──────────────────────────────────────────────────────────
// Received from Python when user presses M.
recv('baseline', function() {
    baselineCreate = {};
    Object.keys(createCallers).forEach(function(k) { baselineCreate[k] = true; });
    baselineBind = {};
    Object.keys(bindCallers).forEach(function(k) { baselineBind[k] = true; });
    send({ type: 'baseline_ack',
           create_count: Object.keys(baselineCreate).length,
           bind_count:   Object.keys(baselineBind).length });
});

send({ type: 'ready' });
"""

# ── Python side ───────────────────────────────────────────────────────────────

create_callers: dict = {}   # key -> {count, module, rva, dims}
bind_callers:   dict = {}   # key -> {count, module, rva}
baseline_create: set = set()
baseline_bind:   set = set()
baseline_marked       = False
data_lock             = threading.Lock()
last_print            = [0.0]
PRINT_INTERVAL        = 4.0

DXGI_BIND = {0x1: 'VTX', 0x2: 'IDX', 0x4: 'CBV', 0x8: 'SRV',
             0x10: 'SO',  0x20: 'RTV', 0x40: 'DSV', 0x80: 'UAV'}


def bind_flags_str(flags: int) -> str:
    parts = [v for k, v in DXGI_BIND.items() if flags & k]
    return '|'.join(parts) if parts else f'0x{flags:x}'


def print_tables(final=False):
    with data_lock:
        label = "Full summary" if final else "Live snapshot"

        if create_callers:
            rows = sorted(create_callers.items(),
                          key=lambda x: x[1]['count'], reverse=True)
            limit = len(rows) if final else min(15, len(rows))
            print(f"\n{label}: MipLevels=1 textures created — {len(rows)} unique callers")
            for key, info in rows[:limit]:
                new = ' [NEW]' if baseline_marked and key not in baseline_create else ''
                dims = ', '.join(info['dims'][:3])
                print(f"  {info['module']:<20} {info['rva']}  "
                      f"calls={info['count']:>6}  dims=[{dims}]{new}")
        else:
            print(f"\n{label}: No MipLevels=1 textures captured yet.")

        if bind_callers:
            rows = sorted(bind_callers.items(),
                          key=lambda x: x[1]['count'], reverse=True)
            limit = len(rows) if final else min(20, len(rows))
            print(f"\n{label}: PSSetShaderResources callers — {len(rows)} unique callers")
            for key, info in rows[:limit]:
                new = ' [NEW]' if baseline_marked and key not in baseline_bind else ''
                print(f"  {info['module']:<20} {info['rva']}  "
                      f"calls={info['count']:>8}{new}")
        else:
            print(f"\n{label}: No PSSetShaderResources calls captured yet.")
            print("  (This is normal until the game renders its first frame after hook install.)")


def on_message(message, data):
    global baseline_marked

    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("\n[READY] Script loaded. Waiting ~2s for hardware device hook...")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'error':
            print(f"[!] {p['msg']}")

        elif t == 'hooked_device':
            print(f"\n[HOOKED DEVICE] {p['msg']}")
            print("  MipLevels=1 textures will be reported as [CREATE].")

        elif t == 'hooked_ctx':
            print(f"[HOOKED CONTEXT] {p['msg']}")
            print("  Navigate menus and trigger dialogue. Press M+Enter to mark baseline.\n")

        elif t == 'warn':
            print(f"[WARN] {p['msg']}")

        elif t == 'exec_cmd_list':
            n = p['count']
            if n <= 5:
                print(f"[DEFERRED CONFIRMED] ExecuteCommandList called (#{n}) — game uses "
                      f"deferred command lists. PSSetShaderResources hook on deferred vtable "
                      f"should now fire.")
            elif n % 1000 == 0:
                print(f"[DEFERRED] ExecuteCommandList total calls: {n}")

        elif t == 'deferred_ctx':
            print(f"[DEFERRED] {p['msg']}")
            print("  (Game uses deferred command lists — this explains prior DrawIndexed silence.)")

        elif t == 'create':
            with data_lock:
                ck = p['caller_key']
                if ck not in create_callers:
                    create_callers[ck] = {'count': 0, 'module': p['caller_module'],
                                          'rva': p['caller_rva'], 'dims': []}
                create_callers[ck]['count'] = p['total']
                dim = f"{p['width']}x{p['height']} {p['fmt']}"
                if dim not in create_callers[ck]['dims']:
                    create_callers[ck]['dims'].append(dim)

            new = ' [NEW]' if baseline_marked and ck not in baseline_create else ''
            if p['total'] <= 5:
                print(f"[CREATE]  {p['caller_module']:<20} {p['caller_rva']}  "
                      f"{p['width']}x{p['height']} {p['fmt']}  "
                      f"bind={bind_flags_str(p['bind'])}{new}")

        elif t == 'create_stack':
            print(f"\n[STACK #{p['occurrence']}]  {p['width']}x{p['height']} {p['fmt']}"
                  f"  caller={p['caller_module']} {p['caller_rva']}")
            print("  Call stack (top = most recent, bottom = oldest):")
            for i, frame in enumerate(p.get('frames', [])[:20]):
                # frame is a dict {key, module, rva} from callerInfo()
                fstr = frame['key'] if isinstance(frame, dict) else str(frame)
                marker = ''
                if i >= 1 and isinstance(frame, dict) and 'grandia2' in frame.get('module', '').lower():
                    marker = '  <-- grandia2.exe'
                    if i == 1:
                        marker += ' (likely text renderer)'
                print(f"    [{i:2d}] {fstr}{marker}")

        elif t == 'bind':
            with data_lock:
                ck = p['caller_key']
                if ck not in bind_callers:
                    bind_callers[ck] = {'count': 0, 'module': p['caller_module'],
                                        'rva': p['caller_rva']}
                bind_callers[ck]['count'] = p['total']

            new = ' [NEW]' if baseline_marked and ck not in baseline_bind else ''
            if p['total'] <= 3:
                print(f"[BIND]  {p['caller_module']:<20} {p['caller_rva']}  "
                      f"calls={p['total']}{new}")

            now = time.time()
            if now - last_print[0] > PRINT_INTERVAL:
                last_print[0] = now
                print_tables(final=False)

        elif t == 'vtable_dump':
            slots = p['slots']
            print(f"\n[VTABLE DUMP] Context {p['ctx']} slots 7-25 (300ms after creation):")
            for s in slots:
                mod = s['module']
                patched = ''
                if 'd3d11' not in mod.lower() and mod not in ('?', 'dxgi.dll'):
                    patched = f'  *** PATCHED by {mod} ***'
                print(f"  [{s['slot']:3d}]  {mod:<30} {s['addr']}{patched}")

        elif t == 'rehook_ok':
            mod = p['module']
            patched = '' if 'd3d11' in mod.lower() else f' (in {mod})'
            print(f"[RE-HOOK] slot[{p['slot']}] {p['label']}{patched} — {p['addr']}")

        elif t == 'diag_call':
            n = p['count']
            if n <= 5 or n % 10000 == 0:
                print(f"[DIAG] {p['label']} (in {p['module']}) called #{n} — "
                      f"draw calls ARE reaching our hooks.")

        elif t == 'baseline_ack':
            baseline_marked = True
            with data_lock:
                baseline_create.update(create_callers.keys())
                baseline_bind.update(bind_callers.keys())
            print(f"\n[BASELINE] Marked — {p['create_count']} create callers, "
                  f"{p['bind_count']} bind callers recorded.")
            print("  Now show text on screen. New callers will be tagged [NEW].\n")

    elif message['type'] == 'error':
        print(f"[Frida error] {message.get('stack', message)}")


def input_loop(script, stop_event):
    while not stop_event.is_set():
        try:
            line = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            stop_event.set()
            return
        if line == 'm':
            script.post({'type': 'baseline'})
        else:
            stop_event.set()
            return


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        print("Usage: python 12_hook_textures.py <PID>")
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

    print("Press M + Enter to mark baseline.  Press Enter alone to stop.\n")

    stop_event = threading.Event()
    t = threading.Thread(target=input_loop, args=(script, stop_event), daemon=True)
    t.start()

    try:
        while not stop_event.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass

    print_tables(final=True)

    try:
        session.detach()
    except Exception:
        pass
    print("\nDetached.")


if __name__ == '__main__':
    main()
