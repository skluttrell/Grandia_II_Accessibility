"""
Tool 08: Hook SDL2 rendering API to find the text renderer.

Grandia II HD Remaster uses SDL2's GPU renderer for all drawing. SDL2
internally translates these calls to D3D11 — which is why no D3D11 draw
calls appear to originate from grandia2.exe. The actual hook point is SDL2's
own rendering API, which is exported by name from SDL2.dll.

This tool hooks SDL_RenderCopy (and SDL_RenderCopyEx), which SDL2 uses to
draw a texture (or part of one) to the screen. Every text character rendered
from a bitmap font atlas produces one SDL_RenderCopy call with a source rect
selecting the character's position in the atlas.

By tracking which code addresses in grandia2.exe call SDL_RenderCopy most
often, and comparing behaviour with text visible vs. not, we identify the
text rendering function.

Usage:
  python 08_trace_sdl2.py <PID>

While running:
  Open a menu or trigger dialogue. Callers will appear below.
  Press M then Enter to mark a baseline (no text on screen), then trigger
  text and watch for [NEW SINCE MARK] callers.
  Press Enter alone to stop and print the full summary.
"""

import sys
import time
import threading
import frida

FRIDA_SCRIPT = r"""
'use strict';

var gameBase = Process.getModuleByName('grandia2.exe').base;
var sdl2Mod  = Process.findModuleByName('SDL2.dll');

function callerInfo(retAddr) {
    try {
        var mod = Process.findModuleByAddress(retAddr);
        if (mod) {
            var rva = '0x' + retAddr.sub(mod.base).toString(16).padStart(8,'0');
            return { key: mod.name + '+' + rva, module: mod.name, rva: rva };
        }
    } catch(e) {}
    return { key: retAddr.toString(), module: '?', rva: retAddr.toString() };
}

function readRect(ptr) {
    if (ptr.isNull()) return null;
    try {
        return { x: ptr.readS32(), y: ptr.add(4).readS32(),
                 w: ptr.add(8).readS32(), h: ptr.add(12).readS32() };
    } catch(e) { return null; }
}

if (!sdl2Mod) {
    send({ type: 'error_msg', msg: 'SDL2.dll not found in process.' });
} else {
    // Print which SDL2 renderer backend is in use (D3D11, D3D12, OpenGL, etc.)
    var getRendererInfo = sdl2Mod.findExportByName('SDL_GetRendererInfo');
    var SDL_GetRendererInfoFn = getRendererInfo ? new NativeFunction(getRendererInfo, 'int', ['pointer','pointer']) : null;

    // Hook SDL_RenderPresent to count frames (for per-frame rate calculation).
    var frameCount = 0;
    var presentFn = sdl2Mod.findExportByName('SDL_RenderPresent');
    if (presentFn) {
        Interceptor.attach(presentFn, {
            onEnter: function(args) {
                frameCount++;

                // On the first present, query renderer info.
                if (frameCount === 1 && SDL_GetRendererInfoFn) {
                    try {
                        // SDL_RendererInfo: name(ptr), flags(u32), num_texture_formats(u32),
                        //   texture_formats[16](u32 each), max_texture_width(i32), max_texture_height(i32)
                        // Total size ~= 8 + 4 + 4 + 64 + 4 + 4 = 88 bytes
                        var infoMem = Memory.alloc(128);
                        SDL_GetRendererInfoFn(args[0], infoMem);
                        var namePtr = infoMem.readPointer();
                        var name = namePtr.isNull() ? '(null)' : namePtr.readAnsiString();
                        send({ type: 'info', msg: 'SDL2 renderer backend: ' + name });
                    } catch(e) {
                        send({ type: 'info', msg: 'SDL2 renderer backend: (could not read)' });
                    }
                }

                if (frameCount % 300 === 0) {
                    send({ type: 'frame', count: frameCount });
                }
            }
        });
    }

    // Track SDL_RenderCopy callers.
    var callers = {};

    function trackCopy(api, retAddr, texture, srcRect) {
        var info = callerInfo(retAddr);
        var texKey = texture.toString();
        var key    = info.key + '|' + texKey;

        if (!callers[key]) {
            callers[key] = { count: 0, module: info.module, rva: info.rva,
                             texture: texKey, srcRects: [] };
        }
        var rec = callers[key];
        rec.count++;

        // Collect a sample of source rects (character positions in font atlas).
        if (srcRect && rec.srcRects.length < 8) {
            var already = rec.srcRects.some(function(r) {
                return r.x === srcRect.x && r.y === srcRect.y;
            });
            if (!already) rec.srcRects.push(srcRect);
        }

        var n = rec.count;
        if (n <= 3 || n % 500 === 0) {
            send({ type: 'copy', api: api, caller_key: key,
                   caller_module: info.module, caller_rva: info.rva,
                   texture: texKey, src_rect: srcRect,
                   total_calls: n, frames: frameCount });
        }
    }

    var renderCopyFn = sdl2Mod.findExportByName('SDL_RenderCopy');
    if (renderCopyFn) {
        Interceptor.attach(renderCopyFn, {
            onEnter: function(args) {
                trackCopy('SDL_RenderCopy', this.returnAddress,
                          args[1], readRect(args[2]));
            }
        });
        send({ type: 'info', msg: 'SDL_RenderCopy hooked.' });
    } else {
        send({ type: 'error_msg', msg: 'SDL_RenderCopy not found in SDL2.dll.' });
    }

    var renderCopyExFn = sdl2Mod.findExportByName('SDL_RenderCopyEx');
    if (renderCopyExFn) {
        Interceptor.attach(renderCopyExFn, {
            onEnter: function(args) {
                trackCopy('SDL_RenderCopyEx', this.returnAddress,
                          args[1], readRect(args[2]));
            }
        });
        send({ type: 'info', msg: 'SDL_RenderCopyEx hooked.' });
    }

    // Also hook SDL_RenderFillRect — used for solid-colour fills (dialogue
    // boxes, menu backgrounds). The caller from grandia2.exe is the UI renderer.
    var fillRectFn = sdl2Mod.findExportByName('SDL_RenderFillRect');
    if (fillRectFn) {
        var fillCallers = {};
        Interceptor.attach(fillRectFn, {
            onEnter: function(args) {
                var info = callerInfo(this.returnAddress);
                var key  = 'fillrect|' + info.key;
                if (!fillCallers[key]) {
                    fillCallers[key] = { count: 0, module: info.module, rva: info.rva };
                }
                fillCallers[key].count++;
                var n = fillCallers[key].count;
                if (n <= 3 || n % 500 === 0) {
                    send({ type: 'fillrect', caller_key: key,
                           caller_module: info.module, caller_rva: info.rva,
                           total_calls: n });
                }
            }
        });
        send({ type: 'info', msg: 'SDL_RenderFillRect hooked.' });
    }
}

send({ type: 'ready' });
"""

# key -> {count, module, rva, texture, src_rects, apis}
callers   = {}
fillrects = {}
data_lock = threading.Lock()
baseline  = set()
baseline_marked = [False]
last_print = [0.0]
frame_count = [0]


def record_copy(key, module, rva, texture, src_rect, api, total):
    with data_lock:
        if key not in callers:
            callers[key] = {'count': 0, 'module': module, 'rva': rva,
                            'texture': texture, 'src_rects': [], 'apis': set()}
        r = callers[key]
        r['count'] = total
        r['apis'].add(api)
        if src_rect and len(r['src_rects']) < 8:
            if not any(s['x'] == src_rect.get('x') for s in r['src_rects']):
                r['src_rects'].append(src_rect)


def record_fill(key, module, rva, total):
    with data_lock:
        if key not in fillrects:
            fillrects[key] = {'count': 0, 'module': module, 'rva': rva}
        fillrects[key]['count'] = total


def print_table(final=False):
    with data_lock:
        if not callers and not fillrects:
            print("  (no SDL2 render calls captured yet — is the game past the loading screen?)")
            return

        label = "Full summary" if final else "Top callers so far"
        all_c = sorted(callers.items(), key=lambda x: x[1]['count'], reverse=True)
        limit = len(all_c) if final else min(20, len(all_c))

        frames = frame_count[0] or 1
        print(f"\n{label} — {len(callers)} SDL_RenderCopy callers — {frames} frames elapsed")

        for key, info in all_c[:limit]:
            new  = ' [NEW]' if baseline_marked[0] and key not in baseline else ''
            apis = '/'.join(sorted(info['apis']))
            rcts = info['src_rects'][:4]
            rate = info['count'] / frames
            print(f"  {info['module']:<16} {info['rva']}  "
                  f"calls={info['count']:>8}  ({rate:5.1f}/frame)  "
                  f"tex={info['texture'][-8:]}  "
                  f"srcs={rcts}{new}")

        if fillrects:
            fill_sorted = sorted(fillrects.items(), key=lambda x: x[1]['count'], reverse=True)
            flimit = len(fill_sorted) if final else min(5, len(fill_sorted))
            print(f"\n  SDL_RenderFillRect callers:")
            for key, info in fill_sorted[:flimit]:
                new = ' [NEW]' if baseline_marked[0] and key not in baseline else ''
                print(f"    {info['module']:<16} {info['rva']}  calls={info['count']:>8}{new}")


def on_message(message, data):
    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            print("SDL2 hooks active. Open menus and trigger dialogue in-game.")
            print("M + Enter = mark baseline.  Enter alone = stop.\n")

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'error_msg':
            print(f"[!] {p['msg']}", file=sys.stderr)

        elif t == 'frame':
            frame_count[0] = p['count']

        elif t == 'copy':
            frame_count[0] = p.get('frames', frame_count[0])
            record_copy(p['caller_key'], p['caller_module'], p['caller_rva'],
                        p['texture'], p.get('src_rect'), p['api'], p['total_calls'])
            now = time.time()
            if now - last_print[0] > 3.0:
                last_print[0] = now
                print_table(final=False)

        elif t == 'fillrect':
            record_fill(p['caller_key'], p['caller_module'], p['caller_rva'], p['total_calls'])

    elif message['type'] == 'error':
        print(f"[Frida error] {message['stack']}", file=sys.stderr)


def input_loop(stop_event):
    while not stop_event.is_set():
        try:
            line = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            stop_event.set()
            return
        if line == 'm':
            with data_lock:
                baseline.clear()
                baseline.update(callers.keys())
                baseline.update(fillrects.keys())
                baseline_marked[0] = True
            print(f"[Baseline marked — {len(baseline)} callers recorded]")
        else:
            stop_event.set()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('-')]
    if not args:
        print("Usage: python 08_trace_sdl2.py <PID>")
        print("Get PID with: python 01_find_pid.py")
        sys.exit(1)

    pid = int(args[0])
    print(f"Attaching to PID {pid} ...")

    try:
        session = frida.attach(pid)
    except frida.ProcessNotFoundError:
        print("Process not found.")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run as Administrator.")
        sys.exit(1)

    script = session.create_script(FRIDA_SCRIPT)
    script.on('message', on_message)
    script.load()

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
