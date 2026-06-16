"""
Tool 11: Find the text function via memory access monitoring.

Instead of hooking the render pipeline (blocked by nvspcap.dll / ShadowPlay),
this tool finds the text string directly in memory and monitors it for
reads and writes. When the game accesses the string, the call stack is
captured — the caller in grandia2.exe is (or is very close to) the text
function we need to hook in the mod DLL.

How to use:

  1. Start the game and navigate to a screen where the target string is VISIBLE.
  2. Run this tool:
       python 11_watch_text.py <PID> "string to watch"
  3. The tool scans memory for the string (UTF-16 and UTF-8).
  4. It prints found addresses and starts monitoring them.
  5. Navigate AWAY from the screen (change what is displayed) to trigger writes.
  6. A call stack is printed each time the text memory is accessed.
  7. Press Enter to stop.

Good target strings:
  "New Game"    — always on the title screen
  "Load Game"   — always on the title screen
  "Ryudo"       — character name, appears frequently

Example:
  python 11_watch_text.py 42860 "New Game"
"""

import sys
import time
import threading
import frida


def make_script(search_str: str) -> str:
    utf16_bytes = search_str.encode('utf-16-le')
    utf16_pattern = ' '.join(f'{b:02x}' for b in utf16_bytes)
    utf8_bytes = search_str.encode('utf-8')
    utf8_pattern = ' '.join(f'{b:02x}' for b in utf8_bytes)

    return r"""
'use strict';

var UTF16_PATTERN  = '""" + utf16_pattern + r"""';
var UTF8_PATTERN   = '""" + utf8_pattern + r"""';
var UTF16_LEN      = """ + str(len(utf16_bytes)) + r""";
var UTF8_LEN       = """ + str(len(utf8_bytes)) + r""";
var SEARCH_STR     = """ + repr(search_str) + r""";

var gameModule = Process.findModuleByName('grandia2.exe');
var gameBase   = gameModule ? gameModule.base : ptr(0);

function callerInfo(addr) {
    try {
        var mod = Process.findModuleByAddress(addr);
        if (mod) {
            var rva = '0x' + addr.sub(mod.base).toString(16).padStart(8, '0');
            return mod.name + ' ' + rva;
        }
    } catch(e) {}
    return addr.toString();
}

// ── Memory scan ──────────────────────────────────────────────────────────────

var found = [];   // list of {base, size, encoding, addr}

function scanPattern(pattern, len, encoding) {
    var ranges = Process.enumerateRanges('r--');
    ranges.forEach(function(range) {
        try {
            var matches = Memory.scanSync(range.base, range.size, pattern);
            matches.forEach(function(m) {
                found.push({ addr: m.address, len: len, encoding: encoding });
                send({ type: 'found', encoding: encoding,
                       addr: m.address.toString(),
                       module: callerInfo(m.address) });
            });
        } catch(e) {}
    });
}

send({ type: 'info', msg: 'Scanning for ' + JSON.stringify(SEARCH_STR) + ' (UTF-16 and UTF-8)...' });
scanPattern(UTF16_PATTERN, UTF16_LEN, 'utf-16');
scanPattern(UTF8_PATTERN,  UTF8_LEN,  'utf-8');

if (found.length === 0) {
    send({ type: 'not_found',
           msg: 'String not found in process memory. Is it currently displayed on screen?' });
} else {
    send({ type: 'scan_done', count: found.length });
}

// ── Memory access monitor ────────────────────────────────────────────────────

var monitored = false;
var accessLog  = {};   // key -> count (to de-dup rapid repeats)
var monitorOn  = [false];

function buildRanges() {
    // One range per found address, covering just the string bytes.
    // MemoryAccessMonitor works at page granularity (4KB), so we'll see
    // all accesses on the same page — we filter by address in the callback.
    var ranges = [];
    var seen = {};
    found.forEach(function(f) {
        var pageBase = f.addr.and(~0xFFF);   // align down to 4KB page
        var key = pageBase.toString();
        if (!seen[key]) {
            seen[key] = true;
            ranges.push({ base: pageBase, size: 0x1000 });
        }
    });
    return ranges;
}

function installMonitor() {
    if (found.length === 0) return;

    var ranges = buildRanges();

    MemoryAccessMonitor.enable(ranges, {
        onAccess: function(details) {
            var op   = details.operation;   // 'read' | 'write' | 'execute'
            var addr = details.address;
            var from = details.from;

            // Filter: only report accesses that land within a found string.
            // IMPORTANT: NativePointer objects cannot be compared with >= or <
            // in JavaScript (object comparison, not numeric). Use .compare().
            var hit = false;
            var matchedEncoding = '?';
            found.forEach(function(f) {
                if (addr.compare(f.addr) >= 0 &&
                    addr.compare(f.addr.add(f.len)) < 0) {
                    hit = true;
                    matchedEncoding = f.encoding;
                }
            });

            if (!hit) {
                // Different byte on the same page was accessed — re-arm and ignore.
                try { installMonitor(); } catch(e) {}
                return;
            }

            // De-duplicate: suppress after 8 fires from the same caller+op.
            var dedupeKey = op + '|' + from.toString();
            var prevCount = accessLog[dedupeKey] || 0;
            accessLog[dedupeKey] = prevCount + 1;
            if (prevCount >= 8) {
                try { installMonitor(); } catch(e) {}
                return;
            }

            // Collect backtrace.
            var frames = [];
            try {
                var bt = Thread.backtrace(details.context, Backtracer.ACCURATE);
                frames = bt.map(function(a) { return callerInfo(a); });
            } catch(e) {
                frames = ['(backtrace failed: ' + e.message + ')'];
            }

            send({ type: 'access',
                   operation: op,
                   encoding: matchedEncoding,
                   addr: addr.toString(),
                   from: callerInfo(from),
                   frames: frames,
                   count: prevCount + 1 });

            // Re-arm for the next access.
            try { installMonitor(); } catch(e) {}
        }
    });
}

// ── Self-test: confirm MemoryAccessMonitor works on the found pages ───────────
// After enabling the monitor, we deliberately read one byte from each found
// address. If the monitor is working, we'll immediately see a 'access' event
// from frida-agent.dll. If we see nothing, MemoryAccessMonitor is not firing
// (page protection can't be set on these addresses, likely GPU-mapped memory).

function selfTest() {
    if (found.length === 0) return;
    send({ type: 'info', msg: 'Self-test: reading from found addresses to verify monitor fires...' });
    found.forEach(function(f) {
        try {
            var b = f.addr.readU8();  // this access should trigger the monitor
            // If monitor fires, it will be caught above and reported as 'access'.
            // The 'from' will be frida-agent.dll — that confirms the monitor works.
        } catch(e) {
            send({ type: 'warn', msg: 'Self-test read failed at ' + f.addr + ': ' + e.message });
        }
    });
}

// Install monitor, then run self-test 100ms later.
setTimeout(function() {
    installMonitor();
    setTimeout(selfTest, 100);
}, 200);

send({ type: 'ready' });
"""


# ── Python side ───────────────────────────────────────────────────────────────

data_lock = threading.Lock()
stop_event = threading.Event()

# de-dup: only print a given (op, from) combination N times
seen_accesses: dict = {}
MAX_REPEAT = 5


def on_message(message, data):
    global seen_accesses

    if message['type'] == 'send':
        p = message['payload']
        if not isinstance(p, dict):
            return
        t = p.get('type', '')

        if t == 'ready':
            pass  # confirmed via other messages

        elif t == 'info':
            print(f"[i] {p['msg']}")

        elif t == 'found':
            print(f"[+] Found ({p['encoding']}) at {p['addr']}  ({p['module']})")

        elif t == 'not_found':
            print(f"\n[!] {p['msg']}")
            print("    Make sure the string is on screen and try again.")

        elif t == 'scan_done':
            n = p['count']
            print(f"\n[+] Scan complete — {n} address{'es' if n != 1 else ''} found.")
            print("    Memory monitor is now active.")
            print("    Navigate away or trigger the text to change to see write accesses.\n")

        elif t == 'warn':
            print(f"[!] {p['msg']}", file=sys.stderr)

        elif t == 'access':
            op     = p['operation']
            addr   = p['addr']
            frm    = p['from']
            frames = p.get('frames', [])
            enc    = p.get('encoding', '?')
            cnt    = p.get('count', 1)

            is_self_test = 'frida-agent' in frm.lower()
            if is_self_test and cnt == 1:
                print(f"[SELF-TEST OK] Monitor is working — frida-agent.dll read fired.")
                print(f"               Future accesses from game code will appear below.\n")
                return

            marker = '>>> WRITE <<<' if op == 'write' else '    read    '
            print(f"\n[{marker}]  #{cnt}  addr={addr}  enc={enc}  from={frm}")
            if frames:
                print("  Call stack (top = most recent):")
                for i, f in enumerate(frames[:12]):
                    print(f"    [{i:2d}] {f}")

    elif message['type'] == 'error':
        print(f"[Frida error] {message.get('stack', message)}", file=sys.stderr)


def input_loop():
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    stop_event.set()


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        print("Usage: python 11_watch_text.py <PID> <string>")
        sys.exit(1)

    pid        = int(sys.argv[1])
    search_str = sys.argv[2]

    print(f"Attaching to PID {pid} ...")
    print(f"Searching for: {search_str!r}\n")

    try:
        session = frida.attach(pid)
    except frida.ProcessNotFoundError:
        print("Process not found.")
        sys.exit(1)
    except frida.PermissionDeniedError:
        print("Permission denied. Run as Administrator.")
        sys.exit(1)

    script = session.create_script(make_script(search_str))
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
