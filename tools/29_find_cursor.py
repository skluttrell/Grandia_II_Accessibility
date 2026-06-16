"""
Tool 29: Find the menu selection cursor variable.

The title screen has 3 options: New Game (0), Load Game (1), Exit (2).
We find the cursor variable by:
  1. Initial scan: collect ALL heap addresses containing a small integer (0/1/2)
  2. User moves cursor, then types the current index (0, 1, or 2) + Enter
  3. Re-scan: keep only addresses whose value NOW matches that index
  4. Repeat until few candidates remain

Works for ANY menu in the game (cursor always encodes selection position).

Usage:
  python 29_find_cursor.py <PID>

Interactive session:
  - The tool starts and prints how many candidates it found (usually millions)
  - Move cursor to a known position (e.g. "New Game" = 0)
  - Type: 0 <Enter>
  - Move cursor to next position (e.g. "Load Game" = 1)
  - Type: 1 <Enter>
  - Continue until count is small (< 10)
  - Type: done <Enter>  to print final candidates

Once you find the cursor address, compare across two game sessions.
A stable (same-value, same-address) candidate that changes when you
navigate is the cursor variable.

Output saved to 29_output.txt.
"""

import os
import sys
import time
import struct
import threading
import frida

GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '29_output.txt')
MAX_CANDIDATES = 200000  # cap to avoid OOM

# ── Frida script: dumps all readable non-module memory regions ─────────────────

FRIDA_DUMP_SCRIPT = r"""
'use strict';
var gm = Process.findModuleByName('grandia2.exe');
if (!gm) { send({ type: 'error', msg: 'module not found' }); }
else {
    var modLo = gm.base;
    var modHi = gm.base.add(gm.size);
    var regions = [];
    Process.enumerateRanges('rw-').forEach(function(r) {
        // Skip the game module itself (static globals change too slowly to be useful)
        // Include heap regions only
        if (r.base.compare(modHi) > 0 || r.base.add(r.size).compare(modLo) < 0) {
            regions.push({ base: r.base.toString(), size: r.size });
        }
    });
    send({ type: 'regions', regions: regions,
           mod_lo: modLo.toString(), mod_hi: modHi.toString() });
}
"""

FRIDA_READ_SCRIPT = r"""
'use strict';
(function() {
    var base = ptr(__BASE__);
    var size = __SIZE__;
    try {
        var buf = base.readByteArray(size);
        send({ type: 'data', base: base.toString() }, buf);
    } catch(e) {
        send({ type: 'data_err', base: base.toString(), msg: e.message });
    }
})();
"""

FRIDA_READ_ADDRS_SCRIPT = r"""
'use strict';
(function() {
    var addrs = __ADDRS__;
    var results = [];
    addrs.forEach(function(a) {
        try {
            var v = ptr(a).readU32();
            results.push({ addr: a, val: v });
        } catch(e) {
            results.push({ addr: a, val: -1 });
        }
    });
    send({ type: 'addr_values', results: results });
})();
"""

_log_fh = None
_session = None


def safe(s):
    return s.encode('ascii', errors='backslashreplace').decode('ascii')


def log(line=''):
    print(safe(line))
    if _log_fh:
        _log_fh.write(line + '\n')
        _log_fh.flush()


def run_script(src, callback):
    """Load a one-shot script, collect all messages into callback, return."""
    results = []
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            callback(message['payload'], data, results)
        done.set()

    s = _session.create_script(src)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=30)
    try:
        s.unload()
    except Exception:
        pass
    return results


def get_regions():
    """Return list of (base_int, size_int) for all rw- non-module regions."""
    regions = []
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            p = message['payload']
            if p.get('type') == 'regions':
                for r in p['regions']:
                    regions.append((int(r['base'], 16), r['size']))
        done.set()

    s = _session.create_script(FRIDA_DUMP_SCRIPT)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=10)
    try:
        s.unload()
    except Exception:
        pass
    return regions


def read_region(base, size):
    """Read a memory region; returns bytes or None."""
    src = (FRIDA_READ_SCRIPT
           .replace('__BASE__', hex(base))
           .replace('__SIZE__', str(size)))
    result = [None]
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            p = message['payload']
            if p.get('type') == 'data' and data is not None:
                result[0] = bytes(data)
        done.set()

    s = _session.create_script(src)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=15)
    try:
        s.unload()
    except Exception:
        pass
    return result[0]


def read_addresses(addr_list):
    """Read current U32 values at a list of addresses. Returns {addr: val}."""
    if not addr_list:
        return {}
    js_addrs = '[' + ','.join(hex(a) for a in addr_list) + ']'
    src = FRIDA_READ_ADDRS_SCRIPT.replace('__ADDRS__', js_addrs)
    result = {}
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            p = message['payload']
            if p.get('type') == 'addr_values':
                for r in p['results']:
                    result[r['addr']] = r['val']
        done.set()

    s = _session.create_script(src)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=30)
    try:
        s.unload()
    except Exception:
        pass
    return result


def initial_scan(target_val, scan_u8=True, scan_u32=True):
    """
    Scan all rw- heap memory for locations holding target_val.
    Returns set of candidate addresses.
    """
    regions = get_regions()
    log(f"  Scanning {len(regions)} memory regions for value={target_val} ...")
    candidates = set()
    total_bytes = sum(s for _, s in regions)
    scanned = 0

    for base, size in regions:
        data = read_region(base, size)
        if data is None:
            continue
        scanned += len(data)

        if scan_u8:
            for i, b in enumerate(data):
                if b == target_val:
                    candidates.add(base + i)
                    if len(candidates) >= MAX_CANDIDATES:
                        log(f"  [cap] Hit {MAX_CANDIDATES} candidates, stopping scan.")
                        return candidates

        if scan_u32 and len(data) >= 4:
            for i in range(0, len(data) - 3, 4):
                v = struct.unpack_from('<I', data, i)[0]
                if v == target_val:
                    candidates.add(base + i)
                    if len(candidates) >= MAX_CANDIDATES:
                        log(f"  [cap] Hit {MAX_CANDIDATES} candidates, stopping scan.")
                        return candidates

    log(f"  Scanned {scanned // 1024}KB across {len(regions)} regions.")
    return candidates


def filter_candidates(candidates, target_val):
    """
    Re-read all candidate addresses and keep those whose current value
    (as a DWORD or byte) matches target_val.
    """
    if not candidates:
        return set()

    addr_list = sorted(candidates)
    # Read in batches of 500 to avoid huge JS strings
    BATCH = 500
    current_vals = {}
    for i in range(0, len(addr_list), BATCH):
        batch = addr_list[i:i+BATCH]
        current_vals.update(read_addresses(batch))

    # Keep addresses where lower byte OR full DWORD matches
    kept = set()
    for addr, val in current_vals.items():
        if val == target_val or (val & 0xFF) == target_val:
            kept.add(addr)
    return kept


def main():
    global _session, _log_fh

    if len(sys.argv) < 2:
        print("Usage: python 29_find_cursor.py <PID>")
        sys.exit(1)

    pid = int(sys.argv[1])
    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')
    log(f"Attaching to PID {pid} ...")

    try:
        _session = frida.attach(pid)
    except Exception as e:
        print(f"Attach failed: {e}")
        sys.exit(1)

    log("Attached. Interactive cursor scanner.")
    log("")
    log("Instructions:")
    log("  1. Position cursor on a menu item (e.g. 'New Game' = usually index 0)")
    log("  2. Type the cursor index (0, 1, 2, ...) and press Enter")
    log("  3. Move cursor to next item, type new index, press Enter")
    log("  4. Repeat until few candidates remain")
    log("  5. Type 'done' to print final list and exit")
    log("")

    candidates = None
    round_num = 0

    while True:
        try:
            user_input = input("cursor-index (or 'done'): ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if user_input.lower() in ('done', 'q', 'exit', ''):
            break

        try:
            target = int(user_input)
        except ValueError:
            print("Please enter an integer or 'done'.")
            continue

        round_num += 1
        log(f"\n[Round {round_num}] Scanning for value={target} ...")

        if candidates is None:
            # First round: full scan
            candidates = initial_scan(target)
            log(f"  Initial scan: {len(candidates)} candidates")
        else:
            # Subsequent rounds: filter existing candidates
            before = len(candidates)
            candidates = filter_candidates(candidates, target)
            log(f"  Filtered: {before} → {len(candidates)} candidates")

        if len(candidates) <= 20:
            log(f"\n  Candidates ({len(candidates)}):")
            for addr in sorted(candidates):
                vals = read_addresses([addr])
                v = vals.get(addr, '?')
                log(f"    0x{addr:08x}  current_val={v}")
            if len(candidates) <= 5:
                log("  (Small enough — type 'done' or keep narrowing)")

    log(f"\n=== FINAL CANDIDATES ({len(candidates) if candidates else 0}) ===")
    if candidates:
        for addr in sorted(candidates):
            vals = read_addresses([addr])
            v = vals.get(addr, '?')
            log(f"  0x{addr:08x}  current_val={v}")

    try:
        _session.detach()
    except Exception:
        pass
    if _log_fh:
        _log_fh.close()
    print(f"\nOutput saved to: {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
