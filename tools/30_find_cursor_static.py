"""
Tool 30: Find the menu selection cursor variable — static memory only.

Tool 29 scanned heap memory only; cursor variables are almost always static
globals living inside the game module's BSS/data segment (0x90000–0xFF4000).
This tool scans ONLY the game module's rw- pages.

Usage:
  python 30_find_cursor_static.py <PID>

Interactive session (same as tool 29):
  - Move cursor to a known position, type the index, press Enter
  - Repeat until candidates are small (< 10)
  - Type 'done' to print final list

Notes:
  - The module data segment is ~7 MB; initial scan is fast.
  - Scans both U8 and U32 aligned values.
  - Output saved to 30_output.txt.
"""

import os
import sys
import struct
import threading
import frida

GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '30_output.txt')

# Only enumerate rw- ranges that overlap the game module
FRIDA_DUMP_SCRIPT = r"""
'use strict';
var gm = Process.findModuleByName('grandia2.exe');
if (!gm) { send({ type: 'error', msg: 'module not found' }); }
else {
    var modLo = gm.base;
    var modHi = gm.base.add(gm.size);
    var regions = [];
    Process.enumerateRanges('rw-').forEach(function(r) {
        var rHi = r.base.add(r.size);
        // Keep only ranges that overlap the game module
        if (r.base.compare(modHi) < 0 && rHi.compare(modLo) > 0) {
            // Clamp to module bounds
            var lo = r.base.compare(modLo) < 0 ? modLo : r.base;
            var hi = rHi.compare(modHi) > 0 ? modHi : rHi;
            regions.push({ base: lo.toString(), size: hi.sub(lo).toInt32() });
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


def get_regions():
    regions = []
    done = threading.Event()

    def on_msg(message, data):
        if message['type'] == 'send':
            p = message['payload']
            if p.get('type') == 'regions':
                for r in p['regions']:
                    regions.append((int(r['base'], 16), r['size']))
            elif p.get('type') == 'error':
                log(f"  ERROR: {p['msg']}")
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


def initial_scan(target_val):
    regions = get_regions()
    if not regions:
        log("  No rw- pages found in game module. Is the game running?")
        return set()
    total = sum(s for _, s in regions)
    log(f"  Scanning {len(regions)} module page(s) ({total // 1024} KB) for value={target_val} ...")
    candidates = set()

    for base, size in regions:
        data = read_region(base, size)
        if data is None:
            continue
        # U8 scan
        for i, b in enumerate(data):
            if b == target_val:
                candidates.add(base + i)
        # U32 aligned scan
        for i in range(0, len(data) - 3, 4):
            v = struct.unpack_from('<I', data, i)[0]
            if v == target_val:
                candidates.add(base + i)

    log(f"  Initial scan complete: {len(candidates)} candidates")
    return candidates


def filter_candidates(candidates, target_val):
    if not candidates:
        return set()
    addr_list = sorted(candidates)
    BATCH = 500
    current_vals = {}
    for i in range(0, len(addr_list), BATCH):
        batch = addr_list[i:i + BATCH]
        current_vals.update(read_addresses(batch))

    kept = set()
    for addr, val in current_vals.items():
        if val == target_val or (val & 0xFF) == target_val:
            kept.add(addr)
    return kept


def main():
    global _session, _log_fh

    if len(sys.argv) < 2:
        print("Usage: python 30_find_cursor_static.py <PID>")
        sys.exit(1)

    pid = int(sys.argv[1])
    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')
    log(f"Attaching to PID {pid} ...")

    try:
        _session = frida.attach(pid)
    except Exception as e:
        print(f"Attach failed: {e}")
        sys.exit(1)

    log("Attached. Scanning game module static memory only.")
    log("")
    log("Instructions:")
    log("  1. On the title screen, move cursor to 'New Game' (index 0)")
    log("  2. Type: 0  then Enter")
    log("  3. Move to 'Load Game' (index 1), type: 1  then Enter")
    log("  4. Move to 'Exit' (index 2), type: 2  then Enter")
    log("  5. Keep alternating until candidates are small, then type 'done'")
    log("")
    log("If index 0/1/2 yields no candidates, try 1/2/3 (some games are 1-based).")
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
        log(f"\n[Round {round_num}] value={target} ...")

        if candidates is None:
            candidates = initial_scan(target)
        else:
            before = len(candidates)
            candidates = filter_candidates(candidates, target)
            log(f"  Filtered: {before} → {len(candidates)} candidates")

        if len(candidates) <= 20:
            log(f"\n  Candidates ({len(candidates)}):")
            for addr in sorted(candidates):
                vals = read_addresses([addr])
                v = vals.get(addr, '?')
                rva = addr - 0x90000
                log(f"    0x{addr:08x}  (RVA 0x{rva:06x})  current_val={v}")
            if len(candidates) <= 5:
                log("  (Small enough — type 'done' or keep narrowing)")

    log(f"\n=== FINAL CANDIDATES ({len(candidates) if candidates else 0}) ===")
    if candidates:
        for addr in sorted(candidates):
            vals = read_addresses([addr])
            v = vals.get(addr, '?')
            rva = addr - 0x90000
            log(f"  0x{addr:08x}  (RVA 0x{rva:06x})  current_val={v}")

    try:
        _session.detach()
    except Exception:
        pass
    if _log_fh:
        _log_fh.close()
    print(f"\nOutput saved to: {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
