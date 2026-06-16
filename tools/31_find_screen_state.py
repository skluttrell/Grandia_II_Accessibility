"""
Tool 31: Find the screen/menu context variable via memory diff.

The mod needs to know which screen is active so it can pick the right label
map and avoid speaking before the title menu appears.

Strategy: capture the full game-module static memory at two different game
states and report every address whose value changed between them.  The
addresses that flip between "title menu active" and "dialog active" are
candidates for the screen context variable.

Usage:
  python 31_find_screen_state.py <PID>

Suggested session:
  1. Get to the title screen, make sure the main menu is fully visible.
     Press Enter to take snapshot A.
  2. Navigate into a sub-dialog (e.g. move to "Exit", press confirm to get
     the Yes/No dialog).  Press Enter to take snapshot B.
  3. Dismiss the dialog to go back to the title menu.
     Press Enter to take snapshot C (should revert A's values).
  4. Type 'done' to print candidates.

Candidates that changed A→B and reverted on C are the most interesting.
Output saved to 31_output.txt.
"""

import os
import sys
import struct
import threading
import frida

GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '31_output.txt')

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
        if (r.base.compare(modHi) < 0 && rHi.compare(modLo) > 0) {
            var lo = r.base.compare(modLo) < 0 ? modLo : r.base;
            var hi = rHi.compare(modHi) > 0 ? modHi : rHi;
            regions.push({ base: lo.toString(), size: hi.sub(lo).toInt32() });
        }
    });
    send({ type: 'regions', regions: regions });
}
"""

FRIDA_READ_SCRIPT = r"""
'use strict';
(function() {
    var base = ptr(__BASE__);
    var size = __SIZE__;
    try {
        send({ type: 'data', base: base.toString() }, base.readByteArray(size));
    } catch(e) {
        send({ type: 'data_err', base: base.toString(), msg: e.message });
    }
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
                log(f'  ERROR: {p["msg"]}')
        done.set()

    s = _session.create_script(FRIDA_DUMP_SCRIPT)
    s.on('message', on_msg)
    s.load()
    done.wait(timeout=10)
    try: s.unload()
    except Exception: pass
    return regions


def read_region(base, size):
    src = FRIDA_READ_SCRIPT.replace('__BASE__', hex(base)).replace('__SIZE__', str(size))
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
    try: s.unload()
    except Exception: pass
    return result[0]


def capture_snapshot(label):
    """Read all game-module static memory. Returns dict {addr: bytes(4)}."""
    log(f'  Capturing snapshot "{label}" ...')
    regions = get_regions()
    snap = {}
    total = 0
    for base, size in regions:
        data = read_region(base, size)
        if data is None:
            continue
        total += len(data)
        # Store every aligned DWORD
        for i in range(0, len(data) - 3, 4):
            addr = base + i
            snap[addr] = data[i:i+4]
    log(f'  Snapshot "{label}": {len(snap)} DWORDs ({total // 1024} KB)')
    return snap


def diff_snapshots(snap_a, label_a, snap_b, label_b):
    """Return list of (addr, val_a, val_b) where value changed."""
    changed = []
    for addr, val_a in snap_a.items():
        val_b = snap_b.get(addr)
        if val_b is not None and val_a != val_b:
            a = struct.unpack_from('<I', val_a)[0]
            b = struct.unpack_from('<I', val_b)[0]
            changed.append((addr, a, b))
    changed.sort(key=lambda x: x[0])
    log(f'  Diff {label_a}→{label_b}: {len(changed)} addresses changed')
    return changed


def main():
    global _session, _log_fh

    if len(sys.argv) < 2:
        print('Usage: python 31_find_screen_state.py <PID>')
        sys.exit(1)

    pid = int(sys.argv[1])
    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')
    log(f'Attaching to PID {pid} ...')

    try:
        _session = frida.attach(pid)
    except Exception as e:
        print(f'Attach failed: {e}')
        sys.exit(1)

    log('Attached.  Memory diff tool for screen-state detection.')
    log('')
    log('Steps:')
    log('  A  = title screen, main menu fully visible')
    log('  B  = sub-dialog visible (e.g. Exit → Yes/No confirmation)')
    log('  C  = back to title menu (dismiss the dialog)')
    log('')

    snapshots = {}
    snap_order = []

    while True:
        try:
            user_input = input("label (e.g. A, B, C) or 'done': ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if user_input.lower() in ('done', 'q', ''):
            break

        label = user_input.upper()
        snap = capture_snapshot(label)
        snapshots[label] = snap
        snap_order.append(label)

        if len(snap_order) >= 2:
            prev = snap_order[-2]
            changed = diff_snapshots(snapshots[prev], prev, snapshots[label], label)
            log(f'\n  Top changed addresses (diff {prev}→{label}):')
            # Filter to small values (0-255) — likely state enums
            small = [(a, v_a, v_b) for (a, v_a, v_b) in changed
                     if v_a < 256 and v_b < 256]
            log(f'  ({len(small)} with both values < 256 — likely state enums)')
            for addr, v_a, v_b in small[:50]:
                rva = addr - 0x90000
                log(f'    0x{addr:08x}  (RVA 0x{rva:06x})  {prev}={v_a}  {label}={v_b}')

    # Final: addresses that changed A→B but reverted on C
    if 'A' in snapshots and 'B' in snapshots and 'C' in snapshots:
        log('\n=== REVERTED CANDIDATES (changed A→B, back to A-value on C) ===')
        ab = {a: (v_a, v_b) for (a, v_a, v_b) in
              diff_snapshots(snapshots['A'], 'A', snapshots['B'], 'B')}
        reverted = []
        for addr, (v_a, v_b) in ab.items():
            c_bytes = snapshots['C'].get(addr)
            if c_bytes is not None:
                v_c = struct.unpack_from('<I', c_bytes)[0]
                if v_c == v_a and v_a < 256 and v_b < 256:
                    reverted.append((addr, v_a, v_b))
        reverted.sort(key=lambda x: x[0])
        log(f'  {len(reverted)} candidates:')
        for addr, v_a, v_b in reverted:
            rva = addr - 0x90000
            log(f'  0x{addr:08x}  (RVA 0x{rva:06x})  title={v_a}  dialog={v_b}  back={v_a}')

    try:
        _session.detach()
    except Exception:
        pass
    if _log_fh:
        _log_fh.close()
    print(f'\nOutput saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
