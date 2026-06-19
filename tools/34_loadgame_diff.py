"""
Tool 34: Load Game menu state diff.

Captures 5 states across the Load Game menu flow and diffs each transition
to identify:
  - which address holds the slot cursor (changes only on C→D)
  - which address signals "searching complete" (changes only on B→C)
  - how the known frame counter behaves in this sub-screen

States to capture (in order):
  A = title menu, cursor on "Load Game" — do NOT press confirm yet
  B = Load Game sub-screen open, "Searching for saved games" STILL VISIBLE
        (you have only a few seconds — have the game ready)
  C = slot selection visible, cursor at FIRST slot
  D = cursor moved DOWN one slot (press Down once from C)
  E = pressed Back/Cancel, back at title menu

Usage:
  python 34_loadgame_diff.py <PID>

Output written to 34_output.txt.
"""

import os
import sys
import struct
import threading
import frida

GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '34_output.txt')

# Known addresses to track across all states (absolute, ASLR disabled)
TRACKED = {
    0x005fc27c: 'title_cursor',
    0x007a6068: 'frame_counter',
    0x005fa670: 'ctx_670',
    0x005fa674: 'ctx_674',
}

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
    log(f'  Capturing snapshot "{label}" ...')
    regions = get_regions()
    snap = {}
    total = 0
    for base, size in regions:
        data = read_region(base, size)
        if data is None:
            continue
        total += len(data)
        for i in range(0, len(data) - 3, 4):
            addr = base + i
            snap[addr] = data[i:i+4]
    log(f'  Snapshot "{label}": {len(snap)} DWORDs ({total // 1024} KB)')
    return snap


def snap_val(snap, addr):
    b = snap.get(addr)
    return struct.unpack_from('<I', b)[0] if b else None


def diff_snaps(snap_a, snap_b):
    """Return list of (addr, val_a, val_b) for all changed addresses."""
    changed = []
    for addr, val_a in snap_a.items():
        val_b = snap_b.get(addr)
        if val_b is not None and val_a != val_b:
            a = struct.unpack_from('<I', val_a)[0]
            b = struct.unpack_from('<I', val_b)[0]
            changed.append((addr, a, b))
    changed.sort(key=lambda x: x[0])
    return changed


def report_diff(changed, label_a, label_b, limit=50):
    log(f'\n--- Diff {label_a} → {label_b}: {len(changed)} addresses changed ---')
    small = [(a, va, vb) for (a, va, vb) in changed if va < 256 and vb < 256]
    log(f'  ({len(small)} with both values < 256)')
    for addr, va, vb in small[:limit]:
        rva = addr - 0x90000
        log(f'    0x{addr:08x}  (RVA 0x{rva:06x})  {label_a}={va}  {label_b}={vb}')
    if len(small) > limit:
        log(f'    ... ({len(small) - limit} more not shown)')


def main():
    global _session, _log_fh

    if len(sys.argv) < 2:
        print('Usage: python 34_loadgame_diff.py <PID>')
        sys.exit(1)

    pid = int(sys.argv[1])
    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')

    log('Tool 34: Load Game menu diff')
    log('============================')
    log('')
    log('Capture these states IN ORDER:')
    log('')
    log('  A = title menu, cursor on "Load Game" (do NOT press confirm yet)')
    log('  B = Load Game sub-screen open, "Searching for saved games" VISIBLE')
    log('        ** you have only a few seconds — be ready to type B and Enter fast **')
    log('  C = slot selection visible, cursor at FIRST slot')
    log('  D = cursor moved to SECOND slot (press Down once from C)')
    log('  E = pressed Back/Cancel, returned to title menu')
    log('')
    log(f'Attaching to PID {pid} ...')

    try:
        _session = frida.attach(pid)
    except Exception as e:
        print(f'Attach failed: {e}')
        sys.exit(1)

    log('Attached.')
    log('')

    STATE_HINTS = {
        'A': 'title menu — cursor on "Load Game", not yet confirmed',
        'B': '"Searching for saved games" visible (act fast!)',
        'C': 'slot list visible — cursor at FIRST slot',
        'D': 'cursor at SECOND slot (pressed Down once)',
        'E': 'back at title menu after pressing Back/Cancel',
    }

    snapshots  = {}
    snap_order = []

    while True:
        remaining = [s for s in ['A','B','C','D','E'] if s not in snapshots]
        if not remaining:
            log('\nAll 5 states captured.')
            break

        next_state = remaining[0]
        hint = STATE_HINTS.get(next_state, '')
        try:
            prompt = f'\nReady for state {next_state} ({hint}).\nPress Enter to capture (or type "skip" / "done"): '
            user = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            break

        if user in ('done', 'q'):
            break
        if user == 'skip':
            log(f'  Skipped state {next_state}.')
            snap_order.append(next_state)
            snapshots[next_state] = None
            continue

        snap = capture_snapshot(next_state)
        snapshots[next_state] = snap
        snap_order.append(next_state)

        # Print diff from previous non-None snapshot immediately
        prev = next((s for s in reversed(snap_order[:-1]) if snapshots.get(s) is not None), None)
        if prev:
            changed = diff_snaps(snapshots[prev], snap)
            report_diff(changed, prev, next_state)

    # ── Final analysis ────────────────────────────────────────────────────────

    log('\n')
    log('═' * 60)
    log('FINAL ANALYSIS')
    log('═' * 60)

    # 1. Known-address tracking table
    log('\n--- Known addresses across all states ---')
    header = f"  {'Address':<14} {'Name':<16}" + ''.join(f'  {s:<6}' for s in 'ABCDE')
    log(header)
    for addr, name in sorted(TRACKED.items()):
        row = f"  0x{addr:08x}   {name:<16}"
        for s in 'ABCDE':
            snap = snapshots.get(s)
            if snap is None:
                row += f"  {'skip':<6}"
            else:
                v = snap_val(snap, addr)
                row += f"  {str(v) if v is not None else '?':<6}"
        log(row)

    # 2. Pure slot-cursor candidates: changed in C→D, NOT changed in A→B or B→C
    snaps_ok = all(snapshots.get(s) is not None for s in ['A','B','C','D'])
    if snaps_ok:
        ab = {addr for addr, _, _ in diff_snaps(snapshots['A'], snapshots['B'])}
        bc = {addr for addr, _, _ in diff_snaps(snapshots['B'], snapshots['C'])}
        cd = diff_snaps(snapshots['C'], snapshots['D'])

        pure_cursor = [(addr, va, vb) for addr, va, vb in cd
                       if addr not in ab and addr not in bc
                       and va < 256 and vb < 256]

        log('\n--- Slot cursor candidates (changed ONLY in C→D, small values) ---')
        log(f'  {len(pure_cursor)} candidates:')
        for addr, va, vb in pure_cursor:
            rva = addr - 0x90000
            log(f'  0x{addr:08x}  (RVA 0x{rva:06x})  slot1={va}  slot2={vb}')

    # 3. "Searching complete" candidates: changed in B→C, NOT in A→B
    snaps_bc_ok = all(snapshots.get(s) is not None for s in ['A','B','C'])
    if snaps_bc_ok:
        ab_set = {addr for addr, _, _ in diff_snaps(snapshots['A'], snapshots['B'])}
        bc_diff = diff_snaps(snapshots['B'], snapshots['C'])

        search_done = [(addr, va, vb) for addr, va, vb in bc_diff
                       if addr not in ab_set and va < 256 and vb < 256]

        log('\n--- "Searching complete" candidates (changed in B→C, NOT in A→B, small values) ---')
        log(f'  {len(search_done)} candidates:')
        for addr, va, vb in search_done:
            rva = addr - 0x90000
            log(f'  0x{addr:08x}  (RVA 0x{rva:06x})  searching={va}  slots_ready={vb}')

    # 4. Reverted candidates: changed A→C but back to A-value on E
    snaps_ace_ok = all(snapshots.get(s) is not None for s in ['A','C','E'])
    if snaps_ace_ok:
        ac = {addr: (va, vb) for addr, va, vb in diff_snaps(snapshots['A'], snapshots['C'])}
        reverted = []
        for addr, (va, vc) in ac.items():
            ve = snap_val(snapshots['E'], addr)
            if ve == va and va < 256 and vc < 256:
                reverted.append((addr, va, vc))
        reverted.sort(key=lambda x: x[0])
        log('\n--- Reverted candidates (changed A→C, back to A-value at E) ---')
        log(f'  {len(reverted)} candidates:')
        for addr, va, vc in reverted:
            rva = addr - 0x90000
            log(f'  0x{addr:08x}  (RVA 0x{rva:06x})  title={va}  loadgame={vc}  back={va}')

    try:
        _session.detach()
    except Exception:
        pass
    if _log_fh:
        _log_fh.close()
    print(f'\nOutput saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
