"""
Tool 36: Load Game REPEAT-ENTRY state diff.

Finds what changes in memory specifically when re-entering the Load Game
sub-screen on a WARM game (saves already cached from a previous visit).

We need this because the 5 addresses watched in tool 35 do not change on
repeat entry, yet the game shows a searching screen and blocks input briefly.

States:
  A = title menu, cursor on Load Game (warm game — already visited Load Game once)
  B = Load Game sub-screen, SEARCHING STATE (repeat entry)
        ** very brief — type B and Enter IMMEDIATELY after pressing confirm
           on Load Game in the game **
  C = slots visible (cursor at current slot, after searching completes)
  D = back at title menu

Key outputs:
  - ALL addresses that change A→B (not filtered by value size)
  - Addresses that change A→B and revert at D (clean state flags)

Usage:
  python 36_loadgame_reentry.py <PID>

Important: visit Load Game at least once before running this tool so the
game is in its cached/warm state.
"""

import os
import sys
import struct
import threading
import frida

GAME_MODULE = 'grandia2.exe'
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '36_output.txt')

# Already known — excluded from output to reduce noise
KNOWN_ADDRS = {0x005fc27c, 0x007a6068, 0x005fa670, 0x005fa674,
               0x005fc24c, 0x007a4c78, 0x007a53f8, 0x007a53fc, 0x005fc244}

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
    log(f'  Capturing "{label}" ...')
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
    changed = []
    for addr, val_a in snap_a.items():
        val_b = snap_b.get(addr)
        if val_b is not None and val_a != val_b:
            a = struct.unpack_from('<I', val_a)[0]
            b = struct.unpack_from('<I', val_b)[0]
            changed.append((addr, a, b))
    changed.sort(key=lambda x: x[0])
    return changed


def main():
    global _session, _log_fh

    if len(sys.argv) < 2:
        print('Usage: python 36_loadgame_reentry.py <PID>')
        sys.exit(1)

    pid = int(sys.argv[1])
    _log_fh = open(OUTPUT_FILE, 'w', encoding='utf-8')

    log('Tool 36: Load Game repeat-entry diff')
    log('=====================================')
    log('')
    log('IMPORTANT: Visit Load Game at least once before running this tool.')
    log('The game must be warm (saves already cached) for this test.')
    log('')
    log('States:')
    log('  A = title menu, cursor on Load Game (after prior Load Game visit)')
    log('  B = Load Game sub-screen, SEARCHING screen visible (repeat entry)')
    log('        *** Type B+Enter IMMEDIATELY after pressing confirm in-game ***')
    log('  C = slots visible, cursor at current slot')
    log('  D = back at title menu (pressed Back/Cancel)')
    log('')
    log(f'Attaching to PID {pid} ...')

    try:
        _session = frida.attach(pid)
    except Exception as e:
        print(f'Attach failed: {e}')
        sys.exit(1)

    log('Attached.')
    log('')

    snapshots = {}
    for label in ['A', 'B', 'C', 'D']:
        hints = {
            'A': 'title menu, cursor on Load Game',
            'B': 'SEARCHING screen (act fast!)',
            'C': 'slots visible',
            'D': 'back at title menu',
        }
        try:
            input(f'\nGet to state {label} ({hints[label]}), then press Enter here: ')
        except (EOFError, KeyboardInterrupt):
            break
        snapshots[label] = capture_snapshot(label)

    log('')
    log('=' * 60)
    log('RESULTS')
    log('=' * 60)

    if 'A' not in snapshots or 'B' not in snapshots:
        log('Need at least A and B snapshots.')
    else:
        ab = diff_snaps(snapshots['A'], snapshots['B'])
        # Exclude already-known addresses
        ab = [(a, va, vb) for a, va, vb in ab if a not in KNOWN_ADDRS]

        log(f'\n--- A->B diff (title -> searching, repeat entry): {len(ab)} new addresses ---')

        # Small values (< 256)
        small = [(a, va, vb) for a, va, vb in ab if va < 256 and vb < 256]
        log(f'  Small values (both < 256): {len(small)}')
        for addr, va, vb in small:
            rva = addr - 0x90000
            log(f'    0x{addr:08x}  (RVA 0x{rva:06x})  A={va}  B={vb}')

        # One value is 0 or 1 (possible boolean flags)
        flags = [(a, va, vb) for a, va, vb in ab
                 if (va == 0 or va == 1) and vb < 0x10000]
        log(f'  Possible flags (A=0 or 1, B<65536): {len(flags)}')
        for addr, va, vb in flags[:30]:
            rva = addr - 0x90000
            log(f'    0x{addr:08x}  (RVA 0x{rva:06x})  A={va}  B={vb}')
        if len(flags) > 30:
            log(f'    ... ({len(flags) - 30} more)')

        # All changed addresses (for completeness)
        log(f'  All {len(ab)} changed addresses:')
        for addr, va, vb in ab:
            rva = addr - 0x90000
            log(f'    0x{addr:08x}  (RVA 0x{rva:06x})  A={va}  B={vb}')

    # Reverted candidates: changed A->B, back to A value at D
    if all(k in snapshots for k in ['A', 'B', 'D']):
        ab_map = {a: (va, vb) for a, va, vb in diff_snaps(snapshots['A'], snapshots['B'])
                  if a not in KNOWN_ADDRS}
        reverted = []
        for addr, (va, vb) in ab_map.items():
            vd = snap_val(snapshots['D'], addr)
            if vd is not None and vd == va:
                reverted.append((addr, va, vb))
        reverted.sort(key=lambda x: x[0])
        log(f'\n--- Reverted (changed A->B, back to A at D): {len(reverted)} ---')
        for addr, va, vb in reverted:
            rva = addr - 0x90000
            log(f'  0x{addr:08x}  (RVA 0x{rva:06x})  title={va}  searching={vb}  back={va}')

    try:
        _session.detach()
    except Exception: pass
    if _log_fh:
        _log_fh.close()
    print(f'\nOutput saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
