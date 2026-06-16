"""
Tool 10: List all DLLs loaded in the game process.

This identifies which graphics API the game actually uses for rendering.
After tool 09 confirmed SDL_PollEvent is never called and D3D11 draw hooks
never fire, the most likely cause is that the game uses Direct3D 12 (D3D12)
rather than D3D11.

This script lists all loaded modules and flags the key ones.

Usage:
  python 10_list_modules.py <PID>

Run while the game is at the title screen or in gameplay. Output appears
immediately and the script exits. No interaction required.
"""

import sys
import frida

FRIDA_SCRIPT = r"""
'use strict';

var mods = Process.enumerateModules();

var result = mods.map(function(m) {
    return { name: m.name, base: m.base.toString(), size: m.size };
});

send({ type: 'modules', list: result });
"""

GRAPHICS_KEYWORDS = [
    ('d3d12', 'Direct3D 12 — this is the render API to hook'),
    ('d3d11', 'Direct3D 11'),
    ('d3d10', 'Direct3D 10'),
    ('d3d9',  'Direct3D 9'),
    ('dxgi',  'DXGI (swap chain, factory)'),
    ('opengl', 'OpenGL'),
    ('vulkan', 'Vulkan'),
    ('wined3d', 'Wine D3D translation layer'),
    ('nvapi', 'NVIDIA API'),
]

AUDIO_KEYWORDS = [
    ('sdl2', 'SDL2 (audio, window, or events)'),
    ('xaudio', 'XAudio2 (DirectX audio)'),
    ('fmod', 'FMOD audio engine'),
    ('ogg', 'OGG audio'),
    ('openal', 'OpenAL audio'),
]

INTERESTING_KEYWORDS = [
    ('cri', 'CRI Middleware (ADX2 audio / AFS archives)'),
    ('steamapi', 'Steam API'),
    ('steam_api', 'Steam API'),
    ('bink', 'Bink video'),
    ('mono', 'Mono/.NET runtime (unexpected in this game)'),
]


def categorise(name):
    lower = name.lower()
    flags = []
    for kw, label in GRAPHICS_KEYWORDS:
        if kw in lower:
            flags.append(('GRAPHICS', label))
    for kw, label in AUDIO_KEYWORDS:
        if kw in lower:
            flags.append(('AUDIO', label))
    for kw, label in INTERESTING_KEYWORDS:
        if kw in lower:
            flags.append(('NOTE', label))
    return flags


def on_message(message, data):
    if message['type'] != 'send':
        return
    p = message['payload']
    if p.get('type') != 'modules':
        return

    mods = p['list']
    print(f"\n{len(mods)} modules loaded in process:\n")

    flagged = []
    for m in sorted(mods, key=lambda x: x['name'].lower()):
        flags = categorise(m['name'])
        marker = ''
        if flags:
            marker = '  <-- ' + '; '.join(f[1] for f in flags)
            flagged.append((m['name'], flags))
        print(f"  {m['name']:<40} base={m['base']}{marker}")

    print(f"\n--- Key findings ({len(flagged)} flagged modules) ---\n")
    if not flagged:
        print("  No graphics, audio, or other flagged DLLs identified.")
        print("  Check the full list above for game-specific DLLs.")
    else:
        for name, flags in flagged:
            for category, label in flags:
                print(f"  [{category}] {name}: {label}")

    print()


def main():
    if len(sys.argv) < 2:
        print("Usage: python 10_list_modules.py <PID>")
        print("Get PID:  python 01_find_pid.py")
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

    script = session.create_script(FRIDA_SCRIPT)
    script.on('message', on_message)
    script.load()

    import time
    time.sleep(1.5)

    try:
        session.detach()
    except Exception:
        pass


if __name__ == '__main__':
    main()
