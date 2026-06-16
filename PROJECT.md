# Grandia II Accessibility Mod — Project Document

Last updated: 2026-06-10

---

## Table of Contents

1. Project Summary
2. Feature Goals
3. Technical Architecture
4. Research Findings
5. Work Completed
6. Open Questions
7. Next Steps
8. Decision Log

---

## 1. Project Summary

This project builds a mod for Grandia II HD Remaster (Steam, App ID 330390) that
makes the game fully playable by blind and visually impaired users. The mod
runs as a native DLL that loads alongside the game and supplements it with
screen reader output, audio navigation cues, and query tools for the game
world.

The game has no existing accessibility infrastructure and an extremely small
modding community. This is original work. The closest precedent is the FF8
Accessibility Mod (GitHub: ampage87/FFVIII-Accessibility-Mod), which solved
identical problems for a similar engine and is used as an architectural
reference.

### Constraints

- The developer is blind. All tools, workflows, and documentation must be
  fully operable from the command line without any GUI dependency.
- No "ask a sighted person" workarounds. Every step must be independently
  executable.
- Target users are blind and visually impaired players, so audio and screen
  reader output are the primary interfaces.

---

## 2. Feature Goals

Status values: Planned | In Progress | Complete | Blocked

### 2.1 Menu Reading System — Planned

Read menu text and currently highlighted selection and send it to a screen
reader whenever the selection changes.

Scope:
- Main menu (Items, Magic, Equipment, Status, etc.)
- Battle command menu
- Shop menus
- Save/Load screen
- All sub-menus

Deliverable: Screen reader announces the highlighted item name when focus
moves, and announces the menu name when a menu opens.

### 2.2 NPC Dialogue Reading — Planned

For any NPC text that is not covered by the game's own voice acting, send
the text to a screen reader as it appears on screen.

Scope:
- Field NPC dialogue
- Story cutscene text not voiced
- Battle text popups
- Tutorial messages
- Shop dialogue

Note: The game has partial voice acting. The mod must detect whether a line
is voiced and suppress screen reader output for voiced lines to avoid
overlap.

### 2.3 Footstep and Movement Audio Cues — Planned

Play audio cues tied to the player character's movement state.

Cues needed:
- Walking footstep sound while moving (confirms movement is happening)
- Distinct sound when movement is blocked by a wall or obstacle (replaces
  the visual of the character bumping and stopping)
- Optional: different footstep tone for different surface types if the game
  exposes that data

### 2.4 Wall Proximity Tone — Planned

A continuous or repeating tone whose pitch or frequency changes based on
the player's distance to the nearest wall or obstacle. Lets the user sense
enclosed spaces, corridors, and open areas without vision.

Implementation approach TBD pending discovery of how collision data is
stored at runtime.

### 2.5 Environment Query Keys — Planned

Hotkeys the player presses to query what is nearby in the game world. The
mod reads from the entity list in memory and speaks results via screen
reader.

Queries needed:
- Nearby NPCs (name and approximate direction)
- Doors and exits (direction and label if available)
- Interactive objects (chests, switches, etc.)
- Current room or area name

Design note: Results should be sorted by distance and limited to a useful
number (e.g. closest 5) to avoid overwhelming output.

### 2.6 Battle Accessibility — Planned

The battle system is turn-based with an ATB-style gauge. The following
information needs to be accessible:
- Turn order / who acts next
- Available commands for the current actor
- Damage numbers and action results as they happen
- Enemy HP status (full, hurt, critical, etc. — not exact numbers unless
  accessible)
- Status effects applied or removed

---

## 3. Technical Architecture

### 3.1 Injection Method

The mod will load into the game process via a proxy DLL placed in the game
root directory. The game loads its DirectX dependencies on startup and the
proxy intercepts that load to inject the mod.

Chosen method: Ultimate ASI Loader (GitHub: ThirteenAG/Ultimate-ASI-Loader)

How it works:
- Rename the ASI Loader as dxgi.dll and place it in the game folder.
- The game loads dxgi.dll on startup (it is a confirmed import of grandia2.exe).
- The ASI Loader then loads all .asi files in the same folder.
- The mod is compiled as a DLL and renamed to a .asi file.

Why dxgi.dll and not dinput8.dll:
- grandia2.exe does NOT import dinput8.dll. The HD Remaster uses SDL2 for
  input, not DirectInput. Placing dinput8.dll in the game folder would have
  no effect.
- grandia2.exe DOES import dxgi.dll (required for all D3D11 apps).
- dxgi.dll is not in Windows' KnownDLLs list, so the OS loads from the
  application directory first — our proxy will be found before the real one.
- This is the same injection method used by ReShade and Special K for D3D11
  games.

Alternative if ASI Loader has issues: compile the mod itself as dxgi.dll
and forward the real DXGI calls manually (a proxy DLL).

### 3.2 Hook Framework

MinHook (GitHub: TsudaKageyu/minhook)

Used to intercept arbitrary internal game functions once the mod is loaded.
MinHook patches function preambles at runtime to redirect calls through the
mod's handlers before (or instead of) the original function.

### 3.3 Mod Language

C++ (native 32-bit DLL, compiled with MSVC or MinGW targeting x86)

grandia2.exe is a 32-bit process. Confirmed by sigcheck (MachineType: 32-bit),
Task Manager, and the observed x86 thiscall calling convention in Frida
(ECX = this pointer, module base at 0x90000). The mod DLL must also be 32-bit.

Note: the MSVC 2015 runtime (msvcp140.dll, vcruntime140.dll) ships both 32-bit
and 64-bit variants; the presence of those DLLs does not imply a 64-bit host
process. An earlier entry in this document incorrectly concluded 64-bit from
those imports — that conclusion was wrong.

### 3.4 Screen Reader API

Decision: Tolk (GitHub: dkager/tolk)

Tolk is a C-compatible abstraction library that supports NVDA, JAWS,
Window-Eyes, SuperNova, System Access, ZoomText, and SAPI as a fallback.
The mod ships Tolk.dll and the associated screen-reader client DLLs
alongside it.

Alternative considered: UniversalSpeech — same capability, slightly
different API. Either works. Tolk chosen because it has C/C++ headers and
is more widely used in game mods.

Fallback: If no screen reader is detected, fall through to Windows SAPI
(built-in, no DLL required) so the mod works on any machine.

### 3.5 Audio Output

For footstep and proximity cues: XAudio2 for pitch-shiftable proximity tones
and PlaySound/winmm for simple WAV cues. XAudio2 is preferred and is already
used by the game itself (xaudio2_9redist.dll is in the game directory).

Note: winmm.dll is also imported by the game; we can use PlaySound directly
without shipping an additional audio DLL.

Audio files will be WAV assets shipped with the mod.

### 3.6 Game Engine Facts

- Target: Grandia II HD Remaster, Steam App ID 330390 (current build as of 2019 update)
- Note on naming: The game was originally called "Anniversary Edition" on Steam,
  then renamed "HD Remaster" by a 2019 in-place update. Same app, same exe.
  Mods targeting the old AE build are incompatible with the current HD Remaster
  build. This project targets the HD Remaster (current) build only.
- Executable: grandia2.exe (32-bit x86)
- Runtime: MSVC 2015 32-bit (msvcp140.dll, vcruntime140.dll)
- Engine: Custom native Win64, ported from original Game Arts Dreamcast
  engine by SkyBox Labs / Sickhead Games
- Graphics: Direct3D 11 (imports d3d11.dll and dxgi.dll; .cso compiled
  shader files confirm HLSL/D3D11 pipeline)
- Input/Window: SDL2 (SDL2.dll in game directory; SDL2-CS.dll used by
  the .NET launcher only)
- Audio: XAudio2 (xaudio2_9redist.dll) + winmm.dll
- No Unity, Mono, or .NET in the game process itself — BepInEx and
  MelonLoader do not apply to grandia2.exe (the launcher is .NET)
- Does NOT import dinput8.dll — DirectInput is not used
- Dialogue stored on disk as .mdt files inside CRI Middleware AFS archives
- The MDT format is documented (see Research Findings)
- In-game text (including UI strings like "New Game") is NOT stored as plain
  ASCII anywhere in the executable or memory — it uses the custom MDT
  font-table encoding even at runtime

### 3.7 Project Folder Structure

```
GrandiaII/
  PROJECT.md            <- this file
  tools/                <- diagnostic and memory-scanning scripts (Python)
  mod/                  <- the C++ mod DLL (not yet created)
  assets/               <- audio files, config (not yet created)
```

---

## 4. Research Findings

### 4.1 Existing Mods

The Grandia II modding community is essentially inactive. Three mods exist
on Nexus Mods for the Anniversary Edition, all texture replacements. No one
has done runtime hooking, DLL injection, or any accessibility work for this
game. This project is the first of its kind for Grandia II.

### 4.2 MDT Dialogue File Format

Dialogue is stored in .mdt files inside AFS archives. Format details:
- 512-byte header with 8-byte pointer table entries
- Offset 0x78: length of segment
- Offset 0x7C: pointer to segment start
- Text encoding: non-standard (byte = font table index, not ASCII)
  - Value = font sequence number + 0x1F
  - Example: 'A' = font position 11 = hex 0x2A
- Control codes: 0x1F = newline, 0x1DFF = pause, 0x1A = new text box
- Pointers are offsets multiplied by 8

This encoding means that scanning memory for ASCII dialogue text will not
find on-disk strings directly. At runtime, the game likely decodes these
into a standard character buffer before rendering. The Frida text API hook
intercepts after decoding, which is what we need.

Reference: github.com/TrekkiesUnite118/GrandiaTranslation/wiki/MDT-and-MDP-File-Formats

### 4.3 AFS Archive Tools

For offline inspection of dialogue files:
- cri_afs_tool (KwasTools): github.com/ThisKwasior/KwasTools — confirmed
  working with Grandia II
- afs_util: github.com/Isaac-Lozano/afs_util

### 4.4 Runtime Memory — Known

From published Cheat Engine tables (FearLessRevolution):
- Gold, HP, SP, character stats, and inventory are mapped at runtime
- Use the HD Remaster table: https://fearlessrevolution.com/viewtopic.php?t=10666
- The Anniversary Edition table (t=1276) targets the old pre-2019 build and
  addresses from it will not apply to the current executable

Not yet mapped (requires our discovery tools):
- Dialogue string buffer pointer
- Menu state (selected item, item list)
- Player world position (X, Y, Z)
- Entity list (NPCs, doors, interactive objects)

### 4.5 FF8 Accessibility Mod Architecture

The best direct reference for this project. Key patterns:
- Uses dinput8.dll proxy for injection (identical to our approach)
- Uses MinHook to intercept dialogue opcode dispatchers
- Intercepts text before it renders to extract raw dialogue
- Hooks ReadFile API to detect FMV playback
- Uses Windows SAPI directly for speech output
- Written in C++, single DLL, no external dependencies beyond SAPI

Source: github.com/ampage87/FFVIII-Accessibility-Mod

### 4.6 Screen Reader Libraries Evaluated

| Library          | Supports                          | Language | Notes                          |
|------------------|-----------------------------------|----------|--------------------------------|
| Tolk             | NVDA, JAWS, SAPI, others          | C/C#/etc | Chosen for this project        |
| UniversalSpeech  | NVDA, JAWS, SAPI, others          | C/C#/etc | Equally viable, more languages |
| NVDA Controller  | NVDA only (official API)          | C/C++    | Too narrow, no SAPI fallback   |
| Windows SAPI     | Built-in TTS only                 | COM/C++  | Used as fallback               |

### 4.7 Accessibility Modding Precedents

Other games that have received accessible mods and their methods:
- Final Fantasy VIII (Steam 2013): dinput8.dll + MinHook + SAPI — our model
- Final Fantasy V/VI Pixel Remaster: Unity, MelonLoader, Tolk
- Slay the Spire: ModTheSpire (Java), Tolk
- Phoenix Wright Trilogy: Unity, MelonLoader, UniversalSpeech
- Plants vs. Zombies: external process, accessible_output2

All Unity-based approaches are irrelevant to this project (wrong engine).
The FF8 mod is the direct reference.

---

## 5. Work Completed

### 5.1 Research Phase — Complete

- Confirmed game engine type (custom Win32 native, not Unity)
- Identified injection method (dinput8.dll / ASI Loader)
- Identified hook framework (MinHook)
- Identified screen reader library (Tolk)
- Found all relevant precedent projects
- Documented MDT file format
- Located existing CE memory tables as starting reference
- Confirmed no accessible alternatives to Cheat Engine exist natively;
  all memory discovery must use CLI tools

### 5.2 Developer Tooling — Complete

All diagnostic tools are in the tools/ folder. These are used to find
memory addresses before writing any mod code.

Files created:
- tools/README.md — complete step-by-step instructions with examples
- tools/requirements.txt — pip install -r requirements.txt to set up
- tools/01_find_pid.py — find the running game's process ID
- tools/02_trace_text.py — hook GDI text APIs, print all strings rendered
- tools/03_scan_string.py — scan memory for a known string
- tools/04_scan_number.py — scan memory for a float or integer value
- tools/05_narrow_scan.py — interactive filter loop (replaces CE Next Scan)
- tools/06_watch_address.py — monitor an address for changes, show context
- tools/frida_scripts/trace_text.js — Frida hook used by tool 02
- tools/frida_scripts/trace_menu.js — menu-specialised Frida hook

### 5.3 Notification Hook — Complete

Claude Code is configured to play a Windows system sound and show a toast
notification when a response is finished. Hook is in ~/.claude/settings.json
(Stop event) calling ~/.claude/hooks/claude-done.ps1.

---

## 6. Open Questions

### 6.1 Does the game use GDI for text rendering?

The Frida text trace (tool 02) hooks GDI functions. If the game renders text
via a custom DirectX 9 texture-based font system (which is common for
Japanese RPG ports), GDI hooks will produce no output.

If GDI hooks return nothing:
- Use 03_scan_string.py to find the decoded string buffer by content
- Use CDB (cdb.exe from Windows Debugging Tools) to set a write watchpoint
  on that address and identify which code writes to it
- That gives the function RVA even without GDI hooks

This is the highest-priority unknown to resolve in the first tool session.

### 6.2 Is ASLR enabled for grandia2.exe?

If Address Space Layout Randomisation is active, the base address of
grandia2.exe shifts each launch and the caller RVA approach still works
(RVA is relative to the base), but absolute addresses from scanning will
not be stable.

For the mod: always compute addresses as (module base + RVA), never
hard-code absolute addresses. The RVA is stable.

For the discovery tools: tool 02 already outputs RVAs. Tools 03-06 output
absolute addresses which need to be re-found each session if ASLR is on.
This is expected and normal.

### 6.3 How is the currently-voiced line distinguished from unvoiced lines?

The game has partial voice acting. To avoid the screen reader talking over
voice audio, the mod needs to know whether a given dialogue line has a
voice clip attached. Possible approaches:
- Check if an audio resource is loaded/playing when the dialogue box opens
- Look for a voiced/unvoiced flag in the MDT script data
- Detect the presence of a corresponding audio file for the dialogue ID
- Time-delay heuristic: if audio starts within N ms of the text appearing,
  suppress TTS

This decision can wait until the basic dialogue hook is working.

### 6.4 What is the entity list structure?

The environment query feature (2.5) needs a runtime list of NPCs, doors,
and interactive objects with their world positions. This structure is not
documented anywhere for this game.

Discovery approach: use tool 06 to watch the player position address while
walking toward an NPC, then look for nearby memory regions that contain a
coordinate pair that matches the NPC's apparent world position.

### 6.5 Wall/collision data format

The wall proximity tone (feature 2.4) needs either the game's collision
mesh or a way to detect that a movement command was blocked. The blocked-
movement detection is simpler: compare player position before and after a
move input; if it did not change, movement was blocked.

---

## 7. Next Steps

In priority order:

1. Install prerequisites and run tool 02 against the running game to
   determine whether GDI hooks capture dialogue text. This answers question
   6.1 and either confirms the primary approach or tells us to switch to
   the CDB watchpoint method.

2. Find the dialogue caller RVA using either tool 02 (if GDI hooks work)
   or the CDB watchpoint method (if they do not).

3. Find player position addresses using tools 04 and 05.

4. Set up the C++ mod DLL project scaffold: Visual Studio or CMake project,
   32-bit target, dinput8.dll proxy or ASI Loader integration, MinHook
   wired up, Tolk wired up, a dummy hook that logs to a file to confirm
   injection is working.

5. Implement dialogue hook: intercept the dialogue render function, extract
   the string, send to Tolk.

6. Implement menu reading: intercept the menu render function, detect
   selection changes, send current item to Tolk.

7. Implement footstep audio: poll player position at fixed interval, play
   sound when position changes, play blocked sound when position stays the
   same after a move input.

8. Implement environment query keys: hook an input handler, on query key
   press read the entity list, sort by distance, speak via Tolk.

9. Implement wall proximity tone: compute distance to nearest wall and drive
   an XAudio2 tone pitch from it.

---

## 8. Decision Log

Decisions made, with rationale, so they do not need to be re-debated later.

### 2026-06-10 — Injection method: ASI Loader over manual proxy DLL

Rationale: The ASI Loader is well-tested with this game (confirmed via
Special K usage reports), requires no custom forwarding code, and separates
the mod from the injection infrastructure. A manual proxy DLL is the fallback
if the ASI Loader has compatibility issues.

### 2026-06-13 — Injection DLL changed from dinput8.dll to dxgi.dll

Rationale: Binary inspection of grandia2.exe confirmed that the HD Remaster
does not import dinput8.dll. The game uses SDL2 for input, not DirectInput.
The correct proxy target is dxgi.dll, which the game does import (required
for all D3D11 apps) and which is not in Windows' KnownDLLs list.

### 2026-06-13 — Engine corrected: D3D11, not D3D9

Rationale: Binary inspection found .cso compiled shader files (D3D11 only),
confirmed d3d11.dll import (no d3d9.dll), and MSVC 2015 runtime (not
2010/2012). D3D9 assumptions were wrong. Mod DLL must use D3D11/dxgi proxy.

### 2026-06-15 — Bitness corrected: 32-bit, not 64-bit

Rationale: sigcheck confirms MachineType: 32-bit. Task Manager lists it under
32-bit processes. Frida observations (ECX as this pointer, module base at
0x90000) are consistent with 32-bit x86 thiscall. The earlier 64-bit conclusion
was wrong — the MSVC 2015 runtime ships both 32-bit and 64-bit variants.
Mod DLL must target x86 (32-bit). Calling convention is x86 thiscall/cdecl.

### 2026-06-13 — GDI text hooks will never work for this game

Rationale: The game renders all text (including UI strings like "New Game")
via the D3D11 pipeline using a custom bitmap font. No GDI functions are
called for text rendering. Text is not stored as plain ASCII in memory —
the custom MDT font-table encoding is used throughout. Text discovery
requires hooking the D3D11 rendering pipeline or the internal text
processing function upstream of D3D11.

### 2026-06-10 — Screen reader API: Tolk over UniversalSpeech

Rationale: Both are equally capable. Tolk was chosen because it has more
documented usage in game mod projects and has C++ headers with a minimal
integration footprint. Either library can be swapped in with minimal code
change if a problem arises.

### 2026-06-10 — No Cheat Engine in the workflow

Rationale: Cheat Engine's GUI is not screen reader accessible. All memory
discovery uses the Python CLI toolkit (tools/) which produces identical
results via keyboard-only text interfaces. CDB (Windows Console Debugger)
is available as a lower-level fallback, also fully text-based.

### 2026-06-10 — Dialogue: intercept at render time, not from MDT files

Rationale: The MDT on-disk encoding is non-standard (not ASCII). Intercepting
the text at the point it is drawn (after decoding) gives us the final,
rendered string with no need to reverse-engineer the font table. This is also
how the FF8 mod works.
