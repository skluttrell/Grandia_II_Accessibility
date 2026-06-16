# Grandia II Accessibility Mod — Research Log

Last updated: 2026-06-15

This document records the tool-by-tool memory investigation: what each tool
tried to find, what it found, whether the approach worked, and why we moved on.
It is the running lab notebook for the discovery phase.

Architecture documents, feature goals, and design decisions live in PROJECT.md.
Individual tool source files are in tools/.

---

## Key Constants (confirmed by Frida, stable across sessions)

| Symbol           | Value        | Notes                                          |
|------------------|-------------|------------------------------------------------|
| gameBase         | 0x00090000  | ASLR disabled; same every session              |
| module size      | 0x00764000  | grandia2.exe end = 0x00FF4000                  |
| glyph dispatch   | RVA 0x1D33C0 | fn=0x001d33c0; loops over glyph array          |
| per-glyph render | RVA 0x254900 | fn=0x00254900; called once per glyph           |
| glyph bitmap     | RVA 0x264C10 | fn=0x00264c10; draws the actual bitmap to D3D  |
| glyph struct [0] | 0x0034800C  | static, holds ptr+count for first glyph batch  |
| glyph struct [1] | 0x00348014  | 0x34800C + 8; consecutive 8-byte entries       |
| "this" save slot | 0x006BBB4C  | glyph dispatch saves ECX here each call        |

Bitness: **32-bit x86** (confirmed 2026-06-15 by sigcheck MachineType:32-bit
and Task Manager). Calling convention is x86 thiscall (ECX = this). The mod
DLL must be compiled as x86 (32-bit). Earlier PROJECT.md entry claiming 64-bit
was wrong — MSVC 2015 runtime ships both variants; presence of msvcp140.dll
does not imply 64-bit.

---

## Tool 07 — D3D11 Draw Call Tracer

**Goal:** Hook D3D11 DrawIndexed/Draw to identify which game addresses issue
small draw calls (characters are typically 2 triangles = 6 indices per draw).

**Outcome: Inconclusive / bypassed**

The D3D11 hook approach was investigated but direct hooks on DrawIndexed were
not the most effective path. The investigation pivoted to finding the upstream
text composition function that prepares glyphs before they hit D3D11.

---

## Tools 08–13 — SDL2 Trace, Module List, GDI, Texture Hooks

**Goal:** Find any hook point that gives us the text being rendered.

**Outcome: GDI never fires (CONFIRMED)**

Tool 02 (GDI trace) confirmed the game never calls any GDI text functions.
All text is rendered via a custom D3D11 bitmap font system. GDI hooks are
permanently off the table for this game.

Texture hooks (tool 12) and general register scanning (tool 19) were used to
zero in on the glyph pipeline.

---

## Tools 13–17 — Finding the Glyph Pipeline

**Goal:** Find which game function is responsible for placing glyph quads.

**Method:** Hook various candidates found by disassembling draw-call callers
and watching which function fires when text appears on screen.

**Key finding: fn=0x001d33c0 — the glyph dispatch loop**

This function fires every time glyphs are rendered on a sub-screen (Load Game,
Status, etc.). It takes a "this" pointer in ECX that points to a struct
containing {glyph_array_ptr, count}.

**Critical limitation discovered here:** fn=0x001d33c0 NEVER fires for the
title screen main menu ("New Game", "Load Game", "Exit"). Those three items
use a completely different rendering path — almost certainly pre-baked texture
sprites, not the glyph system. This means the glyph hook cannot read the
title screen selection.

---

## Tools 18–26 — Glyph Struct Deep Dive

**Goal:** Find a string pointer inside the glyph struct so we can recover what
text is being rendered.

**Method:** Hook fn=0x001d33c0, capture ECX, scan 256 bytes of the struct for
heap pointers, try to dereference them as strings.

**Outcome: No string back-pointer exists (CONFIRMED)**

Tool 28 dumped the full 256-byte glyph struct. Findings:

- Struct is an 8-byte entry: {glyph_array_ptr (4B), count (4B)}
- The glyph array itself contains per-glyph UV/render data
  (repeating pattern: 0x00100030 = texture atlas coords, 0x80/0xDF = Y bounds)
- There is NO pointer back to the original UTF-16 string anywhere in the struct
- The glyph dispatch function never receives or stores the source string
- The rendering pipeline is purely a "draw these quads" system; text identity
  was already consumed upstream

Two static struct instances observed:
  - 0x34800C: this=0x34800c, count=6  (short text, e.g. menu labels)
  - 0x348014: this=0x348014, count=19 (longer text, e.g. slot names)
  Both fire only on the Load Game sub-screen, never on the title menu.

---

## Tool 27 — String Table Global Pointer Hunt

**Goal:** Find a DWORD in grandia2.exe's data section that points to the heap
allocation containing menu strings ("New Game", "Load Game", etc.). A stable
global pointer would let the mod read any string at any time.

**Method:**
1. Scan non-module memory for 10 known UTF-16LE strings
2. Compute the range [min_addr - 0x10000 .. max_addr + 0x1000]
3. Scan the entire game module for DWORDs in that range
4. Compare RVAs across two game sessions; stable hits = global pointers

**Outcome: No global pointer found (CONFIRMED)**

Two sessions produced output files (27_output_1.txt, 27_output_2.txt).

**Why it failed: Windows DLL false positives destroyed the range**

Several target strings ("Continue", "System", "Options") are common English
words that appear in Windows DLLs (kernel32, user32, etc.) at stable addresses:
- "Continue" @ 0x1651576 — identical in both sessions (Windows DLL)
- "Options"  @ 0x19144904 — identical in both sessions (Windows DLL)

Because these false positives anchored the range high (~400MB wide), the scan
returned 145,000+ hits — overwhelmingly pointers to Windows DLL strings, not
game string table entries. Only 286 RVAs differed between sessions (genuine
runtime-varying globals). None of those 286 pointed into the game string heap.

**Conclusion:** The string table has no single direct global pointer in the
game's data section. The game likely builds the string table at startup and
accesses it via pointers passed on the stack or embedded in sub-system structs
— not a simple global.

---

## Tools 29–30 — Cursor Variable Scan

**Goal:** Find the integer that tracks which title-screen menu item is selected
(New Game=0, Load Game=1, Exit=2).

**Tool 29** scanned heap memory only — produced 0 candidates (cursor is not on
the heap).

**Tool 30** scanned game module static memory only — produced **1 candidate**:

| Symbol              | Address      | RVA          | Values observed |
|---------------------|-------------|--------------|-----------------|
| title_cursor        | 0x005fc27c  | 0x56c27c     | 0, 1, 2 — tracks navigation perfectly |

Session log: 4.4M initial candidates at value=0; collapsed to 1 after the
first filter pass at value=1. Survived 4 rounds of bidirectional navigation
(0→1→2→1→0). Single candidate = confirmed.

Since gameBase=0x90000 is stable (ASLR disabled), address 0x005fc27c is a
reliable read target. The mod can poll or hook this address.

**Next: verify stability.** Restart the game and confirm the value at
0x005fc27c tracks cursor movement in a fresh session.

---

## Open Sub-problems

### Sub-screens (Load Game, Status, etc.)

The glyph hook fires for sub-screens but gives us UV coordinates, not
character codes. Options to read sub-screen text:

A. **Glyph UV → character mapping:** Build a table of which UV rect on the
   texture atlas corresponds to which character. Each glyph has a known
   (x1,y1,x2,y2) in the 0x100×0x180 atlas. Reverse-engineer the atlas to map
   rects back to characters. Tedious but complete.

B. **Read structured data directly:** The Load Game screen renders save slot
   data (player name, level, playtime). This data exists as structured fields
   in memory — likely the same save file data used to write the save. Find
   those fields by scanning for known values and read them directly.
   No need to intercept the renderer at all.

C. **Hook upstream:** Find the function that calls fn=0x001d33c0 and look at
   what string it processes before constructing the glyph array.

Approach B is the most practical for the Load Game screen specifically.
Approach A is the general solution.

### Title Screen Menu Path — RESOLVED

Cursor variable found at RVA 0x56c27c (tool 30). No need to reverse the
sprite compositor. The mod reads this address and maps 0/1/2 → label.

---

## What Definitely Does Not Work

| Approach                                   | Reason                                    |
|--------------------------------------------|-------------------------------------------|
| GDI text hooks (TextOutA/W, DrawTextA/W)   | Game never calls GDI for text             |
| Scanning memory for ASCII menu strings     | MDT encoding: text is not stored as ASCII |
| String table global pointer (single DWORD) | No such pointer found in .data section    |
| Glyph struct string back-pointer           | Struct has no string field; pure UV data  |
| fn=0x001d33c0 for title screen             | Different rendering path; hook never fires|
