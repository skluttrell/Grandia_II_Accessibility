# Grandia II Memory Address Toolkit

This toolkit finds the runtime memory addresses needed to build the
accessibility mod. Every tool is a command-line Python script. There is no
GUI. All output goes to your terminal.

---

## Table of Contents

1. Prerequisites
2. Installation
3. How to Run Any Tool
4. Tool Reference
   - 01_find_pid.py
   - 02_trace_text.py
   - 03_scan_string.py
   - 04_scan_number.py
   - 05_narrow_scan.py
   - 06_watch_address.py
5. Complete Walkthrough: Finding the Dialogue Address
6. Complete Walkthrough: Finding Player Position
7. Complete Walkthrough: Finding Menu State
8. What to Do With Results
9. Troubleshooting

---

## 1. Prerequisites

You need the following installed before using any tool.

### Python 3.10 or later

Check if it is already installed:

```
python --version
```

If Python is not found, download it from python.org. During installation,
check the box that says "Add Python to PATH".

### Administrator Rights

All memory-reading tools require administrator access to read another
process's memory. You must run your terminal as administrator.

To open an administrator terminal on Windows 11:
  - Press the Windows key.
  - Type "cmd" or "PowerShell".
  - Press Shift+F10 or the Applications key to open the context menu.
  - Select "Run as administrator".
  - Confirm the UAC prompt.

You can also start Claude Code as administrator and all tools run from it
will automatically have the right permissions.

---

## 2. Installation

Open an administrator terminal, navigate to the tools folder, then run:

```
pip install -r requirements.txt
```

This installs three packages:
- frida: dynamic process instrumentation (used by 02_trace_text.py)
- frida-tools: command-line utilities for frida
- pymem: Windows process memory reading (used by 03 through 06)

Installation takes a few minutes. When complete the prompt returns with no
errors.

---

## 3. How to Run Any Tool

All tools follow this pattern:

```
python <tool_name>.py <arguments>
```

Every tool prints usage instructions if you run it with no arguments:

```
python 02_trace_text.py
```

The tools are numbered in the order you typically use them:
  01 first (find the PID), then 02 or 03, then 05, then 06.

---

## 4. Tool Reference

### 07_trace_d3d11.py — Find the Text Renderer via D3D11 Draw Calls

Grandia II HD Remaster renders all text with Direct3D 11 using a custom
bitmap font. GDI is never called, and text is not stored as ASCII in memory.
This tool hooks the D3D11 device context's DrawIndexed and Draw methods and
reports which addresses inside grandia2.exe issue small draw calls. Small
draws are consistent with character-by-character or line-by-line font
rendering. The addresses that call Draw most often when text is on screen
are the text rendering functions.

Usage (recommended — start the game fresh with hooks already in place):

```
python 07_trace_d3d11.py --spawn
```

Steam must already be running. The game will launch automatically.

Usage (attach to a running game — only works if D3D11 was not yet created):

```
python 07_trace_d3d11.py <PID>
```

While the tool is running, open menus and trigger dialogue in the game.
The tool prints an updated table every few seconds. Watch for callers whose
call count rises when text appears on screen.

Keyboard commands while running:

```
m      Mark the current caller set as a baseline. Any new callers that
       appear after this will be tagged [NEW SINCE MARK], making it easy
       to identify callers that only activate when dialogue appears.
Enter  Stop the tool and print the full summary.
```

Example output line:

```
0x001a2b3c  calls=     450  DrawIndexed   prims=[6, 12]  [NEW SINCE MARK]
```

This means address 0x001a2b3c in grandia2.exe called DrawIndexed 450 times
with 6 or 12 indices, and it only started after dialogue opened. Six indices
per draw is exactly two triangles — one character quad.

---

### 01_find_pid.py — Find the Game Process ID

The process ID (PID) is a number Windows assigns to a running program. Most
other tools need it as their first argument.

Usage:

```
python 01_find_pid.py
```

Start Grandia II first, wait for the title screen, then run this. It prints
the PID.

Example output:

```
Found process: grandia2.exe
PID: 4872

Use this PID with all other tools in this toolkit.
Example next step:
  python 02_trace_text.py 4872
```

The PID changes every time the game restarts. Run this tool again after
restarting the game.

---

### 02_trace_text.py — Watch All Text Being Drawn

This is the primary discovery tool. It hooks into Windows text rendering
and prints every string the game draws, along with the code address that
drew it.

Usage:

```
python 02_trace_text.py <PID>
```

After starting, go to the game and trigger whatever you want to find:
  - Open a dialogue box to find the dialogue address.
  - Navigate a menu to find the menu rendering address.
  - Open the inventory screen to find item name addresses.

The tool prints output like this:

```
Text:       'Ryudo! Are you ready to go?'
API:        TextOutA
Str addr:   0x04A2B810
Caller RVA: 0x00123456  <-- use this as your hook offset
```

The most important line is "Caller RVA". This is an offset from the start
of grandia2.exe. It is stable every time the game runs. This offset becomes
the hook point in the mod DLL.

"Str addr" is the address of the string buffer at this moment. It may change
between game sessions. Use 06_watch_address.py to examine it further.

Press Enter or Ctrl+C to stop the tool.

---

### 03_scan_string.py — Find a String in Memory

Scans all game memory for the bytes of a text string. Use this when you know
a specific string is on screen right now.

Usage:

```
python 03_scan_string.py <PID> "<text>"
```

The text must be something currently visible in-game. Keep the game paused
or the dialogue box open while the scan runs.

Example:

```
python 03_scan_string.py 4872 "Ryudo"
```

Output:

```
Scanning PID 4872 for: 'Ryudo'

Trying ASCII / UTF-8 encoding ...
  Found 3 match(es):
    0x04A2B810
    0x06C10024
    0x12345678

Trying UTF-16 LE encoding ...
  No matches.
```

If you get many results, use 05_narrow_scan.py to narrow them down.

Note: Grandia II uses a custom font encoding for rendered dialogue text, so
this scan may find 0 results for dialogue strings. In that case, use
02_trace_text.py instead, which intercepts the text before encoding.

This tool is most reliable for menu item names, item names, and other UI
text that is likely stored as plain ASCII.

---

### 04_scan_number.py — Find a Numeric Value in Memory

Scans all game memory for a floating-point or integer value.

Usage:

```
python 04_scan_number.py <PID> float <value> [tolerance]
python 04_scan_number.py <PID> int <value>
```

The tolerance is how close the stored value needs to be to your guessed
value. Default is 1.0. Use a larger tolerance if you are uncertain of the
exact value.

Examples:

Find player X coordinate (guessing it is near 125.0):

```
python 04_scan_number.py 4872 float 125.0 5.0
```

Find current HP (shown as 350 on screen):

```
python 04_scan_number.py 4872 int 350
```

Find gold (shown as 1500 on screen):

```
python 04_scan_number.py 4872 int 1500
```

Output lists all matching addresses. There will be many on the first scan.
The tool tells you the command to run next (05_narrow_scan.py) to filter
them down.

For player position, you typically do not know the exact coordinate. Start
with a tolerance of 10.0 and narrow from there.

---

### 05_narrow_scan.py — Filter Candidates by New Value

Takes a list of candidate addresses from a previous scan and keeps only the
ones whose current value matches a new expected value.

Usage after 04_scan_number.py:

```
python 05_narrow_scan.py <PID> float --addrs 0x1000 0x2000 0x3000
```

The tool enters an interactive loop. At the prompt, you type commands.

Available commands:

```
show              print current values at all addresses
filter <value>    keep only addresses that now equal this value
filter <value> <tolerance>    for floats with a range
save              save the session to disk
done              print final addresses and exit
quit              exit without saving
```

The filter command is the key one. After each filter, go to the game, change
the value (move the character, spend gold, take damage), then come back and
filter again with the new value.

Session state is automatically saved to narrow_session.json after each
filter. If you close the tool, resume it with:

```
python 05_narrow_scan.py --resume
```

This loads the last saved state without needing to re-enter addresses.

---

### 06_watch_address.py — Monitor One Address

Polls a single memory address and prints a notification whenever its value
changes. Also shows nearby bytes to help identify struct layout.

Usage:

```
python 06_watch_address.py <PID> <hex_address>
python 06_watch_address.py <PID> <hex_address> <interval_ms> <context_bytes>
```

interval_ms controls how often the tool checks the address. Default is 100
(every 100 milliseconds, which is 10 times per second). Use 50 for faster
response or 500 if you only care about slow changes.

context_bytes controls how many surrounding bytes are shown. Default is 32.
Increase to 64 or 128 when looking for a position struct with X, Y, and Z
coordinates.

Example:

```
python 06_watch_address.py 4872 0x04A2B810
```

Output when the value changes:

```
CHANGED: float=125.4321  int=1123926937  uint=1123926937  hex=a4e5fbc2
  Nearby floats: [-8]=0.000  [-4]=45.500  [+0]=125.432  [+4]=0.000  [+8]=200.175
  Raw context:   00000000...
```

The "Nearby floats" line is especially useful. If the player X coordinate is
at your address, Y and Z will appear at nearby positive offsets. In the
example above, [+4] = 45.5 might be Y and [+8] = 200.175 might be Z.

---

## 5. Complete Walkthrough: Finding the Dialogue Address

This section walks through the full process of finding where dialogue text
lives in memory. This is needed for the mod to intercept NPC speech.

### Step 1: Start the game and get the PID

```
python 01_find_pid.py
```

Write down the PID. Example: 4872.

### Step 2: Start the text trace

```
python 02_trace_text.py 4872
```

You will see:
```
Attaching to PID 4872 ...
Hooked. Trigger dialogue or open a menu in-game now.
```

### Step 3: Trigger a dialogue in-game

Walk up to the first NPC you can find and press the interaction button.
The dialogue box should appear with text.

### Step 4: Read the output

After the dialogue appears, output like this appears in your terminal:

```
Text:       'Good morning, traveler.'
API:        TextOutA
Str addr:   0x04A2B810
Caller RVA: 0x00123456
```

### Step 5: Record the caller RVA

The Caller RVA (0x00123456 in this example) is the hook target. Every NPC
dialogue line will be drawn by the same function, so you only need to find
this once.

Advance through several dialogue boxes to confirm the same Caller RVA
appears for each line. If it does, that is your dialogue render function.

### Step 6: Examine the string address

Press Enter to stop 02_trace_text.py. Then run:

```
python 06_watch_address.py 4872 0x04A2B810
```

Advance to the next line of dialogue. The tool will show you the address
changing to the new line's text. This confirms the address is the active
dialogue buffer.

### Step 7: Record your findings

Write down:
  - Caller RVA: the offset to hook in the mod DLL
  - String buffer address: where the current dialogue text lives
    (note: this changes each session, so your mod will compute it
    dynamically from the hook, not hard-code it)

---

## 6. Complete Walkthrough: Finding Player Position

Player position is needed for proximity detection (wall tones, NPC distance
queries).

### Step 1: Start the game and get the PID

```
python 01_find_pid.py
```

### Step 2: Walk to a recognisable location

Stand somewhere where you can easily move in a straight line and know
roughly what direction you are going.

### Step 3: First float scan

Player coordinates are almost certainly floats. You do not know the value,
so use a large tolerance and a guess. Start with 0.0 as the value and a
tolerance of 1000. This is intentionally imprecise -- you will narrow it.

```
python 04_scan_number.py 4872 float 0.0 1000.0
```

This will return thousands of results. That is expected.

Copy the list of addresses from the output. Then run:

```
python 05_narrow_scan.py 4872 float --addrs <paste addresses here>
```

### Step 4: Move the character and filter

Go to the game and walk in a straight line. Come back to the terminal.

At the prompt, type:
```
filter 10.0 5.0
```

This keeps only addresses whose value is now near 10.0. That is another
guess -- the point is that the value changed and the true position address
will survive while noise addresses are eliminated.

### Step 5: Repeat

Go to the game and move again. Come back.

```
filter 25.0 5.0
```

Each round should reduce the candidates. After 3 to 5 rounds you should
have 1 to 5 addresses left.

### Step 6: Identify X, Y, Z

Run 06_watch_address.py on each remaining candidate and walk around. The
address that changes when you move east-west is X. North-south is Y.
The one that changes when climbing stairs is Z.

The "Nearby floats" output will show all three coordinates packed together
in the same struct, usually at offsets +0, +4, and +8.

---

## 7. Complete Walkthrough: Finding Menu State

Menu state is needed so the mod can read the highlighted item and speak it.

### Step 1: Start the text trace in menu mode

```
python 02_trace_text.py 4872
```

### Step 2: Open the main menu in-game

Navigate through menu items slowly. Let the screen re-draw between each
movement so the trace can capture each item name.

### Step 3: Look for repeated caller addresses

The output will contain many lines. Look for a Caller RVA that appears
multiple times with different text values. This is the menu item renderer.

For example:
```
Text:       'Items'
Caller RVA: 0x00456789

Text:       'Magic'
Caller RVA: 0x00456789

Text:       'Equipment'
Caller RVA: 0x00456789
```

All three were drawn by the same code address (0x00456789). That is the
menu item draw function.

### Step 4: Find the selected item indicator

Close the trace and reopen it. Navigate through the menu very slowly, one
item at a time. Look for any text that changes with each press of the
navigation key. That text is likely the cursor label or the selected item
indicator.

### Step 5: Find the string buffer

Use 03_scan_string.py to find the address of the currently-selected menu
item text:

```
python 03_scan_string.py 4872 "Items"
```

Navigate to the next menu item (Magic), then:

```
python 05_narrow_scan.py 4872 str --addrs <addresses from above>
```

At the prompt:
```
filter Magic
```

The surviving address is the menu selection buffer.

---

## 8. What to Do With Results

After finding addresses and caller RVAs, record them. A good format:

```
DIALOGUE
  Caller RVA:         0x00123456
  String buffer hint: found via trace, computed dynamically in mod

MENU ITEM RENDERER
  Caller RVA:         0x00456789
  Selection buffer:   0x04B10020 (may change per session)

PLAYER POSITION
  X address:  0x04C20100
  Y address:  0x04C20104
  Z address:  0x04C20108
  (these are likely in a struct at a base address + fixed offsets)
```

The RVA values are what go into the mod DLL as hook targets. The buffer
addresses from scanning are starting points for understanding the struct
layout. The mod will ultimately use the hook intercept to get the live
buffer pointer, not a hard-coded address.

---

## 9. Troubleshooting

### "Permission denied" when attaching with Frida

Run your terminal as administrator. See Section 1 for instructions.

### Frida says "unable to find process with name"

The game is not running, or the PID you used is stale. Run 01_find_pid.py
again after restarting the game.

### 02_trace_text.py shows no output

Grandia II may not use standard GDI text functions. It may use DirectX
overlays or custom bitmap font rendering instead. If you trigger dialogue
and see no output, the font rendering bypasses GDI.

In that case: the text still exists as a decoded string somewhere in memory.
Use 03_scan_string.py to find it. The limitation is that you will find the
buffer address but not the RVA of the code that writes to it -- for that
you would need CDB (see below).

### CDB for lower-level debugging

CDB is the Console Debugger included with Windows Debugging Tools. It is
entirely text-based and fully accessible. Install it via the Windows SDK.

Attach to the game:
```
cdb -p <PID>
```

Set a memory write watchpoint on a buffer address you found with the scan
tools:
```
ba w4 0x04A2B810
```

This breaks when any code writes 4 bytes to that address. The debugger
prints the instruction address, which gives you the RVA.

To resume after a break:
```
g
```

To display memory as a string:
```
da 0x04A2B810
```

To display memory as floats:
```
df 0x04C20100
```

Press Ctrl+Break to interrupt a running process, then q to quit CDB.

### Scan returns too many results and never narrows

This is normal for position scanning because many engine systems track
coordinates internally. Keep narrowing -- after 6 to 8 rounds you will
usually get down to a small number. If you are completely stuck, use
06_watch_address.py on a batch of 10 candidates at once and move the
character. The one that changes consistently is your target.

### The game crashes when Frida attaches

This occasionally happens with anti-cheat or certain compiler-generated code
paths. If it does:
  1. Try attaching immediately after the title screen appears, before
     entering the game world.
  2. Use 03_scan_string.py instead, which does not inject code.
  3. Use CDB, which is a native debugger the game is less likely to detect.
