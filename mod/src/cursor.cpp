#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include "cursor.h"
#include "tts.h"

// ── Addresses ─────────────────────────────────────────────────────────────────

static const DWORD TITLE_CURSOR_ADDR = 0x005fc27c;
static const DWORD WATCH_ADDR        = 0x007a6068;  // frame counter; frozen during Exit dialog
static const DWORD SLOT_CURSOR_ADDR  = 0x005fc24c;
static const DWORD SLOT_READY_ADDR   = 0x007a53fc;  // 0→1 once on cold start: all saves loaded
static const DWORD LG_SCREEN_ADDR    = 0x005fad20;  // screen state machine (see values below)

// Confirmed lg_screen values from log analysis (grandia2_mod.log):
static const DWORD SCREEN_TITLE    = 65536;   // 0x10000 — title menu
static const DWORD SCREEN_NG_DIFF  = 131072;  // 0x20000 — New Game: Normal/Hard selection
static const DWORD SCREEN_LG_SLOTS = 196608;  // 0x30000 — Load Game: slots visible + interactive
static const DWORD SCREEN_LG_SRCH  = 327680;  // 0x50000 — Load Game: searching screen
static const DWORD SCREEN_LG_EXIT  = 393216;  // 0x60000 — Load Game: exit animation

// Save slot data (tool-38 analysis):
//   0x005fa7c8 holds a heap pointer to slot 0's 60-byte record.
//   Record stride: 0x3C (60) bytes.
//   +0x00 DWORD: occupied flag — 0 = has save, non-zero = empty
//   +0x08 DWORD: play time in 30fps frames  (secs = frames/30)
//   +0x0C CHAR[28]: location name, ASCII, null-padded
//   +0x29 BYTE:  level
static const DWORD SLOT_DATA_PTR_ADDR = 0x005fa7c8;
static const DWORD SLOT_STRIDE        = 0x3C;

// Load Game confirmation dialog (tool-41/42):
//   0x005fd374 == 0xe810  while Yes/No dialog is open; 0xe800 otherwise.
//   0x005fc250 == 0  for Yes,  == 1  for No.
static const DWORD LG_CONFIRM_FLAG_ADDR = 0x005fd374;
static const DWORD LG_CONFIRM_ADDR      = 0x005fc250;
static const DWORD LG_CONFIRM_FLAG_OPEN = 0x0000e810;

// In-game ring menu / field menu (tool-44/45/46):
//   MENU_OPEN_ADDR (render_count) == 2 while the ring menu is open.
//   Wheel position is encoded in the sign bits of two IEEE-754 floats:
//     WHEEL_SIN_ADDR  0x006bbc38: positive → states A/D, negative → B/C
//     WHEEL_YDIR_ADDR 0x006bbd48: -1.0 → states A/B,  +1.0 → C/D
//   4 accessible states confirmed (8 physical icons; others unlocked later):
//     A (sin≥0, ydir<0)  = Items
//     B (sin<0, ydir<0)  = Skill
//     C (sin<0, ydir≥0)  = System
//     D (sin≥0, ydir≥0)  = Status
static const DWORD MENU_OPEN_ADDR   = 0x00591844;
static const DWORD WHEEL_SIN_ADDR   = 0x006bbc38;
static const DWORD WHEEL_YDIR_ADDR  = 0x006bbd48;
static const DWORD MENU_OPEN_VALUE  = 2;

static const wchar_t* WHEEL_LABELS[] = {
    L"Items",   // A
    L"Skill",   // B
    L"System",  // C
    L"Status",  // D
};

// Diagnostic-only (read for log, not used for TTS decisions):
static const DWORD SLOT_COUNT_ADDR  = 0x005fc244;
static const DWORD LG_STATE_ADDR    = 0x007a6060;

static const wchar_t* TITLE_LABELS[]   = { L"New Game", L"Load Game", L"Exit" };
static const wchar_t* YESNO_LABELS[]   = { L"Yes", L"No" };
static const wchar_t* NG_DIFF_LABELS[] = { L"Normal Mode", L"Hard Mode" };

static inline DWORD read32(DWORD addr) {
    return *reinterpret_cast<volatile DWORD*>(addr);
}

// SEH-guarded read for addresses that may be in heap regions temporarily
// unmapped during level transitions.  Returns default_val on access fault.
static DWORD safe_read32(DWORD addr, DWORD default_val = 0) {
    __try {
        return *reinterpret_cast<volatile DWORD*>(addr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return default_val;
    }
}

// Build a full announcement string for the 0-based slot index.
// Always writes something to buf; returns true when save data was read.
static bool slot_describe(DWORD idx, wchar_t* buf, size_t cch) {
    DWORD base = read32(SLOT_DATA_PTR_ADDR);
    if (!base) {
        swprintf(buf, cch, L"Slot %u", idx + 1);
        return false;
    }
    DWORD sa = base + idx * SLOT_STRIDE;

    if (read32(sa) != 0) {
        swprintf(buf, cch, L"Slot %u, Empty", idx + 1);
        return true;
    }

    DWORD frames = read32(sa + 0x08);
    DWORD secs   = frames / 30;
    DWORD mins   = secs / 60;  secs %= 60;

    // Location name: ASCII 28-byte field → wchar_t, title-case
    wchar_t loc[29] = {};
    bool cap = true;
    for (int i = 0; i < 28; ++i) {
        unsigned char c = *reinterpret_cast<volatile unsigned char*>(sa + 0x0C + i);
        if (!c) break;
        if (c == ' ') { loc[i] = L' '; cap = true; continue; }
        loc[i] = cap ? (wchar_t)toupper(c) : (wchar_t)tolower(c);
        cap = false;
    }

    unsigned lvl = *reinterpret_cast<volatile BYTE*>(sa + 0x29);

    swprintf(buf, cch, L"Slot %u, %s, Level %u, %u:%02u",
             idx + 1, loc, lvl, mins, secs);
    return true;
}

static int wheel_icon(DWORD sin_raw, DWORD ydir_raw) {
    // Decode wheel position from sign bits of two rotation floats (tool-45/46).
    // ydir: negative = top half (A/B), positive = bottom half (C/D).
    // sin:  negative = left side  (B/C), positive = right side (A/D).
    bool sin_neg  = (sin_raw  & 0x80000000u) != 0;
    bool ydir_neg = (ydir_raw & 0x80000000u) != 0;
    if (!sin_neg &&  ydir_neg) return 0;  // A = Items
    if ( sin_neg &&  ydir_neg) return 1;  // B = Skill
    if ( sin_neg && !ydir_neg) return 2;  // C = System
    return 3;                              // D = Status
}

// ── File logger ───────────────────────────────────────────────────────────────

static FILE* s_log    = nullptr;
static DWORD s_log_t0 = 0;

static void log_open() {
    char path[MAX_PATH];
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    char* slash = strrchr(path, '\\');
    if (slash) *(slash + 1) = '\0';
    strcat_s(path, MAX_PATH, "grandia2_mod.log");
    s_log    = fopen(path, "a");
    s_log_t0 = GetTickCount();
    if (!s_log) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(s_log, "\n=== SESSION START %04d-%02d-%02d %02d:%02d:%02d ===\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    fflush(s_log);
}

static void log_close() {
    if (!s_log) return;
    fprintf(s_log, "=== SESSION END ===\n");
    fclose(s_log);
    s_log = nullptr;
}

static void logf(const char* fmt, ...) {
    if (!s_log) return;
    DWORD ms = GetTickCount() - s_log_t0;
    fprintf(s_log, "[%7ums] ", ms);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(s_log, fmt, ap);
    va_end(ap);
    fputc('\n', s_log);
    fflush(s_log);
}

static void speak(const wchar_t* text, const char* ctx) {
    logf("TTS [%s] \"%ls\"", ctx, text);
    tts_speak(text);
}

// ── Polling thread ────────────────────────────────────────────────────────────

static HANDLE        s_thread  = nullptr;
static volatile LONG s_running = 0;

static DWORD WINAPI poll_thread(LPVOID) {
    log_open();

    // ── Title / dialog state ─────────────────────────────────────────────────
    DWORD last_title  = read32(TITLE_CURSOR_ADDR);
    DWORD last_watch  = read32(WATCH_ADDR);
    bool  in_dialog   = false;
    bool  menu_active = false;

    // ── Load Game state ──────────────────────────────────────────────────────
    DWORD last_slot       = read32(SLOT_CURSOR_ADDR);
    DWORD last_slot_ready = read32(SLOT_READY_ADDR);
    DWORD last_lg_screen  = read32(LG_SCREEN_ADDR);

    // Diagnostic reads (not used for TTS decisions)
    DWORD last_slot_count = read32(SLOT_COUNT_ADDR);
    DWORD last_lg_state   = read32(LG_STATE_ADDR);

    // Set when slot_ready fires (cold start).  Guards the warm-entry slot
    // announcement from firing on the cold-start pass, where SCREEN_LG_SRCH →
    // SCREEN_LG_SLOTS happens before slot_ready (the slots screen appears
    // several seconds before save data finishes loading from disk).
    bool lg_warmed = false;

    // Load Game confirmation dialog state.
    bool  lg_in_confirm = false;
    DWORD last_confirm  = read32(LG_CONFIRM_ADDR);
    DWORD last_cflag    = read32(LG_CONFIRM_FLAG_ADDR);

    // In-game ring menu state.
    bool  menu_open   = false;
    int   last_wheel  = -1;
    DWORD last_rcount = read32(MENU_OPEN_ADDR);

    // Deferred warm-slot announcement.  The log shows the cursor becomes
    // interactive ~500 ms after lg_screen reaches SCREEN_LG_SLOTS; no
    // address change marks that exact moment, so we wait a fixed interval.
    // The announce is cancelled early if the user moves the cursor first
    // (the nav announce covers it) or if they leave the screen.
    static const DWORD WARM_SLOT_DELAY_MS = 600;
    DWORD warm_slot_pending = 0;  // slot value to announce
    DWORD warm_slot_due     = 0;  // GetTickCount() target; 0 = nothing queued

    logf("INIT title=%u slot=%u slot_count=%u slot_ready=%u lg_state=%u lg_screen=%u cflag=0x%x confirm=%u",
         last_title, last_slot, last_slot_count, last_slot_ready, last_lg_state, last_lg_screen, last_cflag, last_confirm);

    while (InterlockedCompareExchange(&s_running, 1, 1)) {
        DWORD title        = read32(TITLE_CURSOR_ADDR);
        DWORD watch        = read32(WATCH_ADDR);
        DWORD slot         = read32(SLOT_CURSOR_ADDR);
        DWORD slot_ready   = read32(SLOT_READY_ADDR);
        DWORD lg_screen    = read32(LG_SCREEN_ADDR);
        DWORD confirm_flag = read32(LG_CONFIRM_FLAG_ADDR);
        DWORD confirm      = read32(LG_CONFIRM_ADDR);
        DWORD rcount       = safe_read32(MENU_OPEN_ADDR, 0);
        DWORD wheel_sin    = safe_read32(WHEEL_SIN_ADDR, 0);
        DWORD wheel_ydir   = safe_read32(WHEEL_YDIR_ADDR, 0);

        // Diagnostic only
        DWORD slot_count = read32(SLOT_COUNT_ADDR);
        DWORD lg_state   = read32(LG_STATE_ADDR);

        bool watch_moved = (watch != last_watch);

        // Log any change (all current values in one line for easy diffing).
        if (title        != last_title      ||
            slot         != last_slot       ||
            slot_count   != last_slot_count ||
            slot_ready   != last_slot_ready ||
            lg_state     != last_lg_state   ||
            lg_screen    != last_lg_screen  ||
            confirm_flag != last_cflag      ||
            confirm      != last_confirm) {
            logf("CHANGE title=%u slot=%u slot_count=%u slot_ready=%u lg_state=%u lg_screen=%u cflag=0x%x confirm=%u  [warmed=%d in_confirm=%d]",
                 title, slot, slot_count, slot_ready, lg_state, lg_screen, confirm_flag, confirm,
                 (int)lg_warmed, (int)lg_in_confirm);
        }

        // ── In-game ring menu ────────────────────────────────────────────────
        // lg_screen == 0 in-game; this runs regardless of menu_active.
        {
            bool open_now = (rcount == MENU_OPEN_VALUE);
            int  icon     = wheel_icon(wheel_sin, wheel_ydir);

            if (rcount != last_rcount)
                logf("RING rcount=%u open=%d menu=%d icon=%d", rcount, (int)open_now, (int)menu_open, icon);

            if (open_now && !menu_open) {
                menu_open  = true;
                last_wheel = icon;
                if (icon < (int)ARRAYSIZE(WHEEL_LABELS))
                    speak(WHEEL_LABELS[icon], "wheel-open");
            } else if (!open_now && menu_open) {
                menu_open  = false;
                last_wheel = -1;
            }

            if (menu_open && icon != last_wheel) {
                if (icon < (int)ARRAYSIZE(WHEEL_LABELS))
                    speak(WHEEL_LABELS[icon], "wheel-nav");
                last_wheel = icon;
            }

            last_rcount = rcount;
        }

        // ── Menu activation gate ─────────────────────────────────────────────
        if (!menu_active) {
            if (title != last_title) {
                menu_active = true;
            } else {
                last_watch      = watch;
                last_title      = title;
                last_slot       = slot;
                last_slot_count = slot_count;
                last_slot_ready = slot_ready;
                last_lg_state   = lg_state;
                last_lg_screen  = lg_screen;
                Sleep(50);
                continue;
            }
        }

        // ── Title menu + Exit dialog ─────────────────────────────────────────

        if (title == 2) {
            in_dialog = false;
        } else if (!in_dialog && !watch_moved) {
            // Frame counter frozen = Exit dialog is open.
            // Works for both menu-triggered exit (cursor was at 2) and
            // keyboard-shortcut exit (cursor may be at 0 or 1).
            in_dialog  = true;
            last_title = 0xFFFFFFFFu;
        }
        if (in_dialog && watch_moved) {
            in_dialog  = false;
            last_title = 0xFFFFFFFFu;
        }

        last_watch = watch;

        if (title != last_title) {
            if (in_dialog && title < ARRAYSIZE(YESNO_LABELS))
                // in_dialog is only ever true when the frame counter is frozen
                // (Exit dialog), so this branch is inherently title-screen-only.
                speak(YESNO_LABELS[title], "dialog");
            else if (lg_screen == SCREEN_NG_DIFF && title < ARRAYSIZE(NG_DIFF_LABELS))
                speak(NG_DIFF_LABELS[title], "ng-diff-nav");
            else if (lg_screen == SCREEN_TITLE && !in_dialog && title < ARRAYSIZE(TITLE_LABELS))
                speak(TITLE_LABELS[title], "title");
            last_title = title;
        }

        // ── Load Game sub-screen (lg_screen state machine) ───────────────────
        //
        // Log analysis showed that lg_screen cleanly identifies every Load Game
        // state.  Exit and warm entry both hold lg_state=0 for ~1.65 s, making
        // them indistinguishable by debounce — but lg_screen is 393216 (exit
        // animation) vs 327680 (searching) when lg_state first goes to 0, so
        // we drive everything off lg_screen transitions instead.

        // TITLE → NG_DIFF: entered New Game difficulty selection.
        if (lg_screen == SCREEN_NG_DIFF && last_lg_screen != SCREEN_NG_DIFF) {
            if (title < ARRAYSIZE(NG_DIFF_LABELS))
                speak(NG_DIFF_LABELS[title], "ng-diff-open");
            last_title = title;
        }

        // TITLE → SEARCHING: entered Load Game, searching screen appeared.
        if (lg_screen == SCREEN_LG_SRCH && last_lg_screen == SCREEN_TITLE) {
            speak(L"Searching for saved games", "search");
        }

        // SEARCHING → SLOTS (warm entry): queue a deferred slot announcement.
        // Gated on lg_warmed to skip the cold-start pass (where this transition
        // fires several seconds before data is loaded).
        // The announce is deferred because the cursor isn't interactive for
        // ~500 ms after this transition; no tracked address marks that moment.
        if (lg_screen == SCREEN_LG_SLOTS && last_lg_screen == SCREEN_LG_SRCH && lg_warmed) {
            warm_slot_pending = slot;
            warm_slot_due     = GetTickCount() + WARM_SLOT_DELAY_MS;
            last_slot = slot;
            logf("STATE warm-slot queued (+%ums)", WARM_SLOT_DELAY_MS);
        }

        // Cold-start slots ready: fires once per process when all saves are loaded.
        // Uses slot_ready rather than the SEARCHING→SLOTS transition because the
        // transition fires ~4 s before save data is fully loaded on cold start.
        if (slot_ready != 0 && last_slot_ready == 0) {
            wchar_t buf[96];
            slot_describe(slot, buf, ARRAYSIZE(buf));
            speak(buf, "cold-slot");
            last_slot = slot;
            lg_warmed = true;
            logf("STATE lg_warmed set");
        }

        // EXIT ANIM → TITLE: returned to title from Load Game.
        // The title cursor stays at 1 throughout Load Game so no title-cursor
        // change event fires on return; this transition uniquely fills that gap.
        if (lg_screen == SCREEN_TITLE && last_lg_screen == SCREEN_LG_EXIT) {
            speak(TITLE_LABELS[1], "return");
        }

        last_slot_count = slot_count;
        last_slot_ready = slot_ready;
        last_lg_state   = lg_state;
        last_lg_screen  = lg_screen;

        // Slot cursor navigation — only when the slots screen is active and
        // the confirmation dialog is not open.
        if (lg_screen == SCREEN_LG_SLOTS && !lg_in_confirm && slot != last_slot) {
            wchar_t buf[96];
            slot_describe(slot, buf, ARRAYSIZE(buf));
            speak(buf, "nav");
            last_slot = slot;
        }
        // Absorb cursor changes while not on the slots screen so that any
        // reset/restore during the exit animation doesn't trigger a nav announce.
        if (lg_screen != SCREEN_LG_SLOTS) {
            last_slot = slot;
        }

        // ── LG confirmation dialog Yes/No ────────────────────────────────────
        {
            bool dialog_now = (lg_screen == SCREEN_LG_SLOTS &&
                               confirm_flag == LG_CONFIRM_FLAG_OPEN);
            if (dialog_now && !lg_in_confirm) {
                // Dialog just opened — announce default cursor position.
                lg_in_confirm = true;
                last_confirm  = confirm;
                speak(confirm == 0 ? L"Yes" : L"No", "lg-confirm-open");
            } else if (!dialog_now && lg_in_confirm) {
                lg_in_confirm = false;
            }
            if (lg_in_confirm && confirm != last_confirm) {
                speak(confirm == 0 ? L"Yes" : L"No", "lg-confirm-nav");
                last_confirm = confirm;
            }
            if (!lg_in_confirm) {
                last_confirm = confirm;  // keep in sync while dialog is closed
            }
        }
        last_cflag = confirm_flag;

        // Deferred warm-slot announce: fire once the delay has elapsed.
        // Cancel if the user left the screen or moved the cursor (nav covered it).
        if (warm_slot_due != 0) {
            if (lg_screen != SCREEN_LG_SLOTS || slot != warm_slot_pending) {
                warm_slot_due = 0;
                logf("STATE warm-slot cancelled");
            } else if (GetTickCount() >= warm_slot_due) {
                wchar_t buf[96];
                slot_describe(warm_slot_pending, buf, ARRAYSIZE(buf));
                speak(buf, "warm-slot");
                warm_slot_due = 0;
            }
        }

        Sleep(50);
    }

    log_close();
    return 0;
}

// ── Public API ────────────────────────────────────────────────────────────────

void cursor_start() {
    InterlockedExchange(&s_running, 1);
    s_thread = CreateThread(nullptr, 0, poll_thread, nullptr, 0, nullptr);
}

void cursor_stop() {
    InterlockedExchange(&s_running, 0);
    if (s_thread) {
        WaitForSingleObject(s_thread, 2000);
        CloseHandle(s_thread);
        s_thread = nullptr;
    }
}
