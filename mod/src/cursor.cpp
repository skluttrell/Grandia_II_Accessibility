#include <windows.h>
#include "cursor.h"
#include "tts.h"

// ── Confirmed stable addresses (ASLR disabled, gameBase=0x90000) ─────────────

static const DWORD CURSOR_ADDR = 0x005fc27c;  // RVA 0x56c27c
static const DWORD WATCH_ADDR  = 0x007a6068;  // RVA 0x716068; frame counter:
                                               //   active (incrementing) on title menu
                                               //   frozen (constant) while dialog is open

// ── Label maps ───────────────────────────────────────────────────────────────

static const wchar_t* TITLE_LABELS[] = { L"New Game", L"Load Game", L"Exit" };
static const wchar_t* YESNO_LABELS[] = { L"Yes", L"No" };

// ── Polling thread ────────────────────────────────────────────────────────────

static HANDLE        s_thread  = nullptr;
static volatile LONG s_running = 0;

static DWORD WINAPI poll_thread(LPVOID) {
    DWORD last_cursor = *reinterpret_cast<volatile DWORD*>(CURSOR_ADDR);
    DWORD last_watch  = *reinterpret_cast<volatile DWORD*>(WATCH_ADDR);
    DWORD raw_prev    = last_cursor;
    bool  in_dialog   = false;
    bool  menu_active = false;

    while (InterlockedCompareExchange(&s_running, 1, 1)) {
        DWORD cursor     = *reinterpret_cast<volatile DWORD*>(CURSOR_ADDR);
        DWORD watch      = *reinterpret_cast<volatile DWORD*>(WATCH_ADDR);
        bool  watch_moved = (watch != last_watch);

        if (!menu_active) {
            if (cursor != last_cursor) {
                menu_active = true;
            } else {
                raw_prev    = cursor;
                last_watch  = watch;
                last_cursor = cursor;
                Sleep(50);
                continue;
            }
        }

        // cursor=2 (Exit) can only appear on the title menu.
        if (cursor == 2) {
            in_dialog = false;
        }
        // Dialog open: cursor left Exit(2) while the frame counter did NOT move.
        // Normal title navigation from Exit always accompanies a counter tick;
        // opening the dialog freezes the counter.
        else if (!in_dialog && raw_prev == 2 && !watch_moved) {
            in_dialog   = true;
            last_cursor = 0xFFFFFFFFu;
        }

        // Dialog close: counter resumes ticking while we are in dialog mode.
        if (in_dialog && watch_moved) {
            in_dialog   = false;
            last_cursor = 0xFFFFFFFFu;
        }

        raw_prev   = cursor;
        last_watch = watch;

        if (cursor != last_cursor) {
            if (in_dialog && cursor < ARRAYSIZE(YESNO_LABELS)) {
                tts_speak(YESNO_LABELS[cursor]);
                last_cursor = cursor;
            } else if (!in_dialog && cursor < ARRAYSIZE(TITLE_LABELS)) {
                tts_speak(TITLE_LABELS[cursor]);
                last_cursor = cursor;
            }
        }

        Sleep(50);
    }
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
