#include <windows.h>
#include "cursor.h"
#include "tts.h"

// ── Confirmed stable addresses (ASLR disabled, gameBase=0x90000) ─────────────

static const DWORD CURSOR_ADDR       = 0x005fc27c;  // RVA 0x56c27c
static const DWORD SCREEN_STATE_ADDR = 0x007a6068;  // RVA 0x716068 — 0 during loading
static const DWORD DIALOG_ADDR       = 0x005fa670;  // RVA 0x56a670

static const DWORD DIALOG_EXIT_YESNO = 28;  // specific value when Exit Yes/No is open

// ── Label maps ───────────────────────────────────────────────────────────────

static const wchar_t* TITLE_LABELS[] = { L"New Game", L"Load Game", L"Exit" };
static const wchar_t* YESNO_LABELS[] = { L"Yes", L"No" };

// ── Polling thread ────────────────────────────────────────────────────────────

static HANDLE        s_thread  = nullptr;
static volatile LONG s_running = 0;

static DWORD WINAPI poll_thread(LPVOID) {
    DWORD last_cursor = 0xFFFFFFFFu;

    while (InterlockedCompareExchange(&s_running, 1, 1)) {
        DWORD screen = *reinterpret_cast<volatile DWORD*>(SCREEN_STATE_ADDR);
        DWORD dialog = *reinterpret_cast<volatile DWORD*>(DIALOG_ADDR);
        DWORD cursor = *reinterpret_cast<volatile DWORD*>(CURSOR_ADDR);

        // screen == 0 is the loading screen.  Track cursor silently so the
        // sentinel never fires on a stale value when the menu first appears.
        if (screen == 0) {
            last_cursor = cursor;
            Sleep(50);
            continue;
        }

        if (cursor != last_cursor) {
            if (dialog == DIALOG_EXIT_YESNO && cursor < ARRAYSIZE(YESNO_LABELS)) {
                tts_speak(YESNO_LABELS[cursor]);
                last_cursor = cursor;
            } else if (cursor < ARRAYSIZE(TITLE_LABELS)) {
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
