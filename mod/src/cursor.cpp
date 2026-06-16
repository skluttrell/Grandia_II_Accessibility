#include <windows.h>
#include "cursor.h"
#include "tts.h"

// ── Confirmed stable addresses (ASLR disabled, gameBase=0x90000) ─────────────

// Shared cursor variable for all title-screen menus and dialogs.
static const DWORD CURSOR_ADDR  = 0x005fc27c;  // RVA 0x56c27c

// Non-zero once the game UI has started; zero during the logo/loading screen.
// Used only as a loading gate — this value is not a stable state enum.
static const DWORD LOADING_GATE = 0x007a6068;  // RVA 0x716068

// Dialog overlay type: 0 = no overlay (main menu), non-zero = a dialog is open.
// Observed: 0 = title main menu, 28 = Exit Yes/No confirmation.
static const DWORD DIALOG_ADDR  = 0x005fa670;  // RVA 0x56a670

// ── Label maps ───────────────────────────────────────────────────────────────

static const wchar_t* TITLE_LABELS[] = {
    L"New Game",
    L"Load Game",
    L"Exit",
};

static const wchar_t* YESNO_LABELS[] = {
    L"Yes",
    L"No",
};

// ── Polling thread ────────────────────────────────────────────────────────────

static HANDLE        s_thread  = nullptr;
static volatile LONG s_running = 0;

static DWORD WINAPI poll_thread(LPVOID) {
    DWORD last_cursor = 0xFFFFFFFFu;
    DWORD last_dialog = 0xFFFFFFFFu;

    while (InterlockedCompareExchange(&s_running, 1, 1)) {
        DWORD gate   = *reinterpret_cast<volatile DWORD*>(LOADING_GATE);
        DWORD dialog = *reinterpret_cast<volatile DWORD*>(DIALOG_ADDR);
        DWORD cursor = *reinterpret_cast<volatile DWORD*>(CURSOR_ADDR);

        // During the logo/loading screen the gate is 0: track silently so
        // we don't bulk-announce the default selection the moment the menu appears.
        if (gate == 0) {
            last_cursor = cursor;
            last_dialog = dialog;
            Sleep(50);
            continue;
        }

        // When the dialog overlay opens or closes, force re-announcement of
        // whichever item is currently selected in the new context.
        if (dialog != last_dialog) {
            last_dialog = dialog;
            last_cursor = 0xFFFFFFFFu;
        }

        if (cursor != last_cursor) {
            if (dialog == 0 && cursor < ARRAYSIZE(TITLE_LABELS)) {
                tts_speak(TITLE_LABELS[cursor]);
            } else if (dialog != 0 && cursor < ARRAYSIZE(YESNO_LABELS)) {
                tts_speak(YESNO_LABELS[cursor]);
            }
            // Always update so a cursor that lands on an out-of-range value
            // doesn't keep retriggering on the next in-range change.
            last_cursor = cursor;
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
