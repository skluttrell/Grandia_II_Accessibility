#include <windows.h>
#include "tts.h"
#include "cursor.h"

extern void proxy_init();
extern void proxy_resolve_all();

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInstance);
        proxy_init();
        proxy_resolve_all();
        tts_init();
        cursor_start();
    } else if (reason == DLL_PROCESS_DETACH) {
        cursor_stop();
        tts_shutdown();
    }
    return TRUE;
}
