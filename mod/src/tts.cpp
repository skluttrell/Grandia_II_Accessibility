#include <windows.h>
#include <sapi.h>
#include "tts.h"

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

static ISpVoice* s_voice = nullptr;

void tts_init() {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    CoCreateInstance(CLSID_SpVoice, nullptr, CLSCTX_ALL,
                     IID_ISpVoice, reinterpret_cast<void**>(&s_voice));
}

void tts_speak(const wchar_t* text) {
    if (s_voice)
        s_voice->Speak(text, SPF_ASYNC | SPF_PURGEBEFORESPEAK, nullptr);
}

void tts_shutdown() {
    if (s_voice) {
        s_voice->Release();
        s_voice = nullptr;
    }
    CoUninitialize();
}
