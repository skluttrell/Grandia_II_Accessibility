#pragma once

void tts_init();
void tts_speak(const wchar_t* text);  // async, interrupts previous speech
void tts_shutdown();
