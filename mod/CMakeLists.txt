cmake_minimum_required(VERSION 3.20)
project(grandia2_accessibility LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Enforce 32-bit — must match the game process
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR
        "Build must target x86 (32-bit).\n"
        "Re-run CMake with: cmake -B build -A Win32")
endif()

add_library(dxgi SHARED
    src/dllmain.cpp
    src/proxy.cpp
    src/tts.cpp
    src/cursor.cpp
    dxgi.def
)

target_compile_definitions(dxgi PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

# sapi.h is in the Windows SDK; GUIDs live in uuid.lib
target_link_libraries(dxgi PRIVATE ole32 oleaut32 uuid)
