/*
 * trace_text.js
 *
 * Hooks all Windows GDI text-drawing APIs and logs every string the game
 * renders to the screen.
 *
 * Used by 02_trace_text.py. Not meant to be run directly.
 *
 * For each string rendered this outputs:
 *   api        - which Windows function drew it
 *   text       - the string content
 *   str_addr   - address of the string buffer in game memory
 *   caller_abs - absolute address of the instruction that called the API
 *   caller_rva - offset from grandia2.exe base (use this as your hook target)
 *
 * The caller_rva is stable across game restarts (assuming ASLR is off, which
 * it is for this game). It is the value you hard-code in the mod DLL.
 */

'use strict';

var gameBase = Process.getModuleByName('grandia2.exe').base;
var seen = {};

var apis = [
    { lib: 'gdi32.dll', fn: 'TextOutA',    strArg: 2, lenArg: 3, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'TextOutW',    strArg: 2, lenArg: 3, enc: 'utf16le' },
    { lib: 'gdi32.dll', fn: 'ExtTextOutA', strArg: 4, lenArg: 5, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'ExtTextOutW', strArg: 4, lenArg: 5, enc: 'utf16le' },
    { lib: 'gdi32.dll', fn: 'DrawTextA',   strArg: 1, lenArg: 2, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'DrawTextW',   strArg: 1, lenArg: 2, enc: 'utf16le' },
    { lib: 'gdi32.dll', fn: 'DrawTextExA', strArg: 1, lenArg: 2, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'DrawTextExW', strArg: 1, lenArg: 2, enc: 'utf16le' },
];

var hooked = 0;

apis.forEach(function(api) {
    var libMod = Process.findModuleByName(api.lib);
    if (!libMod) return;
    var addr = libMod.findExportByName(api.fn);
    if (!addr) return;

    Interceptor.attach(addr, {
        onEnter: function(args) {
            try {
                var strPtr = args[api.strArg];
                if (strPtr.isNull()) return;

                var lenRaw = args[api.lenArg].toInt32();
                var len = (lenRaw > 0 && lenRaw < 4096) ? lenRaw : undefined;

                var text;
                if (api.enc === 'utf16le') {
                    text = strPtr.readUtf16String(len);
                } else {
                    text = strPtr.readAnsiString(len);
                }

                if (!text || text.trim().length < 2) return;

                var callerAbs = this.returnAddress;
                var callerRva = callerAbs.sub(gameBase);

                // Deduplicate: same text+caller pair within 3 seconds
                var key = callerRva.toString() + '|' + text.trim();
                if (seen[key]) return;
                seen[key] = true;
                var k = key;
                setTimeout(function() { delete seen[k]; }, 3000);

                send({
                    api:        api.fn,
                    text:       text.trim(),
                    str_addr:   strPtr.toString(),
                    caller_abs: callerAbs.toString(),
                    caller_rva: '0x' + callerRva.toString(16),
                });
            } catch(e) {}
        }
    });
    hooked++;
});

send({ type: 'ready', hooked: hooked });
