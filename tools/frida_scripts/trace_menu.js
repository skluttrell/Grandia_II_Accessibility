/*
 * trace_menu.js
 *
 * Specialised trace for menu text. Tracks how many times each code address
 * calls a text-draw function. An address that is called repeatedly with
 * short strings is almost certainly a menu renderer.
 *
 * Used by 02_trace_text.py when you pass --menu flag (or run directly via
 * frida command-line).
 *
 * To run directly (without the Python wrapper):
 *   frida -p <PID> -l frida_scripts/trace_menu.js
 *
 * Output:
 *   Every individual draw call is reported.
 *   After an address has been called 5 times it is flagged as a menu candidate.
 */

'use strict';

var gameBase = Process.getModuleByName('grandia2.exe').base;
var callFreq = {};

var apis = [
    { lib: 'gdi32.dll', fn: 'TextOutA',    strArg: 2, lenArg: 3, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'TextOutW',    strArg: 2, lenArg: 3, enc: 'utf16le' },
    { lib: 'gdi32.dll', fn: 'ExtTextOutA', strArg: 4, lenArg: 5, enc: 'ansi'    },
    { lib: 'gdi32.dll', fn: 'ExtTextOutW', strArg: 4, lenArg: 5, enc: 'utf16le' },
];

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
                var len = (lenRaw > 0 && lenRaw < 512) ? lenRaw : undefined;

                var text;
                if (api.enc === 'utf16le') {
                    text = strPtr.readUtf16String(len);
                } else {
                    text = strPtr.readAnsiString(len);
                }

                if (!text || text.trim().length < 1) return;

                var rva = '0x' + this.returnAddress.sub(gameBase).toString(16);

                // Track per-caller frequency
                if (!callFreq[rva]) {
                    callFreq[rva] = { count: 0, texts: [] };
                }
                var rec = callFreq[rva];
                rec.count++;
                if (rec.texts.indexOf(text.trim()) === -1) {
                    rec.texts.push(text.trim());
                }

                // Report individual draw
                send({
                    type:       'draw',
                    api:        api.fn,
                    text:       text.trim(),
                    str_addr:   strPtr.toString(),
                    caller_rva: rva,
                    call_count: rec.count,
                });

                // Flag repeated callers as menu candidates
                if (rec.count === 5) {
                    send({
                        type:        'menu_candidate',
                        caller_rva:  rva,
                        call_count:  rec.count,
                        sample_texts: rec.texts.slice(0, 10),
                        note: 'This address has drawn text 5+ times -- likely a menu renderer',
                    });
                }
            } catch(e) {}
        }
    });
});

send({ type: 'ready', msg: 'Menu trace active. Open a game menu now.' });
