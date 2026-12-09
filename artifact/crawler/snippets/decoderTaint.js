(function() {
    "use strict";

    if (window.__taintWrapperInstalled) return;

    const _dbgOn = () => { try { return typeof __dhound !== "undefined" && !!__dhound.taintDebug; } catch (_) { return false; } };
    const dbg = function() { if (_dbgOn()) console.log.apply(console, arguments); };
    const dbgWarn = function() { if (_dbgOn()) console.warn.apply(console, arguments); };

    dbg("[TaintWrapper] Installing WASM taint wrappers in", location.href);

    if (!window.__taintBridge) window.__taintBridge = new Map();

    const _peek = (s) => {
        try { return String(s).slice(0, 32); }
        catch { return ""; }
    };

    let callCount = 0;

    function __registerWasmView(view) {
        if (!view || !view.buffer) return;
        const buf = view.buffer;
        if (buf.wasmTaintArray) {
            window.__taintBridge.set(view, {
                wasmSource: true,
                sourceOffset: view.byteOffset
            });
        }
    }

    // TextEncoder.encode wrapper
    const OriginalTextEncoder = window.TextEncoder;
    if (OriginalTextEncoder) {
        const originalEncode = OriginalTextEncoder.prototype.encode;
        const originalEncodeInto = OriginalTextEncoder.prototype.encodeInto;

        OriginalTextEncoder.prototype.encode = function(string) {
            callCount++;
            const startedAt = Date.now();
            string = String(string ?? "");
            const res = originalEncode.call(this, string);
            let taintHandle = 0;
            if (string.isTainted && string.isTainted()) {
                if (typeof WebAssembly?.Taint?.registerStringTaint === 'function') {
                    try {
                        taintHandle = WebAssembly.Taint.registerStringTaint(string);
                        dbg("[TextEncoder.encode] Registered taint handle:", taintHandle);
                    } catch (e) {
                        dbg("[TextEncoder.encode] Failed to register taint:", e);
                    }
                }
            }
            try {
                window.__taintBridge.set(res, {
                    sourceString: string,
                    operation: "TextEncoder.encode",
                    timestamp: startedAt,
                    callId: callCount,
                    hintedPreview: _peek(string),
                    length: res?.length,
                    handle: taintHandle
                });
            } catch (e) {
                dbgWarn("[TaintWrapper] Failed to map encode result:", e);
            }
            return res;
        };

        // TextEncoder.encodeInto wrapper
        if (originalEncodeInto) {
            OriginalTextEncoder.prototype.encodeInto = function(string, uint8Array) {
                const startedAt = Date.now();
                string = String(string ?? "");
                if (string.taint && string.taint.length > 0 && uint8Array instanceof Uint8Array) {
                    const bytes = this.encode(string);
                    if (bytes.length <= uint8Array.length) {
                        new Uint8Array(uint8Array.buffer).set(bytes, uint8Array.byteOffset);
                        return { read: string.length, written: bytes.length };
                    }
                }
                const out = originalEncodeInto.call(this, string, uint8Array);
                try {
                    window.__taintBridge.set(uint8Array, {
                        sourceString: string,
                        operation: "TextEncoder.encodeInto",
                        timestamp: startedAt,
                        hintedPreview: _peek(string),
                        wrote: out?.written
                    });
                    __registerWasmView(uint8Array);
                } catch (e) {
                    dbgWarn("[TaintWrapper] Failed to map encodeInto target:", e);
                }
                return out;
            };
        }
    }

    // Uint8Array.subarray
    const U8p = Uint8Array.prototype;
    if (!U8p.__taintSetWrapped) {
        const _set = U8p.set;

    U8p.set = function(src, offset) {
        const ret = _set.call(this, src, offset);
        try {
            const buf = this.buffer;
            if (!buf) return ret;

            const dstBase = (this.byteOffset + (offset || 0)) >>> 0;
            const len = (src?.byteLength || src?.length || 0) >>> 0;
            if (!len) return ret;

            let srcTainted = false;
            let taintInfo = null;

            if (window.__taintBridge?.has(src)) {
                srcTainted = true;
                taintInfo = window.__taintBridge.get(src);
                dbg(`[Uint8Array.set] Taint bridge hit! dst=${dstBase}, len=${len}`, taintInfo);
            }

            if (src?.taint?.length > 0) {
                srcTainted = true;
                dbg(`[Uint8Array.set] Source has .taint property! dst=${dstBase}, len=${len}`);
            }

            if (srcTainted && typeof WebAssembly?.Taint?.markRange === 'function') {
                // Use stored handle, or attempt late registration
                let handle = taintInfo?.handle || 0;
                
                if (!handle && taintInfo?.sourceString?.isTainted?.()) {
                    if (typeof WebAssembly.Taint.registerStringTaint === 'function') {
                        try {
                            handle = WebAssembly.Taint.registerStringTaint(taintInfo.sourceString);
                            dbg(`[Uint8Array.set] Late-registered taint handle: ${handle}`);
                        } catch (e) {
                            dbgWarn('[Uint8Array.set] Late registration failed:', e);
                        }
                    }
                }

                if (handle) {
                    // Lets the lean hooks see a shadow write made outside wasm (count only).
                    if (self.__dhound) self.__dhound._leanJsShadowWrites = (self.__dhound._leanJsShadowWrites | 0) + 1;
                    WebAssembly.Taint.markRange(dstBase, len, handle);
                    dbg(`[Uint8Array.set] Marked WASM memory [${dstBase}, ${dstBase + len}) with handle ${handle}`);
                } else {
                    dbgWarn(`[Uint8Array.set] No valid handle; taint will not be marked`);
                }
            }

            // Intra-buffer copy (WASM to WASM)
            if (src?.buffer === buf && typeof src.byteOffset === 'number') {
                if (typeof WebAssembly?.Taint?.copyRange === 'function') {
                    if (self.__dhound) self.__dhound._leanJsShadowWrites = (self.__dhound._leanJsShadowWrites | 0) + 1;
                    WebAssembly.Taint.copyRange(dstBase, src.byteOffset >>> 0, len);
                }
            }
        } catch (e) {
            dbgWarn('[Uint8Array.set] Taint error:', e);
        }
        return ret;
    };

        Object.defineProperty(U8p, '__taintSetWrapped', { value: true, writable: false });
        dbg('[TaintWrapper] Uint8Array.prototype.set wrapped');
    }


    if (!U8p.__taintSubarrayWrapped) {
        const originalSubarray = U8p.subarray;
        U8p.subarray = function(begin, end) {
            const v = originalSubarray.call(this, begin, end);
            try {
                if (this?.buffer?.wasmTaintArray && !window.__taintBridge?.has(this)) {
                    __registerWasmView(this);
                }
                if (v?.buffer?.wasmTaintArray) {
                    __registerWasmView(v);
                }
            } catch (e) {
                dbgWarn("[TaintWrapper] subarray propagation failed:", e);
            }
            return v;
        };
        Object.defineProperty(U8p, "__taintSubarrayWrapped", { value: true });
    }

    if (!U8p.__taintSliceWrapped) {
        const originalSlice = U8p.slice;
        U8p.slice = function(begin, end) {
            // Delegate to subarray to preserve taint tracking
            return this.subarray(begin, end);
        };
        Object.defineProperty(U8p, "__taintSliceWrapped", { value: true });
    }

    // TextDecoder.decode wrapper
    const OriginalTextDecoder = window.TextDecoder;
    if (OriginalTextDecoder && !OriginalTextDecoder.prototype.__taintDecodeWrapped) {
        const originalDecode = OriginalTextDecoder.prototype.decode;

        OriginalTextDecoder.prototype.decode = function(input, options) {
            // Best-effort attach for SharedArrayBuffer / transferred buffers that
            // skipped Foxhound's auto-attach. No-ops when no wasm instance is current.
            try {
                const buf = input && input.buffer;
                if (buf && !buf.wasmTaintArray && WebAssembly?.Taint?.attachTaintArray) {
                    if (WebAssembly.Taint.attachTaintArray() && window.__wasmTaintArrayPtr) {
                        buf.wasmTaintArray = window.__wasmTaintArrayPtr;
                    }
                }
            } catch (e) {}
            if (typeof WebAssembly !== "undefined" && WebAssembly.Taint?.decodeString) {
                try {
                    const taintedString = WebAssembly.Taint.decodeString(input, this.encoding || "utf-8");
                    if (taintedString != null) return taintedString;
                } catch (e) {}
            }
            return originalDecode.call(this, input, options);
        };

        Object.defineProperty(OriginalTextDecoder.prototype, "__taintDecodeWrapped", { value: true });
    }

    // Utility to query bridge
    window.__checkTaintBridge = function(arr) {
        try {
            return window.__taintBridge?.get(arr);
        } catch {
            return undefined;
        }
    };

    window.__taintWrapperInstalled = true;
    dbg("[TaintWrapper] Installation complete");
})();