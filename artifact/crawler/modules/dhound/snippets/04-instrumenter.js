(function() {
    __dhound.bdg = {};
    __dhound.bdg.wasm = undefined;

    const heap = new Array(128).fill(undefined);

    heap.push(undefined, null, true, false);

    function getObject(idx) { return heap[idx]; }

    let heap_next = heap.length;

    function dropObject(idx) {
        if (idx < 132) return;
        heap[idx] = heap_next;
        heap_next = idx;
    }

    function takeObject(idx) {
        const ret = getObject(idx);
        dropObject(idx);
        return ret;
    }

    function addHeapObject(obj) {
        if (heap_next === heap.length) heap.push(heap.length + 1);
        var idx = heap_next;
        heap_next = heap[idx];

        if (typeof(heap_next) !== 'number') throw new Error('corrupt heap');

        heap[idx] = obj;
        return idx;
    }

    const cachedTextDecoder = (typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { ignoreBOM: true, fatal: true }) : { decode: () => { throw Error('TextDecoder not available'); } });

    if (typeof TextDecoder !== 'undefined') { cachedTextDecoder.decode(); }

    let cachedUint8Memory0 = null;

    function getUint8Memory0() {
        if (cachedUint8Memory0 === null || cachedUint8Memory0.byteLength === 0) {
            cachedUint8Memory0 = new Uint8Array(__dhound.bdg.wasm.memory.buffer);
        }
        return cachedUint8Memory0;
    }

    function getStringFromWasm0(ptr, len) {
        ptr = ptr >>> 0;
        return cachedTextDecoder.decode(getUint8Memory0().subarray(ptr, ptr + len));
    }

    function debugString(val) {
    // primitive types
        const type = typeof val;
        if (type == 'number' || type == 'boolean' || val == null) {
            return `${val}`;
        }
        if (type == 'string') {
            return `"${val}"`;
        }
        if (type == 'symbol') {
            const description = val.description;
            if (description == null) {
                return 'Symbol';
            } else {
                return `Symbol(${description})`;
            }
        }
        if (type == 'function') {
            const name = val.name;
            if (typeof name == 'string' && name.length > 0) {
                return `Function(${name})`;
            } else {
                return 'Function';
            }
        }
        // objects
        if (Array.isArray(val)) {
            const length = val.length;
            let debug = '[';
            if (length > 0) {
                debug += debugString(val[0]);
            }
            for (let i = 1; i < length; i++) {
                debug += ', ' + debugString(val[i]);
            }
            debug += ']';
            return debug;
        }
        // Test for built-in
        const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
        let className;
        if (builtInMatches.length > 1) {
            className = builtInMatches[1];
        } else {
            // Failed to match the standard '[object ClassName]'
            return toString.call(val);
        }
        if (className == 'Object') {
            // we're a user defined class or Object
            // JSON.stringify avoids problems with cycles, and is generally much
            // easier than looping through ownProperties of `val`.
            try {
                return 'Object(' + JSON.stringify(val) + ')';
            } catch (_) {
                return 'Object';
            }
        }
        // errors
        if (val instanceof Error) {
            return `${val.name}: ${val.message}\n${val.stack}`;
        }
        // TODO we could test for more things here, like `Set`s and `Map`s.
        return className;
    }

    let WASM_VECTOR_LEN = 0;

    var cachedTextEncoder = (typeof TextEncoder !== 'undefined' ? new TextEncoder('utf-8') : { encode: () => { throw Error('TextEncoder not available'); } });

    var encodeString = (typeof cachedTextEncoder.encodeInto === 'function'
        ? function (arg, view) {
            return cachedTextEncoder.encodeInto(arg, view);
        }
        : function (arg, view) {
            var buf = cachedTextEncoder.encode(arg);
            view.set(buf);
            return {
                read: arg.length,
                written: buf.length
            };
        });

    function passStringToWasm0(arg, malloc, realloc) {

        if (typeof(arg) !== 'string') throw new Error(`expected a string argument, found ${typeof(arg)}`);

        if (realloc === undefined) {
            var buf = cachedTextEncoder.encode(arg);
            var ptr = parseInt(malloc(buf.length, 1)) >>> 0;
            getUint8Memory0().subarray(ptr, ptr + buf.length).set(buf);
            WASM_VECTOR_LEN = buf.length;
            return ptr;
        }

        var len = arg.length;
        var ptr = parseInt(malloc(len, 1)) >>> 0;

        var mem = getUint8Memory0();

        var offset = 0;

        for (; offset < len; offset++) {
            var code = arg.charCodeAt(offset);
            if (code > 0x7F) break;
            mem[ptr + offset] = code;
        }

        if (offset !== len) {
            if (offset !== 0) {
                arg = arg.slice(offset);
            }
            ptr = parseInt(realloc(ptr, len, len = offset + arg.length * 3, 1)) >>> 0;
            var view = getUint8Memory0().subarray(ptr + offset, ptr + len);
            var ret = encodeString(arg, view);
            if (ret.read !== arg.length) throw new Error('failed to pass whole string');
            offset += ret.written;
            ptr = parseInt(realloc(ptr, len, offset, 1)) >>> 0;
        }

        WASM_VECTOR_LEN = offset;
        return ptr;
    }

    let cachedInt32Memory0 = null;

    function getInt32Memory0() {
        if (cachedInt32Memory0 === null || cachedInt32Memory0.byteLength === 0) {
            cachedInt32Memory0 = new Int32Array(__dhound.bdg.wasm.memory.buffer);
        }
        return cachedInt32Memory0;
    }

    function passArray8ToWasm0(arg, malloc) {
        const ptr = parseInt(malloc(arg.length * 1, 1)) >>> 0;
        getUint8Memory0().set(arg, ptr / 1);
        WASM_VECTOR_LEN = arg.length;
        return ptr;
    }

    /**
* @param {Uint8Array} wasm_in
* @returns {any}

*/


    __dhound.bdg.instrument = function(wasm_in) {
        while (!__dhound.initialized) {
            __dhound.log("DHound instrumenter not initialized yet!");
        }
        __dhound.dbg("[DEBUG] passed initialization check");
        try {
            var retptr = parseInt(__dhound.bdg.wasm.__wbindgen_add_to_stack_pointer(-16));
            __dhound.dbg("[DEBUG] retptr =", retptr);
            var ptr0 = passArray8ToWasm0(wasm_in, __dhound.bdg.wasm.__wbindgen_malloc);
            __dhound.dbg("[DEBUG] ptr0 =", ptr0);
            var len0 = WASM_VECTOR_LEN;
            __dhound.dbg("[DEBUG] len0 =", len0);
            __dhound.bdg.wasm.instrument_wasm(retptr, ptr0, len0);
            __dhound.dbg("[DEBUG] instrument_wasm returned");
            var r0 = getInt32Memory0()[retptr / 4 + 0];
            var r1 = getInt32Memory0()[retptr / 4 + 1];
            var r2 = getInt32Memory0()[retptr / 4 + 2];
            if (r2) {
                throw takeObject(r1);
            }
            return takeObject(r0);
        } finally {
            __dhound.bdg.wasm.__wbindgen_add_to_stack_pointer(16);
        }
    };

    async function load(module, imports) {
        __dhound.dbg("[DEBUG] load() called");
        __dhound.dbg("[DEBUG] module:", module);
        __dhound.dbg("[DEBUG] module type:", typeof module);
        __dhound.dbg("[DEBUG] module.buffer:", module?.buffer);
        __dhound.dbg("[DEBUG] module.buffer.byteLength:", module?.buffer?.byteLength);
        const instance = await WebAssembly.instantiate(module.buffer, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };

        } else {
            return instance;
        }
    }

    function logError(f, args) {
        try {
            return f.apply(this, args);
        } catch (e) {
            var error = (function () {
                try {
                    return e instanceof Error ? `${e.message}\n\nStack:\n${e.stack}` : e.toString();
                } catch(_) {
                    return "<failed to stringify thrown value>";
                }
            }());
            __dhound.dbg("wasm-bindgen: imported JS function that was not marked as `catch` threw an error:", error);
            throw e;
        }
    }



    __dhound.bdg.init = async function(input) {
        var imports = {};
        imports.wbg = {};
        imports.wbg.__wbindgen_number_new = function(arg0) {
            var ret = arg0;
            return addHeapObject(ret);
        };
        imports.wbg.__wbindgen_string_new = function(arg0, arg1) {
            var ret = getStringFromWasm0(arg0, arg1);
            return addHeapObject(ret);
        };
        imports.wbg.__wbindgen_object_clone_ref = function(arg0) {
            var ret = getObject(arg0);
            return addHeapObject(ret);
        };
        imports.wbg.__wbg_set_20cbc34131e76824 = function() { return logError(function (arg0, arg1, arg2) {
            getObject(arg0)[takeObject(arg1)] = takeObject(arg2);
        }, arguments); };
        imports.wbg.__wbg_new_16b304a2cfa7ff4a = function() { return logError(function () {
            var ret = new Array();
            return addHeapObject(ret);
        }, arguments); };
        imports.wbg.__wbg_set_d4638f722068f043 = function() { return logError(function (arg0, arg1, arg2) {
            getObject(arg0)[arg1 >>> 0] = takeObject(arg2);
        }, arguments); };
        imports.wbg.__wbg_new_72fb9a18b5ae2624 = function() { return logError(function () {
            var ret = new Object();
            return addHeapObject(ret);
        }, arguments); };
        imports.wbg.__wbg_error_f851667af71bcfc6 = function() { return logError(function (arg0, arg1) {
            var deferred0_0;
            var deferred0_1;
            try {
                deferred0_0 = arg0;
                deferred0_1 = arg1;
                __dhound.dbg(getStringFromWasm0(arg0, arg1));
            } finally {
                __dhound.bdg.wasm.__wbindgen_free(deferred0_0, deferred0_1, 1);
            }
        }, arguments); };
        imports.wbg.__wbg_new_abda76e883ba8a5f = function() { return logError(function () {
            var ret = new Error();
            return addHeapObject(ret);
        }, arguments); };
        imports.wbg.__wbg_stack_658279fe44541cf6 = function() { return logError(function (arg0, arg1) {
            var ret = getObject(arg1).stack;
            var ptr1 = passStringToWasm0(ret, __dhound.bdg.wasm.__wbindgen_malloc, __dhound.bdg.wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getInt32Memory0()[arg0 / 4 + 1] = len1;
            getInt32Memory0()[arg0 / 4 + 0] = ptr1;
        }, arguments); };
        imports.wbg.__wbindgen_object_drop_ref = function(arg0) {
            takeObject(arg0);
        };
        imports.wbg.__wbindgen_throw = function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        };

        if (typeof input === "string" || (typeof Request === "function" && input instanceof Request) || (typeof URL === "function" && input instanceof URL)) {
            input = await fetch(input);
        }

        const { instance, module } = await load(input, imports);

        __dhound.bdg.wasm = instance.exports;
        __dhound.bdg.init.__wbindgen_wasm_module = module;

        __dhound.initialized = true;
        return __dhound.bdg.wasm;
    };
})();
