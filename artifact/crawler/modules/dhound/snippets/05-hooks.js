/* eslint-disable no-unused-vars */
/* eslint-disable no-undef */

(function() {

    BigInt.prototype.toJSON = function() { return this.toString(); };

    const set_hooks = function() {

        // Label for taint op arguments: function index plus export/import name
        // when the module metadata knows one.
        const fn_label = (idx) => {
            try {
                const info = Wasabi.module.info.functions[idx];
                if (info && info.export && info.export.length) return idx + ":" + info.export[0];
                if (info && info.import) return idx + ":" + info.import[0] + "." + info.import[1];
            } catch (e) {}
            return "f" + idx;
        };

        // Value stringifier for taint op arguments that never throws
        // (funcref/externref operands may lack a usable toString).
        const safe_val = (v) => {
            try { return String(v); } catch (e) { return "<unprintable>"; }
        };

        // The .name of the JS function bound to a wasm import, keyed by
        // "<module>.<field>". Populated in importObjectWithHooks at wrap time,
        // read back here so call edges can name the JS function wasm reaches.
        __dhound._importFnNames = __dhound._importFnNames || {};
        const import_js_name = (idx) => {
            try {
                const info = Wasabi.module.info.functions[idx];
                if (info && info.import) {
                    return __dhound._importFnNames[info.import[0] + "." + info.import[1]] || "";
                }
            } catch (e) {}
            return "";
        };

        const opCodeMap = {
            // Integer arithmetic (i32)
            'i32.add': 10,
            'i32.sub': 11,
            'i32.mul': 12,
            'i32.div_s': 13,
            'i32.div_u': 14,
            'i32.rem_s': 15,
            'i32.rem_u': 16,

            // Integer arithmetic (i64)
            'i64.add': 20,
            'i64.sub': 21,
            'i64.mul': 22,
            'i64.div_s': 23,
            'i64.div_u': 24,
            'i64.rem_s': 25,
            'i64.rem_u': 26,

            // Float arithmetic (f32)
            'f32.add': 30,
            'f32.sub': 31,
            'f32.mul': 32,
            'f32.div': 33,

            // Float arithmetic (f64)
            'f64.add': 40,
            'f64.sub': 41,
            'f64.mul': 42,
            'f64.div': 43,

            // Integer comparisons (i32)
            'i32.eq': 50,
            'i32.ne': 51,
            'i32.lt_s': 52,
            'i32.lt_u': 53,
            'i32.gt_s': 54,
            'i32.gt_u': 55,
            'i32.le_s': 56,
            'i32.le_u': 57,
            'i32.ge_s': 58,
            'i32.ge_u': 59,

            // Integer comparisons (i64)
            'i64.eq': 60,
            'i64.ne': 61,
            'i64.lt_s': 62,
            'i64.lt_u': 63,
            'i64.gt_s': 64,
            'i64.gt_u': 65,
            'i64.le_s': 66,
            'i64.le_u': 67,
            'i64.ge_s': 68,
            'i64.ge_u': 69,

            // Float comparisons (f32)
            'f32.eq': 70,
            'f32.ne': 71,
            'f32.lt': 72,
            'f32.gt': 73,
            'f32.le': 74,
            'f32.ge': 75,

            // Float comparisons (f64)
            'f64.eq': 80,
            'f64.ne': 81,
            'f64.lt': 82,
            'f64.gt': 83,
            'f64.le': 84,
            'f64.ge': 85,

            // Bitwise / shift / rotate (i32)
            'i32.and': 90,
            'i32.or': 91,
            'i32.xor': 92,
            'i32.shl': 93,
            'i32.shr_s': 94,
            'i32.shr_u': 95,
            'i32.rotl': 96,
            'i32.rotr': 97,

            // Bitwise / shift / rotate (i64)
            'i64.and': 190,
            'i64.or': 191,
            'i64.xor': 192,
            'i64.shl': 193,
            'i64.shr_s': 194,
            'i64.shr_u': 195,
            'i64.rotl': 196,
            'i64.rotr': 197,

            // Unary operations (i32)
            'i32.clz': 100,
            'i32.ctz': 101,
            'i32.popcnt': 102,
            'i32.eqz': 103,

            // Unary operations (i64)
            'i64.clz': 110,
            'i64.ctz': 111,
            'i64.popcnt': 112,
            'i64.eqz': 113,

            // Unary operations (f32)
            'f32.abs': 120,
            'f32.neg': 121,
            'f32.sqrt': 122,
            'f32.ceil': 123,
            'f32.floor': 124,
            'f32.trunc': 125,
            'f32.nearest': 126,

            // Unary operations (f64)
            'f64.abs': 130,
            'f64.neg': 131,
            'f64.sqrt': 132,
            'f64.ceil': 133,
            'f64.floor': 134,
            'f64.trunc': 135,
            'f64.nearest': 136
        };


        function merge2loadStore(h1, h2) {
            if (!h1) return h2 || 0;
            if (!h2) return h1 || 0;
            // 91 is i32.or in opcode map
            return WebAssembly.Taint.merge(h1, h2, 91);
        }

        // Op-width tables: i32.store covers 4 bytes, i64.store 8, etc.
        // Without these, the shadow-array write only updates byte 0.
        const LOAD_WIDTHS = {
            'i32.load': 4, 'i64.load': 8, 'f32.load': 4, 'f64.load': 8,
            'i32.load8_s': 1, 'i32.load8_u': 1,
            'i32.load16_s': 2, 'i32.load16_u': 2,
            'i64.load8_s': 1, 'i64.load8_u': 1,
            'i64.load16_s': 2, 'i64.load16_u': 2,
            'i64.load32_s': 4, 'i64.load32_u': 4,
        };
        const STORE_WIDTHS = {
            'i32.store': 4, 'i64.store': 8, 'f32.store': 4, 'f64.store': 8,
            'i32.store8': 1, 'i32.store16': 2,
            'i64.store8': 1, 'i64.store16': 2, 'i64.store32': 4,
        };

        function getOpCode(op) {
            const code = opCodeMap[op];
            if (code === undefined) {
                __dhound.dbg("Unknown opcode for taint merge:", op);
                return 999; // untracked op
            }
            return code;
        }
        // Returns the top element of a stack (the last array element) without removing it.
        Array.prototype.peek = function() {
            return this[this.length - 1];
        };

        // Due to the nested structure of wasm control flow, we maintain a stack of blocks
        // Each block contains its own value stack
        // On function entry, we push a new frame with locals and a block for the function body
        // On calls, we push a new frame with argument handles as locals
        // On block/if/loop, we push a new block onto the current frame
        // On end, we pop the block and handle return values appropriately
        const stack = [{
            blocks: [],
            locals: []
        }];

        // For internal Wasm->Wasm calls, call_pre sets up the callee frame directly
        // from the caller's value stack. begin_function must not overwrite those locals
        // by popping from the (empty or stale) Foxhound shadow stack.
        // This flag is set by call_pre and consumed by begin_function.
        let enteredViaCallPre = false;

        // Value stack of the innermost block of the current frame. The empty-array
        // fallback (as in Wasabi) is only reached for invalid Wasm.
        function values() {
            return stack.peek().blocks.peek() || [];
        }

        // globals stores taint handles for each global variable
        // initialized to 0 (untainted) at start
        const globals = [];


        // Tracks whether each pending call is to an internal Wasm function or a JS import.
        // Pushed in call_pre, popped in call_post.
        const callTypeStack = [];

        // For import calls, stores {argHandles, baselineDepth, returnHandle}.
        // The wrapper (wrapImportFn) writes returnHandle; call_post reads it.
        const importCallStack = [];
        __dhound._importCallStack = importCallStack;
        // wrapImportFn rolls back both stacks when an import throws, since
        // Wasabi's call_post hook is skipped by the unwind.
        __dhound._callTypeStack = callTypeStack;

        // Stack-pointer / memory-base / table-base globals are forced to
        // handle 0 on global.set so user-derived taint never leaks into
        // them and cascades through every spill load/store.
        const stackPointerGlobals = new Set();
        try {
            const infoGlobals = (Wasabi.module.info && Wasabi.module.info.globals) || [];
            const SANITIZED = new Set(["__stack_pointer", "__memory_base", "__table_base"]);
            for (let i = 0; i < infoGlobals.length; i++) {
                const g = infoGlobals[i];
                if (!g) continue;
                if (Array.isArray(g.import) && g.import[0] === "env" && SANITIZED.has(g.import[1])) {
                    stackPointerGlobals.add(i);
                }
            }
        } catch (e) {}

        // Experimental so off by default: toggle via `__dhound.pointerTaint = true`.
        // Reuses opcode 10 (i32.add)
        const isPointerTaintEnabled = () => !!__dhound.pointerTaint;
        const POINTER_MERGE_OPCODE = 10;

        // Lean mode: per-byte cache of the taint handles of linear memory, which allows loads
        // and stores to bypass the native shadow memory. Entries are valid only for the
        // generation in which they were recorded (see leanForget). MEMO bytes belong to a
        // multi-byte load whose handle applies to the load as a whole (stored in leanMemo).
        const lean = !!__dhound.leanTaint;
        const LEAN_BITS = 16, LEAN_SIZE = 1 << LEAN_BITS, LEAN_MASK = LEAN_SIZE - 1, MEMO = 0x80000000;
        const leanH = [], leanG = [];
        const leanMemo = new Map();
        let leanMemoGen = 0;
        // Handle of a load of [addr, addr+width), or -1 if it is not cached.
        function leanLookup(addr, width, plainOnly) {
            const o = addr & LEAN_MASK, g = leanG[addr >>> LEAN_BITS];
            if (!g || o + width > LEAN_SIZE) return -1;
            const gen = __dhound._leanGen, h = leanH[addr >>> LEAN_BITS];
            if (g[o] === gen) {
                const h0 = h[o];
                for (let i = 1; i < width; i++) if (g[o + i] !== gen || h[o + i] !== h0) return -1;
                return h0;
            }
            const mg = (gen | MEMO) >>> 0;
            if (plainOnly || g[o] !== mg) return -1;
            for (let i = 1; i < width; i++) if (g[o + i] !== mg) return -1;
            const m = leanMemoGen === gen ? leanMemo.get(addr) : undefined;
            return (m && m.width === width) ? m.h : -1;
        }
        // Records `handle` for [addr, addr+width): for every byte (memo=false), or only for
        // this exact load (memo=true, stored in leanMemo).
        function leanRecord(addr, width, handle, memo) {
            const p = addr >>> LEAN_BITS, o = addr & LEAN_MASK;
            if (o + width > LEAN_SIZE) return;
            if (!leanG[p]) { leanH[p] = new Int32Array(LEAN_SIZE); leanG[p] = new Uint32Array(LEAN_SIZE); }
            const h = leanH[p], g = leanG[p], gen = __dhound._leanGen;
            const tag = memo ? (gen | MEMO) >>> 0 : gen;
            for (let i = 0; i < width; i++) { h[o + i] = handle; g[o + i] = tag; }
            if (memo) {
                if (leanMemoGen !== gen) { leanMemo.clear(); leanMemoGen = gen; }
                leanMemo.set(addr, { width, h: handle });
            }
        }

        // Returns true if function at the given index is an imported (JS) function
        function isImportedFunction(idx) {
            try {
                const info = Wasabi.module.info.functions[idx];
                return info && info.import != null;
            } catch (e) {
                return false;
            }
        }

        // Wasabi hooks are used at various points during wasm execution
        // We call the hooks before/after ops, on function entry/exit and on control flow
        Wasabi.analysis = {

            // Called on wasm start to initialize globals
            start(location) {
                __dhound.log("Taint analysis started");
                // Initialize all globals as untainted (handle 0)
                for (let i = 0; i < Wasabi.module.info.globals.length; i++) {
                    globals[i] = 0;
                }
            },

            // On function entry we distinguish two cases:
            //
            // 1) JS->Wasm boundary (callExport):
            //    callExport pushed argument handles onto the Foxhound shadow stack.
            //    We pop them here and store as locals. enteredViaCallPre is false.
            //
            // 2) Wasm->Wasm internal call:
            //    call_pre already popped argument handles from the caller's value stack
            //    and created a new frame with correct locals. enteredViaCallPre is true.
            //    We must not touch the shadow stack: it may be empty or contain stale
            //    entries from a prior boundary return.
            begin_function(location, type) {
                if (enteredViaCallPre) {
                    // call_pre already created the frame and its locals; only the
                    // block of the function body is pushed.
                    enteredViaCallPre = false;
                    stack.peek().blocks.push([]);
                    return;
                }

                // JS->Wasm boundary: pop argument handles from Foxhound shadow stack
                if (lean) leanForget();
                const depth = WebAssembly.Taint.stackDepth();

                const paramHandles = [];
                for (let i = 0; i < type.length; i++) {
                    const handle = WebAssembly.Taint.pop();
                    paramHandles.push(handle);
                }
                paramHandles.reverse();

                // Set locals of current frame to argument handles
                // E.g. add(a, b) -> locals[0] = handle(a), locals[1] = handle(b)
                const frame = stack.peek();
                frame.locals = new Array(512).fill(0); // Support up to 512 locals
                for (let i = 0; i < paramHandles.length; i++) {
                    frame.locals[i] = paramHandles[i];
                }
                // A previous export call's return handle must not carry over.
                frame.returnValue = undefined;

                if (__dhound.taintDebug) {
                    const arity = (type && type.length) || 0;
                    const nonZero = paramHandles.filter(h => h && h !== 0).length;
                    __dhound._dbgBfCount = (__dhound._dbgBfCount || 0) + 1;
                    if (__dhound._dbgBfCount <= 5) {
                        __dhound.dbg("[DHoundDbg] begin_function#" + __dhound._dbgBfCount
                            + " (UNGATED) fn=" + (location && location.func)
                            + " arity=" + arity + " preDepth=" + depth + " nonZeroPopped=" + nonZero
                            + " handles=" + JSON.stringify(paramHandles));
                    } else if (nonZero > 0 || depth > 0) {
                        __dhound.dbg("[DHoundDbg] begin_function fn=" + (location && location.func)
                            + " arity=" + arity + " preDepth=" + depth + " nonZeroPopped=" + nonZero
                            + " handles=" + JSON.stringify(paramHandles));
                    }
                }

                // Push a new block for the function body
                frame.blocks.push([]);
            },


            // Conditional branch consumes condition from stack
            if_(location, condition) {
                values().pop(); // Pop condition taint handle
            },

            // Discard blocks up to target
            // Target depth is relative to current block stack
            br(location, target) {
                const frame = stack.peek();
                const currentBlockStack = values();
                
                // The top value of the current block, if any, is taken as the branch value.
                const branchVal = currentBlockStack.length > 0 ? currentBlockStack.pop() : undefined;

                const targetIndex = frame.blocks.length - target - 1;
                if (frame.blocks.length > target && targetIndex >= 0) {
                    // Unwind stack, remove blocks we are leaving
                    frame.blocks.splice(targetIndex + 1);

                    // Push the branch value to the target
                    if (branchVal !== undefined) {
                        values().push(branchVal);
                    }
                }
            },

            // Only break if condition is true
            br_if(location, conditionalTarget, condition) {
                values().pop(); // Pop condition taint handle
                if (condition) {
                    this.br(location, conditionalTarget); // Actual branch
                }
            },

            br_table(location, table, defaultTarget, tableIdx) {
                values().pop(); // Pop table index taint
                const frame = stack.peek();
                const currentBlockStack = values();
                const branchVal = currentBlockStack.length > 0 ? currentBlockStack.pop() : undefined;
                frame.blocks.pop(); // Unwinds one block
                if (branchVal !== undefined && frame.blocks.length > 0) values().push(branchVal); 
            },

            drop(location, value) {
                values().pop(); // Pop and discard top value
            },

            // Taint the chosen branch value
            select(location, cond, first, second) {
                values().pop(); // pop condition
                const h2 = values().pop(); // second value
                const h1 = values().pop(); // first value
                values().push(cond ? h1 : h2); // push selected value's handle
            },


            // Start of any control structure (block/loop/if)
            // Creates new value stack for this nesting level
            // If block has params (e.g. optimized loops), move them from parent to child
            begin(location, type) {
                const frame = stack.peek();
                const parentStack = values();
                const newBlockStack = [];

                if (type && type.params && type.params.length > 0) {
                    const args = [];
                    // Pop from parent (LIFO)
                    for (let i = 0; i < type.params.length; i++) args.push(parentStack.pop());
                    // Push to child (Restoring order)
                    for (let i = 0; i < type.params.length; i++) newBlockStack.push(args.pop());
                }
                
                frame.blocks.push(newBlockStack);
            },

            // If ending a function, set returnValue for call_post or callExport
            // Only push to the Foxhound shadow stack when returning across the
            // JS<->Wasm boundary (stack.length === 1), not for internal Wasm calls.
            // For internal returns, call_post reads returnValue directly.
            end(location, type, beginLocation) {
                const frame = stack.peek();
                const finishedBlockStack = frame.blocks.pop();

                if (finishedBlockStack === undefined) return;

                if (type === "function") {
                    // Wasabi calls return_ before this hook and it takes the result from
                    // the body block; a non-empty block means no return_ ran.
                    if (finishedBlockStack.length > 0) {
                        const [resultHandle] = finishedBlockStack;
                        frame.returnValue = resultHandle || 0;
                    }

                    // No Wasm caller left: the result returns to JS through callExport.
                    const finalRV = frame.returnValue;
                    if (stack.length === 1 && finalRV !== undefined && finalRV !== 0) {
                        WebAssembly.Taint.push(finalRV);
                    }
                } else {
                    // Block/Loop/If ending: Move results to parent stack
                    const parentStack = values();
                    if (parentStack && finishedBlockStack.length > 0) {
                        // Transfer all remaining values (results) to parent
                        for (const val of finishedBlockStack) {
                            parentStack.push(val);
                        }
                    }
                }
            },

            begin_end(location) {
            // begin_end is called at the start of an 'end' instruction
            // push a new value stack like other begin_ hooks
            stack.peek().blocks.push([]);
            },

            nop(location) {
            // No operation, no taint changes
            },

            unreachable(location) {
            // Traps at runtime; the taint state is not updated.
            },


            // Before calling another function (internal Wasm or imported JS).
            // Indirect calls have undefined targetFunc, set up BOTH paths speculatively
            // so the import wrapper can populate a return handle if the table entry is
            // an import; call_post picks the winner.
            call_pre(location, targetFunc, args, indirectTableIdx) {
                if (indirectTableIdx !== undefined) {
                    values().pop();
                }

                const argHandles = [];
                for (const arg of args) {
                    const handle = values().pop();
                    argHandles.push(handle);
                }
                argHandles.reverse();

                // Record the call edge on tainted arguments so flows carry the
                // wasm-internal call graph with concrete values. For imports the
                // callee is JS, so also name the JS function reached from wasm.
                const calleeLabel = (targetFunc === undefined) ? "indirect" : fn_label(targetFunc);
                const calleeJsFn = (targetFunc === undefined) ? "" : import_js_name(targetFunc);
                for (let i = 0; !lean && i < argHandles.length; i++) {
                    if (argHandles[i]) {
                        const edgeArgs = ["from=" + fn_label(location.func), "to=" + calleeLabel,
                             "argidx=" + i, "value=" + safe_val(args[i])];
                        if (calleeJsFn) edgeArgs.push("jsFn=" + calleeJsFn);
                        argHandles[i] = WebAssembly.Taint.extend(argHandles[i], "wasm-call", edgeArgs);
                    }
                }

                const directImport = isImportedFunction(targetFunc);
                const indirectUnknown = (indirectTableIdx !== undefined) && !directImport;

                if (directImport || indirectUnknown) {
                    importCallStack.push({
                        argHandles: argHandles,
                        baselineDepth: WebAssembly.Taint.stackDepth(),
                        returnHandle: 0,
                        indirect: indirectUnknown
                    });
                }

                if (directImport) {
                    callTypeStack.push('import');
                } else {
                    // Internal-shaped frame, also set up for the indirect case in
                    // case the table entry is an internal function.
                    const allLocals = new Array(512).fill(0);
                    for (let i = 0; i < argHandles.length; i++) {
                        allLocals[i] = argHandles[i];
                    }
                    stack.push({ blocks: [], locals: allLocals });
                    enteredViaCallPre = true;
                    callTypeStack.push(indirectUnknown ? 'indirect' : 'internal');
                }
            },


            // After function returns. For indirect calls, disambiguate by whether
            // the import wrapper populated a return handle: non-zero means the
            // table entry was an import, zero means it was an internal wasm function.
            call_post(location, vals) {
                const callType = callTypeStack.pop();

                // Records where a tainted return value landed (caller function,
                // call-site instruction) plus the concrete value.
                const tagReturn = (h) => {
                    if (!h) return 0;
                    if (lean) return h;
                    return WebAssembly.Taint.extend(h, "wasm-call-return",
                        ["fn=" + fn_label(location.func), "instr=" + location.instr,
                         "value=" + (vals && vals.length ? safe_val(vals[0]) : "")]);
                };

                const readImportReturn = () => {
                    const callInfo = importCallStack.pop();
                    let handle = callInfo ? callInfo.returnHandle : 0;
                    if (callInfo) {
                        const currentDepth = WebAssembly.Taint.stackDepth();
                        if (currentDepth > callInfo.baselineDepth) {
                            const foxHandle = WebAssembly.Taint.pop();
                            if (foxHandle && foxHandle !== 0) {
                                handle = handle ? (lean ? leanMerge(handle, foxHandle, 91) : WebAssembly.Taint.merge(handle, foxHandle, 91)) : foxHandle;
                            }
                        }
                    }
                    return { callInfo, handle };
                };

                if (callType === 'import') {
                    const { handle } = readImportReturn();
                    if (vals && vals.length > 0) values().push(tagReturn(handle));
                    return;
                }

                if (callType === 'indirect') {
                    // Both paths were set up in call_pre. Pick by whether the wrapper
                    // populated a handle (import target) or left it zero (internal target).
                    const { callInfo, handle } = readImportReturn();
                    const wasImport = callInfo && callInfo.returnHandle !== 0;

                    if (wasImport) {
                        // Discard the unused internal frame; drain any residual
                        // shadow-stack entries that the import-wrapper push added
                        // but the C++ callImport path didn't pop.
                        stack.pop();
                        enteredViaCallPre = false;
                        while (callInfo && WebAssembly.Taint.stackDepth() > callInfo.baselineDepth) {
                            WebAssembly.Taint.pop();
                        }
                        if (vals && vals.length > 0) values().push(tagReturn(handle));
                    } else {
                        // Internal target ran; drain the speculatively pushed arg handles
                        // from the Foxhound shadow stack and read the callee frame's return.
                        if (callInfo) {
                            while (WebAssembly.Taint.stackDepth() > callInfo.baselineDepth) {
                                WebAssembly.Taint.pop();
                            }
                        }
                        const poppedFrame = stack.pop();
                        enteredViaCallPre = false;
                        if (vals && vals.length > 0) {
                            const rh = poppedFrame ? poppedFrame.returnValue : undefined;
                            values().push(rh === undefined ? 0 : tagReturn(rh));
                        }
                    }
                    return;
                }

                // Internal direct call.
                const poppedFrame = stack.pop();
                enteredViaCallPre = false;
                if (vals && vals.length > 0) {
                    const rh = poppedFrame ? poppedFrame.returnValue : undefined;
                    values().push(rh === undefined ? 0 : tagReturn(rh));
                }
            },


            // Explicit return and implicit epilogue: record the result on the frame;
            // end(type='function') pushes it across the boundary.
            return_(location, returnValues) {
                if (returnValues.length > 0) {
                    const resultHandle = values().pop() || 0;
                    stack.peek().returnValue = resultHandle;
                }
            },

            // Push constant value (always untainted)
            const_(location, op, value) {
                values().push(0); // Constants have no taint
            },

            // If input tainted, create new TaintFlow extending with this operation
            unary(location, op, input, result) {
                const handle = values().pop();
                if (lean) { values().push(handle || 0); return; }
                if (handle !== 0 && handle !== undefined) {
                    const opcode = getOpCode(op);
                    const resultHandle = WebAssembly.Taint.merge(handle, 0, opcode,
                        ["fn=" + fn_label(location.func), "instr=" + location.instr,
                         "input=" + safe_val(input), "result=" + safe_val(result)]);
                    if (__dhound.taintDebug) console.log("[DHoundDbg] unary " + op + " in=" + handle + " out=" + resultHandle);
                    values().push(resultHandle);
                } else {
                    values().push(0);
                }
            },

            // Merge taints from both operands into new TaintFlow
            binary(location, op, first, second, result) {
                const h2 = values().pop();
                const h1 = values().pop();
                if (lean) {
                    values().push(leanMerge(h1, h2, getOpCode(op)));
                } else if (h1 === 0 && h2 === 0) {
                    values().push(0);
                } else {
                    const opcode = getOpCode(op);
                    const resultHandle = WebAssembly.Taint.merge(h1, h2, opcode,
                        ["fn=" + fn_label(location.func), "instr=" + location.instr,
                         "lhs=" + safe_val(first), "rhs=" + safe_val(second),
                         "result=" + safe_val(result)]);
                    if (__dhound.taintDebug) console.log("[DHoundDbg] binary " + op + " h1=" + h1 + " h2=" + h2 + " out=" + resultHandle);
                    values().push(resultHandle);
                }
            },

            load(location, op, memarg, value) {
                const addrTaint = values().pop();
                const addr = memarg.addr + memarg.offset;
                const width = LOAD_WIDTHS[op] || 1;
                if (lean) {
                    let h = leanLookup(addr, width, false);
                    if (h < 0) {
                        h = leanInternHandle(WebAssembly.Taint.load(addr, width));
                        // A clean or single-byte result applies to each byte; a tainted
                        // multi-byte result applies only to this exact load.
                        leanRecord(addr, width, h, h !== 0 && width > 1);
                    }
                    if (isPointerTaintEnabled() && addrTaint) h = leanMerge(h, addrTaint, POINTER_MERGE_OPCODE);
                    values().push(h);
                    return;
                }
                let handle = WebAssembly.Taint.load(addr, width,
                    ["fn=" + fn_label(location.func), "instr=" + location.instr,
                     "op=" + op, "value=" + safe_val(value)]);
                if (isPointerTaintEnabled() && addrTaint && addrTaint !== 0) {
                    handle = handle
                        ? WebAssembly.Taint.merge(handle, addrTaint, POINTER_MERGE_OPCODE)
                        : WebAssembly.Taint.merge(addrTaint, 0, POINTER_MERGE_OPCODE);
                }
                if (__dhound.taintDebug && (handle || (addrTaint && addrTaint !== 0))) {
                    console.log("[DHoundDbg] load " + op + " addr=" + addr + " width=" + width + " handle=" + handle);
                }
                values().push(handle);
            },

            store(location, op, memarg, value) {
                const handle = values().pop();
                const addrTaint = values().pop();
                const addr = memarg.addr + memarg.offset;
                const width = STORE_WIDTHS[op] || 1;
                if (lean) {
                    const h = (isPointerTaintEnabled() && addrTaint) ? leanMerge(handle, addrTaint, POINTER_MERGE_OPCODE) : (handle || 0);
                    if (leanLookup(addr, width, true) === h) return;
                    WebAssembly.Taint.store(addr, h, width);
                    leanRecord(addr, width, h, false);
                    return;
                }
                let stored = handle;
                if (isPointerTaintEnabled() && addrTaint && addrTaint !== 0) {
                    stored = handle
                        ? WebAssembly.Taint.merge(handle, addrTaint, POINTER_MERGE_OPCODE)
                        : WebAssembly.Taint.merge(addrTaint, 0, POINTER_MERGE_OPCODE);
                }
                if (__dhound.taintDebug && (stored || (addrTaint && addrTaint !== 0))) {
                    console.log("[DHoundDbg] store " + op + " addr=" + addr + " width=" + width + " handle=" + stored);
                }
                // Extra info only matters when taint is written; skip the
                // allocation for the untainted majority of stores.
                WebAssembly.Taint.store(addr, stored, width, stored
                    ? ["fn=" + fn_label(location.func), "instr=" + location.instr,
                       "op=" + op, "value=" + safe_val(value)]
                    : undefined);
            },

            memory_size(location, currentSizePages) {
                values().push(0); // Memory size itself has no taint
            },

            memory_grow(location, byPages, previousSizePages) {
                values().pop(); // Pop grow amount taint
                values().push(0); // Old size is untainted
            },

            // If fill value is tainted, entire range becomes tainted
            memory_fill(location, index, value, length) {
                const lenTaint = values().pop();   // Length operand taint
                const valTaint = values().pop();   // Fill value's taint
                const destTaint = values().pop();  // Destination address taint

                // Single ranged store: taints or clears [index, index+length)
                // in one crossing instead of one call per byte.
                if (valTaint !== 0) {
                    WebAssembly.Taint.store(index, valTaint, length,
                        ["fn=" + fn_label(location.func), "instr=" + location.instr,
                         "op=memory.fill", "value=" + safe_val(value)]);
                } else {
                    WebAssembly.Taint.store(index, 0, length);
                }
                if (lean) leanForget();
            },

            // copyRange copies the per-byte flows and appends a memory.copy operation.
            memory_copy(location, destination, source, length) {
                values().pop(); // length taint
                values().pop(); // src taint
                values().pop(); // dest taint
                // Fourth argument labels the copy with its function and
                // instruction, matching what load and store already record.
                WebAssembly.Taint.copyRange(destination, source, length,
                    ["fn=" + fn_label(location.func), "instr=" + location.instr,
                     "op=memory.copy"]);
                if (lean) leanForget();
            },

            // memory_init Initializes memory from data segment
            // Data segments are compile-time constants = always untainted
            memory_init(location, destination, source, length) {
                values().pop(); // length taint
                values().pop(); // source offset taint
                values().pop(); // dest taint

                // Data segments are constant, clear the range in one call
                WebAssembly.Taint.store(destination, 0, length);
                if (lean) leanForget();
            },


            // Locals are function parameters + local variables
            local(location, op, localIndex, value) {
                switch (op) {
                case "local.set": {
                    const handle = values().pop();
                    stack.peek().locals[localIndex] = handle;
                    if (__dhound.taintDebug && handle) console.log("[DHoundDbg] local.set idx=" + localIndex + " handle=" + handle);
                    return;
                }
                case "local.tee": {
                    const handle = values().peek();
                    stack.peek().locals[localIndex] = handle;
                    if (__dhound.taintDebug && handle) console.log("[DHoundDbg] local.tee idx=" + localIndex + " handle=" + handle);
                    return;
                }
                case "local.get": {
                    const handle = stack.peek().locals[localIndex] || 0;
                    values().push(handle);
                    if (__dhound.taintDebug && handle) console.log("[DHoundDbg] local.get idx=" + localIndex + " handle=" + handle);
                    return;
                }
                }
            },


            global(location, op, globalIndex, value) {
                switch (op) {
                case "global.set": {
                    const gsethandle = values().pop();
                    globals[globalIndex] = stackPointerGlobals.has(globalIndex) ? 0 : gsethandle;
                    return;
                }
                case "global.get": {
                    values().push(globals[globalIndex] || 0);
                    return;
                }
                }
            },

            // table_set writes a function reference to table[index].
            // Function references are not tracked; both operands are discarded.
            table_set(location, index, value) {
                values().pop(); // Value being stored
                values().pop(); // Index taint
            },

            // table_grow to expand table size
            table_grow(location, n, val, previousElement) {
                values().pop(); // Init val taint
                values().pop(); // Grow taint
                values().push(0); // metadata, untainted
            },

            // fill table range with a value
            table_fill(location, index, value, length) {
                values().pop(); // Length taint
                values().pop(); // Fill val taint
                values().pop(); // Index taint
            },

            // Copy entries between tables or within same table
            table_copy(location, destination, source, length) {
                values().pop(); // Length taint
                values().pop(); // Source idx taint
                values().pop(); // Dest idx taint
            },

            // Initialize table from element segment
            table_init(location, destination, source, length) {
                values().pop(); // Length taint
                values().pop(); // Source offset taint
                values().pop(); // Dest index taint
            },

            table_get(location, index, value) {
                const indexTaint = values().pop(); // Table index taint
                values().push(0); // Function ref itself is untainted

                if (indexTaint !== 0) {
                    __dhound.dbg(`table_get: index was tainted (${indexTaint}), but function ref is clean`);
                }
            },

            table_size(location, currentSizeEntries) {
                values().push(0); // Table size is metadata
            },

            ref_is_null(location, value, result) {
            // References carry no taint, so the i32 result is untainted.
                values().pop(); // Pop reference taint
                values().push(0); // Push untainted i32 result
            },

        };

        __dhound.dbg("Taint analysis initialized and Wasabi hooks ready");


    };

    // ------------------------------------------------------------------------------------------
    // Lean mode (testing and debugging only; disabled by default, enabled by DHOUND_LEAN_TAINT=1).
    //
    // Applies the same sources and the same propagation as the default mode, but does not
    // record the intermediate operations of a TaintFlow. Taints with identical sources share
    // one handle. The functions below are only called when __dhound.leanTaint is set.
    // ------------------------------------------------------------------------------------------
    __dhound._leanGen = __dhound._leanGen || 1;
    __dhound._leanCanon = __dhound._leanCanon || new Map();
    __dhound._leanPairs = __dhound._leanPairs || new Map();
    const leanOpKey = (op) => {
        const l = op.location || {};
        return op.operation + "@" + l.filename + ":" + l.function + ":" + l.line + ":" + l.pos
            + "(" + (op.arguments || []).join(",") + ")";
    };
    // Signature of a taint: the sources on its flow and its complete source set.
    // Taints with equal signatures are equivalent in lean mode.
    const leanSig = (t) => {
        const chain = new Set(), all = new Set();
        for (const op of (t && t.flow) || []) if (op.source) chain.add(leanOpKey(op));
        for (const op of (t && t.sources) || []) all.add(leanOpKey(op));
        return [...chain].sort().join("\n") + "\n|\n" + [...all].sort().join("\n");
    };
    // Returns the existing handle for the signature of `t`, or registers a new one via
    // `register()`. `t` is the .taint of the value behind that handle.
    const leanIntern = (t, register) => {
        const sig = leanSig(t);
        const known = __dhound._leanCanon.get(sig);
        if (known) return known;
        const h = register();
        if (h) __dhound._leanCanon.set(sig, h);
        return h;
    };
    const leanInternHandle = (h) => {
        if (!h) return 0;
        try {
            const n = WebAssembly.Taint.numberFromHandle(0, h);
            const t = n && n.taint;
            return (t && t.flow && t.flow.length) ? leanIntern(t, () => h) : h;
        } catch (e) { return h; }
    };
    // Equivalent to the native merge when both handles are tainted and distinct. Otherwise,
    // the tainted handle already carries all sources and is returned. Results are cached
    // per handle pair.
    const leanMerge = (h1, h2, opcode) => {
        if (!h1 || !h2 || h1 === h2) return h1 || h2 || 0;
        const key = h1 * 4294967296 + h2;
        let r = __dhound._leanPairs.get(key);
        if (r === undefined) {
            r = leanInternHandle(WebAssembly.Taint.merge(h1, h2, opcode || 91)) || h1;
            __dhound._leanPairs.set(key, r);
        }
        return r;
    };
    // Invalidates the cached taint of linear memory (increments the generation).
    // Required whenever JS may have written to linear memory.
    const leanForget = () => { __dhound._leanGen = (__dhound._leanGen + 1) & 0x7fffffff || 1; };
    // Outside the hooks, the taint of linear memory changes only through a view on
    // memory.buffer (detected via the getter below) or through markRange/copyRange
    // (counted in _leanJsShadowWrites by snippets/decoderTaint.js).
    if (__dhound.leanTaint && !__dhound._leanBufferHooked) {
        __dhound._leanBufferHooked = true;
        try {
            const d = Object.getOwnPropertyDescriptor(WebAssembly.Memory.prototype, "buffer");
            const get = d.get;
            Object.defineProperty(WebAssembly.Memory.prototype, "buffer", Object.assign({}, d, {
                get: function buffer() { __dhound._leanBufferSeen = true; return get.call(this); },
            }));
        } catch (e) { __dhound._leanBufferSeen = true; }
    }
    // Whether JS may have written to linear memory since `mark`.
    const leanJsMayHaveWritten = (mark) =>
        !!__dhound._leanBufferSeen || (__dhound._leanJsShadowWrites | 0) !== mark;

    (function() {

        // Lifts each numeric import argument's shadow handle onto the value JS receives,
        // once per call_pre entry, skipping calls of another arity.
        function liftArgTaint(callInfo, args) {
            const ah = (callInfo && !callInfo.argsLifted) ? callInfo.argHandles : null;
            if (!ah || ah.length !== args.length) return args;
            callInfo.argsLifted = true;
            if (!ah.some((h) => h)) return args;
            const out = args.slice();
            for (let i = 0; i < ah.length; i++) {
                if (!ah[i] || typeof out[i] !== 'number') continue;
                try {
                    const v = WebAssembly.Taint.numberFromHandle(out[i], ah[i], 'wasm-import-arg');
                    if (v !== undefined) out[i] = v;
                } catch (e) {}
            }
            return out;
        }

        function wrapImportFn(originalFn, moduleName, funcName) {
            return function(...args) {
                const ics = __dhound._importCallStack;
                const cts = __dhound._callTypeStack;
                const callInfo = (ics && ics.length > 0) ? ics[ics.length - 1] : null;

                // A throw from the import skips Wasabi's call_post hook, so
                // roll our per-call entries back here to keep the stacks aligned.
                let result;
                const lean = !!__dhound.leanTaint;
                const shadowMark = __dhound._leanJsShadowWrites | 0;
                // Wasm execution during the call (in any instance) also increments the
                // generation, since the cached entries may refer to another instance's memory.
                const genMark = __dhound._leanGen;
                try {
                    result = originalFn.apply(this, liftArgTaint(callInfo, args));
                    if (lean && (leanJsMayHaveWritten(shadowMark) || __dhound._leanGen !== genMark)) leanForget();
                } catch (e) {
                    if (lean) leanForget();
                    if (callInfo && ics && ics.length > 0 && ics[ics.length - 1] === callInfo) {
                        ics.pop();
                    }
                    if (cts && cts.length > 0) {
                        const top = cts[cts.length - 1];
                        if (top === 'import' || top === 'indirect') cts.pop();
                    }
                    throw e;
                }

                // Check if the return value carries taint
                if (callInfo && result != null) {
                    let handle = 0;

                    // String taint: Foxhound marks tainted strings with .taint
                    if (lean) {
                        // Lean mode: one handle per source signature instead of one per call.
                        try {
                            const t = result.taint;
                            if (typeof result === 'string') {
                                if (t && t.length > 0) handle = leanIntern(t[0], () => WebAssembly.Taint.registerStringTaint(result));
                            } else if (t && t.flow && t.flow.length > 0) {
                                handle = leanIntern(t, () => WebAssembly.Taint.registerNumberTaint(result));
                            }
                        } catch (e) {}
                    } else if (typeof result === 'string' && result.taint && result.taint.length > 0) {
                        try {
                            handle = WebAssembly.Taint.registerStringTaint(result);
                        } catch (e) {}
                    } else if (result != null && result.taint) {
                        // A tainted number reports typeof 'number', so check .taint instead.
                        try {
                            const numHandle = WebAssembly.Taint.registerNumberTaint(result);
                            if (numHandle) handle = numHandle;
                        } catch (e) {}
                    }

                    // Transfer stack delta: Foxhound may push a handle for tainted numeric returns
                    try {
                        const currentDepth = WebAssembly.Taint.stackDepth();
                        if (currentDepth > callInfo.baselineDepth) {
                            const foxHandle = WebAssembly.Taint.pop();
                            if (foxHandle && foxHandle !== 0) {
                                handle = handle
                                    ? (lean ? leanMerge(handle, foxHandle, 91) : WebAssembly.Taint.merge(handle, foxHandle, 91))
                                    : foxHandle;
                            }
                        }
                    } catch (e) {}

                    // Record which JS import produced the tainted return: the
                    // wasm import binding plus the bound JS function's own name.
                    if (handle && !lean) {
                        try {
                            handle = WebAssembly.Taint.extend(handle, "wasm-import-return",
                                ["import=" + moduleName + "." + funcName,
                                 "jsFn=" + (originalFn.name || "(anonymous)")]);
                        } catch (e) {}
                    }

                    callInfo.returnHandle = handle;
                }

                return result;
            };
        }

        const importObjectWithHooks = function(importObject) {
            __dhound.dbg("[importObjectWithHooks] START");

            // Check if Wasabi exists
            if (typeof Wasabi === 'undefined' || !Wasabi.HOOK_NAMES) {
                __dhound.dbg("[importObjectWithHooks] Wasabi not initialized!");
                return importObject || {};
            }

            // Check if analysis exists
            if (!Wasabi.analysis) {
                __dhound.dbg("[importObjectWithHooks] Wasabi.analysis not set! set_hooks() may not have run.");
                return importObject || {};
            }

            for (const hook of Wasabi.HOOK_NAMES) {
                if (Wasabi.analysis[hook] === undefined) {
                    __dhound.dbg(`Wasabi: hook ${hook} not provided, using empty fallback`);
                    Wasabi.analysis[hook] = function() {};  // Empty function
                } else {
                    __dhound.dbg(`[Wasabi: hook ${hook} found]`);
                }
            }

            // Verify Wasabi.module exists
            if (!Wasabi.module || !Wasabi.module.lowlevelHooks) {
                __dhound.dbg("[importObjectWithHooks] Wasabi.module.lowlevelHooks missing!");
                return importObject || {};
            }

            let result = importObject || {};
            result.__wasabi_hooks = Wasabi.module.lowlevelHooks;

            // Wrap all imported functions to capture return taint at the Wasm->JS boundary
            __dhound._importFnNames = __dhound._importFnNames || {};
            for (const env of Object.keys(result)) {
                if (env === '__wasabi_hooks') continue;
                const objs = result[env];
                if (typeof objs !== 'object' || objs === null) continue;
                for (const name of Object.keys(objs)) {
                    if (typeof objs[name] === 'function') {
                        // Record the bound JS function's own name before wrapping,
                        // so call edges can name the JS function wasm reaches.
                        __dhound._importFnNames[env + "." + name] = objs[name].name || "";
                        result[env][name] = wrapImportFn(objs[name], env, name);
                    }
                }
            }

            __dhound.dbg("[importObjectWithHooks] END - hooks attached, imports wrapped");
            return result;
        };

        function type(obj, showFullClass) {

            if (showFullClass && typeof obj === "object") {
                return Object.prototype.toString.call(obj);
            }
            if (obj == null) { return (obj + "").toLowerCase(); } // implicit toString() conversion

            var deepType = Object.prototype.toString.call(obj).slice(8, -1).toLowerCase();
            if (deepType === "generatorfunction") { return "function"; }

            return deepType.match(/^(array|bigint|date|error|function|generator|regexp|symbol)$/) ? deepType :
                (typeof obj === "object" || typeof obj === "function") ? "object" : typeof obj;
        }

        // 127.0.0.1 instead of "localhost": requests to "localhost" can stall from
        // Worker blob-URL origins, but not from the main-thread content origin.
        const INSTRUMENT_SERVER = 'http://127.0.0.1:8080';

        async function add_instrumentation(input, source_url) {
            const inputType = type(input, true);
            const _src = source_url || "";
            __dhound.dbg(`[INSTRUMENT] add_instrumentation called with ${inputType}, length=${input?.byteLength || 'N/A'}, source_url=${_src || '(none)'}`);

            if (inputType == "[object ArrayBuffer]" || inputType == "[object Uint8Array]") {
                const bytes = new Uint8Array(input);

                let binaryString = '';
                const len = bytes.byteLength;
                const CHUNK_SIZE = 0x8000;

                for (let i = 0; i < len; i += CHUNK_SIZE) {
                    binaryString += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + CHUNK_SIZE, len)));
                }
                const sourceBase64 = btoa(binaryString);

                try {
                    __dhound.dbg(`[INSTRUMENT] Fetching from ${INSTRUMENT_SERVER}/instrument...`);
                    const response = await fetch(`${INSTRUMENT_SERVER}/instrument`, {
                        method: 'POST',
                        body: bytes,
                        headers: { 'Content-Type': 'application/wasm' }
                    });

                    __dhound.dbg(`[INSTRUMENT] Response status: ${response.status}`);

                    if (!response.ok) {
                        __dhound.dbg(`[INSTRUMENT] Server returned error: ${response.status}`);
                        return input;
                    }

                    const result = await response.json();
                    __dhound.dbg(`[INSTRUMENT] Got response, wasm length: ${result.wasm?.length || 0}, js length: ${result.js?.length || 0}`);

                    // Decoded in chunks, which scales to large modules.
                    const binaryStr = atob(result.wasm);
                    const instrumented = new Uint8Array(binaryStr.length);
                    for (let i = 0; i < binaryStr.length; i += CHUNK_SIZE) {
                        const end = Math.min(i + CHUNK_SIZE, binaryStr.length);
                        for (let j = i; j < end; j++) {
                            instrumented[j] = binaryStr.charCodeAt(j);
                        }
                    }
                    __dhound.dbg(`[INSTRUMENT] Decoded instrumented wasm: ${instrumented.byteLength} bytes`);

                    // Tells the crawler that the page instantiates Wasm (wasm.js).
                    try {
                        __dhound.emit("[DHoundInstrumented] " + JSON.stringify({
                            sha256: result.sha256 || "",
                            source_url: _src
                        }));
                    } catch (e) {
                        __dhound.emit("[DHoundInstrumented] " + JSON.stringify({
                            sha256: "",
                            source_url: _src
                        }));
                    }

                    // Inject Wasabi JS
                    // In main page context, use a script element
                    // In Worker context, no DOM is available, so use indirect eval
                    if (typeof document !== 'undefined') {
                        const script = document.createElement('script');
                        script.textContent = result.js;
                        (document.head || document.documentElement).appendChild(script);
                        script.remove();
                    } else {
                        (0, eval)(result.js);
                    }
                    __dhound.dbg(`[INSTRUMENT] Injected Wasabi JS`);

                    if (typeof set_hooks === 'function') {
                        __dhound.dbg("[INSTRUMENT] Calling set_hooks()...");
                        set_hooks();
                        __dhound.dbg("[INSTRUMENT] set_hooks() completed");
                    } else {
                        __dhound.dbg("[INSTRUMENT] set_hooks is NOT defined after script injection!");
                    }

                    // Verify Wasabi is set up
                    if (typeof Wasabi !== 'undefined') {
                        __dhound.dbg("[INSTRUMENT] Wasabi exists:", {
                            hasModule: !!Wasabi.module,
                            hasAnalysis: !!Wasabi.analysis,
                            hasLowlevelHooks: !!Wasabi.module?.lowlevelHooks,
                            hookNames: Wasabi.HOOK_NAMES?.length || 0
                        });
                    } else {
                        __dhound.dbg("[INSTRUMENT] Wasabi is NOT defined after script injection!");
                    }

                    return instrumented;
                } catch (e) {
                    __dhound.dbg(`[INSTRUMENT] EXCEPTION: ${e.message}`);
                    __dhound.dbg(e.stack);
                    return input;  // Falls back to uninstrumented
                }
            }
            else if (inputType == "[object WebAssembly.Module]") {
                __dhound.dbg("[INSTRUMENT] Received pre-compiled Module - cannot instrument!");
                return input;
            }
            else {
                __dhound.dbg(`[INSTRUMENT] Unknown input type: ${inputType}`);
                return input;
            }
        }

        // Synchronous variant for the Module and Instance constructors, using a
        // synchronous XHR because constructors cannot wait for a promise.
        function add_instrumentation_sync(input, source_url) {
            const inputType = type(input, true);
            const _src = source_url || "";
            __dhound.dbg(`[INSTRUMENT] add_instrumentation_sync called with ${inputType}, length=${input?.byteLength || 'N/A'}, source_url=${_src || '(none)'}`);

            if (inputType !== "[object ArrayBuffer]" && inputType !== "[object Uint8Array]") {
                return input;
            }

            const bytes = new Uint8Array(input);
            const CHUNK_SIZE = 0x8000;

            try {
                __dhound.dbg(`[INSTRUMENT] Sync fetching from ${INSTRUMENT_SERVER}/instrument...`);
                const xhr = new XMLHttpRequest();
                xhr.open('POST', `${INSTRUMENT_SERVER}/instrument`, false); // synchronous
                xhr.setRequestHeader('Content-Type', 'application/wasm');
                xhr.send(bytes);

                __dhound.dbg(`[INSTRUMENT] Sync response status: ${xhr.status}`);

                if (xhr.status !== 200) {
                    __dhound.dbg(`[INSTRUMENT] Sync server returned: ${xhr.status}`);
                    return input;
                }

                const result = JSON.parse(xhr.responseText);
                __dhound.dbg(`[INSTRUMENT] Sync got response, wasm length: ${result.wasm?.length || 0}, js length: ${result.js?.length || 0}`);

                // Chunked base64 decode
                const binaryStr = atob(result.wasm);
                const instrumented = new Uint8Array(binaryStr.length);
                for (let i = 0; i < binaryStr.length; i += CHUNK_SIZE) {
                    const end = Math.min(i + CHUNK_SIZE, binaryStr.length);
                    for (let j = i; j < end; j++) {
                        instrumented[j] = binaryStr.charCodeAt(j);
                    }
                }
                __dhound.dbg(`[INSTRUMENT] Sync decoded: ${instrumented.byteLength} bytes`);

                // Report to crawler
                try {
                    __dhound.emit("[DHoundInstrumented] " + JSON.stringify({
                        sha256: result.sha256 || "",
                        source_url: _src
                    }));
                } catch (e) {
                    __dhound.emit("[DHoundInstrumented] " + JSON.stringify({
                        sha256: "",
                        source_url: _src
                    }));
                }

                // Inject Wasabi JS
                if (typeof document !== 'undefined') {
                    const script = document.createElement('script');
                    script.textContent = result.js;
                    (document.head || document.documentElement).appendChild(script);
                    script.remove();
                } else {
                    (0, eval)(result.js);
                }
                __dhound.dbg(`[INSTRUMENT] Sync injected Wasabi JS`);

                if (typeof set_hooks === 'function') {
                    __dhound.dbg("[INSTRUMENT] Sync calling set_hooks()...");
                    set_hooks();
                    __dhound.dbg("[INSTRUMENT] Sync set_hooks() completed");
                } else {
                    __dhound.dbg("[INSTRUMENT] Sync set_hooks is NOT defined!");
                }

                if (typeof Wasabi !== 'undefined') {
                    __dhound.dbg("[INSTRUMENT] Sync Wasabi exists:", {
                        hasModule: !!Wasabi.module,
                        hasAnalysis: !!Wasabi.analysis,
                        hasLowlevelHooks: !!Wasabi.module?.lowlevelHooks,
                        hookNames: Wasabi.HOOK_NAMES?.length || 0
                    });
                } else {
                    __dhound.dbg("[INSTRUMENT] Sync Wasabi NOT defined!");
                }

                return instrumented;
            } catch (e) {
                __dhound.dbg(`[INSTRUMENT] Sync exception: ${e.message}`);
                __dhound.dbg(e.stack);
                return input;
            }
        }

        let old = {};
        old["compile"] = WebAssembly["compile"];
        WebAssembly["compile"] = async function(input) {
            let instrumented = await add_instrumentation(input);
            return old["compile"].call(WebAssembly, instrumented);
        };

        old["instantiate"] = WebAssembly["instantiate"];
        WebAssembly["instantiate"] = async function(input, importObject) {
            if (importObject === undefined) importObject = {};
            let instrumented = await add_instrumentation(input);
            const patched_import = importObjectWithHooks(importObject);
            const result = old["instantiate"].call(WebAssembly, instrumented, patched_import);
            result.then(({ module, instance }) => {
            });
            return result;
        };

        WebAssembly.instantiateStreaming = async function(source, importObject) {
            if (importObject === undefined) importObject = {};
            __dhound.log("Wasm instantiateStreaming called");
            let response = await source;
            let body = await response.arrayBuffer();
            let instrumented = await add_instrumentation(body, response.url);
            const patched_import = importObjectWithHooks(importObject);
            return old["instantiate"].call(WebAssembly, instrumented, patched_import);
        };

        WebAssembly.compileStreaming = async function(source) {
            __dhound.log("Wasm compileStreaming called");
            let response = await source;
            let body = await response.arrayBuffer();
            let instrumented = await add_instrumentation(body, response.url);
            return old["compile"].call(WebAssembly, instrumented);
        };

        const oldModule = WebAssembly.Module;
        const newModule = function(buffer) {
            __dhound.dbg("[INSTRUMENT] WebAssembly.Module constructor called (" + type(buffer, true) + ")");
            let instrumented = add_instrumentation_sync(buffer);
            return new oldModule(instrumented);
        };
        newModule.prototype = oldModule.prototype;
        Object.defineProperty(newModule, 'name', { value: 'Module' });
        WebAssembly.Module = newModule;
        // Keep static reflection, without the imports/exports instrumentation adds.
        newModule.imports = (m) => oldModule.imports(m).filter((i) => i.module !== '__wasabi_hooks');
        newModule.exports = (m) => oldModule.exports(m).filter((e) => !e.name.startsWith('__wasabi_'));
        newModule.customSections = (m, name) => oldModule.customSections(m, name);

        const oldInstance = WebAssembly.Instance;
        const newInstance = function(module, importObject) {
            if (importObject === undefined) importObject = {};
            __dhound.dbg("[INSTRUMENT] WebAssembly.Instance constructor called");
            const patched_import = importObjectWithHooks(importObject);
            const result = new oldInstance(module, patched_import);
            return result;
        };
        newInstance.prototype = oldInstance.prototype;
        Object.defineProperty(newInstance, 'name', { value: 'Instance' });
        WebAssembly.Instance = newInstance;

        __dhound.log("[Hooks] Set hooks");

    })();
})();