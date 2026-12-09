// Turns one MongoDB finding into the feature record the T1/T2 rules read (rules.py).
//
// Two shape details drive everything here:
//   1. A flow is stored sink-first and source-last, so chronological order is
//      the reversed array.
//   2. enhance_finding() concatenates every taint range into one flat array and
//      keeps the count in taint.rangeCount. Each range starts with a repeat of
//      the sink operation, which is what splitRanges() cuts on.
//
// The JS/wasm boundary is the unit of analysis, so a crossing is recorded as a
// structure rather than a flag: direction, the JS function on one side, the wasm
// function and instruction on the other, and the memory offset it moved through.
// All of that is already in op.arguments; see sig.parseOpArgs for the formats.

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const tld = require("tldjs");
const sig = require("./signatures");

const MAX_STR_SAMPLE = 240;
// Window scanned when the sink string is itself code. Only code sinks pay this,
// so the cost is bounded by how few of them there are.
const PAYLOAD_WINDOW = 16384;
const MAX_SCRIPT_FILES = 6;
const MAX_SCRIPT_FILE_LEN = 140;
const ENTROPY_WINDOW = 2048;

// Bounds on the boundary detail carried per finding. A single flow can hold
// 200k+ operations, so every list here is capped: the report needs examples and
// counts, not a transcript.
const MAX_CROSSINGS = 24;
const MAX_WASM_FNS = 32;
const MAX_CALL_EDGES = 24;
const MAX_MEM_WRITES = 24;
const MAX_DECODED = 4;
const MAX_WINDOWS = 8;
const DECODED_SAMPLE = 240;
// Distinct linear-memory addresses kept per finding. The count only has to
// separate "one allocator slot" from "a buffer", so it saturates rather than
// growing with the flow.
const MAX_ADDRS = 2048;

// Script filenames repeat across every operation of every flow, so the
// filename -> registrable domain lookup is memoised for the whole run.
const domainMemo = new Map();

// Host and registrable domain of a URL, tolerant of the non-http locs the
// crawler records (about:, data:, blob:).
function urlParts(u) {
    if (typeof u !== "string" || !u) return { host: "", domain: "" };
    const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(u);
    if (!m) return { host: "", domain: "" };
    const host = m[1].replace(/^[^@]*@/, "").replace(/:\d+$/, "").toLowerCase();
    return { host, domain: tld.getDomain(host) || host };
}

// Flow locations are sometimes bare host/path strings rather than full URLs.
function filenameDomain(fn) {
    let d = domainMemo.get(fn);
    if (d !== undefined) return d;
    d = urlParts(fn).domain || (/^[a-z][a-z0-9+.-]*:/i.test(fn) ? "" : urlParts("https://" + fn).domain) || "";
    if (!sig.HOSTNAME_RE.test(d)) d = "";
    if (domainMemo.size < 200000) domainMemo.set(fn, d);
    return d;
}

const libMemo = new Map();
function fileLibTags(fn) {
    let tags = libMemo.get(fn);
    if (tags !== undefined) return tags;
    tags = sig.libraryTags([fn]);
    if (libMemo.size < 200000) libMemo.set(fn, tags);
    return tags;
}

function shannonEntropy(s) {
    if (!s) return 0;
    const freq = new Map();
    let total = 0;
    for (const ch of s) { freq.set(ch, (freq.get(ch) || 0) + 1); total++; }
    let h = 0;
    for (const n of freq.values()) {
        const p = n / total;
        h -= p * Math.log2(p);
    }
    return h;
}

// Reads the full flow back for findings that spilled past Mongo's BSON cap.
// Falls back to the 200-op preview when the store file is unavailable.
function resolveFlow(finding, flowStoreDir) {
    const t = finding.taint || {};
    if (Array.isArray(t.flow) && t.flow.length) {
        return { flow: t.flow, truncated: false, source: "inline" };
    }
    if (t.flow_overflow_sha && flowStoreDir) {
        const p = path.join(flowStoreDir, t.flow_overflow_sha + ".json.gz");
        try {
            const flow = JSON.parse(zlib.gunzipSync(fs.readFileSync(p)).toString("utf8"));
            if (Array.isArray(flow)) return { flow, truncated: false, source: "flow_store" };
        } catch (_) {
            // Fall through to the preview.
        }
    }
    if (Array.isArray(t.flow_preview) && t.flow_preview.length) {
        return { flow: t.flow_preview, truncated: true, source: "preview" };
    }
    return { flow: [], truncated: false, source: "empty" };
}

// Cuts the flattened flow back into per-range sub-flows. Validated at 11988 of
// 12000 sampled multi-range findings; the rest have the sink operation repeated
// inside a single range, so the count is clamped and reported as approximate.
function splitRanges(flow, rangeCount) {
    if (!flow.length) return { ranges: [], exact: true };
    const want = rangeCount && rangeCount > 0 ? rangeCount : 1;
    if (want === 1) return { ranges: [flow], exact: true };

    const marker = flow[0].operation;
    const cuts = [];
    for (let i = 0; i < flow.length; i++) {
        if (flow[i].operation === marker) cuts.push(i);
    }
    const exact = cuts.length === want;
    // More cuts than ranges means the marker recurs inside a range. Keep the
    // first `want` cuts so no range boundary is invented.
    const use = cuts.slice(0, want);
    const ranges = [];
    for (let i = 0; i < use.length; i++) {
        ranges.push(flow.slice(use[i], i + 1 < use.length ? use[i + 1] : flow.length));
    }
    return { ranges: ranges.length ? ranges : [flow], exact };
}

// One boundary crossing, built from the op's own arguments. Which side of the
// crossing is populated depends on the direction: an entry op names the JS
// function that wrote into linear memory, an intra-wasm op names the wasm
// function and instruction the value passed through.
function crossingRecord(op, dir, idx) {
    const a = sig.parseOpArgs(op.arguments);
    const loc = op.location || {};
    const fn = a && (a.fn || a.from || a.to);
    const w = fn ? sig.parseWasmFn(fn) : null;
    return {
        dir,
        op: op.operation || "",
        idx,
        jsFn: loc.function || "",
        jsFile: loc.filename ? String(loc.filename).slice(0, MAX_SCRIPT_FILE_LEN) : "",
        wasmFn: w ? w.name : null,
        wasmFnIndex: w ? w.index : null,
        instr: a ? sig.toInt(a.instr) : null,
        offset: a ? sig.toInt(a.offset !== undefined ? a.offset : a.addr) : null,
        width: a ? sig.toInt(a.width) : null,
        len: a ? sig.toInt(a.len) : null,
    };
}

// Per-range walk in chronological order, recording the boundary as a sequence
// of state changes rather than a pair of booleans. State starts inside wasm for
// a range whose source is a wasm pseudo-source, and in JS otherwise, so a
// complete JS -> wasm -> JS round trip reads as two alternations and anything
// above that is re-entry.
function traceRange(range, acc, ctx) {
    const chrono = range.slice().reverse();
    let sourceOp = null, sourceIdx = -1, srcOpRecord = null;
    for (let i = 0; i < chrono.length; i++) {
        if (chrono[i].source === true) { sourceOp = chrono[i].operation; srcOpRecord = chrono[i]; sourceIdx = i; break; }
    }
    if (sourceOp === null && chrono.length) {
        // Wasm pseudo-sources carry source:false but still start the range.
        sourceOp = chrono[0].operation;
        srcOpRecord = chrono[0];
        sourceIdx = 0;
    }

    const srcClass = sig.sourceClass(sourceOp || "");
    const jsSourced = srcClass !== "wasm_internal";
    const bornInWasm = sig.WASM_PSEUDO_SOURCE.has(sourceOp);
    // A range whose taint is minted on a number a wasm export returned, where
    // that same number lands in the sink verbatim, carries a machine value: an
    // allocator pointer or a length, not anything the page holds. Foxhound taints
    // every numeric export return unconditionally, so this is a property of the
    // browser rather than of the site, and the range is counted apart from the
    // ones that carry data.
    let pointerValued = false;
    if (bornInWasm && ctx && ctx.str) {
        const v = sig.opNumericValue(srcOpRecord);
        pointerValued = v !== null && v >= sig.POINTER_MIN_VALUE && ctx.str.includes(String(v));
    }

    const r = {
        sourceOp, sourceClass: srcClass, jsSourced, bornInWasm, pointerValued,
        crossIn: 0, crossOut: 0, alternations: 0,
        firstIn: -1, lastOut: -1, windowsClosed: 0,
        intraOps: 0, intraInWindow: 0, arithInWindow: 0, i64InWindow: 0, memInWindow: 0,
        windows: [], laundered: false, computedInWasm: false, carrierCandidate: false,
        len: range.length,
    };

    let state = jsSourced ? "js" : "wasm";
    let openIn = -1, openIntra = 0, openArith = 0, openI64 = 0, openMem = 0;

    for (let i = Math.max(sourceIdx, 0); i < chrono.length; i++) {
        const op = chrono[i];
        const name = op.operation || "";
        const intra = sig.INTRA_WASM_RE.test(name);

        if (intra) {
            r.intraOps++;
            acc.intraOps++;
            if (openIn >= 0) {
                openIntra++;
                if (sig.WASM_ARITH_RE.test(name)) { openArith++; if (sig.WASM_I64_RE.test(name)) openI64++; }
                else if (sig.WASM_MEM_OPS.has(name)) openMem++;
            }
            collectIntra(op, name, acc);
        }

        if (sig.BOUNDARY_IN_OPS.has(name)) {
            r.crossIn++;
            if (r.firstIn < 0) r.firstIn = i;
            if (state !== "wasm") { r.alternations++; state = "wasm"; }
            openIn = i; openIntra = 0; openArith = 0; openI64 = 0; openMem = 0;
            pushCapped(acc.crossings, crossingRecord(op, "in", i), MAX_CROSSINGS);
            collectMemWrite(op, acc);
        } else if (sig.BOUNDARY_OUT_OPS.has(name)) {
            r.crossOut++;
            r.lastOut = i;
            if (state !== "js") { r.alternations++; state = "js"; }
            pushCapped(acc.crossings, crossingRecord(op, "out", i), MAX_CROSSINGS);
            collectDecoded(op, name, acc);
            if (openIn >= 0) {
                // A window is the span a value spent inside the module: what
                // happened between the write in and the read back out.
                if (r.windows.length < MAX_WINDOWS) {
                    r.windows.push({ inIdx: openIn, outIdx: i, ops: i - openIn, intra: openIntra, arith: openArith, i64: openI64, mem: openMem });
                }
                r.windowsClosed++;
                r.intraInWindow += openIntra;
                r.arithInWindow += openArith;
                r.i64InWindow += openI64;
                r.memInWindow += openMem;
                openIn = -1;
            }
        }
    }

    // Where the taint came from and what the module did with it are separate
    // questions. A JS value that went into wasm and came back out is laundered;
    // a value the module computed on may equally have been minted inside wasm
    // and then written back into memory, so the two are not nested.
    r.laundered = jsSourced && r.firstIn >= 0 && r.lastOut > r.firstIn;
    // Tracked instructions ran on the value while the module held it. Window
    // length is deliberately not a substitute: the operations between an entry
    // and an exit can be JS-side transforms, and on a module Wasabi failed to
    // rewrite there would be no instruction to see either way. That case is left
    // unclassified rather than guessed, in featurize().
    r.computedInWasm = r.intraInWindow > 0;
    r.carrierCandidate = r.windowsClosed > 0 && r.intraInWindow === 0;
    // True for any range whose taint was minted inside Wasm.
    r.wasmOriginated = !jsSourced && r.lastOut >= 0;
    r.crossedIn = r.firstIn >= 0;
    r.crossedOut = r.lastOut >= 0;
    return r;
}

function pushCapped(arr, v, cap) { if (arr.length < cap) arr.push(v); }

function collectIntra(op, name, acc) {
    const a = sig.parseOpArgs(op.arguments);
    if (!a) return;
    if (a.fn) {
        const w = sig.parseWasmFn(a.fn);
        if (w && w.name) {
            if (acc.wasmFns.size < MAX_WASM_FNS) acc.wasmFns.add(w.name);
            if (sig.isAttributableFn(w.name) && acc.namedFns.size < MAX_WASM_FNS) acc.namedFns.add(w.name);
            if (w.synthetic) acc.syntheticFnOps++; else acc.namedFnOps++;
        }
    }
    // wasm-call carries the intra-module call edge the tainted value travelled.
    if (a.from && a.to && acc.callEdges.length < MAX_CALL_EDGES) {
        const from = sig.parseWasmFn(a.from), to = sig.parseWasmFn(a.to);
        if (from && to) {
            const key = `${from.name} -> ${to.name}`;
            if (!acc.callEdgeSeen.has(key)) { acc.callEdgeSeen.add(key); acc.callEdges.push(key); }
        }
    }
    if (name === "wasm-store" || name === "wasm-load") {
        const addr = sig.toInt(a.addr);
        if (addr !== null) {
            if (acc.addrs.size < MAX_ADDRS) acc.addrs.add(addr);
            if (acc.memMin === null || addr < acc.memMin) acc.memMin = addr;
            if (acc.memMax === null || addr > acc.memMax) acc.memMax = addr;
        }
    }
    // Bulk moves name both ends, but only since the 2026-08-20 label fix: flows
    // recorded before it carry a bare wasm-memory-copy with no operands. Kept in
    // their own set and out of memMin/memMax so nothing that gates on address
    // count means one thing before that date and another after.
    if (name === "wasm-memory-copy" || name === "wasm-memory-fill") {
        for (const key of ["dst", "src"]) {
            const addr = sig.toInt(a[key]);
            if (addr !== null && acc.copyAddrs.size < MAX_ADDRS) acc.copyAddrs.add(addr);
        }
    }
}

function collectMemWrite(op, acc) {
    const a = sig.parseOpArgs(op.arguments);
    if (!a) return;
    const offset = sig.toInt(a.offset !== undefined ? a.offset : a.addr);
    if (offset === null) return;
    if (acc.memWrites.length < MAX_MEM_WRITES) acc.memWrites.push({ offset, width: sig.toInt(a.width), len: sig.toInt(a.len) });
    if (acc.memMin === null || offset < acc.memMin) acc.memMin = offset;
    if (acc.memMax === null || offset > acc.memMax) acc.memMax = offset;
}

// textDecoder-decode carries the string as it leaves linear memory. That is the
// payload at the boundary, which is not always the string that reaches the sink.
function collectDecoded(op, name, acc) {
    if (name !== "textDecoder-decode") return;
    const a = sig.parseOpArgs(op.arguments);
    if (!a || typeof a.decoded !== "string" || !a.decoded) return;
    if (acc.decoded.length >= MAX_DECODED) return;
    acc.decoded.push(a.decoded.slice(0, DECODED_SAMPLE).replace(/\s+/g, " "));
    acc.decodedFull += a.decoded;
}

// coverage maps pid -> "all_instrumented" | "mixed" | "all_passed_through" |
// "no_module_recorded". Without it a flow with no intra-wasm operations is
// ambiguous: the taint path may have missed every tracked instruction, or
// Wasabi may have failed to rewrite the module at all.
function featurize(finding, flowStoreDir, coverage) {
    const { flow, truncated, source: flowSource } = resolveFlow(finding, flowStoreDir);
    const t = finding.taint || {};
    const rangeCount = t.rangeCount || 1;
    const { ranges, exact } = splitRanges(flow, rangeCount);

    const page = urlParts(finding.loc || finding.base_url || "");
    const sinkCls = sig.sinkClass(finding.sink);

    const strIsNumeric = typeof finding.str === "number";
    const str = strIsNumeric ? String(finding.str) : (typeof finding.str === "string" ? finding.str : "");

    const f = {
        uuid: finding.uuid,
        pid: finding.pid,
        loc: finding.loc || finding.base_url || "",
        pageHost: page.host,
        pageDomain: page.domain,
        subframe: !!finding.subframe,
        errored: !!finding.errored,
        taintHash: t.hash || null,
        sink: finding.sink || "",
        sinkClass: sinkCls,
        firstRange: finding.firstRange || "",
        rangeCount,
        rangesExact: exact,
        flowLen: t.flow_len || flow.length,
        flowTruncated: truncated,
        flowSource,

        strLen: str.length,
        strEntropy: shannonEntropy(str.slice(0, ENTROPY_WINDOW)),
        strIsNumeric,
        strSample: str.slice(0, MAX_STR_SAMPLE).replace(/\s+/g, " "),

        sourceClasses: {},
        sources: [],
        fpSources: [],
        piiSources: [],
        distinctSources: 0,
        wasm: { entry: 0, exit: 0, arith: 0, mix: 0, i64: 0, mem: 0, call: 0, total: 0 },
        encodingOps: 0,
        rewriteOps: 0,
        cryptoOps: 0,
        scriptFiles: [],
        scriptFileCount: 0,
        scriptDomains: [],
        libTags: [],
        exfil: [],

        launderedRanges: 0,
        wasmOriginatedRanges: 0,
        jsSourcedRanges: 0,
        crossings: 0,
        computedInWasmRanges: 0,
        carrierRanges: 0,
        unclassifiedRanges: 0,
        bornInWasmRanges: 0,
        reentryRanges: 0,
        pointerRanges: 0,
    };

    // ---- flow-wide operation walk -----------------------------------------
    const srcSet = new Set(), fpSet = new Set(), fileSet = new Set(), domSet = new Set(), libSet = new Set(), piiSet = new Set();
    for (const op of flow) {
        const name = op.operation || "";
        if (op.source === true || sig.SRC_WASM_INTERNAL.has(name)) {
            srcSet.add(name);
            const cls = sig.sourceClass(name);
            f.sourceClasses[cls] = (f.sourceClasses[cls] || 0) + 1;
            if (sig.isFingerprintSource(name)) fpSet.add(name);
            if (sig.SRC_SENSITIVE_PII.has(name)) piiSet.add(name);
        }
        if (sig.WASM_ENTRY_OPS.has(name)) { f.wasm.entry++; f.wasm.total++; }
        else if (sig.WASM_EXIT_OPS.has(name)) { f.wasm.exit++; f.wasm.total++; }
        else if (sig.WASM_MEM_OPS.has(name)) { f.wasm.mem++; f.wasm.total++; }
        else if (sig.WASM_CALL_OPS.has(name)) { f.wasm.call++; f.wasm.total++; }
        else if (sig.WASM_ARITH_RE.test(name)) {
            f.wasm.arith++; f.wasm.total++;
            if (sig.WASM_MIX_RE.test(name)) f.wasm.mix++;
            if (sig.WASM_I64_RE.test(name)) f.wasm.i64++;
        }
        if (sig.ENCODING_OPS.has(name)) f.encodingOps++;
        if (sig.REWRITE_OPS.has(name)) f.rewriteOps++;
        if (sig.CRYPTO_OPS.has(name)) f.cryptoOps++;

        const fn = op.location && op.location.filename;
        if (fn && !sig.BROWSER_INTERNAL_RE.test(fn)) {
            f.scriptFileCount++;
            if (fileSet.size < MAX_SCRIPT_FILES) fileSet.add(fn.slice(0, MAX_SCRIPT_FILE_LEN));
            const d = filenameDomain(fn);
            if (d && domSet.size < 12) domSet.add(d);
            for (const tag of fileLibTags(fn)) libSet.add(tag);
        }

        // Network sinks carry their destination URL as the first argument.
        if (sig.SINK_NETWORK.has(name) && Array.isArray(op.arguments) && op.arguments.length) {
            addExfil(f, op.arguments[0], page.domain);
        }
    }

    // Some sinks put the destination in the tainted value itself.
    if (!strIsNumeric && /^(fetch\.url|XMLHttpRequest\.open\(url\)|WebSocket|navigator\.sendBeacon\(url\)|img\.src|iframe\.src|script\.src|a\.href|EventSource)$/.test(f.sink)) {
        addExfil(f, str, page.domain);
    }

    f.distinctSources = srcSet.size;
    // Foxhound's source vocabulary is fixed and small, so the names are kept
    // whole rather than capped like the filename and address sets above.
    f.sources = [...srcSet];
    f.fpSources = [...fpSet];
    f.piiSources = [...piiSet];
    f.scriptFiles = [...fileSet];
    f.scriptDomains = [...domSet];
    f.libTags = [...libSet];
    f.runtimeTags = f.libTags.filter(t => sig.RUNTIME_TAGS.has(t));
    // Kept apart from runtimeTags because they answer different questions: one
    // is why the page runs wasm, the other why it compiles code.
    f.codegenRuntimeTags = f.libTags.filter(t => sig.CODEGEN_RUNTIME_TAGS.has(t));
    f.toolchainTags = f.libTags.filter(t => sig.TOOLCHAIN_TAGS.has(t));
    f.trackerTags = f.libTags.filter(t => sig.TRACKER_TAGS.has(t));

    // ---- per-range boundary trace ------------------------------------------
    const acc = {
        crossings: [], wasmFns: new Set(), namedFns: new Set(),
        callEdges: [], callEdgeSeen: new Set(), memWrites: [],
        memMin: null, memMax: null, decoded: [], decodedFull: "",
        intraOps: 0, syntheticFnOps: 0, namedFnOps: 0,
        addrs: new Set(), copyAddrs: new Set(),
    };
    const pageCoverage = (coverage && coverage.get(finding.pid)) || "no_module_recorded";
    // A round trip with no tracked instruction means the module carried the
    // value, but only if there was a rewritten module to watch. Otherwise the
    // crossing is real and what happened inside it is simply unknown.
    const canSeeInside = pageCoverage === "all_instrumented" || pageCoverage === "mixed";

    let crossIn = 0, crossOut = 0, alternations = 0, intraInWindow = 0;
    let arithInWindow = 0, i64InWindow = 0, memInWindow = 0;
    const windowOps = [];
    const rangeCtx = { str };
    for (const r of ranges) {
        const a = traceRange(r, acc, rangeCtx);
        // A range carrying an address returned by an export says nothing about what
        // the module did with the page's data, so it is counted separately.
        if (a.pointerValued) f.pointerRanges++;
        else {
            if (a.laundered) f.launderedRanges++;
            if (a.wasmOriginated) f.wasmOriginatedRanges++;
            if (a.jsSourced) f.jsSourcedRanges++;
            if (a.crossedIn || a.crossedOut) f.crossings++;
            if (a.computedInWasm) f.computedInWasmRanges++;
            if (a.carrierCandidate) { if (canSeeInside) f.carrierRanges++; else f.unclassifiedRanges++; }
            if (a.bornInWasm) f.bornInWasmRanges++;
            if (a.alternations > 2) f.reentryRanges++;
        }
        crossIn += a.crossIn;
        crossOut += a.crossOut;
        alternations += a.alternations;
        intraInWindow += a.intraInWindow;
        arithInWindow += a.arithInWindow;
        i64InWindow += a.i64InWindow;
        memInWindow += a.memInWindow;
        for (const w of a.windows) windowOps.push(w.ops);
    }
    windowOps.sort((x, y) => x - y);

    f.boundary = {
        crossIn, crossOut, alternations,
        // Per-instruction attribution exists only where Wasabi's rewrite landed
        // AND the taint path crossed a tracked instruction.
        attribution: acc.intraOps > 0 ? "per_instruction" : "boundary_only",
        coverage: pageCoverage,
        intraOps: acc.intraOps,
        intraInWindow, arithInWindow, i64InWindow, memInWindow,
        windowCount: windowOps.length,
        windowMedian: windowOps.length ? windowOps[Math.floor(windowOps.length / 2)] : 0,
        windowMax: windowOps.length ? windowOps[windowOps.length - 1] : 0,
        wasmFns: [...acc.wasmFns],
        namedFns: [...acc.namedFns],
        syntheticFnOps: acc.syntheticFnOps,
        namedFnOps: acc.namedFnOps,
        callEdges: acc.callEdges,
        memWrites: acc.memWrites,
        memSpan: acc.memMin !== null && acc.memMax !== null ? acc.memMax - acc.memMin : null,
        memLow: acc.memMin,
        memHigh: acc.memMax,
        distinctAddrs: acc.addrs.size,
        distinctCopyAddrs: acc.copyAddrs.size,
        // The set saturates at MAX_ADDRS, so the count is a lower bound above it.
        addrsCapped: acc.addrs.size >= MAX_ADDRS,
        crossingSample: acc.crossings,
        decoded: acc.decoded,
        // A JS entry named by the module's own string helper is the ordinary
        // Emscripten/wasm-bindgen path; anything else wrote memory by hand.
        entryFns: [...new Set(acc.crossings.filter(c => c.dir === "in" && c.jsFn).map(c => c.jsFn))].slice(0, 8),
        exitFns: [...new Set(acc.crossings.filter(c => c.dir === "out" && c.jsFn).map(c => c.jsFn))].slice(0, 8),
    };
    // The string as it left linear memory, which is not always the sink string.
    f.decodedPayload = acc.decodedFull ? inspectPayload(acc.decodedFull) : null;

    // ---- derived flags -----------------------------------------------------
    // wasm-untracked-op is a wasm operation but matches no class above, so it is
    // counted here rather than being invisible to hasWasm.
    f.hasWasm = f.wasm.total > 0 || f.boundary.intraOps > 0;
    // Whether Wasm activity touched a value the page holds, pointer ranges set aside.
    f.wasmDataEvidence = f.computedInWasmRanges > 0 || f.launderedRanges > 0 ||
        f.carrierRanges > 0 || f.unclassifiedRanges > 0 || f.bornInWasmRanges > 0;
    // Tracked instructions ran, but on how much of memory? Allocator bookkeeping
    // hammers one bin head over and over and reports hundreds of memory ops for
    // it, which reads identically to real work unless the addresses are counted.
    // Two distinct addresses, or a span wider than a single slot, is the least
    // that can be called handling data.
    f.boundary.dataHandling = f.boundary.distinctAddrs >= 2 ||
        (f.boundary.memSpan !== null && f.boundary.memSpan > 4);
    // The module handled the value but nothing tracked happened to it. Only
    // meaningful where the module was actually rewritten.
    f.boundary.carrier = f.carrierRanges > 0 && f.computedInWasmRanges === 0;
    f.boundary.instrumented = f.boundary.coverage === "all_instrumented" || f.boundary.coverage === "mixed";
    // No intra-wasm op on a page whose modules all failed rewriting says nothing
    // about the flow; the same shape on a rewritten page does.
    f.boundary.attributable = f.boundary.attribution === "per_instruction" ||
        f.boundary.coverage === "all_instrumented";
    f.glueTrampoline = f.sink === "Function.ctor" && sig.GLUE_TRAMPOLINE_RE.test(str.slice(0, 2048));

    // Code sinks get their payload inspected. exec runs the string outright,
    // script_load lets it choose what the page executes next.
    f.codeSinkTier = sig.SINK_EXEC.has(f.sink) ? "exec"
        : sig.SINK_SCRIPT_LOAD.has(f.sink) ? "script_load"
            : (f.sinkClass === "markup" ? "markup" : null);
    f.payload = null;
    if (f.codeSinkTier && !f.glueTrampoline && !strIsNumeric) f.payload = inspectPayload(str);
    // The sink string can be a fragment of what the module emitted. When the
    // decode at the boundary shows behaviour the sink string does not, keep it.
    if (f.codeSinkTier && !f.glueTrampoline && f.decodedPayload) {
        if (!f.payload) f.payload = f.decodedPayload;
        else for (const k of ["fingerprints", "exfiltrates", "hashes", "credentialForm", "packer", "blob"]) {
            if (f.decodedPayload[k]) f.payload[k] = true;
        }
    }
    // Where the executed string came from, which is a different question from
    // what the module did to it. A string minted inside wasm tells a reader only
    // that it was not in the page's JS; a string that is a transform of an HTTP
    // response tells them who chose it. The value has to have crossed into the
    // module for either claim, so a JS-side concatenation does not qualify.
    f.codeProvenance = null;
    if (f.codeSinkTier) {
        const c = f.sourceClasses;
        const pageSide = (c.device_fp || 0) + (c.high_entropy_fp || 0) + (c.identity || 0) +
            (c.page_content || 0) + (c.nav_context || 0) + (c.sensitive_pii || 0);
        if (f.launderedRanges > 0 && (c.network_in || 0) > 0) f.codeProvenance = "external_input";
        else if (f.launderedRanges > 0 && pageSide > 0) f.codeProvenance = "page_data";
        else if (f.launderedRanges > 0) f.codeProvenance = "laundered";
        else if (f.bornInWasmRanges > 0) f.codeProvenance = "wasm_internal";
    }
    // The emitted code is keyed to where it is running, so it only works on the
    // deployment it was built for and reads as inert anywhere else.
    f.domainLocked = !!f.codeSinkTier && [...srcSet].some(s => sig.DOMAIN_LOCK_SOURCES.has(s));
    f.crossOriginExfil = f.exfil.some(e => e.crossOrigin);
    // Wasm talking to its own linear memory with nothing from the page in it.
    f.intraWasmOnly = f.sinkClass === "wasm_memory" && f.jsSourcedRanges === 0;
    f.knownBenign = f.runtimeTags.length > 0 && f.scriptDomains.length > 0;
    // Whether the value that leaves is readable (T1 clause ii).
    f.opacity = payloadOpacity(f.strSample, strIsNumeric, f.strLen, f.strEntropy);
    // Diagnostic lines of the crawler inside the payload.
    f.observerMarkers = strIsNumeric ? 0 : (str.match(sig.OBSERVER_MARKER_RE) || []).length;
    f.selfObserved = f.observerMarkers > 0;
    // All Wasm evidence of the flow comes from such lines; rules.py does not match these.
    f.observerWasmEvidence = f.selfObserved && f.pointerRanges > 0 &&
        f.computedInWasmRanges === 0 && f.bornInWasmRanges === 0 && f.wasmOriginatedRanges === 0;
    // A page whose compromise costs the user directly, judged from its URL.
    f.sensitivePage = sig.SENSITIVE_PAGE_RE.test(f.loc);
    f.tokenShaped = !strIsNumeric && sig.TOKEN_SHAPE_RE.test(str.slice(0, 4096));
    f.localTarget = f.exfil.some(e => e.privateHost || e.nonStandardPort);
    // An observability SDK reporting only to the vendor that ships it.
    f.vendorTelemetry = f.trackerTags.includes("observability") &&
        f.exfil.some(e => e.crossOrigin && isVendorDomain(e.host, e.domain)) &&
        f.exfil.every(e => !e.crossOrigin || isVendorDomain(e.host, e.domain));

    return f;
}

// Whether the sink value hides what it carries. A short or numeric value is
// readable by inspection; past that, a blob or a high per-character entropy is
// what a reader would see instead of the data. The window is the same 240-char
// sample the report prints, so the judgement matches what a reviewer sees.
function payloadOpacity(sample, isNumeric, len, entropy) {
    const readable = isNumeric || len < 64;
    const b64 = !readable && sig.BASE64_BLOB_RE.test(sample);
    const hex = !readable && !b64 && sig.HEX_BLOB_RE.test(sample);
    const dense = !readable && !b64 && !hex && entropy >= 5.2 && len >= 128;
    return { readable, b64, hex, dense, opaque: b64 || hex || dense };
}

// What the emitted string would do if it ran. Taint sources cannot answer this:
// the code has not executed, so nothing it will read appears on this flow.
function inspectPayload(str) {
    const head = str.slice(0, PAYLOAD_WINDOW);
    const trimmed = str.trim();
    return {
        fingerprints: sig.PAYLOAD_FP_RE.test(head),
        exfiltrates: sig.PAYLOAD_EXFIL_RE.test(head),
        hashes: sig.PAYLOAD_HASH_RE.test(head),
        credentialForm: sig.PAYLOAD_CREDENTIAL_FORM_RE.test(head),
        packer: sig.PACKER_RE.test(head),
        blob: sig.BASE64_BLOB_RE.test(head) || sig.HEX_BLOB_RE.test(head),
        // A whole payload that is only a member expression: the property name
        // was assembled inside wasm and never appears in the page's JS.
        identifierOnly: trimmed.length > 0 && trimmed.length <= 64 && sig.IDENTIFIER_EXPR_RE.test(trimmed),
        head: head.slice(0, 400).replace(/\s+/g, " "),
    };
}

function isVendorDomain(host, domain) {
    if (sig.VENDOR_TELEMETRY_DOMAINS.has(domain)) return true;
    for (const d of sig.VENDOR_TELEMETRY_DOMAINS) {
        if (host === d || host.endsWith("." + d)) return true;
    }
    return false;
}

function addExfil(f, raw, pageDomain) {
    if (typeof raw !== "string" || !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return;
    if (f.exfil.length >= 8) return;
    const { host, domain } = urlParts(raw);
    if (!host) return;
    if (f.exfil.some(e => e.url === raw.slice(0, 200))) return;
    const tldPart = domain.split(".").pop();
    const port = (/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*?:(\d+)/i.exec(raw) || [])[1] || "";
    f.exfil.push({
        privateHost: sig.PRIVATE_HOST_RE.test(host),
        nonStandardPort: port !== "" && !sig.STANDARD_PORTS.has(port),
        port,
        url: raw.slice(0, 200),
        host,
        domain,
        crossOrigin: !!pageDomain && !!domain && domain !== pageDomain,
        collectorPath: sig.COLLECTOR_PATH_RE.test(raw),
        collectorHost: sig.COLLECTOR_HOST_RE.test(host),
        ipLiteral: sig.IP_LITERAL_RE.test(host),
        abusedTld: sig.ABUSED_TLD.has(tldPart),
    });
}

module.exports = { featurize, resolveFlow, splitRanges, traceRange, urlParts, shannonEntropy, payloadOpacity };
