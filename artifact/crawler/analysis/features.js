// Writes one feature record per finding to features.jsonl.gz, the input of rules.py.
//
//   node --max-old-space-size=8192 analysis/features.js [options]
//
// Options (defaults in brackets):
//   --mongo=<url>       MongoDB with the findings [mongodb://127.0.0.1:27017]
//   --dbHost, --dbPort  MariaDB with the _dhound.wasm_files table [127.0.0.1, 3306]
//   --flowStore=<dir>   flow store of the crawl [crawler/flow_store]
//   --wasmStore=<dir>   wasm store of the crawl [crawler/wasm_store]
//   --out=<file>        [analysis/features.jsonl.gz]

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { MongoClient } = require("../mongo_server/node_modules/mongodb");
const mysql = require("../node_modules/mysql2/promise");

const flow = require("./flow");
const sig = require("./signatures");

const CRAWLER = path.join(__dirname, "..");
const NETWORK_SINKS = [...sig.SINK_NETWORK];

// What featurize() reads, except op.arguments, which is only fetched for the flows
// that carry per-instruction detail (third pass of collect()).
const LIGHT_PROJECTION = {
    pid: 1, loc: 1, base_url: 1, subframe: 1, errored: 1, sink: 1, str: 1, firstRange: 1, uuid: 1,
    "taint.hash": 1, "taint.rangeCount": 1, "taint.flow_len": 1, "taint.flow_overflow_sha": 1,
    "taint.flow.operation": 1, "taint.flow.source": 1,
    "taint.flow.location.filename": 1, "taint.flow.location.function": 1,
    "taint.flow_preview.operation": 1, "taint.flow_preview.source": 1,
    "taint.flow_preview.location.filename": 1, "taint.flow_preview.location.function": 1,
};
// Operations recorded by the instrumentation, which carry fn=, instr=, addr= arguments.
const INTRA_OPS = /^wasm-(load|store|memory-copy|memory-fill|call|call-indirect|call-return|untracked-op|(i32|i64|f32|f64)\.)/;
const ENRICH_BATCH = 200;

function parseArgs(argv) {
    const a = {
        mongo: "mongodb://127.0.0.1:27017", dbHost: "127.0.0.1", dbPort: "3306",
        flowStore: path.join(CRAWLER, "flow_store"), wasmStore: path.join(CRAWLER, "wasm_store"),
        out: path.join(__dirname, "features.jsonl.gz"),
    };
    for (const s of argv.slice(2)) {
        const m = /^--([^=]+)=(.*)$/.exec(s);
        if (!m || !(m[1] in a)) throw new Error(`unknown option: ${s}`);
        a[m[1]] = m[2];
    }
    return a;
}

// Per page: were its modules instrumented, passed through unmodified, or both?
async function loadCoverage(args) {
    const passed = new Set();
    const passFile = path.join(args.wasmStore, "pass_through.jsonl");
    if (fs.existsSync(passFile)) {
        for (const line of fs.readFileSync(passFile, "utf8").split("\n")) {
            if (!line) continue;
            try { const d = JSON.parse(line); if (d.sha256) passed.add(d.sha256); } catch (_) {}
        }
    }
    const conn = await mysql.createConnection({
        host: args.dbHost, port: Number(args.dbPort), user: "crawler", password: "crawler",
        database: "_dhound", charset: "utf8mb4",
    });
    const [rows] = await conn.query("SELECT pid, hash FROM wasm_files WHERE hash IS NOT NULL");
    await conn.end();
    const perPid = new Map();
    for (const r of rows) {
        if (!perPid.has(r.pid)) perPid.set(r.pid, { instr: 0, pass: 0 });
        const e = perPid.get(r.pid);
        if (passed.has(r.hash)) e.pass++; else e.instr++;
    }
    const coverage = new Map();
    for (const [pid, e] of perPid) {
        coverage.set(pid, e.instr && e.pass ? "mixed" : (e.instr ? "all_instrumented" : "all_passed_through"));
    }
    return coverage;
}

function hasIntraWasm(doc) {
    const t = doc.taint || {};
    const ops = (Array.isArray(t.flow) && t.flow.length) ? t.flow : t.flow_preview;
    if (Array.isArray(ops)) for (const op of ops) if (INTRA_OPS.test(op.operation || "")) return true;
    // A stored flow is only represented by its preview here.
    return !!t.flow_overflow_sha;
}

// Three passes: network sinks in full (the destination URL is an argument), other
// sinks with the light projection, then the flows deferred there re-read in full.
async function collect(col, featurizeOne, onProgress) {
    const deferred = [];
    let seen = 0;
    const passes = [
        { filter: { sink: { $in: NETWORK_SINKS } }, projection: null },
        { filter: { sink: { $nin: NETWORK_SINKS } }, projection: LIGHT_PROJECTION },
    ];
    for (const p of passes) {
        let cur = col.find(p.filter);
        if (p.projection) cur = cur.project(p.projection);
        cur = cur.batchSize(64);
        while (await cur.hasNext()) {
            const doc = await cur.next();
            if (p.projection && hasIntraWasm(doc)) deferred.push(doc._id);
            else featurizeOne(doc);
            if (++seen % 5000 === 0) onProgress(seen);
        }
        await cur.close();
    }
    for (let i = 0; i < deferred.length; i += ENRICH_BATCH) {
        const cur = col.find({ _id: { $in: deferred.slice(i, i + ENRICH_BATCH) } }).batchSize(16);
        while (await cur.hasNext()) featurizeOne(await cur.next());
        await cur.close();
    }
    return seen;
}

function newAcc() {
    return {
        crossings: [], wasmFns: new Set(), namedFns: new Set(),
        callEdges: [], callEdgeSeen: new Set(), memWrites: [],
        memMin: null, memMax: null, decoded: [], decodedFull: "",
        intraOps: 0, syntheticFnOps: 0, namedFnOps: 0,
        addrs: new Set(), copyAddrs: new Set(),
    };
}

// Source sets per taint range, with the same split and trace as featurize().
function perRange(doc, flowStore) {
    const { flow: ops } = flow.resolveFlow(doc, flowStore);
    const t = doc.taint || {};
    const { ranges } = flow.splitRanges(ops, t.rangeCount || 1);
    const str = typeof doc.str === "number" ? String(doc.str) : (typeof doc.str === "string" ? doc.str : "");
    const ctx = { str };
    const fpComputed = new Set(), fpComputedArith = new Set(), fpLaundered = new Set(), fpEntered = new Set();
    const pageComputed = new Set(), pageLaundered = new Set();
    let nonPointer = 0, computedJs = 0, computedArith = 0, launderedArith = 0, rangesWithFp = 0;
    for (const r of ranges) {
        const a = flow.traceRange(r, newAcc(), ctx);
        if (a.pointerValued) continue;
        nonPointer++;
        const srcs = new Set();
        for (const op of r) {
            const name = op.operation || "";
            if (op.source === true || sig.SRC_WASM_INTERNAL.has(name)) srcs.add(name);
        }
        const fps = [...srcs].filter(s => sig.isFingerprintSource(s));
        const page = [...srcs].filter(s => sig.sourceClass(s) !== "wasm_internal");
        if (fps.length) rangesWithFp++;
        if (a.crossedIn) for (const s of fps) fpEntered.add(s);
        if (a.laundered) { for (const s of fps) fpLaundered.add(s); for (const s of page) pageLaundered.add(s); }
        if (a.computedInWasm) {
            for (const s of fps) fpComputed.add(s);
            for (const s of page) pageComputed.add(s);
            if (a.jsSourced) computedJs++;
            if (a.arithInWindow > 0) { computedArith++; for (const s of fps) fpComputedArith.add(s); }
        }
        if (a.laundered && a.arithInWindow > 0) launderedArith++;
    }
    return {
        n: ranges.length, nonPointer, rangesWithFp, computedJs, computedArith, launderedArith,
        fpEntered: [...fpEntered], fpLaundered: [...fpLaundered], fpComputed: [...fpComputed],
        fpComputedArith: [...fpComputedArith], pageComputed: [...pageComputed], pageLaundered: [...pageLaundered],
    };
}

function record(f, ranges) {
    return {
        uuid: f.uuid, pid: f.pid, loc: f.loc, pageHost: f.pageHost, pageDomain: f.pageDomain, subframe: f.subframe,
        taintHash: f.taintHash, sink: f.sink, sinkClass: f.sinkClass, rangeCount: f.rangeCount,
        flowLen: f.flowLen, flowSource: f.flowSource, strLen: f.strLen, strEntropy: f.strEntropy,
        strSample: f.strSample, sources: f.sources, sourceClasses: f.sourceClasses, fpSources: f.fpSources,
        piiSources: f.piiSources, wasm: f.wasm, scriptFiles: f.scriptFiles, scriptDomains: f.scriptDomains,
        libTags: f.libTags, runtimeTags: f.runtimeTags, codegenRuntimeTags: f.codegenRuntimeTags,
        trackerTags: f.trackerTags, exfil: f.exfil, crossOriginExfil: f.crossOriginExfil,
        launderedRanges: f.launderedRanges, wasmOriginatedRanges: f.wasmOriginatedRanges,
        jsSourcedRanges: f.jsSourcedRanges, crossings: f.crossings,
        computedInWasmRanges: f.computedInWasmRanges, carrierRanges: f.carrierRanges,
        unclassifiedRanges: f.unclassifiedRanges, bornInWasmRanges: f.bornInWasmRanges,
        reentryRanges: f.reentryRanges, pointerRanges: f.pointerRanges,
        boundary: {
            crossIn: f.boundary.crossIn, crossOut: f.boundary.crossOut, alternations: f.boundary.alternations,
            attribution: f.boundary.attribution, coverage: f.boundary.coverage, intraOps: f.boundary.intraOps,
            intraInWindow: f.boundary.intraInWindow, arithInWindow: f.boundary.arithInWindow,
            windowCount: f.boundary.windowCount, windowMax: f.boundary.windowMax,
            wasmFns: f.boundary.wasmFns, namedFns: f.boundary.namedFns,
            distinctAddrs: f.boundary.distinctAddrs, memSpan: f.boundary.memSpan,
            dataHandling: f.boundary.dataHandling, entryFns: f.boundary.entryFns, exitFns: f.boundary.exitFns,
        },
        hasWasm: f.hasWasm, wasmDataEvidence: f.wasmDataEvidence, glueTrampoline: f.glueTrampoline,
        codeSinkTier: f.codeSinkTier, payload: f.payload ? {
            fingerprints: f.payload.fingerprints, exfiltrates: f.payload.exfiltrates, hashes: f.payload.hashes,
            credentialForm: f.payload.credentialForm, packer: f.payload.packer, blob: f.payload.blob,
            identifierOnly: f.payload.identifierOnly, head: f.payload.head,
        } : null,
        codeProvenance: f.codeProvenance, domainLocked: f.domainLocked, intraWasmOnly: f.intraWasmOnly,
        knownBenign: f.knownBenign, opacity: f.opacity, selfObserved: f.selfObserved,
        observerMarkers: f.observerMarkers, observerWasmEvidence: f.observerWasmEvidence,
        vendorTelemetry: f.vendorTelemetry, sensitivePage: f.sensitivePage,
        ranges,
    };
}

(async () => {
    const args = parseArgs(process.argv);
    if (!fs.existsSync(args.flowStore)) throw new Error(`flow store missing: ${args.flowStore}`);
    const coverage = await loadCoverage(args);
    console.log(`coverage of ${coverage.size} pages joined`);

    const client = await MongoClient.connect(args.mongo, { useUnifiedTopology: true });
    const col = client.db("dhound-findings").collection("findings");
    const gz = zlib.createGzip();
    const done = new Promise((resolve, reject) => gz.pipe(fs.createWriteStream(args.out)).on("finish", resolve).on("error", reject));
    let written = 0;
    const t0 = Date.now();
    const seen = await collect(col, (doc) => {
        const f = flow.featurize(doc, args.flowStore, coverage);
        let ranges;
        try { ranges = perRange(doc, args.flowStore); } catch (e) { ranges = { error: String(e) }; }
        gz.write(JSON.stringify(record(f, ranges)) + "\n");
        written++;
    }, (n) => console.log(`  ${n} findings read, ${((Date.now() - t0) / 1000).toFixed(0)}s`));
    await client.close();
    gz.end();
    await done;
    console.log(`wrote ${written} of ${seen} findings to ${args.out}`);
})().catch(e => { console.error(e); process.exit(1); });
