const browser = rootRequire("core/browser");
const common = rootRequire("core/common");
const db = rootRequire("core/db");
const http = require('http');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

// Findings over Mongo's 16 MB document limit keep a preview and store the full flow in
// flow_store/<sha256>.json.gz. DHOUND_DATASET selects flow_store_<dataset> instead.
const FLOW_STORE_DIR = path.join(process.cwd(), process.env.DHOUND_DATASET ? `flow_store_${process.env.DHOUND_DATASET}` : 'flow_store');
const FLOW_OVERFLOW_THRESHOLD_BYTES = 12 * 1024 * 1024;
const FLOW_PREVIEW_OPS = 200;

// Benchmark pages only: sinks whose reports the page counts (window.__dhoundLeanDropped)
// instead of sending, for programs that report on every loop iteration.
const DROPPED_SINKS = (process.env.DHOUND_DROP_REPORT_SINKS || "").split(",").map((s) => s.trim()).filter(Boolean);

let _flow_store_ready = false;
function ensureFlowStoreDir() {
    if (_flow_store_ready) return;
    try { fs.mkdirSync(FLOW_STORE_DIR, { recursive: true }); } catch (_) {}
    _flow_store_ready = true;
}

function maybe_overflow_flow(finding) {
    try {
        const json = JSON.stringify(finding);
        if (Buffer.byteLength(json, 'utf8') <= FLOW_OVERFLOW_THRESHOLD_BYTES) return finding;
        const flow = finding && finding.taint && finding.taint.flow;
        if (!Array.isArray(flow) || flow.length === 0) return finding;

        const flowJson = JSON.stringify(flow);
        const sha = crypto.createHash('sha256').update(flowJson).digest('hex');
        ensureFlowStoreDir();
        const out = path.join(FLOW_STORE_DIR, sha + '.json.gz');
        // Write under a temporary name first, so the store never holds a partial file.
        if (!fs.existsSync(out)) {
            const tmp = out + '.tmp';
            fs.writeFileSync(tmp, zlib.gzipSync(flowJson));
            fs.renameSync(tmp, out);
        }
        finding.taint = {
            hash:              finding.taint.hash,
            rangeCount:        finding.taint.rangeCount,
            // Offsets are small and independent of the flow, so they stay in the
            // document even when the flow itself spills to the store.
            rangeOffsets:      finding.taint.rangeOffsets,
            flow_len:          flow.length,
            flow_preview:      flow.slice(0, FLOW_PREVIEW_OPS),
            flow_overflow_sha: sha,
        };
        console.log(`flow_overflow: pid=${finding.pid || '?'} sink=${finding.sink || '?'} flow_len=${flow.length} sha=${sha.slice(0, 12)}`);
    } catch (e) {
        console.log(`maybe_overflow_flow error: ${(e && e.message) || e}`);
    }
    return finding;
}

async function seed() {
    await db.create(`
        taint_payloads(
        rid INT UNSIGNED NOT NULL,
        pid INT UNSIGNED NOT NULL,
        name TEXT NOT NULL,
        payload LONGBLOB NOT NULL
    )
`);
}

const workerPatch = common.readFile("snippets/workerPostMessage.js");
const decoderPatch = common.readFile("snippets/decoderTaint.js");

let findings = [];

async function initialize() {
    const ctx = browser.context();
    await ctx.addInitScript(workerPatch);
    await ctx.addInitScript(decoderPatch);

    const leanDrop = DROPPED_SINKS.length ? `
            if (${JSON.stringify(DROPPED_SINKS)}.includes(r.detail && r.detail.sink)) {
                const d = (window.__dhoundLeanDropped = window.__dhoundLeanDropped || {});
                d[r.detail.sink] = (d[r.detail.sink] || 0) + 1;
                return;
            }` : "";
    await ctx.addInitScript({ content: `
        window.addEventListener('__taintreport', (r) => {${leanDrop}
            __playwright_taint_report(r.detail);
        });
    `});
    
    await ctx.exposeBinding("__playwright_taint_report", async function(source, value) {
        findings.push({
            "subframe": value.subframe,
            "loc": value.loc,
            "parentloc": value.parentloc,
            "referrer": value.referrer,
            "script": value.stack,
            "line": value.stack && value.stack.line || 0,
            "str": value.str,
            "sink": value.sink,
            "taint": value.taint,
            "hasWasm": value.hasWasm,
            "firstRange": value.firstRange,
        });
    });
}

async function before(params) {
    findings = [];
}

// True if the flow contains a Wasm operation or a JS-Wasm boundary crossing.
function hasWasmEntryExit(finding) {
    const taint = finding.taint;
    let flows = [];
    if (taint?.flow) flows.push(taint.flow);
    if (taint?.ranges) for (const r of taint.ranges) if (r.flow) flows.push(r.flow);
    for (const flow of flows) {
        for (const op of flow) {
            const n = op.operation || '';
            if (n.startsWith('wasm-') ||
                n.startsWith('WASM_') ||
                n.startsWith('wasm') ||
                n.startsWith('WASM ') ||
                n === 'JS-into-wasm-memory' ||
                n === 'TypedArray.set' ||
                n === 'TypedArray.set.fromTextEncoder' ||
                n === 'WasmTaintMarkRange' ||
                n === 'callImport' ||
                n === 'textDecoder-decode') {
                return true;
            }
        }
    }
    return false;
}

async function after(params) {
    if (findings.length === 0) {
        console.log(`taint.after pid=${params.pid} in=0 emitted=0`);
        return 0;
    }

    let taint_values = [];
    let currentSequence = [];
    let previousFirstRange = null;
    let emitted = 0, skip_dedupe = 0, skip_send = 0, skip_throw = 0, skip_no_wasm = 0;
    // A sink fires once per call, so the same flow can repeat many times per page;
    // taint.hash identifies the flow, so each is sent once per page.
    const seenHashes = new Set();

    for (let i = 0; i < findings.length; i++) {
        try {
            let finding = findings[i];
            let f = await enhance_finding(finding);
            // Only flows that involve Wasm are findings.
            if (!hasWasmEntryExit(f)) { skip_no_wasm++; continue; }
            const fh = f && f.taint && f.taint.hash;
            if (fh && seenHashes.has(fh)) { skip_dedupe++; continue; }
            if (fh) seenHashes.add(fh);
            const ok = await send_finding(params, Object.assign({ errored: params.error !== undefined }, f));
            if (!ok) { skip_send++; continue; }
            emitted++;
            if (finding.firstRange !== previousFirstRange && currentSequence.length) {
                taint_values.push([previousFirstRange, currentSequence.join(",")]);
                currentSequence = [];
            }
            currentSequence.push(finding.str);
            previousFirstRange = finding.firstRange;
        } catch (e) { skip_throw++; }
    }
    console.log(`taint.after pid=${params.pid} in=${findings.length} emitted=${emitted} skip_no_wasm=${skip_no_wasm} skip_dedupe=${skip_dedupe} skip_send=${skip_send} skip_throw=${skip_throw}`);

    if (currentSequence.length) {
        taint_values.push([previousFirstRange, currentSequence.join(",")]);
    }

    let insertData = taint_values.map(item => [params.root, params.pid, item[0], item[1]]);

    if (insertData.length) {
        // Secondary store; the findings are already in MongoDB.
        try { await db.query("INSERT INTO taint_payloads( rid, pid, name, payload) VALUES ?", [insertData]); } catch (e) {}
    }

    return emitted;
}

async function enhance_finding(finding) {
    let taint = finding.taint;

    if (taint.hasOwnProperty("ranges")) {
        // Multiple taint ranges
        // flatten into a single flow so queries work uniformly
        let allFlow = [];
        let hashOps = [];
        for (let range of taint.ranges) {
            for (let op of range.flow) {
                allFlow.push(op);
                hashOps.push({ operation: op.operation, source: op.source, builtin: op.builtin, function: op.location.function });
            }
        }
        // Offsets into finding.str, kept because flattening loses them and they
        // are the only way to check a finding against the characters it claims.
        const rangeOffsets = taint.ranges.map(r => [r.begin, r.end]);
        finding.taint = {
            flow: allFlow,
            hash: common.hash(hashOps),
            rangeCount: taint.ranges.length,
            rangeOffsets,
        };
    } else {
        // Direct flow format (no ranges wrapper)
        let ops = [];
        for (let op of taint.flow) {
            ops.push({ operation: op.operation, source: op.source, builtin: op.builtin, function: op.location.function });
        }
        taint.hash = common.hash(ops);
        finding.taint = taint;
    }

    // Compute top-level sources from flow operations marked as source
    let sources = [];
    let flow = finding.taint.flow || [];
    for (let op of flow) {
        if (op.source) {
            sources.push(op.operation);
        }
    }
    finding.sources = sources;

    return finding;
}

async function send_finding(params, finding) {
    const url = `${params.protocol}${params.host}${params.path}${params.query}${params.fragment}`;
    finding = maybe_overflow_flow(Object.assign({ pid: params.pid, base_url: url }, finding));
    let data;
    try {
        data = JSON.stringify({ finding: finding });
    } catch (e) {
        console.log(`send_finding: drop pid=${params.pid} sink=${finding.sink || '?'} json-stringify failed: ${(e && e.message) || e}`);
        return false;
    }
    const options = {
        hostname: '127.0.0.1',
        // DHOUND_FINDINGS_PORT selects another findings bridge.
        port: Number(process.env.DHOUND_FINDINGS_PORT) || 3000,
        path: '/finding',
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(data, "utf-8")
        },
    };

    return new Promise((resolve) => {
        const req = http.request(options, (res) => {
            res.on('data', () => {});
            res.on('end', () => {
                if (res.statusCode >= 200 && res.statusCode < 300) {
                    resolve(true);
                } else {
                    // The bridge logs the reason, e.g. a document over Mongo's size limit.
                    console.log(`send_finding: drop pid=${params.pid} sink=${finding.sink || '?'} server-status=${res.statusCode} json-bytes=${data.length}`);
                    resolve(false);
                }
            });
        });

        req.on('error', (error) => {
            console.log(`send_finding: drop pid=${params.pid} sink=${finding.sink || '?'} request-error: ${error.message}`);
            resolve(false);
        });

        req.write(data);
        req.end();
    });
}


module.exports = {
    seed,
    initialize,
    before,
    after,
};
