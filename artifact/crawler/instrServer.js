const http = require('http');
const { Worker } = require('worker_threads');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

// DHOUND_INSTR_PORT changes the port (default 8080).
const PORT = Number(process.env.DHOUND_INSTR_PORT) || 8080;
// DHOUND_DATASET selects wasm_store_<dataset> instead of wasm_store.
const STORE_DIR = path.join(__dirname, process.env.DHOUND_DATASET ? `wasm_store_${process.env.DHOUND_DATASET}` : 'wasm_store');
const INDEX_PATH = path.join(STORE_DIR, 'index.jsonl');
// Modules Wasabi cannot rewrite (e.g. SIMD or threads) are returned unmodified and listed here.
const PASS_THROUGH_PATH = path.join(STORE_DIR, 'pass_through.jsonl');

fs.mkdirSync(STORE_DIR, { recursive: true });

function persistBinary(wasmBytes, referer) {
    try {
        const sha = crypto.createHash('sha256').update(wasmBytes).digest('hex');
        const binPath = path.join(STORE_DIR, `${sha}.wasm`);
        // Each module is stored once, under its SHA-256.
        if (!fs.existsSync(binPath)) {
            const tmpPath = binPath + '.tmp';
            fs.writeFileSync(tmpPath, wasmBytes);
            fs.renameSync(tmpPath, binPath);
        }
        // One index line per request, so repeated loads are recorded too.
        fs.appendFileSync(INDEX_PATH, JSON.stringify({
            sha256: sha,
            referer: referer || null,
            size: wasmBytes.byteLength,
            ts: new Date().toISOString()
        }) + '\n');
        return sha;
    } catch (e) {
        console.error('[Server] persist failed:', e.message);
        return null;
    }
}

const server = http.createServer((req, res) => {
    // CORS & Headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
    res.setHeader('Cache-Control', 'no-store');

    if (req.method === 'OPTIONS') {
        res.writeHead(204);
        return res.end();
    }

    if (req.method !== 'POST' || req.url !== '/instrument') {
        res.writeHead(404);
        return res.end('Not found');
    }

    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
        const wasmBytes = Buffer.concat(chunks);
        const referer = req.headers['referer'] || req.headers['origin'] || null;
        console.log(`[Server] Received ${wasmBytes.byteLength} bytes from ${referer || 'unknown'}`);

        // Wasm magic number
        if (wasmBytes.length < 4 || wasmBytes.toString('hex', 0, 4) !== '0061736d') {
            console.error('[Server] Invalid WASM magic');
            res.writeHead(400);
            return res.end('Not WASM');
        }

        const sha = persistBinary(wasmBytes, referer);
        if (sha) console.log(`[Server] Persisted ${sha.slice(0, 12)}… (${wasmBytes.byteLength} B)`);

        // An unsupported module runs unmodified: the browser still tracks taint across
        // its boundary, without per-instruction tracking inside it.
        function passThrough(reason) {
            if (res.writableEnded) return;
            try {
                fs.appendFileSync(PASS_THROUGH_PATH, JSON.stringify({
                    sha256: sha,
                    referer: referer || null,
                    size: wasmBytes.byteLength,
                    error: reason,
                    ts: new Date().toISOString()
                }) + '\n');
            } catch (e) {
                console.error('[Server] pass_through log failed:', e.message);
            }
            res.writeHead(200, {'Content-Type': 'application/json'});
            res.end(JSON.stringify({
                wasm: Buffer.from(wasmBytes).toString('base64'),
                js: "",
                sha256: sha
            }));
        }

        // One worker per request
        const worker = new Worker(path.join(__dirname, 'instrWorker.js'));

        worker.on('message', (result) => {
            if (result.status === 'success' && result.instrumented) {
                console.log(`[Server] Successfully instrumented: ${result.instrumented.byteLength} bytes`);
                res.writeHead(200, {'Content-Type': 'application/json'});
                res.end(JSON.stringify({
                    wasm: Buffer.from(result.instrumented).toString('base64'),
                    js: result.js,
                    sha256: sha
                }));
            } else {
                console.error(`[Server] Instrumentation failed (${result.error || 'unknown'}); passing through (sha=${(sha || '').slice(0,12)})`);
                passThrough(result.error || 'unknown');
            }
            worker.terminate();
        });

        worker.on('error', (err) => {
            console.error('[Server] Worker error:', err);
            passThrough(`worker-error: ${err && err.message || 'unknown'}`);
            worker.terminate();
        });

        worker.on('exit', (code) => {
            if (code !== 0 && !res.writableEnded) {
                console.error(`[Server] Worker stopped with exit code ${code}`);
                passThrough(`worker-exit-${code}`);
            }
        });

        worker.postMessage(wasmBytes);
    });
});

server.on('error', (err) => {
    console.error('[Server Error]', err);
});

server.listen(PORT, () => {
    console.log(`Instrumentation server running: http://localhost:${PORT}/instrument (store: ${STORE_DIR})`);
});
