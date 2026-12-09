const browser = rootRequire("core/browser");
const db = rootRequire("core/db");

/**
 * @typedef {Object} WsPayload
 * @property {string} url - The url of the websocket.
 * @property {Uint8Array} body - The content of a websocket message.
 */


/** @type {WsPayload[]} */
let ws_payloads = [];


/**
 * @typedef {Object} XhrRequest
 * @property {string} url
 * @property {string} method
 * @property {string} content_type
 * @property {Buffer} body
 */

/** @type {XhrRequest[]} */
let xhr_requests = [];

const payloadSize = 2048;

const REQUEST_BODY_METHODS = new Set(["POST", "PUT", "PATCH"]);


// mysql2 sends a batch as one string, so batches are bounded by size, not count.
const INSERT_BATCH_BYTES = 64 * 1024 * 1024;

function rowBytes(row) {
    let total = 0;
    for (const v of row) {
        if (v == null) total += 4;
        else if (Buffer.isBuffer(v)) total += v.length;
        else if (typeof v === "string") total += Buffer.byteLength(v, "utf8");
        else total += String(v).length;
    }
    return total;
}

async function batchInsert(sql, rows) {
    let batch = [];
    let batchBytes = 0;
    for (const row of rows) {
        const size = rowBytes(row);
        if (size >= INSERT_BATCH_BYTES) {
            if (batch.length) {
                await db.query(sql, [batch]);
                batch = []; batchBytes = 0;
            }
            try {
                await db.query(sql, [[row]]);
            } catch (e) {
                log(`batchInsert: skipping ${size}-byte row: ${(e && e.message) || e}`);
            }
            continue;
        }
        if (batchBytes + size > INSERT_BATCH_BYTES && batch.length) {
            await db.query(sql, [batch]);
            batch = []; batchBytes = 0;
        }
        batch.push(row);
        batchBytes += size;
    }
    if (batch.length) await db.query(sql, [batch]);
}

async function seed() {
    await db.create(`
        websocket_payloads(
        rid INT UNSIGNED NOT NULL,
        pid INT UNSIGNED NOT NULL,
        url LONGTEXT NOT NULL,
        payload LONGBLOB NOT NULL
    )
`);
    await db.create(`
        xhr_requests(
        rid INT UNSIGNED NOT NULL,
        pid INT UNSIGNED NOT NULL,
        url LONGTEXT NOT NULL,
        method VARCHAR(16) NOT NULL,
        content_type TEXT,
        payload LONGBLOB NOT NULL
        )
`);
}

async function before(params) {

    const host = params.host;

    const ctx = browser.context();
    const types_to_ignore = [
        "application/wasm",
        "application/javascript",
        "application/x-javascript",
        "text/javascript",
        "text/html",
        "text/css"
    ];

    // Request bodies of POST, PUT and PATCH requests.
    ctx.on("request", async request => {
        const url = request.url();
        if (url.includes("http://localhost:9999/")) return;
        const method = request.method();
        if (!REQUEST_BODY_METHODS.has(method)) return;

        const headers = request.headers();
        const content_type = headers["content-type"] || "application/octet-stream";
        if (types_to_ignore.some(type => content_type.startsWith(type))) return;

        // postDataBuffer keeps binary bodies intact.
        let bodyBuf = null;
        try {
            bodyBuf = request.postDataBuffer();
        } catch (_) {}
        if (!bodyBuf || bodyBuf.length === 0) return;
        xhr_requests.push({ url, method, content_type, body: bodyBuf });
    });

    let page = browser.page();

    page.on("websocket", ws => {
        const url = ws.url();
        ws.on("framereceived", frame => {
            try {
                const payload = frame.payload;
                const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
                const scanLen = Math.min(buf.length, payloadSize);
                let allZero = true;
                for (let i = 0; i < scanLen; i++) {
                    if (buf[i] !== 0) { allZero = false; break; }
                }
                if (scanLen === 0 || !allZero) {
                    ws_payloads.push({ url, payload });
                }
            } catch (e) {
            }
        });
    });
}


async function after(params) {

    const pid = params.pid;
    const rid = params.root;

    const ws_values = ws_payloads.map(pl => [rid, pid, pl.url, pl.payload]);
    const xhr_req_values = xhr_requests.map(pl => [rid, pid, pl.url, pl.method, pl.content_type, pl.body]);

    if (ws_values.length > 0) {
        log(`${pid}: inserting ${ws_values.length} websocket payloads into the database.`);
        await batchInsert(
            "INSERT INTO websocket_payloads( rid, pid, url, payload) VALUES ?",
            ws_values
        );

        ws_payloads = [];
    }

    if (xhr_req_values.length > 0) {
        log(`${pid}: inserting ${xhr_req_values.length} xhr requests into the database.`);
        await batchInsert(
            "INSERT INTO xhr_requests( rid, pid, url, method, content_type, payload) Values ?",
            xhr_req_values
        );
        xhr_requests = [];
    }

}

function discard() {
    ws_payloads = [];
    xhr_requests = [];
}

module.exports = {
    seed,
    before,
    after,
    discard,
};
