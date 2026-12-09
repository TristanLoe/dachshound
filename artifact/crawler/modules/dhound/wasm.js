const browser = rootRequire("core/browser");
const common = rootRequire("core/common");
const db = rootRequire("core/db");

const polyfills = common.readFile("modules/dhound/snippets/01-polyfills.js");
const namespace = common.readFile("modules/dhound/snippets/02-namespace.js");
const dhound_src = common.readFile("modules/dhound/snippets/03-dhound-source.js");
const instrumenter = common.readFile("modules/dhound/snippets/04-instrumenter.js");
const hooksRaw = common.readFile("modules/dhound/snippets/05-hooks.js");
const DEFAULT_INSTR_LINE = "const INSTRUMENT_SERVER = 'http://127.0.0.1:8080';";
// DHOUND_INSTR_PORT points the page at an instrumentation server on another port.
const hooks = (() => {
    const port = process.env.DHOUND_INSTR_PORT;
    if (!port) return hooksRaw;
    if (hooksRaw.split(DEFAULT_INSTR_LINE).length !== 2) throw new Error("05-hooks.js: instrumentation server constant not found");
    return hooksRaw.replace(DEFAULT_INSTR_LINE, `const INSTRUMENT_SERVER = 'http://127.0.0.1:${Number(port)}';`);
})();
const workerBridge = common.readFile("modules/dhound/snippets/06-worker-bridge.js");

/**
 * @typedef {Object} WasmFile
 * @property {number} rid - Root page id.
 * @property {number} pid - Page id.
 * @property {string} hash - SHA-256 of the module, as in wasm_store/<hash>.wasm.
 * @property {string} source_url - URL the module was fetched from, "" if not fetched.
 */

/** @type {WasmFile[]} */
let wasm_files = [];

let processedMsgKeys = new Set();

async function seed() {
    // Module bytes are stored once in wasm_store/<sha256>.wasm; this table maps pages to modules.
    await db.create(
        `wasm_files(
            rid INT UNSIGNED NOT NULL,
            pid INT UNSIGNED NOT NULL,
            hash CHAR(64),
            source_url MEDIUMTEXT
          )`
    );
}

// Taint options read by the injected hooks, from the crawler's environment.
function runtimeFlags() {
    const flag = (name) => process.env[name] === "1" ? "true" : "false";
    const taintDebug = flag("DHOUND_TAINT_DEBUG");
    const pointerTaint = flag("DHOUND_POINTER_TAINT");
    const leanTaint = flag("DHOUND_LEAN_TAINT");
    log(`[dhound] taintDebug=${taintDebug} pointerTaint=${pointerTaint} leanTaint=${leanTaint}`);
    return `
        __dhound.taintDebug = ${taintDebug};
        __dhound.pointerTaint = ${pointerTaint};
        __dhound.leanTaint = ${leanTaint};
    `;
}

function generateScript() {
    return `
        if (typeof __dhound === "undefined"){
            ${polyfills}
            ${namespace}
            ${runtimeFlags()}
            ${dhound_src}
            ${instrumenter}
            ${hooks}
        }
    `;
}

function generateWorkerScript() {
    return `
        if (typeof __dhound === "undefined"){
            ${polyfills}
            self.__dhound_is_worker = true;
            ${namespace}
            ${runtimeFlags()}
            ${hooks}
            ${workerBridge}
        }
    `;
}

async function initialize(params) {
    const ctx = browser.context();
    const dhound = generateScript();
    const workerDHound = generateWorkerScript();

    await ctx.addInitScript(dhound);

    await ctx.addInitScript(`window.__dhound_worker_code = ${JSON.stringify(workerDHound)};`);

    // Module workers cannot be patched by workerPostMessage.js, so their scripts get
    // the runtime prepended here. They are fetched with Sec-Fetch-Dest=worker in CORS
    // mode, classic workers in same-origin mode.
    const moduleWorkerPreamble = buildModuleWorkerPreamble(workerDHound);
    // ctx.route also calls Browser.setCacheDisabled, which the browser does not
    // implement; the cache is already disabled through preferences.
    try {
        await ctx.route("**/*", async (route) => {
            try {
                const req = route.request();
                const h = req.headers();
                if (req.resourceType() === "script"
                    && h["sec-fetch-dest"] === "worker"
                    && h["sec-fetch-mode"] === "cors") {
                    const response = await route.fetch();
                    const body = await response.text();
                    const patched = moduleWorkerPreamble + "\n;\n" + body;
                    await route.fulfill({ response, body: patched });
                    return;
                }
            } catch (e) {
                console.warn(`[ModuleWorkerPatch] route error: ${e && e.message || e}`);
            }
            try { await route.continue(); } catch (_) { /* request already handled */ }
        });
    } catch (e) {
        if (!String(e && e.message || e).includes("setCacheDisabled")) throw e;
        console.warn("[ModuleWorkerPatch] Browser.setCacheDisabled unsupported, cache disabled through preferences");
    }
}

function buildModuleWorkerPreamble(workerDHound) {
    // A failing preamble leaves the worker running without instrumentation.
    const inner = `try { ${workerDHound} } catch (e) { try { console.warn("[ModuleWorkerPreamble] " + (e && e.message || e)); } catch (_) {} }`;
    const b64 = Buffer.from(inner, "utf-8").toString("base64");
    return `import "data:application/javascript;base64,${b64}";`;
}

// Handles [DHoundInstrumented] messages from the page and its workers.
function handleConsoleMessage(text, rid, pid) {
    // A message can arrive both through the console and through the worker binding.
    const msgKey = text.substring(0, 300);
    if (processedMsgKeys.has(msgKey)) return;
    processedMsgKeys.add(msgKey);

    if (text.includes("[DHoundInstrumented]")) {
        const raw = text.replace("[DHoundInstrumented] ", "");
        try {
            const obj = JSON.parse(raw);

            const wasm_file = {
                rid: rid,
                pid: pid,
                hash: obj.sha256 || "",
                source_url: obj.source_url || "",
            };

            if (!wasm_files.some(file => file.hash === wasm_file.hash && file.source_url === wasm_file.source_url)) {
                wasm_files.push(wasm_file);
                log(`${pid}: Wasm file added to queue (${wasm_file.hash.slice(0, 12) || '(no-sha)'})`);
            }
        } catch (e) {
            wasm_files.push({
                rid: rid,
                pid: pid,
                hash: "",
                source_url: "",
            });
            log(`${pid}: Wasm file added to queue (parse-error fallback)`);
        }

    } else if (process.env.DHOUND_TAINT_DEBUG === "1" && text.includes("[DHoundDbg]")) {
        log(`${pid}: ${text}`);
    }
}

async function before(params) {
    const pid = params.pid;
    const rid = params.root;
    const page = browser.page();

    processedMsgKeys = new Set();
    wasm_files = [];

    page.on('console', msg => {
        handleConsoleMessage(msg.text(), rid, pid);
    });

    // Messages forwarded from workers by snippets/workerPostMessage.js.
    await page.exposeBinding('__dhound_from_worker', (source, text) => {
        handleConsoleMessage(text, rid, pid);
    });
}

async function after(params) {
    const pid = params.pid;
    if (wasm_files.length === 0) {
        console.log(`${pid}: No Wasm activity detected.`);
        return false;
    }
    const rows = wasm_files.map(({ rid, pid, hash, source_url }) => [rid, pid, hash, source_url]);
    await db.query("INSERT INTO wasm_files (rid, pid, hash, source_url) VALUES ?", [rows]);
    log(`${pid}: Inserted ${wasm_files.length} wasm files`);
    wasm_files = [];
    return true;
}

// True once a module was instantiated on the current page.
function hasWasm() {
    return wasm_files.length > 0;
}

module.exports = {
    seed,
    initialize,
    before,
    after,
    hasWasm
};