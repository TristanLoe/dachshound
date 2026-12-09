const common = rootRequire("core/common");
const crawler = rootRequire("core/crawler");
const importer = rootRequire("core/importer");
const config = rootRequire("config");
const browser = rootRequire("core/browser");
const network = require("./dhound/network");
const wasm = require("./dhound/wasm");
const taint = require("./dhound/taint");


const options = {
    browser: require("./dhound/browser_opts").get_browser_opts(config.browser),
    context: {
        ignoreHTTPSErrors: true,
        bypassCSP: true,
        viewport: { width: 1920, height: 1080 },
    },
    crawler: {
        maxDepth: 1,
        maxLinks: 2,
        randomizeLinks: false,
        maxRetries: 1
    },
};

async function seed() {
    await crawler.seed();
    // --seedList=<file in lists/> imports the URLs to crawl, e.g. wasm_targets.csv.
    if (config.seedList) {
        await importer.csv({ file: config.seedList });
    }
    await wasm.seed();
    await network.seed();
    await taint.seed();

}

async function initialize() {
    await browser.context().addInitScript(`try { Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false, configurable: true }); } catch (e) {}`);
    // Array.from over a tainted typed array yields tainted numbers.
    await browser.context().addInitScript(common.readFile("snippets/typedArrayTaint.js"));
    await browser.context().addInitScript(common.readFile("snippets/fingerprintStub.js"));
    // Consent frameworks (TCF v2, USP, GPP) answer with full consent.
    await browser.context().addInitScript(common.readFile("snippets/tcfStub.js"));
    await wasm.initialize();
    await taint.initialize();
}

async function before(params) {
    await wasm.before(params);
    await network.before(params);
    await taint.before(params);
}

async function during(params) {
    // Pages stay open for FULL_SECONDS once a module is instantiated, else PROBE_SECONDS.
    const FULL_SECONDS = parseInt(process.env.DHOUND_FULL_SECONDS || "240", 10);
    const PROBE_SECONDS = parseInt(process.env.DHOUND_PROBE_SECONDS || "90", 10);
    const page = browser.page();
    // Wait for the load event, accept the consent banner, then scroll. Every evaluate has
    // a timeout because a busy page can block its main thread.
    await common.timeout(page.waitForLoadState("load", { timeout: 45000 }), 50000).catch(() => {});
    // Consent banners often render inside a cross-origin iframe.
    const consentScript = `(() => {
        const good = /\\b(accept|agree|allow|got it|consent|accepter|j'accepte|accettare|aceptar|akzeptieren|zustimmen|continue|ok|tout\\s+accepter|accept\\s+all)\\b/i;
        const bad  = /\\b(don'?t|do not|never|manage|settings|preferences|reject|refuse|decline|customi[sz]e|withdraw|dismiss)\\b|(only essential|no thanks)/i;
        const sel = 'button, a[role=button], [role=button], input[type=button], input[type=submit], div[role=button], span[role=button], [aria-label]';
        for (const el of document.querySelectorAll(sel)) {
            const text = ((el.textContent || el.value || el.getAttribute('aria-label') || '')).trim();
            if (text && text.length < 100 && good.test(text) && !bad.test(text) && el.offsetParent !== null) {
                try { el.click(); } catch (e) {}
                return text;
            }
        }
        return null;
    })()`;
    const clickConsentEverywhere = async () => {
        const hit = await common.timeout(page.evaluate(consentScript), 10000).catch(() => null);
        for (const frame of page.frames()) {
            if (frame === page.mainFrame()) continue;
            await common.timeout(frame.evaluate(consentScript), 5000).catch(() => {});
        }
        return hit;
    };
    // Human-like pauses and mouse paths, varied per visit.
    const jitter = (a, b) => Math.floor(a + Math.random() * (b - a));
    await common.sleep(jitter(1200, 2800));
    const firstHit = await clickConsentEverywhere();
    if (firstHit) log(`${params.pid}: consent clicked: ${firstHit.slice(0, 60)}`);
    await common.sleep(jitter(400, 1100));
    await common.timeout(page.evaluate(() => window.scrollTo(0, document.body.scrollHeight)), 10000).catch(() => {});
    await common.timeout(page.mouse.move(jitter(80, 220),  jitter(80, 220)),  5000).catch(() => {});
    await common.sleep(jitter(300, 900));
    await common.timeout(page.mouse.move(jitter(300, 600), jitter(250, 500), { steps: jitter(8, 18) }), 5000).catch(() => {});
    await common.sleep(jitter(250, 700));
    await common.timeout(page.mouse.move(jitter(150, 400), jitter(450, 700), { steps: jitter(8, 18) }), 5000).catch(() => {});
    log(`${params.pid}: analyzing up to ${FULL_SECONDS}s (early-bail at ${PROBE_SECONDS}s if no wasm)`);
    // Banners that appear later are handled by a recurring pass.
    const clickInterval = setInterval(() => { clickConsentEverywhere().catch(() => {}); }, 5000);
    try {
        const stepMs = 2000;
        let elapsed = 0;
        let wasmDetected = false;
        while (elapsed < FULL_SECONDS) {
            await common.sleep(stepMs);
            elapsed += stepMs / 1000;
            if (!wasmDetected && wasm.hasWasm()) {
                wasmDetected = true;
                log(`${params.pid}: wasm seen at t=${elapsed}s, running full ${FULL_SECONDS}s`);
            }
            if (!wasmDetected && elapsed >= PROBE_SECONDS) {
                log(`${params.pid}: no wasm in ${PROBE_SECONDS}s, bailing early`);
                break;
            }
        }
        // Benchmark pages: after the dwell, wait until the page expression DHOUND_WAIT_FOR
        // is truthy, at most DHOUND_WAIT_FOR_MAX seconds (0: no limit).
        const waitFor = process.env.DHOUND_WAIT_FOR;
        if (waitFor) {
            const maxWait = parseInt(process.env.DHOUND_WAIT_FOR_MAX || "0", 10);
            const started = Date.now();
            let done = null, crashed = false;
            page.once("crash", () => { crashed = true; });
            while (!done && !crashed && !page.isClosed() && (!maxWait || (Date.now() - started) / 1000 < maxWait)) {
                done = await common.timeout(page.evaluate(waitFor), 10000).catch(() => null);
                if (!done) await common.sleep(stepMs);
            }
            const extra = Math.round((Date.now() - started) / 1000);
            const outcome = done ? "page reported completion" : (crashed || page.isClosed()) ? "page crashed" : "stopped waiting for completion";
            log(`${params.pid}: ${outcome} after ${extra}s past the dwell`);
            // DHOUND_WAIT_FOR_OUT=<file> keeps what the page reported.
            if (done && process.env.DHOUND_WAIT_FOR_OUT) {
                try { require("fs").writeFileSync(process.env.DHOUND_WAIT_FOR_OUT, JSON.stringify(done)); } catch (e) {
                    log(`${params.pid}: could not write ${process.env.DHOUND_WAIT_FOR_OUT}: ${e.message}`);
                }
            }
        }
    } finally {
        clearInterval(clickInterval);
    }
}

async function after(params) {
    // Boundary taint is tracked by the browser itself, so findings are collected
    // even on pages whose modules were not instrumented.
    const has_wasm = await wasm.after(params);
    let findings_emitted = 0;
    try { findings_emitted = await taint.after(params); } catch (e) {}
    if (has_wasm || findings_emitted > 0) {
        try { await network.after(params); } catch (e) { network.discard(); }
    } else {
        network.discard();
    }
}

module.exports = {
    options,
    initialize,
    seed,
    before,
    during,
    after,
};
