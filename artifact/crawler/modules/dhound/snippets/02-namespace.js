// `self.` also works in module workers, where the snippet is loaded as a data: import.
self.__dhound = {};

__dhound.initialized = false;

// Page-side diagnostics, written to the console only with DHOUND_TAINT_DEBUG=1.
__dhound.log = (msg) => {
    if (__dhound.taintDebug) console.log(`[DHound] ${msg}`);
};

__dhound.dbg = (...args) => {
    if (__dhound.taintDebug) console.log(...args);
};

// Messages the crawler parses (modules/dhound/wasm.js). They go through the
// __dhound_from_worker binding when it exists and fall back to the console.
__dhound.emit = (line) => {
    try {
        if (typeof __dhound_from_worker === "function") { __dhound_from_worker(line); return; }
    } catch (_) {}
    console.log(line);
};

__dhound.Uint8ArrayFromBase64 = base64 => new Uint8Array(atob(base64).split("").map(c => c.charCodeAt(0)));

__dhound.log("[Namespace] Namespace loaded");
