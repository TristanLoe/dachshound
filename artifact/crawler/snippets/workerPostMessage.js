const __wpDbg = function () {
    try { if (typeof __dhound !== 'undefined' && __dhound.taintDebug) console.log.apply(console, arguments); }
    catch (_) { /* namespace not installed in this context */ }
};
// Page side of the worker support: patches the Worker and SharedWorker constructors so
// workers load the DachsHound runtime, and forwards their taint reports and messages.

(function() {
    "use strict";

    // Only run in main page context
    if (typeof window === 'undefined') return;
    if (window.__dhound_worker_support_installed) return;

    // Forward a dhound console message from a Worker to Node via exposeBinding
    function forwardConsoleToNode(text) {
        if (typeof __dhound_from_worker === 'function') {
            try {
                __dhound_from_worker(text);
            } catch (e) {}
        }
    }

    // Forward a taint report from a Worker to the findings collector
    function forwardTaintToNode(detail) {
        if (typeof __playwright_taint_report === 'function') {
            try {
                __playwright_taint_report(detail);
            } catch (e) {}
        }
    }

    // Handle a message received from any Worker transport
    function handleWorkerMessage(data) {
        if (!data || typeof data !== 'object') return;

        if (data.type === '__taintreport' && data.detail) {
            forwardTaintToNode(data.detail);
        }

        if (data.type === '__dhound_console' && data.text) {
            forwardConsoleToNode(data.text);
        }
    }

    // BroadcastChannel receiver
    // Messages from 06-worker-bridge.js arrive here
    try {
        var channel = new BroadcastChannel('__dhound_worker_channel');
        channel.addEventListener('message', function(event) {
            handleWorkerMessage(event.data);
        });
    } catch (e) {
        // BroadcastChannel not available
    }

    // Message forwarding for dedicated Workers
    // Applied to every Worker instance
    function setupMessageForwarding(worker) {
        worker.addEventListener('message', function(event) {
            handleWorkerMessage(event.data);
            if (event.data && typeof event.data === 'object' &&
                (event.data.type === '__dhound_console' || event.data.type === '__taintreport')) {
                event.stopImmediatePropagation();
            }
        }, true);
    }

    // Dedicated Worker constructor patch
    var OriginalWorker = window.Worker;

    var getWorkerPreamble = function() {
        return window.__dhound_worker_code || '';
    };

    // Synchronously fetch a script URL, prepend dhound code, and return a blob: URL
    // Returns null if fetching or patching fails
    function buildBaseHrefShim(scriptURL) {
        var resolveBase = scriptURL;
        if (resolveBase.indexOf('blob:') === 0 || resolveBase.indexOf('data:') === 0) {
            resolveBase = location.href;
        }
        return 'self.__dhoundOriginalScriptURL = ' + JSON.stringify(resolveBase) + ';\n' +
            '(function(){\n' +
            '  var base = self.__dhoundOriginalScriptURL;\n' +
            '  if (!base) return;\n' +
            '  function isRelative(u){ return typeof u === "string" && u.length > 0 && u.charAt(0) !== ":" && !/^[a-z]+:/i.test(u); }\n' +
            '  function resolveURL(u){ if (!isRelative(u)) return u; try { return new URL(u, base).href; } catch(e){ return u; } }\n' +
            '  if (self.fetch) { var of = self.fetch; self.fetch = function(input, init){ if (typeof input === "string") input = resolveURL(input); return of.call(this, input, init); }; }\n' +
            '  if (self.XMLHttpRequest && XMLHttpRequest.prototype && XMLHttpRequest.prototype.open) { var oo = XMLHttpRequest.prototype.open; XMLHttpRequest.prototype.open = function(method, url){ if (typeof url === "string") url = resolveURL(url); var rest = Array.prototype.slice.call(arguments, 2); return oo.apply(this, [method, url].concat(rest)); }; }\n' +
            '  if (typeof importScripts === "function") { var oi = importScripts; self.importScripts = function(){ var args = Array.prototype.map.call(arguments, function(u){ return typeof u === "string" ? resolveURL(u) : u; }); return oi.apply(self, args); }; }\n' +
            '})();\n';
    }

    function patchWorkerScript(scriptURL, preamble) {
        try {
            var xhr = new XMLHttpRequest();
            xhr.open('GET', scriptURL, false); // synchronous
            xhr.send();
            __wpDbg('[WorkerPatch] XHR status:', xhr.status, 'responseLen:', (xhr.responseText || '').length);
            __wpDbg('[WorkerPatch] Worker content:', (xhr.responseText || '').substring(0, 300));
            if (xhr.status === 200 || xhr.status === 0) {
                var patched = buildBaseHrefShim(scriptURL) + preamble + '\n;\n' + xhr.responseText;
                var blob = new Blob([patched], { type: 'application/javascript' });
                return URL.createObjectURL(blob);
            }
        } catch (e) {
            __wpDbg('[WorkerPatch] XHR exception:', e.message);
        }
        return null;
    }

    window.Worker = function(scriptURL, options) {
        var effectiveURL = scriptURL;
        var preamble = getWorkerPreamble();
        var urlPreview = (typeof scriptURL === 'string') ? scriptURL.substring(0, 120) : String(scriptURL);

        __wpDbg('[WorkerPatch] new Worker(' + urlPreview + ')', 
            'options:', JSON.stringify(options || {}),
            'hasPreamble:', !!preamble,
            'preambleLen:', (preamble || '').length);

        // Module workers are ES modules; prepending a classic script would break them
        if (options && options.type === 'module') {
            __wpDbg('[WorkerPatch] SKIPPED: module Worker');
            var mw = new OriginalWorker(scriptURL, options);
            setupMessageForwarding(mw);
            return mw;
        }

        if (preamble && typeof scriptURL === 'string') {

            // blob: URLs: fetch synchronously and prepend
            if (scriptURL.indexOf('blob:') === 0) {
                __wpDbg('[WorkerPatch] PATH: blob URL');
                var patched = patchWorkerScript(scriptURL, preamble);
                if (patched) effectiveURL = patched;
                else __wpDbg('[WorkerPatch] FAILED: blob fetch');
            }

            // data: URLs: decode the content and re-wrap it as a blob: URL
            else if (scriptURL.indexOf('data:') === 0) {
                __wpDbg('[WorkerPatch] PATH: data URL');
                try {
                    var commaIdx = scriptURL.indexOf(',');
                    if (commaIdx !== -1) {
                        var header = scriptURL.substring(0, commaIdx);
                        var code;
                        if (header.indexOf(';base64') !== -1) {
                            code = atob(scriptURL.substring(commaIdx + 1));
                        } else {
                            code = decodeURIComponent(scriptURL.substring(commaIdx + 1));
                        }
                        var combined = preamble + '\n;\n' + code;
                        var dataBlob = new Blob([combined], { type: 'application/javascript' });
                        effectiveURL = URL.createObjectURL(dataBlob);
                    }
                } catch (e) {
                    // Fall through with original URL
                }
            }

            // http/https URLs: fetch synchronously and prepend
            else if (scriptURL.indexOf('http:') === 0 || scriptURL.indexOf('https:') === 0) {
                __wpDbg('[WorkerPatch] PATH: http/https URL');
                var patched2 = patchWorkerScript(scriptURL, preamble);
                if (patched2) { effectiveURL = patched2; __wpDbg('[WorkerPatch] OK: patched https Worker'); }
                else __wpDbg('[WorkerPatch] FAILED: https fetch (likely CORS)');
            }

            // Relative URLs: resolve against the page origin, then fetch
            else if (scriptURL.indexOf('/') === 0 || scriptURL.indexOf('./') === 0 || scriptURL.indexOf('../') === 0) {
                __wpDbg('[WorkerPatch] PATH: relative URL');
                try {
                    var resolved = new URL(scriptURL, location.href).href;
                    __wpDbg('[WorkerPatch] resolved to:', resolved.substring(0, 120));
                    var patched3 = patchWorkerScript(resolved, preamble);
                    if (patched3) { effectiveURL = patched3; __wpDbg('[WorkerPatch] OK: patched relative Worker'); }
                    else __wpDbg('[WorkerPatch] FAILED: relative URL fetch');
                } catch (e) {
                    __wpDbg('[WorkerPatch] FAILED: URL resolution error', e.message);
                }
            }

            else {
                __wpDbg('[WorkerPatch] UNKNOWN URL scheme:', scriptURL.substring(0, 30));
            }
        }

        var w = new OriginalWorker(effectiveURL, options);
        setupMessageForwarding(w);
        var wasPatched = (effectiveURL !== scriptURL);
        __wpDbg('[WorkerPatch] Worker created. patched:', wasPatched);
        return w;
    };
    window.Worker.prototype = OriginalWorker.prototype;
    Object.defineProperty(window.Worker, 'name', { value: 'Worker' });

    // SharedWorker constructor patch
    if (typeof SharedWorker !== 'undefined') {
        var OriginalSharedWorker = window.SharedWorker;

        window.SharedWorker = function(scriptURL, options) {
            var effectiveURL = scriptURL;
            var preambleSW = getWorkerPreamble();

            if (preambleSW && typeof scriptURL === 'string') {
                if (scriptURL.indexOf('blob:') === 0) {
                    var patched = patchWorkerScript(scriptURL, preambleSW);
                    if (patched) effectiveURL = patched;
                }
                else if (scriptURL.indexOf('http:') === 0 || scriptURL.indexOf('https:') === 0) {
                    var patched2 = patchWorkerScript(scriptURL, preambleSW);
                    if (patched2) effectiveURL = patched2;
                }
                else if (scriptURL.indexOf('/') === 0 || scriptURL.indexOf('./') === 0 || scriptURL.indexOf('../') === 0) {
                    try {
                        var resolved = new URL(scriptURL, location.href).href;
                        var patched3 = patchWorkerScript(resolved, preambleSW);
                        if (patched3) effectiveURL = patched3;
                    } catch (e) {}
                }
            }

            var sw = new OriginalSharedWorker(effectiveURL, options);

            // SharedWorker communication goes through port
            sw.port.addEventListener('message', function(event) {
                handleWorkerMessage(event.data);
            });
            sw.port.start();

            return sw;
        };
        window.SharedWorker.prototype = OriginalSharedWorker.prototype;
        Object.defineProperty(window.SharedWorker, 'name', { value: 'SharedWorker' });
    }

    // ServiceWorker message listener
    if (typeof navigator !== 'undefined' && navigator.serviceWorker) {
        navigator.serviceWorker.addEventListener('message', function(event) {
            handleWorkerMessage(event.data);
        });
    }

    window.__dhound_worker_support_installed = true;
})();