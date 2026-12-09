// Worker-side bridge for forwarding taint reports. Runs inside Worker contexts only.

(function() {
    "use strict";

    // Only run in Worker contexts
    if (!self.__dhound_is_worker) return;

    let channel = null;
    try {
        channel = new BroadcastChannel('__dhound_worker_channel');
    } catch (e) {
        // BroadcastChannel not available
    }

    // Dedicated Workers get a self.postMessage relay too; main page's
    // Worker.addEventListener('message') patch catches it when BroadcastChannel is unavailable.
    const isDedicatedWorker = (() => {
        try { return self.constructor && self.constructor.name === 'DedicatedWorkerGlobalScope'; }
        catch (e) { return false; }
    })();
    function forwardToMainPage(msg) {
        if (channel) {
            try { channel.postMessage(msg); } catch (e) {}
        }
        if (isDedicatedWorker && typeof self.postMessage === 'function') {
            try { self.postMessage(msg); } catch (e) {}
        }
    }

    // Serialize taint flow operations into plain JSON-safe objects
    function serializeFlow(operations) {
        let copy = [];
        try {
            for (let i in operations) {
                copy.push({
                    operation: operations[i].operation || '',
                    source: operations[i].source || '',
                    builtin: operations[i].builtin || '',
                    arguments: operations[i].arguments || [],
                    location: operations[i].location || {}
                });
            }
        } catch (e) {
            // Flow iteration failed
        }
        return copy;
    }

    function serializeTaint(taint) {
        let copy = [];
        try {
            for (let i in taint) {
                let flow = [];
                try {
                    flow = serializeFlow(taint[i].flow);
                } catch (e) {}
                copy.push({
                    begin: taint[i].begin || 0,
                    end: taint[i].end || 0,
                    flow: flow,
                    operators: flow
                });
            }
        } catch (e) {
            // Taint iteration failed
        }
        return copy;
    }

    function createSources(taint) {
        let sources = [];
        try {
            for (let i in taint) {
                let flow = taint[i].flow;
                if (flow && flow.length > 0) {
                    sources.push(flow[flow.length - 1].operation || '');
                }
            }
        } catch (e) {}
        return sources;
    }

    // Foxhound __taintreport event listener
    // In Worker contexts the global is 'self' rather than 'window'
    self.addEventListener('__taintreport', function(r) {
        try {
            const detail = r.detail;

            let rawTaint = [];
            try {
                rawTaint = detail.str?.taint || [];
            } catch (e) {}

            const serializedTaint = serializeTaint(rawTaint);

            const finding = {
                subframe: detail.subframe || false,
                loc: String(detail.loc || ''),
                parentloc: String(detail.parentloc || ''),
                referrer: String(detail.referrer || ''),
                script: String(detail.stack?.source || ''),
                line: detail.stack?.line || 0,
                str: String(detail.str || ''),
                sink: String(detail.sink || ''),
                taint: { ranges: serializedTaint },
                sources: createSources(serializedTaint),
                domain: '',
                fromWorker: true
            };

            // self.location may not have hostname in all Worker types
            try {
                finding.domain = self.location?.hostname || '';
            } catch (e) {}

            forwardToMainPage({
                type: '__taintreport',
                detail: finding
            });
        } catch (e) {
            // Last resort: log without failing the worker
            try {
                __dhound.dbg('[WorkerBridge] Failed to forward taint report:', String(e));
            } catch (e2) {}
        }
    });

    const _origLog = console.log;

    const dhoundPrefixes = [
        '[DHoundInstrumented]',
        '[INSTRUMENT]',
        '[TaintWrapper]'
    ];

    function isDHoundMessage(text) {
        for (let i = 0; i < dhoundPrefixes.length; i++) {
            if (text.indexOf(dhoundPrefixes[i]) !== -1) return true;
        }
        return false;
    }

    console.log = function() {
        _origLog.apply(console, arguments);
        try {
            // Build text from arguments for prefix matching
            let text = '';
            for (let i = 0; i < arguments.length; i++) {
                const a = arguments[i];
                text += (typeof a === 'string') ? a : JSON.stringify(a);
                if (i < arguments.length - 1) text += ' ';
            }
            if (isDHoundMessage(text)) {
                forwardToMainPage({
                    type: '__dhound_console',
                    text: text
                });
            }
        } catch (e) {
            // Serialization failure, not critical
        }
    };

    // SharedWorker connection handling
    if (typeof onconnect !== 'undefined' || self.constructor.name === 'SharedWorkerGlobalScope') {
        self.addEventListener('connect', function(e) {
            var port = e.ports[0];
            port.start();
        });
    }

    __dhound.dbg('[WorkerBridge] Worker bridge initialized');
})();