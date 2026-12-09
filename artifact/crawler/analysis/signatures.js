// Vocabularies of the feature extraction: source and sink classes, Wasm operation
// classes, script signatures and payload shapes.

// ---------------------------------------------------------------------------
// Taint sources, grouped by what an attacker gains from reading them.
// ---------------------------------------------------------------------------

// Device/browser attributes with no purpose other than telling users apart.
const SRC_DEVICE_FP = new Set([
    "Navigator.userAgent", "Navigator.platform", "Navigator.appVersion",
    "Navigator.appName", "Navigator.appCodeName", "Navigator.product",
    "Navigator.vendor", "Navigator.oscpu", "Navigator.buildID",
    "Navigator.hardwareConcurrency", "Navigator.deviceMemory",
    "Navigator.maxTouchPoints", "Navigator.doNotTrack", "Navigator.cookieEnabled",
    "Navigator.language", "Navigator.languages", "Navigator.webdriver",
    "WorkerNavigator.language", "WorkerNavigator.languages",
    "WorkerNavigator.userAgent", "WorkerNavigator.hardwareConcurrency",
    "Screen.width", "Screen.height", "Screen.availWidth", "Screen.availHeight",
    "Screen.colorDepth", "Screen.pixelDepth", "Screen.orientation",
    "Window.innerWidth", "Window.innerHeight", "Window.outerWidth",
    "Window.outerHeight", "Window.devicePixelRatio", "Window.screenX", "Window.screenY",
    "VisualViewport.width", "VisualViewport.height", "VisualViewport.scale",
    "Date.getTimezoneOffset", "Intl.DateTimeFormat.resolvedOptions.timeZone",
    "History.length", "MediaQueryList.matches", "WorkerNavigator.platform",
    "MediaDeviceInfo.kind",
]);

// Rendering and hardware probes, with far more entropy per read than the attributes above.
const SRC_HIGH_ENTROPY_FP = new Set([
    "HTMLCanvasElement.toDataURL", "HTMLCanvasElement.toBlob",
    "CanvasRenderingContext2D.getImageData", "ImageData.data",
    "TextMetrics.width", "TextMetrics.actualBoundingBoxLeft",
    "TextMetrics.actualBoundingBoxRight", "TextMetrics.fontBoundingBoxAscent",
    "TextMetrics.fontBoundingBoxDescent", "TextMetrics.actualBoundingBoxAscent",
    "AnalyserNode.getFloatFrequencyData", "AnalyserNode.getByteFrequencyData",
    "WebGLRenderingContext.getParameter", "WebGL2RenderingContext.getParameter",
    "HTMLElement.offsetWidth", "HTMLElement.offsetHeight",
    "DOMRectReadOnly.width", "DOMRectReadOnly.height",
    "DOMRectReadOnly.right", "DOMRectReadOnly.bottom",
]);

// Values that are already an identifier, or a place one is kept. Unlike a
// fingerprint these do not have to be inferred: they are the session.
const SRC_IDENTITY = new Set([
    "document.cookie", "localStorage.getItem", "sessionStorage.getItem",
    "indexedDB.get", "Navigator.credentials",
]);

// Data that identifies the person or the hardware outright.
const SRC_SENSITIVE_PII = new Set([
    "GeolocationCoordinates.latitude", "GeolocationCoordinates.longitude",
    "GeolocationCoordinates.accuracy", "GeolocationCoordinates.altitude",
    "MediaDeviceInfo.deviceId", "MediaDeviceInfo.groupId", "MediaDeviceInfo.label",
    "Navigator.credentials", "ContactsManager.select",
]);

// Where the user is. Useful to a tracker, but read by almost every site.
const SRC_NAV_CONTEXT = new Set([
    "location.href", "location.host", "location.hostname", "location.pathname",
    "location.protocol", "location.search", "location.hash", "location.origin",
    "document.referrer", "document.baseURI", "document.URL", "window.name",
    "document.domain", "document.documentURI",
]);

// Data arriving from the network, i.e. attacker-controlled input.
const SRC_NETWORK_IN = new Set([
    "XMLHttpRequest.response", "XMLHttpRequest.responseText",
    "WebSocket.MessageEvent.data", "MessageEvent", "EventSource.MessageEvent.data",
    "fetch.response",
]);

// Taint that originates inside wasm rather than at a DOM read.
const SRC_WASM_INTERNAL = new Set([
    "wasm_memory_source", "WASM Export taint source", "WASM Import taint source",
    "WASM Array taint source", "wasmTaint-getElement", "wasm-view-load",
]);

function sourceClass(op) {
    if (SRC_SENSITIVE_PII.has(op)) return "sensitive_pii";
    if (SRC_HIGH_ENTROPY_FP.has(op)) return "high_entropy_fp";
    if (SRC_DEVICE_FP.has(op)) return "device_fp";
    if (SRC_IDENTITY.has(op)) return "identity";
    if (SRC_NAV_CONTEXT.has(op)) return "nav_context";
    if (SRC_NETWORK_IN.has(op)) return "network_in";
    if (SRC_WASM_INTERNAL.has(op)) return "wasm_internal";
    return "page_content";
}

// Any source that contributes to a device fingerprint.
function isFingerprintSource(op) {
    return SRC_DEVICE_FP.has(op) || SRC_HIGH_ENTROPY_FP.has(op);
}

// ---------------------------------------------------------------------------
// Sinks, grouped by what the taint can do once it arrives.
// ---------------------------------------------------------------------------

const SINK_NETWORK = new Set([
    "XMLHttpRequest.open(url)", "XMLHttpRequest.send",
    "XMLHttpRequest.setRequestHeader(value)", "XMLHttpRequest.setRequestHeader(name)",
    "fetch.url", "fetch.body", "WebSocket", "WebSocket.send",
    "navigator.sendBeacon(url)", "navigator.sendBeacon(body)", "EventSource",
]);

const SINK_STORAGE = new Set([
    "localStorage.setItem", "localStorage.setItem(key)",
    "sessionStorage.setItem", "sessionStorage.setItem(key)",
    "document.cookie", "indexedDB.put",
]);

// Direct execution: the tainted string is compiled and run as JS.
const SINK_EXEC = new Set(["Function.ctor", "eval"]);

// The tainted string decides which code the page loads next.
const SINK_SCRIPT_LOAD = new Set(["script.src", "iframe.src", "iframe.srcdoc"]);

const SINK_CODEGEN = SINK_EXEC;

const SINK_MARKUP = new Set([
    "innerHTML", "insertAdjacentHTML", "document.write", "element.append",
    "element.before", "script.src", "iframe.src", "iframe.srcdoc",
]);

// Sub-resource loads: a URL here is a one-way channel out of the page.
const SINK_RESOURCE = new Set(["img.src", "img.srcset", "a.href", "element.setAttribute"]);

const SINK_MESSAGING = new Set(["window.postMessage", "Worker.postMessage"]);

function sinkClass(sink) {
    if (!sink) return "unknown";
    if (SINK_NETWORK.has(sink)) return "network";
    if (SINK_STORAGE.has(sink)) return "storage";
    if (SINK_CODEGEN.has(sink)) return "codegen";
    if (SINK_MARKUP.has(sink)) return "markup";
    if (SINK_RESOURCE.has(sink)) return "resource";
    if (SINK_MESSAGING.has(sink)) return "messaging";
    if (sink.startsWith("WASM Memory")) return "wasm_memory";
    if (sink.startsWith("style.") || sink === "element.style") return "style";
    return "other";
}

// ---------------------------------------------------------------------------
// Wasm operation classes. ENTRY is JS writing into wasm, EXIT is a wasm-derived
// value becoming visible to JS.
// ---------------------------------------------------------------------------

const WASM_ENTRY_OPS = new Set([
    "JS-into-wasm-memory", "TypedArray.set", "TypedArray.set.fromTextEncoder",
    "WasmTaintMarkRange", "WASM_ENTRY", "callImport", "WASM Import taint source",
]);

const WASM_EXIT_OPS = new Set([
    "WASM_EXIT", "wasm_memory_source", "wasmTaint-getElement", "wasm-view-load",
    "textDecoder-decode", "WASM Export taint source", "WASM Array taint source",
    "wasm-import-return", "wasm-call-return",
]);

const WASM_MEM_OPS = new Set(["wasm-load", "wasm-store", "wasm-memory-copy", "wasm-memory-fill"]);
const WASM_CALL_OPS = new Set(["wasm-call", "wasm-call-return", "wasm-call-indirect"]);

// Ops Wasabi emits from inside the module. Every one of them carries fn= and
// instr=, so their presence in a flow is exactly what makes per-instruction
// attribution possible. Their absence does not mean the module was
// uninstrumented: 31% of modules fail rewriting and are passed through, but the
// majority of boundary-only flows sit on pages where every module was rewritten
// and the taint path simply never crossed a tracked instruction.
const INTRA_WASM_RE =
    /^wasm-(load|store|memory-copy|memory-fill|call|call-indirect|call-return|untracked-op|(i32|i64|f32|f64)\.)/;

// Boundary sets for the crossing trace, kept apart from WASM_ENTRY_OPS /
// WASM_EXIT_OPS so the legacy wasm.entry / wasm.exit counters stay comparable
// with earlier runs.
//
// wasm-call-return comes from Wasabi's call_post hook, so it is a wasm function
// returning to wasm, not a value becoming visible to JS. Counting it as an exit
// closes an in-module window early and hides the instructions that ran after it,
// which is exactly the measurement the window exists to make.
const BOUNDARY_IN_OPS = WASM_ENTRY_OPS;
const BOUNDARY_OUT_OPS = new Set([...WASM_EXIT_OPS].filter(op => op !== "wasm-call-return"));

// Sources that are simultaneously exit ops: the read that mints the taint is
// the same read that makes it visible to JS. A range starting at one of these
// satisfies "came out of wasm" by construction, which is why a value born in
// wasm and a value computed in wasm are counted separately.
const WASM_PSEUDO_SOURCE = new Set([
    "wasm_memory_source", "wasmTaint-getElement", "wasm-view-load",
    "WASM Export taint source", "WASM Array taint source",
]);

// Allocator and libc names carry no attribution: every Emscripten and
// wasm-bindgen module has them, so they must not drive cross-site clustering.
const WASM_RUNTIME_FN = new Set([
    "malloc", "free", "calloc", "realloc", "memcpy", "memset", "memmove", "memcmp",
    "strlen", "strcpy", "strcmp", "sbrk", "emscripten_builtin_malloc",
    "emscripten_builtin_free", "dlmalloc", "dlfree", "_start", "__wasm_call_ctors",
    "stackAlloc", "stackSave", "stackRestore", "__errno_location",
]);

const SYNTHETIC_FN_RE = /^__wasabi_function\d+$/;

// Wasabi and the boundary hooks pass their detail as "key=value" strings:
//   wasm-load / wasm-store          addr, width, fn, instr, op, value
//   wasm-<type>.<binop>             fn, instr, lhs, rhs, result
//   wasm-call                       from, to, argidx, value
//   wasm-call-return                fn, instr, value
//   wasm-untracked-op               fn, instr, input, result
//   WASM_ENTRY                      offset, value
//   WASM_EXIT / WASM Export source  value
//   TypedArray.set                  offset, value
//   textDecoder-decode              offset, len, decoded
// Split on the first "=" only: decoded= carries arbitrary JSON.
function parseOpArgs(args) {
    if (!Array.isArray(args) || !args.length) return null;
    let out = null;
    for (const raw of args) {
        if (typeof raw !== "string") continue;
        const eq = raw.indexOf("=");
        if (eq <= 0) continue;
        const key = raw.slice(0, eq);
        if (!/^[a-z_]+$/i.test(key)) continue;
        if (!out) out = {};
        if (out[key] === undefined) out[key] = raw.slice(eq + 1);
    }
    return out;
}

// The numeric value an operation carries, whichever way it is written. Foxhound's
// export and import pseudo-sources pass it as a bare positional argument
// ("67080"), Wasabi's hooks as a key ("value=67080").
function opNumericValue(op) {
    const args = op && op.arguments;
    if (!Array.isArray(args) || !args.length) return null;
    if (typeof args[0] === "string" && NUMERIC_ARG_RE.test(args[0])) return parseInt(args[0], 10);
    const a = parseOpArgs(args);
    if (a && typeof a.value === "string" && NUMERIC_ARG_RE.test(a.value)) return parseInt(a.value, 10);
    return null;
}

const NUMERIC_ARG_RE = /^\d{1,10}$/;

// Foxhound taints every numeric value a wasm export returns, so an allocator
// handing a pointer back to JS mints taint on an address. Below this bound a
// value is too small to be a linear-memory address and too common to match a
// sink string by anything but coincidence.
const POINTER_MIN_VALUE = 1024;

// Lines this crawler writes to the page's console. Measured over the collection:
// 284 findings carry at least one, and the four prefixes added after the first
// pass account for 10 of them, so a narrower pattern under-reports rather than
// mis-reports. [DEBUG], which the instrumenter used for wasm pointers, never
// reached a payload here but is gated at the source now. A payload containing them is
// partly our own output: any RUM SDK with console capture (Sentry, New Relic,
// Datadog, Grafana Faro) posts them back, which turns the probe into part of the
// observation. Detected here so those findings can be marked rather than trusted.
const OBSERVER_MARKER_RE =
    /\[DHound[^\]]*\]|\[INSTRUMENT\]|\[Wasabi|\[WorkerPatch\]|\[WorkerBridge\]|\[TaintWrapper\]|\[importObjectWithHooks\]/g;

// "70:malloc" -> { index: 70, name: "malloc", synthetic: false }. Wasabi names
// unexported functions by index, so those identify a function only within one
// module and must not be compared across modules.
function parseWasmFn(s) {
    if (typeof s !== "string" || !s) return null;
    const m = /^(\d+):(.*)$/.exec(s);
    const index = m ? parseInt(m[1], 10) : null;
    const name = m ? m[2] : s;
    return { index, name, synthetic: SYNTHETIC_FN_RE.test(name) };
}

// A function name worth counting across sites: really named, not an allocator,
// and long enough to identify anything. Minifiers emit one- and two-character
// export names by the thousand, so those collide across unrelated modules and
// would manufacture a shared-infrastructure signal out of nothing.
function isAttributableFn(name) {
    return !!name && name.length >= 3 && !SYNTHETIC_FN_RE.test(name) && !WASM_RUNTIME_FN.has(name) &&
        !/^__wbindgen|^__wbg_|^emscripten_|^dynCall_|^invoke_|^legalfunc\$/.test(name);
}

function toInt(v) {
    if (v === undefined || v === null) return null;
    const n = parseInt(v, 10);
    return Number.isFinite(n) ? n : null;
}

const WASM_ARITH_RE = /^wasm-(i32|i64|f32|f64)\./;
// Bit mixing typical of a hash round.
const WASM_MIX_RE = /^wasm-(i32|i64)\.(xor|rotl|rotr|shl|shr_u|shr_s|and|or|mul|add|sub)$/;
const WASM_I64_RE = /^wasm-i64\./;

// ---------------------------------------------------------------------------
// String transforms. A dense run of these is how a payload gets made unreadable
// before it leaves the page.
// ---------------------------------------------------------------------------

const ENCODING_OPS = new Set([
    "btoa", "atob", "escape", "unescape", "encodeURIComponent", "decodeURIComponent",
    "encodeURI", "decodeURI", "String.fromCharCode", "charCodeAt", "codePointAt",
    "padStart", "padEnd", "toString(16)", "URLHelper.Serialize",
]);

const REWRITE_OPS = new Set([
    "replace", "replaceAll", "split", "join", "Array.join", "concat", "reverse",
    "substring", "substr", "slice", "charAt", "match", "RegExp.prototype.exec",
    "toLowerCase", "toUpperCase", "trim", "normalize",
]);

const CRYPTO_OPS = new Set([
    "WebCrypto.sign", "WebCrypto.digest", "WebCrypto.encrypt", "WebCrypto.decrypt",
    "crypto.subtle.digest",
]);

// ---------------------------------------------------------------------------
// Script signatures, matched against the script files on a flow. A match names
// the code involved; it does not mean the code was audited.
// ---------------------------------------------------------------------------

// Runtimes: code whose job is the Wasm the page is running.
const RUNTIME_REGEX = {
    // Unity WebGL is matched on its build products, not the word "unity": the
    // bare word is a substring of too many unrelated product and file names.
    game_engine:     /ruffle|unityloader|unitywebgl|asmLibraryArg|\.framework\.js|unreal|godot|phaser|three(\.module)?\.js|threejs|cocos|playcanvas|defold|waflash|\bpygame\b/i,
    // Runtimes whose normal operation is compiling and executing code. The only
    // tag that explains a page compiling code at all, which is threat class T2:
    // a media codec or a 3D viewer being on the page explains neither.
    jit_runtime:     /cheerpj|leaningtech|renpy|blazor|dotnet|mono\.js|pyodide|micropython|pyscript|webcontainer|stackblitz/i,
    ui_framework:    /flutter|canvaskit|dart\.js|\byew\b|\btrunk\b|\bskwasm\b/i,
    media:           /ffmpeg|opencv|\brive[\-_.]?(app|gz|js|wasm)|miniaudio|libpag|mediainfo|dotlottie|lottie|harfbuzz|wasmworker|amazon-ivs|libwebp|libheif/i,
    ml_runtime:      /tensorflow|tfjs|tflite|mediapipe|onnx|transformers\.js/i,
    // Anti-abuse runtimes fingerprint by design.
    captcha:         /recaptcha|hcaptcha|turnstile|geetest|arkose|funcaptcha/i,
    threed_graphics: /\bspline\b|babylon|autocad|autodesk|figma|snapcad|raster2cad|viewer3d/i,
    database:        /sqlite|duckdb|absurd-sql/i,
    chat_streaming:  /alivc|avcore|ImEngine|avbase\/signal_channel|\bagora\b|twilio|vimeo|zego/i,
    pdf_reader:      /pdfium|mupdf|pdf\.js|pdfjs/i,
    signature_pad:   /wacom|signature_sdk|signaturepad/i,
    rust_spa:        /dominator-0\.|futures-signals-0\.|site-counter/i,
};

// Who built or shipped the file, recorded for attribution only.
const TOOLCHAIN_REGEX = {
    toolchain: /emscripten|wasm-bindgen|wasm_bindgen|assemblyscript/i,
    bundler:   /\bvite\b|next\/static/i,
    cdn:       /cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|gstatic\.com/i,
};

// Ad-tech and observability SDKs. These explain the code but not the behaviour:
// collecting device data is what the product does, so a match attributes a flow
// rather than excusing it.
const TRACKER_REGEX = {
    advertising:   /prebid|receptivity|doubleclick|googlesyndication|googletagmanager|criteo|taboola|outbrain|adservice|pubads|tpdads/i,
    observability: /datadog|sentry|newrelic|mixpanel|\bsegment\.(com|io)\b|grafana|faro-collector|bugsnag/i,
};

const LIB_REGEX = { ...RUNTIME_REGEX, ...TOOLCHAIN_REGEX, ...TRACKER_REGEX };

// Tags that explain why a page runs Wasm at all.
const RUNTIME_TAGS = new Set(Object.keys(RUNTIME_REGEX));

// Runtimes whose normal operation is compiling and running code (T2 rule variant).
const CODEGEN_RUNTIME_TAGS = new Set(["jit_runtime"]);

// Build provenance.
const TOOLCHAIN_TAGS = new Set(Object.keys(TOOLCHAIN_REGEX));

// Tags that explain the code but not the behaviour: collecting device data is
// what these products do, so a match is attribution, not exoneration.
const TRACKER_TAGS = new Set(Object.keys(TRACKER_REGEX));

// Observability vendors' own intake endpoints. Ad networks are deliberately absent.
const VENDOR_TELEMETRY_DOMAINS = new Set([
    "sentry.io", "ingest.sentry.io", "datadoghq.com", "datadoghq.eu", "datad0g.com",
    "newrelic.com", "nr-data.net", "bugsnag.com", "grafana.net", "segment.com",
    "segment.io", "mixpanel.com",
]);

function libraryTags(filenames) {
    const tags = new Set();
    for (const f of filenames) {
        for (const [tag, re] of Object.entries(LIB_REGEX)) {
            if (re.test(f)) tags.add(tag);
        }
    }
    return [...tags];
}

// Emscripten glue that compiles itself: embind emits one Function constructor call per
// bound method and the dynCall path one per indirect-call signature. The bodies have
// the same shape in every application, so the match is on the body (Appendix A).
const GLUE_TRAMPOLINE_RE =
    /throwBindingError|_embind_register|runDestructors|invoker|toWireType|fromWireType|readValueFromPointer|methodCaller_|emscripten\$\$val|function anonymous\((body|retVal|handle)\s*\)|function anonymous\(\s*dynCall\s*,\s*rawFunction\s*\)|return function dynCall_[A-Za-z]+_\d+/;

// Browser-internal frames and engine pseudo-filenames. Not site code, and not
// hostnames either, so they must never become a script domain.
const BROWSER_INTERNAL_RE =
    /^(e?resource:|chrome:|moz-extension:|about:|debugger eval code|self-hosted|<anonymous>|\[native code\])/;

// A derived script domain has to look like a hostname before it is used for
// third-party attribution.
const HOSTNAME_RE = /^([a-z0-9-]+\.)+[a-z]{2,}$|^(\d{1,3}\.){3}\d{1,3}$/i;

// ---------------------------------------------------------------------------
// Exfiltration destinations.
// ---------------------------------------------------------------------------

// Path shapes used by collection endpoints.
const COLLECTOR_PATH_RE =
    /\/(collect|collection|track|tracker|beacon|pixel|telemetry|metrics?|analytics?|envelope|ingest|event|events|log|logs|report|fp|fingerprint|imp|bid|sync|px)\b/i;

// Subdomain labels that announce a fingerprinting or telemetry service.
const COLLECTOR_HOST_RE = /(^|\.)(fp|fpjs|fingerprint|tele|telemetry|metrics?|analytics?|beacon|track|pixel|collect|ingest|stat|stats)[.-]/i;

// TLDs over-represented in abuse feeds; plenty of legitimate sites use them too.
const ABUSED_TLD = new Set([
    "top", "xyz", "icu", "cc", "tk", "ml", "ga", "cf", "gq", "club", "vip",
    "lol", "buzz", "sbs", "cfd", "monster", "quest", "click", "rest", "bar",
    "pw", "ws", "su", "cam", "surf", "fun",
]);

const IP_LITERAL_RE = /^(\d{1,3}\.){3}\d{1,3}$|^\[[0-9a-f:]+\]$/i;

// Loopback, RFC1918, link-local and .local. A page reaching these is probing the
// machine or the LAN it is running on, not talking to a service.
const PRIVATE_HOST_RE =
    /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[::1\]|.*\.local)$/i;

// Ports outside the usual web set. Enumerating these is how a page finds out
// which local agent or desktop app is installed.
const STANDARD_PORTS = new Set(["", "80", "443", "8080", "8443"]);

// Pages where a compromise costs the user directly.
const SENSITIVE_PAGE_RE =
    /\b(checkout|payment|payments|billing|invoice|cart|basket|login|log-?in|signin|sign-?in|signup|sign-?up|register|account|profile|password|passwd|reset|bank|banking|wallet|transfer|kyc|onboarding|verify|verification|2fa|otp|auth)\b/i;

// Session material, as opposed to a fingerprint that has to be inferred.
const TOKEN_SHAPE_RE =
    /(\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|bearer\s+[A-Za-z0-9._~+/-]{20,}|"(access_token|id_token|refresh_token|api_?key|auth_?token|csrf_?token|xsrf|jwt)"\s*:)/i;

// ---------------------------------------------------------------------------
// Payload shape tests, applied to the sink string.
// ---------------------------------------------------------------------------

const BASE64_BLOB_RE = /[A-Za-z0-9+/]{64,}={0,2}/;
const HEX_BLOB_RE = /\b[0-9a-fA-F]{48,}\b/;
const PACKER_RE = /(eval\s*\(|new\s+Function\s*\(|atob\s*\(|String\.fromCharCode|unescape\s*\(\s*['"]%|document\.write\s*\()/;

// ---------------------------------------------------------------------------
// Payload inspection for code sinks. When wasm emits JS, the interesting
// behaviour is in the emitted text, not in the taint sources: the code has not
// run yet, so nothing it will read shows up as a source on this flow.
// ---------------------------------------------------------------------------

// Fingerprinting APIs named inside emitted code.
const PAYLOAD_FP_RE = new RegExp([
    "navigator\\.(userAgent|platform|hardwareConcurrency|deviceMemory|maxTouchPoints|languages?|plugins|mimeTypes|vendor|webdriver|doNotTrack)",
    "screen\\.(width|height|colorDepth|pixelDepth|avail(Width|Height))",
    "devicePixelRatio", "getTimezoneOffset", "Intl\\.(DateTimeFormat|DisplayNames)",
    "toDataURL", "getImageData", "measureText",
    "(WebGL|webgl)[A-Za-z]*|UNMASKED_(VENDOR|RENDERER)_WEBGL|getExtension\\(\\s*['\"]WEBGL_debug",
    "AudioContext|OfflineAudioContext|createOscillator",
    "enumerateDevices|getBattery|connection\\.(effectiveType|downlink)",
].join("|"));

// Emitted code that ships something out or hashes it first.
const PAYLOAD_EXFIL_RE = /(fetch\s*\(|XMLHttpRequest|sendBeacon|new\s+WebSocket|\.src\s*=|image\s*\(\s*new\s+Image)/;
const PAYLOAD_HASH_RE = /(crypto\.subtle\.digest|SHA-?256|SHA-?1\b|md5|hashCode)/i;

// Markup that asks the user for credentials or card details. Emitted from wasm,
// this is a login form the page's own HTML never contained.
const PAYLOAD_CREDENTIAL_FORM_RE =
    /(<input[^>]+type\s*=\s*["']?password|<form[^>]+action|autocomplete\s*=\s*["']?(current|new)-password|name\s*=\s*["']?(password|passwd|cardnumber|cc-number|cvv|cvc|iban)\b)/i;

// A whole payload that is only a member expression. Assembling the property
// name inside wasm keeps it out of any static read of the page's JS.
const IDENTIFIER_EXPR_RE = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/;

// Sources whose value keys the emitted code to one deployment.
const DOMAIN_LOCK_SOURCES = new Set([
    "location.hostname", "location.host", "location.origin", "location.href",
    "document.domain", "document.baseURI", "document.referrer", "window.name",
]);

module.exports = {
    SRC_DEVICE_FP, SRC_HIGH_ENTROPY_FP, SRC_IDENTITY, SRC_NAV_CONTEXT,
    SRC_NETWORK_IN, SRC_WASM_INTERNAL, SRC_SENSITIVE_PII, sourceClass, isFingerprintSource,
    SINK_NETWORK, SINK_STORAGE, SINK_CODEGEN, SINK_EXEC, SINK_SCRIPT_LOAD,
    SINK_MARKUP, SINK_RESOURCE,
    SINK_MESSAGING, sinkClass,
    WASM_ENTRY_OPS, WASM_EXIT_OPS, WASM_MEM_OPS, WASM_CALL_OPS,
    WASM_ARITH_RE, WASM_MIX_RE, WASM_I64_RE,
    INTRA_WASM_RE, BOUNDARY_IN_OPS, BOUNDARY_OUT_OPS,
    WASM_PSEUDO_SOURCE, WASM_RUNTIME_FN, SYNTHETIC_FN_RE,
    parseOpArgs, parseWasmFn, isAttributableFn, toInt,
    opNumericValue, POINTER_MIN_VALUE, OBSERVER_MARKER_RE,
    ENCODING_OPS, REWRITE_OPS, CRYPTO_OPS,
    LIB_REGEX, RUNTIME_REGEX, TOOLCHAIN_REGEX, TRACKER_REGEX, libraryTags,
    RUNTIME_TAGS, CODEGEN_RUNTIME_TAGS, TOOLCHAIN_TAGS, TRACKER_TAGS,
    VENDOR_TELEMETRY_DOMAINS, GLUE_TRAMPOLINE_RE, BROWSER_INTERNAL_RE, HOSTNAME_RE,
    COLLECTOR_PATH_RE, COLLECTOR_HOST_RE, ABUSED_TLD, IP_LITERAL_RE,
    PRIVATE_HOST_RE, STANDARD_PORTS, SENSITIVE_PAGE_RE, TOKEN_SHAPE_RE,
    BASE64_BLOB_RE, HEX_BLOB_RE, PACKER_RE,
    PAYLOAD_FP_RE, PAYLOAD_EXFIL_RE, PAYLOAD_HASH_RE, PAYLOAD_CREDENTIAL_FORM_RE,
    IDENTIFIER_EXPR_RE,
    DOMAIN_LOCK_SOURCES,
};
