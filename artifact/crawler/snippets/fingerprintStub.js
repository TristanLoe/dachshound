(function() {
    "use strict";
    if (window.__fingerprintStubInstalled) return;
    window.__fingerprintStubInstalled = true;

    // A consistent Firefox-on-Linux profile with a generic GPU. Stubbed values are
    // tainted explicitly, so flows from them still name their source.

    const PERSONA = {
        ua: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0",
        appVersion: "5.0 (X11)",
        platform: "Linux x86_64",
        vendor: "",
        appCodeName: "Mozilla",
        appName: "Netscape",
        product: "Gecko",
        productSub: "20100101",
        timeZone: "Europe/Berlin",
        webglVendor:   "Mozilla",
        webglRenderer: "Mesa Intel(R) UHD Graphics (CML GT2)",
    };

    function taint(value, opName) {
        let s = String(value);
        if (s.length === 0) return s;
        // A non-atom string keeps its taint; source: true makes this the flow's root.
        try { s = String.tainted(s); } catch (e) {}
        try {
            s.taint = [{ begin: 0, end: s.length,
                         flow: [{ operation: opName, source: true }] }];
        } catch (e) {}
        return s;
    }

    // Stubbed getters report "[native code]" when converted to a string.
    const NATIVE_FNS = new WeakSet();
    const origToString = Function.prototype.toString;
    function nativeShape(name) {
        return "function " + (name || "") + "() {\n    [native code]\n}";
    }
    Function.prototype.toString = function() {
        if (NATIVE_FNS.has(this)) return nativeShape(this.name);
        return origToString.call(this);
    };
    NATIVE_FNS.add(Function.prototype.toString);

    function defGet(target, prop, getter) {
        NATIVE_FNS.add(getter);
        try {
            Object.defineProperty(target, prop, { get: getter, configurable: true, enumerable: true });
        } catch (e) {}
    }

    const Np = Navigator.prototype;
    defGet(Np, "userAgent",   () => taint(PERSONA.ua,           "Navigator.userAgent"));
    defGet(Np, "appVersion",  () => taint(PERSONA.appVersion,   "Navigator.appVersion"));
    defGet(Np, "platform",    () => taint(PERSONA.platform,     "Navigator.platform"));
    defGet(Np, "vendor",      () => taint(PERSONA.vendor,       "Navigator.vendor"));
    defGet(Np, "appCodeName", () => taint(PERSONA.appCodeName,  "Navigator.appCodeName"));
    defGet(Np, "appName",     () => taint(PERSONA.appName,      "Navigator.appName"));
    defGet(Np, "product",     () => taint(PERSONA.product,      "Navigator.product"));
    defGet(Np, "productSub",  () => taint(PERSONA.productSub,   "Navigator.productSub"));

    defGet(Np, "languages", () => [
        taint("de-DE", "Navigator.languages"),
        taint("en-US", "Navigator.languages"),
        taint("en",    "Navigator.languages"),
    ]);


    try {
        const origResolvedOptions = Intl.DateTimeFormat.prototype.resolvedOptions;
        const wrappedResolvedOptions = function resolvedOptions() {
            const result = origResolvedOptions.call(this);
            try {
                if (result && typeof result === "object") {
                    result.timeZone = taint(PERSONA.timeZone,
                                            "Intl.DateTimeFormat.resolvedOptions.timeZone");
                }
            } catch (e) {}
            return result;
        };
        NATIVE_FNS.add(wrappedResolvedOptions);
        Intl.DateTimeFormat.prototype.resolvedOptions = wrappedResolvedOptions;
    } catch (e) {}

    // Genericise UNMASKED_VENDOR_WEBGL / UNMASKED_RENDERER_WEBGL so the GPU string does not identify the host.
    const UNMASKED_VENDOR   = 0x9245;
    const UNMASKED_RENDERER = 0x9246;
    function patchGetParameter(proto) {
        if (!proto || !proto.getParameter) return;
        const orig = proto.getParameter;
        const wrapped = function getParameter(pname) {
            if (pname === UNMASKED_VENDOR)   return taint(PERSONA.webglVendor,   "WebGLRenderingContext.UNMASKED_VENDOR_WEBGL");
            if (pname === UNMASKED_RENDERER) return taint(PERSONA.webglRenderer, "WebGLRenderingContext.UNMASKED_RENDERER_WEBGL");
            return orig.call(this, pname);
        };
        NATIVE_FNS.add(wrapped);
        proto.getParameter = wrapped;
    }
    try { patchGetParameter(WebGLRenderingContext.prototype); } catch (e) {}
    try { patchGetParameter(WebGL2RenderingContext.prototype); } catch (e) {}

    // Headless Foxhound returns 0 for window.outerWidth/Height; real desktop has decorations.
    defGet(window, "outerWidth",  () => 1920);
    defGet(window, "outerHeight", () => 1040);
})();
