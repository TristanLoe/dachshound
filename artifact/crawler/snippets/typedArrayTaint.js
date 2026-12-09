(function() {
    "use strict";
    if (Array.prototype.__taintArrayFromInstalled) return;
    const origFrom = Array.from;

    // Per-byte taint: WebAssembly.Taint.load while an export runs, otherwise the
    // shadow of the view's buffer (viewByteHandle).
    function elementHandle(view, index) {
        try {
            const h = WebAssembly.Taint.load(((view.byteOffset | 0) + index), 1) | 0;
            if (h && WebAssembly.Taint.isValid(h)) return h;
        } catch (e) {}
        try {
            const h = WebAssembly.Taint.viewByteHandle(view, index) | 0;
            if (h && WebAssembly.Taint.isValid(h)) return h;
        } catch (e) {}
        return 0;
    }

    function isTaintedByteView(v) {
        if (!v) return false;
        return v instanceof Uint8Array || v instanceof Uint8ClampedArray ||
               v instanceof Int8Array;
    }

    Array.from = function(source, mapFn, thisArg) {
        if (mapFn || !isTaintedByteView(source) || !elementHandle(source, 0)) {
            return origFrom.apply(this, arguments);
        }
        const out = new Array(source.length);
        for (let i = 0; i < source.length; i++) {
            const h = elementHandle(source, i);
            out[i] = h
              ? WebAssembly.Taint.numberFromHandle(source[i], h, 'TypedArray.element')
              : source[i];
        }
        return out;
    };

    Object.defineProperty(Array.prototype, '__taintArrayFromInstalled',
        { value: true, writable: false, enumerable: false });
})();
