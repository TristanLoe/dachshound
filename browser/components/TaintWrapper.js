//
//
// NOTE TO SELF:
// SLICE IS PROBABLY CAUSING SEGFAULTS; CHANGE/REMOVE FOR STABILITY
// MAYBE HINDERING ONEPLUS? PROBABLY NOT :(
//
//
//


// Frame script that runs in Firefox's privileged context
// Injects taint tracking wrappers into web page contexts to bridge JS and WASM taint flows
(function() {
  console.log("[TaintWrapper] Frame script loaded");
  
  // Determines if window should receive taint tracking wrappers
  function shouldWrapWindow(win) {
    if (!win || !win.location) return false;
    const url = win.location.href;
    return url.startsWith("http://") || url.startsWith("https://");
  }
  
  // Injects taint tracking code into target window's page context
  // Creates script element containing wrapper functions that execute in unprivileged page scope
  function injectWrapper(win) {
    if (!shouldWrapWindow(win)) {
      return;
    }
    
    try {
      const doc = win.document;
      if (!doc) return;

      // Script content executes in page context, not frame script context
      // This allows interception of TextEncoder/TextDecoder used by page code
      const script = doc.createElement("script");
      script.textContent = "(" + function() {
        // Prevent double-wrapping if script runs multiple times
        if (window.__textEncoderWrapped) {
          console.log("[TaintWrapper] Already wrapped in", location.href);
          return;
        }
        
        try {
          const where = (typeof location !== "undefined" && location.href) ? location.href : "(unknown)";
          console.log("[TaintWrapper] Installing wrappers in page context:", where);
          
          // Store original TextEncoder implementation before wrapping
          const OriginalTextEncoder = window.TextEncoder;
          if (!OriginalTextEncoder) {
            console.warn("[TaintWrapper] No TextEncoder in this context; skipping.");
            return;
          }
          const originalEncode = OriginalTextEncoder.prototype.encode;
          const originalEncodeInto = OriginalTextEncoder.prototype.encodeInto;

          // __taintBridge: Map linking TypedArrays to their source strings
          // Enables taint propagation when strings are encoded and passed to WASM
          if (!window.__taintBridge) window.__taintBridge = new Map();
          
          // Utility to safely preview string content for debugging
          const _peek = (s) => { try { return String(s).slice(0, 32); } catch { return ""; } };
          let callCount = 0;
          
          // Wrap TextEncoder.encode to track string -> Uint8Array conversions
          // When page encodes tainted string, resulting TypedArray gets bridge entry
          OriginalTextEncoder.prototype.encode = function(string) {
            callCount++;
            const startedAt = Date.now();
            string = String(string ?? "");
            const res = originalEncode.call(this, string);
            console.log("[TaintWrapper Debug] encode() called, callCount:", callCount);
            console.log("[TaintWrapper Debug] Result TypedArray ptr:", res);
            console.log("[TaintWrapper Debug] Result buffer:", res.buffer);
            console.log("[TaintWrapper Debug] Result byteLength:", res.byteLength);
            console.log("[TaintWrapper Debug] Result constructor:", res.constructor.name);
            try {
              // Store data linking TypedArray to source string
              // Later used by WASM boundary code to reconstruct taint
              const info = {
                sourceString: string,
                operation: "TextEncoder.encode",
                timestamp: startedAt,
                callId: callCount,
                hintedPreview: _peek(string),
                length: (res && typeof res.length === "number") ? res.length : undefined
              };
              window.__taintBridge.set(res, info);
              console.log("[TaintWrapper Debug] Stored in __taintBridge, map size now:", window.__taintBridge.size);
              console.log("[TaintWrapper Debug] Verify immediate lookup:", window.__taintBridge.get(res));
              console.log(`[TaintWrapper] encode#${callCount} -> Uint8Array(len=${res.length ?? "?"}) mapped (src preview: "${_peek(string)}")`);
            } catch (e) {
              console.warn("[TaintWrapper] Failed to map encode result:", e);
            }
            return res;
          };
          
          // Wrap TextEncoder.encodeInto to track string -> TypedArray conversions
          // Tracks when string is encoded directly into pre-allocated buffer
          if (originalEncodeInto) {
            OriginalTextEncoder.prototype.encodeInto = function(string, uint8Array) {
              const startedAt = Date.now();
              string = String(string ?? "");
              const out = originalEncodeInto.call(this, string, uint8Array);
              console.log("[TaintWrapper Debug] encodeInto() called");
              console.log("[TaintWrapper Debug] Target TypedArray ptr:", uint8Array);
              try {
                window.__taintBridge.set(uint8Array, {
                  sourceString: string,
                  operation: "TextEncoder.encodeInto",
                  timestamp: startedAt,
                  hintedPreview: _peek(string),
                  wrote: (out && typeof out.written === "number") ? out.written : undefined
                });
                console.log("[TaintWrapper Debug] Stored in __taintBridge, map size now:", window.__taintBridge.size);
                console.log(`[TaintWrapper] encodeInto → mapped target Uint8Array (written=${out?.written}, src preview: "${_peek(string)}")`);
              } catch (e) {
                console.warn("[TaintWrapper] Failed to map encodeInto target:", e);
              }
              return out;
            };
          } else {
            console.log("[TaintWrapper] TextEncoder.encodeInto not supported in this context.");
          }
          
          // Propagate bridge metadata through subarray/slice operations
          // When WASM memory is accessed via subarray, taint metadata must follow
          (function installViewPropagation() {
            const Uint8Proto = Uint8Array.prototype;

            // Wrap Uint8Array.prototype.subarray to propagate taint metadata
            // Critical for tracking taint when page creates views into WASM memory
            if (!Uint8Proto.__taintSubarrayWrapped) {
              const originalSubarray = Uint8Proto.subarray;
              Uint8Proto.subarray = function(begin, end) {
                console.log("[TaintWrapper Debug] subarray() called on:", this);
                console.log("[TaintWrapper Debug] subarray() this ptr:", this);
                console.log("[TaintWrapper Debug] Looking up this in __taintBridge...");
                const v = originalSubarray.call(this, begin, end);
                console.log("[TaintWrapper Debug] subarray() result:", v);
                try {
                  let info = window.__taintBridge && window.__taintBridge.get(this);
                  console.log("[TaintWrapper Debug] Found info for parent:", info);
                  
                  // If parent not in bridge, check if its buffer has WASM taint array attached
                  // This happens when subarray is created from WASM memory
                  if (!info) {
                    console.log("[TaintWrapper Debug] Not in bridge, checking for wasmTaintArray...");
                    const parentBuffer = this.buffer;
                    if (parentBuffer && parentBuffer.wasmTaintArray) {
                      console.log("[TaintWrapper Debug] Found wasmTaintArray on parent buffer!");
                      // Create bridge entry linking to WASM taint array
                      info = {
                        wasmTaintArray: parentBuffer.wasmTaintArray,
                        offset: this.byteOffset
                      };
                      window.__taintBridge.set(this, info);
                      console.log("[TaintWrapper Debug] Created bridge entry for parent");
                    }
                  }
                  
                  // Propagate taint metadata to subarray, adjusting offset
                  if (info) {
                    const newInfo = {
                      wasmTaintArray: info.wasmTaintArray,
                      offset: (info.offset || 0) + (begin || 0),
                      via: "subarray",
                      begin: begin,
                      end: end
                    };
                    window.__taintBridge.set(v, newInfo);
                    console.log("[TaintWrapper Debug] Set info for subarray, map size:", window.__taintBridge.size);
                    console.log("[TaintWrapper] Propagated bridge via subarray(begin=", begin, ", end=", end, ")");
                  } else {
                    console.log("[TaintWrapper Debug] No wasmTaintArray found, not propagating");
                  }
                } catch (e) {
                  console.warn("[TaintWrapper] subarray bridge propagation failed:", e);
                }
                return v;
              };
              Object.defineProperty(Uint8Proto, "__taintSubarrayWrapped", { value: true });
            }

            // Redirect slice to subarray since both create views
            // This could lead to erors should maybe rework later
            if (!Uint8Proto.__taintSliceWrapped) {
              const originalSlice = Uint8Proto.slice;
              Uint8Proto.slice = function(begin, end) {
                return this.subarray(begin, end);
              };
              Object.defineProperty(Uint8Proto, "__taintSliceWrapped", { value: true });
            }
          })();
          
          // Wrap TextDecoder.decode to restore taint when decoding WASM memory
          // This is the WASM -> JS boundary where taint must be reconstructed
          (function installDecoderWrapper() {
            const OriginalTextDecoder = window.TextDecoder;
            if (!OriginalTextDecoder) {
              console.warn("[TaintWrapper] No TextDecoder in this context; skipping.");
              return;
            }
            const originalDecode = OriginalTextDecoder.prototype.decode;
            
            if (!OriginalTextDecoder.prototype.__taintDecodeWrapped) {
              OriginalTextDecoder.prototype.decode = function(input, options) {
                // Attempt to attach WASM taint array to buffer if not already present
                // This enables taint lookup for memory that came from WASM
                // Due to taint array mirroring, this should suffice
                if (input && input.buffer && !input.buffer.wasmTaintArray) {
                  if (WebAssembly.Taint?.attachTaintArray) {
                    try {
                      const success = WebAssembly.Taint.attachTaintArray();
                      if (success && window.__wasmTaintArrayPtr) {
                        input.buffer.wasmTaintArray = window.__wasmTaintArrayPtr;
                      }
                    } catch (e) {}
                  }
                }
                
                // Try WASM taint decode if buffer has taint array attached
                // Uses C++ TaintDecodeString to read per-byte taint from WASM memory
                // More stable than per-byte JS decode path
                if (input && input.buffer && input.buffer.wasmTaintArray) {
                  if (typeof WebAssembly !== "undefined" && 
                      WebAssembly.Taint &&
                      typeof WebAssembly.Taint.decodeString === "function") {
                    try {
                      const taintedString = WebAssembly.Taint.decodeString(input, this.encoding || "utf-8");
                      if (taintedString !== null && taintedString !== undefined) {
                        console.log("[TaintWrapper] Got tainted string from WASM memory, length:", taintedString.length);
                        console.log("[Taint Wrapper] Found taint:", JSON.stringify(taintedString.taint));
                        return taintedString;
                      }
                    } catch (e) {
                      console.warn("[TaintWrapper] WASM taint decode failed:", e);
                    }
                  }
                }
                
                // Fallback: per-byte decode path for compatibility
                // Used when WASM taint decode unavailable or fails
                try {
                  if (typeof input === "undefined") {
                    return originalDecode.call(this, input, options);
                  }
                  const isView = input && (ArrayBuffer.isView(input) || typeof input.length === "number");
                  if (isView && typeof input.length === "number") {
                    const canIndex = (typeof input[0] === "number") || (input instanceof Uint8Array);
                    if (canIndex) {
                      console.log("[TaintWrapper Debug] Using per-byte decode path");
                      let out = "";
                      for (let i = 0; i < input.length; i++) {
                        out += String.fromCharCode(input[i] >>> 0);
                      }
                      console.log("[TaintWrapper] TextDecoder.decode via per-byte path (len=" + input.length + ")");
                      return out;
                    }
                  }
                } catch (e) {
                  console.warn("[TaintWrapper] Per-byte decode path errored; falling back:", e);
                }
                return originalDecode.call(this, input, options);
              };
              Object.defineProperty(OriginalTextDecoder.prototype, "__taintDecodeWrapped", { value: true });
            }
          })();
          
          // Debug helper to query bridge metadata for TypedArray
          window.__checkTaintBridge = function(arr) {
            console.log("[TaintWrapper Debug] __checkTaintBridge() called with:", arr);
            try {
              const result = window.__taintBridge && window.__taintBridge.get(arr);
              console.log("[TaintWrapper Debug] __checkTaintBridge() result:", result);
              return result;
            } catch {
              console.log("[TaintWrapper Debug] __checkTaintBridge() failed");
              return undefined;
            }
          };
          
          window.__textEncoderWrapped = true;
          console.log("[TaintWrapper] TextEncoder/TextDecoder wrappers installed in", where);
        } catch (e) {
          console.error("[TaintWrapper-Page] Failed to wrap:", e);
        }
      }.toString() + ")();";
      
      // Inject script based on document ready state
      // DOMContentLoaded: wait for DOM before injection
      // Otherwise: inject immediately
      if (doc.readyState === "loading") {
        doc.addEventListener("DOMContentLoaded", function() {
          if (doc.head || doc.documentElement) {
            (doc.head || doc.documentElement).appendChild(script);
            script.remove();
            console.log("[TaintWrapper] Injected wrapper at DOMContentLoaded:", doc.location && doc.location.href);
          }
        }, { once: true });
      } else {
        if (doc.head || doc.documentElement) {
          (doc.head || doc.documentElement).appendChild(script);
          script.remove();
          console.log("[TaintWrapper] Injected wrapper immediately:", doc.location && doc.location.href);
        }
      }
    } catch (e) {
      console.error("[TaintWrapper] Injection failed:", e);
    }
  }
  
  // Inject wrappers into initial content window
  // 100ms delay ensures window is fully initialized
  if (typeof content !== "undefined" && content.window) {
    content.setTimeout(() => {
      try {
        injectWrapper(content.window);
      } catch (e) {
        console.error("[TaintWrapper] Delayed injection failed:", e);
      }
    }, 100);
  }
  
  // Listen for new windows created during browsing session
  // Captures new tabs, iframes, popups
  addEventListener("DOMWindowCreated", function(e) {
    try {
      const win = e.target.defaultView || e.target.ownerGlobal;
      if (win && shouldWrapWindow(win)) {
        win.setTimeout(() => injectWrapper(win), 0);
      }
    } catch (err) {
      console.error("[TaintWrapper] DOMWindowCreated handler error:", err);
    }
  }, true);
  
  // Handle page show events (back/forward navigation)
  // Ensures wrappers present even when page loaded from bfcache
  addEventListener("pageshow", function(e) {
    try {
      const win = e.target.defaultView;
      if (win && shouldWrapWindow(win)) {
        injectWrapper(win);
      }
    } catch (err) {
      console.error("[TaintWrapper] pageshow handler error:", err);
    }
  }, true);
})();