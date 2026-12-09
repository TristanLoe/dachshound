/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* eslint-env mozilla/process-script */

"use strict";

// Creates a new PageListener for this process. This will listen for page loads
// and for those that match URLs provided by the parent process will set up
// a dedicated message port and notify the parent process.

Services.cpmm.addMessageListener("gmp-plugin-crash", ({ data }) => {
  Cc["@mozilla.org/gecko-media-plugin-service;1"]
    .getService(Ci.mozIGeckoMediaPluginService)
    .RunPluginCrashCallbacks(data.pluginID, data.pluginName);
});

/*
// TextEncoder Taint Tracking Wrapper
// This wraps TextEncoder to preserve taint information when encoding strings
try {
  // We need to wait for windows to be created and wrap TextEncoder in each
  const initTextEncoderWrapper = function(targetWindow) {
    // Skip if already wrapped
    if (targetWindow.__textEncoderWrapped) {
      return;
    }
    
    // Only run if taint tracking functions are available
    if (typeof targetWindow.isTainted !== 'function') {
      // Don't warn here as it would spam for every window
      return;
    }
    
    try {
      // Store the original TextEncoder
      const OriginalTextEncoder = targetWindow.TextEncoder;
      if (!OriginalTextEncoder) {
        return;
      }
      
      const originalEncode = OriginalTextEncoder.prototype.encode;
      const originalEncodeInto = OriginalTextEncoder.prototype.encodeInto;
      
      // WeakMap to bridge taint from source strings to encoded arrays
      if (!targetWindow.__taintBridge) {
        targetWindow.__taintBridge = new WeakMap();
      }
      
      // Counter for debugging
      let encodeCallCount = 0;
      
      // Override TextEncoder.prototype.encode
      OriginalTextEncoder.prototype.encode = function(string = '') {
        encodeCallCount++;
        const callId = encodeCallCount;
        
        // Convert to string as per spec
        string = String(string);
        
        // Check if the input string is tainted
        let isTainted = false;
        
        try {
          isTainted = targetWindow.isTainted(string);
        } catch (e) {
          // Silently fail - taint checking might not be available
        }
        
        // Call original encode
        const result = originalEncode.call(this, string);
        
        // If string was tainted, store the mapping
        if (isTainted) {
          try {
            // Store taint information for this array
            targetWindow.__taintBridge.set(result, {
              sourceString: string,
              tainted: true,
              operation: 'TextEncoder.encode',
              timestamp: Date.now(),
              callId: callId
            });
            
            console.log(`[TaintWrapper] Call #${callId}: Encoded tainted string, length=${string.length}`);
            
            // Also try to mark the result as tainted if such function exists
            if (targetWindow.markTainted) {
              targetWindow.markTainted(result);
            }
          } catch (e) {
            console.error('[TaintWrapper] Error storing taint bridge:', e);
          }
        }
        
        return result;
      };
      
      // Override TextEncoder.prototype.encodeInto (if it exists)
      if (originalEncodeInto) {
        OriginalTextEncoder.prototype.encodeInto = function(string, uint8Array) {
          string = String(string);
          
          // Check taint
          let isTainted = false;
          try {
            isTainted = targetWindow.isTainted(string);
          } catch (e) {}

          // Call original
          const result = originalEncodeInto.call(this, string, uint8Array);
          
          // Store taint mapping if tainted
          if (isTainted) {
            try {
              targetWindow.__taintBridge.set(uint8Array, {
                sourceString: string,
                tainted: true,
                operation: 'TextEncoder.encodeInto',
                timestamp: Date.now()
              });
            } catch (e) {
              // Silently fail
            }
          }
          
          return result;
        };
      }
      
      // Mark as wrapped
      targetWindow.__textEncoderWrapped = true;
      
      // Add debug functions
      targetWindow.__checkTaintBridge = function(uint8Array) {
        const info = targetWindow.__taintBridge.get(uint8Array);
        if (info) {
          console.log('[TaintWrapper] Taint bridge info:', info);
          return info;
        }
        return null;
      };
      
      console.log('[TaintWrapper] TextEncoder wrapper installed for window');
      
    } catch (e) {
      console.error('[TaintWrapper] Failed to wrap TextEncoder:', e);
    }
  };

  // Set up observer for new windows
  Services.obs.addObserver(function(subject, topic, data) {
    if (topic === "content-document-global-created" || 
        topic === "document-element-inserted") {
      const window = subject.defaultView || subject.ownerGlobal;
      if (window) {
        initTextEncoderWrapper(window);
      }
    }
  }, "content-document-global-created");

  Services.obs.addObserver(function(subject, topic, data) {
    if (topic === "document-element-inserted") {
      const window = subject.defaultView || subject.ownerGlobal;
      if (window) {
        initTextEncoderWrapper(window);
      }
    }
  }, "document-element-inserted");

  // Also try to wrap for the current content window if it exists
  if (typeof content !== "undefined" && content.window) {
    initTextEncoderWrapper(content.window);
  }

} catch (e) {
  console.error('[TaintWrapper] Failed to set up TextEncoder wrapper:', e);
}
  */