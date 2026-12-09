#ifndef WASM_TAINT_HELPER_H
#define WASM_TAINT_HELPER_H

#include "vm/ArrayBufferObject.h"
#include "wasm/WasmJS.h"


// Returns the taint array base pointer from the given WasmInstanceObject.
static inline uint8_t* GetTaintArrayFromInstance(const js::WasmInstanceObject& instance) {
    // instance().data() returns the base of wasm memory.
    // Adding the offset gives the base of the taint array.
    return instance.instance().data() + js::WasmArrayRawBuffer::offsetOfWasmTaintArray();
}


static inline js::WasmInstanceObject* GetCurrentWasmInstance() {
    extern js::WasmInstanceObject* gWasmInstanceObject;
    return gWasmInstanceObject;
}

#endif // WASM_TAINT_HELPER_H
