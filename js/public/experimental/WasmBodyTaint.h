/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef js_experimental_WasmBodyTaint_h
#define js_experimental_WasmBodyTaint_h

#include "jstypes.h"

#include "Taint.h"

#include "js/RootingAPI.h"

class JS_PUBLIC_API JSObject;
struct JSContext;

namespace JS {

// Builds a StringTaint over the bytes of an ArrayBuffer or ArrayBufferView by
// merging per-byte flows from the backing buffer's attached wasm taint array,
// appending a WASM_EXIT and a caller-supplied operation. Returns an empty
// taint if the buffer carries no wasm taint.
JS_PUBLIC_API SafeStringTaint ExtractWasmBufferTaint(
    JSContext* cx, Handle<JSObject*> bufferOrView, const char* exitOpName);

// Attaches a per-byte taint shadow to an ArrayBuffer. Each non-empty range of
// the supplied taint becomes one TaintFlow* per covered byte. The buffer takes
// ownership of the freshly allocated shadow array and the per-byte flow copies.
// Used by body consumers and structured-clone readers to replay source taint
// onto a freshly produced buffer.
JS_PUBLIC_API bool AttachWasmTaintFromRanges(
    JSContext* cx, Handle<JSObject*> buffer, const StringTaint& taint);

}  // namespace JS

#endif  // js_experimental_WasmBodyTaint_h
