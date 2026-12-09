/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/TextEncoder.h"
#include "js/ArrayBuffer.h"
#include "js/CharacterEncoding.h"
#include "js/experimental/WasmBodyTaint.h"
#include "mozilla/CheckedInt.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/UniquePtrExtensions.h"
#include "nsReadableUtils.h"

namespace mozilla::dom {

void TextEncoder::Encode(JSContext* aCx, JS::Handle<JSObject*> aObj,
                         JS::Handle<JSString*> aSource,
                         JS::MutableHandle<JSObject*> aRetval,
                         ErrorResult& aRv) {
  JSAutoRealm ar(aCx, aObj);

  nsAutoCString utf8;
  if (aSource) {
    JS::UniqueChars encoded = JS_EncodeStringToUTF8(aCx, aSource);
    if (!encoded) {
      aRv.NoteJSContextException(aCx);
      return;
    }
    utf8.Assign(encoded.get());
  }

  JS::Rooted<JSObject*> outView(aCx, Uint8Array::Create(aCx, utf8, aRv));
  if (aRv.Failed()) {
    return;
  }

  if (aSource) {
    const StringTaint& srcTaint = JS_GetStringTaint(aSource);
    if (srcTaint.hasTaint() && utf8.Length() > 0) {
      // One merged flow over all output bytes. Per-char alignment would need a
      // UTF-8 re-walk and sinks read the merged flow anyway.
      TaintFlow merged;
      bool hasMerged = false;
      for (const TaintRange& range : srcTaint) {
        merged = hasMerged
                     ? TaintFlow::append(merged, range.flow())
                     : TaintFlow(range.flow());
        hasMerged = true;
      }
      if (hasMerged) {
        SafeStringTaint outTaint;
        outTaint.append(TaintRange(0, utf8.Length(), std::move(merged)));
        bool isShared = false;
        JS::Rooted<JSObject*> buf(
            aCx, JS_GetArrayBufferViewBuffer(aCx, outView, &isShared));
        if (buf && !isShared) {
          (void)JS::AttachWasmTaintFromRanges(aCx, buf, outTaint);
        }
      }
    }
  }

  aRetval.set(outView);
}

void TextEncoder::EncodeInto(JSContext* aCx, JS::Handle<JSString*> aSrc,
                             const Uint8Array& aDst,
                             TextEncoderEncodeIntoResult& aResult,
                             OOMReporter& aError) {
  DebugOnly<size_t> dstLength = 0;
  auto maybe = aDst.ProcessData(
      [&](const Span<uint8_t>& aData, JS::AutoCheckCannotGC&&) {
        dstLength = aData.Length();
        return JS_EncodeStringToUTF8BufferPartial(aCx, aSrc,
                                                  AsWritableChars(aData));
      });
  if (!maybe) {
    aError.ReportOOM();
    return;
  }
  size_t read;
  size_t written;
  std::tie(read, written) = *maybe;
  MOZ_ASSERT(written <= dstLength);
  aResult.mRead.Construct() = read;
  aResult.mWritten.Construct() = written;
}

void TextEncoder::GetEncoding(nsACString& aEncoding) {
  aEncoding.AssignLiteral("utf-8");
}

}  // namespace mozilla::dom
