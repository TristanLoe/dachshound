/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_textencoder_h_
#define mozilla_dom_textencoder_h_

#include "mozilla/dom/NonRefcountedDOMObject.h"
#include "mozilla/dom/TextEncoderBinding.h"
#include "mozilla/dom/TypedArray.h"
#include "mozilla/Encoding.h"

namespace mozilla {
class ErrorResult;

namespace dom {

class TextEncoder final : public NonRefcountedDOMObject {
 public:
  // The WebIDL constructor.

  static TextEncoder* Constructor(const GlobalObject& aGlobal) {
    return new TextEncoder();
  }

  TextEncoder() = default;

  virtual ~TextEncoder() = default;

  bool WrapObject(JSContext* aCx, JS::Handle<JSObject*> aGivenProto,
                  JS::MutableHandle<JSObject*> aReflector) {
    return TextEncoder_Binding::Wrap(aCx, this, aGivenProto, aReflector);
  }

 public:
  /**
   * Return the encoding name.
   *
   * @param aEncoding, current encoding.
   */
  void GetEncoding(nsACString& aEncoding);

  // UTF-8 encodes aSource into a fresh Uint8Array. When the source carries
  // StringTaint, mirrors it onto the output buffer's per-byte shadow so
  // postMessage / Blob.text / fetch.body keep the source attribution.
  // Output bytes are byte-identical to the prior UTF8String binding;
  // untainted inputs allocate no shadow.
  void Encode(JSContext* aCx, JS::Handle<JSObject*> aObj,
              JS::Handle<JSString*> aSource,
              JS::MutableHandle<JSObject*> aRetval, ErrorResult& aRv);

  void EncodeInto(JSContext* aCx, JS::Handle<JSString*> aSrc,
                  const Uint8Array& aDst, TextEncoderEncodeIntoResult& aResult,
                  OOMReporter& aError);
};

}  // namespace dom
}  // namespace mozilla

#endif  // mozilla_dom_textencoder_h_
