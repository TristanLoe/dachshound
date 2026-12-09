/* -*- Mode: IDL; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * The origin of this IDL file is
 * http://encoding.spec.whatwg.org/#interface-textencoder
 */

interface mixin TextEncoderCommon {
  /*
   * This is DOMString in the spec, but the value is always ASCII
   * and short. By declaring this as ByteString, we get the same
   * end result (storage as inline Latin1 string in SpiderMonkey)
   * with fewer conversions.
   */
  [Constant]
  readonly attribute ByteString encoding;
};

dictionary TextEncoderEncodeIntoResult {
  unsigned long long read;
  unsigned long long written;
};

[Exposed=(Window,Worker)]
interface TextEncoder {
  constructor();

  // The crawler-side decoderTaint.js wrapper only stashes a handle in __taintBridge, which is
  // resolved lazily at the next wasm boundary; consumers that read the bytes
  // directly (StructuredClone, Blob.text, fetch.body) never see the taint.
  // Optional cannot apply to JSString in WebIDL; encode() with no args was
  // spec-defaulted to "" but is essentially never used in the wild.
  [NewObject, Throws]
  Uint8Array encode(JSString input);

  /*
   * The same comment about UTF8String as above applies here with JSString.
   *
   * We use JSString because we don't want to encode the full string, just as
   * much as the capacity of the Uint8Array.
   */
  [CanOOM]
  TextEncoderEncodeIntoResult encodeInto(JSString source, Uint8Array destination);
};
TextEncoder includes TextEncoderCommon;
