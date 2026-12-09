/* -*- Mode: IDL; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * The origin of this IDL file is
 * http://www.w3.org/TR/geolocation-API
 *
 * Copyright © 2012 W3C® (MIT, ERCIM, Keio), All Rights Reserved. W3C
 * liability, trademark and document use rules apply.
 */

[Exposed=Window, SecureContext]
interface GeolocationCoordinates {
  [TaintSource]
  readonly attribute double latitude;
  [TaintSource]
  readonly attribute double longitude;
  [TaintSource]
  readonly attribute double? altitude;
  [TaintSource]
  readonly attribute double accuracy;
  [TaintSource]
  readonly attribute double? altitudeAccuracy;
  [TaintSource]
  readonly attribute double? heading;
  [TaintSource]
  readonly attribute double? speed;
};
