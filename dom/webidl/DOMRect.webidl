/* -*- Mode: IDL; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * The origin of this IDL file is
 * https://drafts.fxtf.org/geometry/
 *
 * Copyright © 2012 W3C® (MIT, ERCIM, Keio), All Rights Reserved. W3C
 * liability, trademark and document use rules apply.
 */

[Exposed=(Window,Worker),
 Serializable]
interface DOMRect : DOMRectReadOnly {
    constructor(optional unrestricted double x = 0,
                optional unrestricted double y = 0,
                optional unrestricted double width = 0,
                optional unrestricted double height = 0);

    [NewObject] static DOMRect fromRect(optional DOMRectInit other = {});

    [TaintSource]
    inherit attribute unrestricted double x;
    [TaintSource]
    inherit attribute unrestricted double y;
    [TaintSource]
    inherit attribute unrestricted double width;
    [TaintSource]
    inherit attribute unrestricted double height;
};

[ProbablyShortLivingWrapper,
 Exposed=(Window,Worker),
 Serializable]
interface DOMRectReadOnly {
    constructor(optional unrestricted double x = 0,
                optional unrestricted double y = 0,
                optional unrestricted double width = 0,
                optional unrestricted double height = 0);

    [NewObject] static DOMRectReadOnly fromRect(optional DOMRectInit other = {});

    [TaintSource]
    readonly attribute unrestricted double x;
    [TaintSource]
    readonly attribute unrestricted double y;
    [TaintSource]
    readonly attribute unrestricted double width;
    [TaintSource]
    readonly attribute unrestricted double height;
    [TaintSource]
    readonly attribute unrestricted double top;
    [TaintSource]
    readonly attribute unrestricted double right;
    [TaintSource]
    readonly attribute unrestricted double bottom;
    [TaintSource]
    readonly attribute unrestricted double left;

    [Default] object toJSON();
};

dictionary DOMRectInit {
    unrestricted double x = 0;
    unrestricted double y = 0;
    unrestricted double width = 0;
    unrestricted double height = 0;
};
