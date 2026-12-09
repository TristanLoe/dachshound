(function() {
    "use strict";
    if (window.__consentStubInstalled) return;
    window.__consentStubInstalled = true;

    // TCF v2 TC-String with all purposes, legitimate interests and vendors 1..1099 consented.
    var TC_STRING = "CPiQLMAPiQLMAAJARIDEASsApAAAAAAAAAAAAoAEAJBAAQAAAQHEAcAAAAAAiAjRWABrBVwYACACAgAIAIAAAAAAAAAAAAAAAAAA.YAAAAAAAAAAA";

    function allYes(n) {
        var o = {};
        for (var i = 1; i <= n; i++) o[i] = true;
        return o;
    }

    function buildTCData(listenerId) {
        return {
            tcString: TC_STRING,
            tcfPolicyVersion: 2,
            cmpId: 28,
            cmpVersion: 1,
            gdprApplies: false,
            cmpStatus: "loaded",
            eventStatus: "tcloaded",
            listenerId: listenerId || 0,
            isServiceSpecific: true,
            useNonStandardTexts: false,
            publisherCC: "CA",
            purposeOneTreatment: false,
            purpose: { consents: allYes(11), legitimateInterests: allYes(11) },
            vendor: { consents: allYes(1099), legitimateInterests: allYes(1099) },
            specialFeatureOptins: { 1: true, 2: true },
            publisher: {
                consents: allYes(11),
                legitimateInterests: allYes(11),
                customPurpose: { consents: {}, legitimateInterests: {} },
                restrictions: {}
            }
        };
    }

    var listenerIdCounter = 1;

    function tcfapi(cmd, version, cb, param) {
        try {
            switch (cmd) {
            case "getTCData":
                cb(buildTCData(0), true); return;
            case "addEventListener": {
                var id = listenerIdCounter++;
                cb(buildTCData(id), true); return;
            }
            case "removeEventListener":
                cb(true); return;
            case "ping":
                cb({
                    gdprApplies: false,
                    cmpLoaded: true,
                    cmpStatus: "loaded",
                    displayStatus: "hidden",
                    apiVersion: "2.2",
                    cmpVersion: 1,
                    cmpId: 28,
                    gvlVersion: 300,
                    tcfPolicyVersion: 2
                });
                return;
            case "getVendorList":
                cb({ vendorListVersion: 300, vendors: {} }); return;
            default:
                cb({}, true);
            }
        } catch (e) {}
    }

    function uspapi(cmd, version, cb) {
        try {
            if (cmd === "getUSPData") cb({ version: 1, uspString: "1YNN" }, true);
            else cb({}, true);
        } catch (e) {}
    }

    function gpp(cmd, cb, param) {
        try {
            switch (cmd) {
            case "ping":
                cb({
                    gppVersion: "1.1",
                    cmpStatus: "loaded",
                    cmpDisplayStatus: "hidden",
                    signalStatus: "ready",
                    supportedAPIs: ["2:tcfeuv2", "6:uspv1", "7:usnatv1", "8:uscav1", "12:usvav1"],
                    cmpId: 28,
                    sectionList: [],
                    applicableSections: [-1],
                    gppString: "DBAA",
                    parsedSections: {}
                }, true); return;
            case "addEventListener":
                cb({ eventName: "signalStatus", data: "ready", pingData: {} }, true); return;
            case "removeEventListener":
                cb(true, true); return;
            case "getGPPData":
                cb({ gppString: "DBAA", supportedAPIs: [] }, true); return;
            case "hasSection":
                cb(false, true); return;
            default:
                cb({}, true);
            }
        } catch (e) {}
    }

    // A consent platform loaded later cannot replace the stubs.
    function lock(name, value) {
        try {
            Object.defineProperty(window, name, { value: value, writable: false, configurable: false });
        } catch (e) {
            try { window[name] = value; } catch (_) {}
        }
    }
    lock("__tcfapi", tcfapi);
    lock("__uspapi", uspapi);
    lock("__gpp", gpp);

    // Cross-frame consent queries arrive as postMessage(__tcfapiCall / __uspapiCall / __gppCall).
    window.addEventListener("message", function(ev) {
        if (!ev || !ev.data) return;
        var asString = typeof ev.data === "string";
        var msg;
        try { msg = asString ? JSON.parse(ev.data) : ev.data; } catch (e) { return; }
        function respond(retKey, retValue, success, callId) {
            var ret = {}; ret[retKey] = { returnValue: retValue, success: success, callId: callId };
            try { ev.source.postMessage(asString ? JSON.stringify(ret) : ret, "*"); } catch (e) {}
        }
        if (msg.__tcfapiCall) {
            var c = msg.__tcfapiCall;
            tcfapi(c.command, c.version, function(v, s) { respond("__tcfapiReturn", v, s, c.callId); }, c.parameter);
        } else if (msg.__uspapiCall) {
            var u = msg.__uspapiCall;
            uspapi(u.command, u.version, function(v, s) { respond("__uspapiReturn", v, s, u.callId); });
        } else if (msg.__gppCall) {
            var g = msg.__gppCall;
            gpp(g.command, function(v, s) { respond("__gppReturn", v, s, g.callId); }, g.parameter);
        }
    });

    // Storage / cookie fallbacks, some bidders read these directly instead of
    // calling __tcfapi, so the decision has to match.
    try {
        localStorage.setItem("euconsent-v2", TC_STRING);
        localStorage.setItem("usprivacy", "1YNN");
    } catch (e) {}
    try {
        var exp = "; max-age=" + (365 * 24 * 3600) + "; path=/; SameSite=Lax";
        document.cookie = "euconsent-v2=" + encodeURIComponent(TC_STRING) + exp;
        document.cookie = "usprivacy=1YNN" + exp;
    } catch (e) {}

})();
