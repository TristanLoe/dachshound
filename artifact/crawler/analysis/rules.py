"""T1 and T2 threat rules (paper Section 5.3 and Appendix A) over features.jsonl.gz.

    python3 analysis/rules.py [features.jsonl.gz] [rules.json]

Prints the source and sink classes (Table 1), the rule matches with their one-clause
variants (Table 2) and the clause-by-clause narrowing (Figure 6), and writes them, with
the source-sink matrix of Figure 5, as JSON.
Findings whose only Wasm evidence is the crawler's own diagnostic output count
towards the corpus and page-side statistics but are not matched against the rules.
"""
import collections
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Network requests, sub-resource loads and storage writes move a value off the
# page or keep it beyond the visit.
TRANSMIT_OR_PERSIST = {"network", "resource", "storage"}

SINK_NAMES = {"network": "Network", "style": "CSS style", "storage": "Persistent storage",
              "markup": "Document markup", "resource": "Resource load", "codegen": "Code generation"}
SOURCE_NAMES = {"device_fp": "Device fingerprint", "nav_context": "Navigation context",
                "network_in": "Network response", "page_content": "Page content",
                "identity": "Stored identity", "high_entropy_fp": "High-entropy device"}


def ranges(r):
    x = r.get("ranges")
    return x if isinstance(x, dict) and "error" not in x else {}


def page_side(r):
    """Not a toolchain glue trampoline and not a write into linear memory."""
    return not r["glueTrampoline"] and r["sinkClass"] != "wasm_memory"


def t1(r, k=2, opaque=True, third_party_or_storage=False):
    """Fingerprinting obfuscation: >=k attributes on ranges a tracked Wasm
    instruction transformed, the module touched data (not one allocator slot),
    the sink value is opaque, and the sink transmits or persists it."""
    attrs = ranges(r).get("fpComputed", [])
    if len(attrs) < k or not r["boundary"]["dataHandling"]:
        return False
    if r["sinkClass"] not in TRANSMIT_OR_PERSIST:
        return False
    if opaque and not r["opacity"]["opaque"]:
        return False
    if third_party_or_storage and not (r["crossOriginExfil"] or r["sinkClass"] == "storage"):
        return False
    return True


def t2(r, tiers=("exec",), include_codegen_runtimes=True, module_input_only=False):
    """Wasm-based code generation: a string carrying Wasm provenance reaches
    eval or the Function constructor and is not an Emscripten glue trampoline."""
    if r["codeSinkTier"] not in tiers or r["glueTrampoline"] or not r["codeProvenance"]:
        return False
    if not include_codegen_runtimes and r["codegenRuntimeTags"]:
        return False
    if module_input_only and r["codeProvenance"] not in ("external_input", "page_data"):
        return False
    return True


def size(sel):
    return {"findings": len(sel), "pages": len({r["pid"] for r in sel}),
            "domains": len({r["pageDomain"] for r in sel})}


def by_domain(sel, extra):
    out = collections.defaultdict(lambda: {"findings": 0, "sinks": collections.Counter(), "detail": collections.Counter()})
    for r in sel:
        d = out[r["pageDomain"]]
        d["findings"] += 1
        d["sinks"][r["sink"]] += 1
        d["detail"][extra(r)] += 1
    return {k: {"findings": v["findings"], "sinks": dict(v["sinks"]), "detail": dict(v["detail"])}
            for k, v in sorted(out.items(), key=lambda kv: -kv[1]["findings"])}


def stages(pop, steps):
    out, cur = [], pop
    for key, label, keep in steps:
        cur = [r for r in cur if keep(r)]
        out.append({"key": key, "label": label, **size(cur)})
    return out, cur


def pageside_stats(recs, ps):
    src = collections.Counter()
    cells = collections.Counter()
    for r in ps:
        for c in set(r["sourceClasses"]) or {"unclassified"}:
            src[c] += 1
            cells[(c, r["sinkClass"])] += 1
    boundary = {
        "round_trip": sum(r["launderedRanges"] > 0 for r in ps),
        "born_at_wasm_read_only": sum(r["bornInWasmRanges"] > 0 and r["launderedRanges"] == 0 for r in ps),
        "reentry": sum(r["reentryRanges"] > 0 for r in ps),
        "computed": sum(r["computedInWasmRanges"] > 0 for r in ps),
        "carried": sum(r["computedInWasmRanges"] == 0 and r["carrierRanges"] > 0 for r in ps),
        "unknowable": sum(r["computedInWasmRanges"] == 0 and r["carrierRanges"] == 0 and r["unclassifiedRanges"] > 0 for r in ps),
    }
    boundary["no_window"] = len(ps) - boundary["computed"] - boundary["carried"] - boundary["unknowable"]
    return {
        "corpus_findings": len(recs),
        "excluded": {
            "glue_trampoline": sum(r["glueTrampoline"] for r in recs),
            "wasm_memory_sink": sum(r["sinkClass"] == "wasm_memory" for r in recs),
        },
        "pageside": size(ps),
        "sinkTotals": dict(collections.Counter(r["sinkClass"] for r in ps).most_common()),
        "topSinks": collections.Counter(r["sink"] for r in ps).most_common(15),
        "sourceTotals": dict(src.most_common()),
        "with_page_source": sum(any(c != "wasm_internal" for c in r["sourceClasses"]) for r in ps),
        "fp_sources": {f">={k}": sum(len(r["fpSources"]) >= k for r in ps) for k in (1, 2, 3)},
        "third_party": size([r for r in ps if r["crossOriginExfil"]]),
        "boundary": boundary,
        "coverage": dict(collections.Counter(r["boundary"]["coverage"] for r in ps)),
        "attribution": dict(collections.Counter(r["boundary"]["attribution"] for r in ps)),
        "cells": [{"source": s, "sink": k, "n": n} for (s, k), n in cells.most_common()],
    }


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "features.jsonl.gz")
    dst = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "rules.json")
    with gzip.open(src, "rt") as fh:
        recs = [json.loads(line) for line in fh]
    ranked = [r for r in recs if not r["observerWasmEvidence"]]
    ps = [r for r in recs if page_side(r)]
    rule_input = [r for r in ps if not r["observerWasmEvidence"]]

    t1_main = [r for r in ranked if t1(r)]
    t2_main = [r for r in ranked if t2(r)]
    rules = {
        "T1": {
            "matches": size(t1_main),
            "third_party": sum(r["crossOriginExfil"] for r in t1_main),
            "storage": sum(r["sinkClass"] == "storage" for r in t1_main),
            "attributes_per_finding": dict(collections.Counter(len(ranges(r)["fpComputed"]) for r in t1_main)),
            "variants": {
                "with >=3 sensitive sources": size([r for r in ranked if t1(r, k=3)]),
                "with >=1 sensitive source": size([r for r in ranked if t1(r, k=1)]),
                "only third-party destinations or storage": size([r for r in ranked if t1(r, third_party_or_storage=True)]),
                "without the opacity clause": size([r for r in ranked if t1(r, opaque=False)]),
            },
            "by_domain": by_domain(t1_main, lambda r: "third-party" if r["crossOriginExfil"] else r["sinkClass"]),
        },
        "T2": {
            "matches": size(t2_main),
            "provenance": dict(collections.Counter(r["codeProvenance"] for r in t2_main)),
            "variants": {
                "without code-evaluating runtimes": size([r for r in ranked if t2(r, include_codegen_runtimes=False)]),
                "only network or page-data provenance":
                    size([r for r in ranked if t2(r, include_codegen_runtimes=False, module_input_only=True)]),
                "adding script- and frame-loading sinks": size([r for r in ranked if t2(r, tiers=("exec", "script_load"))]),
            },
            "by_domain": by_domain(t2_main, lambda r: r["codeProvenance"] + ("+runtime" if r["codegenRuntimeTags"] else "")),
        },
    }

    fp_computed = lambda r: ranges(r).get("fpComputed", [])
    t1_funnel, t1_final = stages(rule_input, [
        ("fp1", ">=1 sensitive source", lambda r: len(r["fpSources"]) >= 1),
        ("fp2", ">=2 sensitive sources", lambda r: len(r["fpSources"]) >= 2),
        ("i", "(i) computed in Wasm", lambda r: len(fp_computed(r)) >= 2 and r["boundary"]["dataHandling"]),
        ("ii", "(ii) opaque value", lambda r: r["opacity"]["opaque"]),
        ("iii", "(iii) transmitted or persisted", lambda r: r["sinkClass"] in TRANSMIT_OR_PERSIST),
    ])
    t2_funnel, t2_final = stages(rule_input, [
        ("i", "(i) executes the string", lambda r: r["codeSinkTier"] == "exec"),
        ("ii", "(ii) carries Wasm taint", lambda r: bool(r["codeProvenance"])),
    ])
    # The cumulative clauses end exactly at the rules' match sets.
    assert {r["uuid"] for r in t1_final} == {r["uuid"] for r in t1_main}
    assert {r["uuid"] for r in t2_final} == {r["uuid"] for r in t2_main}
    funnel = {
        "corpus": [{"key": "all", "label": "All findings", **size(recs)},
                   {"key": "pageside", "label": "T1/T2-sink findings", **size(ps)}],
        "T1": t1_funnel,
        "T2": t2_funnel,
    }

    # Table 1: source classes among all findings with a source read on the page.
    with_page = [r for r in recs if any(c != "wasm_internal" for c in r["sourceClasses"])]
    page_sources = collections.Counter(c for r in with_page for c in set(r["sourceClasses"]) if c != "wasm_internal")
    pageside = pageside_stats(recs, ps)
    out = {"pageside": pageside, "page_sources": {"findings": len(with_page), "classes": dict(page_sources.most_common())},
           "rules": rules, "funnel": funnel}
    with open(dst, "w") as fh:
        json.dump(out, fh, indent=1, default=list)

    print(f"Table 1, sink classes of the {len(ps):,} T1/T2-sink findings:")
    for k, name in SINK_NAMES.items():
        n = pageside["sinkTotals"].get(k, 0)
        print(f"  {name:<22} {n:>6,} {100 * n / max(len(ps), 1):>6.2f}%")
    print(f"Table 1, source classes of the {len(with_page):,} findings with a source on the page:")
    for k, name in SOURCE_NAMES.items():
        print(f"  {name:<22} {page_sources[k]:>6,} {100 * page_sources[k] / max(len(with_page), 1):>6.2f}%")
    fmt = lambda s: f"{s['findings']:>6} findings, {s['pages']:>4} pages, {s['domains']:>4} websites"
    print(f"corpus          {fmt(size(recs))}")
    print(f"T1/T2 sinks     {fmt(size(ps))}")
    for rule in ("T1", "T2"):
        print(f"{rule} rule         {fmt(rules[rule]['matches'])}")
        for name, s in rules[rule]["variants"].items():
            print(f"  {name:<44} {s['findings']:>4} findings, {s['pages']:>3} pages")
    for rule in ("T1", "T2"):
        print(f"{rule} clauses: " + ", ".join(f"{s['label']} {s['findings']} ({s['domains']})" for s in funnel[rule]))
    print(f"wrote {dst}")


if __name__ == "__main__":
    main()
