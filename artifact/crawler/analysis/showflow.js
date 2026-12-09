// Prints a recorded finding with its complete TaintFlow (`just flow <uuid>`).
//
//   node analysis/showflow.js <uuid> [--json] [--mongo=<url>] [--flowStore=<dir>]
//
// Findings live in MongoDB (dhound-findings.findings). A flow too large for one document
// is stored in flow_store/<sha256>.json.gz and read from there. Without --json, each taint
// range of the sink value is listed from its source to the sink, one operation per line
// with its code location and arguments; --json prints the stored document with the
// complete flow. Firefox names the scripts the crawler injects "debugger eval code".

const path = require("path");
const { MongoClient } = require("../mongo_server/node_modules/mongodb");
const flow = require("./flow");

function parseArgs(argv) {
    const a = {
        uuid: null, json: false,
        mongo: `mongodb://${process.env.MONGO_HOST || "127.0.0.1"}:${process.env.MONGO_PORT || "27017"}`,
        flowStore: path.join(__dirname, "..", "flow_store"),
    };
    for (const s of argv.slice(2)) {
        const m = /^--([^=]+)(?:=(.*))?$/.exec(s);
        if (!m) a.uuid = s;
        else if (m[1] === "json") a.json = true;
        else if (m[1] in a && m[2] !== undefined) a[m[1]] = m[2];
        else throw new Error(`unknown option: ${s}`);
    }
    if (!a.uuid) throw new Error("usage: showflow.js <uuid> [--json]");
    return a;
}

const clip = (s, n) => (s.length > n ? s.slice(0, n) + `... (${s.length} chars)` : s);

function where(op) {
    const l = op.location || {};
    if (!l.filename) return "";
    return `${l.function || "(anonymous)"} at ${l.filename}:${l.line}:${l.pos}`;
}

(async () => {
    const args = parseArgs(process.argv);
    const client = await MongoClient.connect(args.mongo, { useUnifiedTopology: true });
    const doc = await client.db("dhound-findings").collection("findings").findOne({ uuid: args.uuid });
    await client.close();
    if (!doc) {
        console.error(`no finding with uuid ${args.uuid}`);
        process.exit(1);
    }
    const { flow: ops, source } = flow.resolveFlow(doc, args.flowStore);
    const t = doc.taint || {};

    if (args.json) {
        const out = { ...doc, taint: { ...t, flow: ops } };
        delete out.taint.flow_preview;
        console.log(JSON.stringify(out, null, 1));
        return;
    }

    const str = typeof doc.str === "string" ? doc.str : String(doc.str);
    const stored = source === "flow_store" ? `flow_store/${t.flow_overflow_sha}.json.gz` : "the document";
    console.log(`Finding  ${doc.uuid}`);
    console.log(`Page     ${doc.loc}`);
    console.log(`Sink     ${doc.sink}`);
    console.log(`Value    ${clip(JSON.stringify(str), 400)}`);
    const counts = new Map();
    for (const name of doc.sources || []) counts.set(name, (counts.get(name) || 0) + 1);
    console.log(`Sources  ${[...counts].map(([n, c]) => (c > 1 ? `${n} (x${c})` : n)).join(", ")}`);
    console.log(`Flow     ${ops.length} operations in ${t.rangeCount || 1} taint range(s), stored in ${stored}` +
        (source === "preview" ? " (only the first operations: flow store not found)" : ""));

    const { ranges } = flow.splitRanges(ops, t.rangeCount || 1);
    ranges.forEach((range, i) => {
        const off = (t.rangeOffsets || [])[i];
        const chars = off ? `, characters ${off[0]}-${off[1]}: ${clip(JSON.stringify(str.slice(off[0], off[1])), 120)}` : "";
        console.log(`\nRange ${i + 1}${chars}`);
        // Stored sink first; printed from the source to the sink.
        [...range].reverse().forEach((op, k) => {
            const argText = (op.arguments || []).map((x) => clip(typeof x === "string" ? JSON.stringify(x) : String(x), 160));
            console.log(`  ${String(k + 1).padStart(5)}  ${op.source ? "SOURCE " : ""}${op.operation}` +
                (argText.length ? `(${argText.join(", ")})` : "") + (where(op) ? `   ${where(op)}` : ""));
        });
    });
})().catch((e) => { console.error(e.message || e); process.exit(1); });
