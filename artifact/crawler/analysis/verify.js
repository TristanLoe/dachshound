// Per-website report of a crawl of the 20 websites of Table 4 (`just verify`).
//
//   node analysis/verify.js [--dbHost=..] [--dbPort=..] [--features=..] [--rules=..] [--out=..]
//
// Reads the pages and Wasm modules from MariaDB, the feature records of `just features`
// and the rule matches of `just rules`, and compares each website with the flow recorded
// for it in the paper (lists/top20-flows.tsv, the flows in data/threatExampleFlows.tar.gz).

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const mysql = require("../node_modules/mysql2/promise");
const sig = require("./signatures");

const CRAWLER = path.join(__dirname, "..");

function parseArgs(argv) {
    const a = {
        dbHost: "127.0.0.1", dbPort: "3306",
        features: path.join(CRAWLER, "results", "features.jsonl.gz"),
        rules: path.join(CRAWLER, "results", "rules.json"),
        out: path.join(CRAWLER, "results", "verify.tsv"),
    };
    for (const s of argv.slice(2)) {
        const m = /^--([^=]+)=(.*)$/.exec(s);
        if (!m || !(m[1] in a)) throw new Error(`unknown option: ${s}`);
        a[m[1]] = m[2];
    }
    return a;
}

function readTsv(file) {
    const [head, ...lines] = fs.readFileSync(file, "utf8").trim().split("\n");
    const cols = head.split("\t");
    return lines.map((l) => Object.fromEntries(l.split("\t").map((v, i) => [cols[i], v])));
}

const onSite = (host, domain) => host === domain || host.endsWith("." + domain);
const pageSources = (r) => r.sources.filter((s) => sig.sourceClass(s) !== "wasm_internal");

// A value read from a page source reaches a JavaScript sink after passing through Wasm.
const throughWasm = (r) => r.hasWasm && r.sinkClass !== "wasm_memory" && pageSources(r).length > 0;

// The recorded flow again: same sink, all of its page sources, through Wasm.
const reproduces = (r, ref) => r.sink === ref.sink && r.hasWasm &&
    ref.sources.split(",").every((s) => r.sources.includes(s));

(async () => {
    const args = parseArgs(process.argv);
    const pages = readTsv(path.join(CRAWLER, "lists", "top20.tsv"));
    const refs = readTsv(path.join(CRAWLER, "lists", "top20-flows.tsv"));

    const conn = await mysql.createConnection({
        host: args.dbHost, port: Number(args.dbPort), user: "crawler", password: "crawler",
        database: "_dhound", charset: "utf8mb4",
    });
    const [rows] = await conn.query(
        "SELECT p.pid, p.host, p.status, p.message, COUNT(DISTINCT w.hash) AS modules " +
        "FROM pages p LEFT JOIN wasm_files w ON w.pid = p.pid GROUP BY p.pid");
    const [mods] = await conn.query(
        "SELECT p.host, w.hash FROM wasm_files w JOIN pages p ON p.pid = w.pid WHERE w.hash IS NOT NULL");
    await conn.end();

    const recs = zlib.gunzipSync(fs.readFileSync(args.features)).toString("utf8")
        .split("\n").filter(Boolean).map((l) => JSON.parse(l))
        .filter((r) => !r.observerWasmEvidence);
    const rules = JSON.parse(fs.readFileSync(args.rules, "utf8")).rules;

    const out = [];
    for (const ref of refs) {
        const d = ref.domain;
        const visited = rows.filter((p) => onSite(p.host, d) && p.status !== 0);
        const loaded = visited.filter((p) => p.status === 1);
        const errors = [...new Set(visited.filter((p) => p.status !== 1).map((p) => p.message || "not finished"))];
        const modules = new Set(mods.filter((m) => onSite(m.host, d)).map((m) => m.hash)).size;
        const found = recs.filter((r) => r.pageDomain === d);
        const through = found.filter(throughWasm);
        const repro = found.find((r) => reproduces(r, ref));
        const t1 = (rules.T1.by_domain[d] || {}).findings || 0;
        const t2 = (rules.T2.by_domain[d] || {}).findings || 0;
        let verdict;
        if (repro) verdict = "reproduced";
        else if (!loaded.length) verdict = "not loaded";
        else if (found.length) verdict = "other flows";
        else verdict = "no flow";
        out.push({
            rank: ref.rank, domain: d, pages: `${loaded.length}/${pages.filter((p) => p.domain === d).length}`,
            modules, findings: found.length, through: through.length, t1, t2, verdict,
            sink: ref.sink, uuid: repro ? repro.uuid : "", errors: errors.join("; "),
            sinks: [...new Set(through.map((r) => r.sink))].join(", "),
        });
    }

    const pad = (v, n) => String(v).padEnd(n);
    const lpad = (v, n) => String(v).padStart(n);
    console.log("\nDachsHound on the 20 websites of Table 4\n");
    console.log(`${lpad("#", 2)}  ${pad("Website", 20)} ${pad("Pages", 5)} ${lpad("Modules", 7)} ${lpad("Findings", 8)} ` +
        `${lpad("Via Wasm", 8)} ${lpad("T1", 3)} ${lpad("T2", 3)}  ${pad("Recorded flow", 13)} Sink of the recorded flow`);
    for (const o of out) {
        console.log(`${lpad(o.rank, 2)}  ${pad(o.domain, 20)} ${pad(o.pages, 5)} ${lpad(o.modules, 7)} ${lpad(o.findings, 8)} ` +
            `${lpad(o.through, 8)} ${lpad(o.t1, 3)} ${lpad(o.t2, 3)}  ${pad(o.verdict, 13)} ${o.sink}` +
            (o.errors ? `  [${o.errors}]` : ""));
    }
    const n = (v) => out.filter((o) => o.verdict === v).length;
    const withVia = out.filter((o) => o.through > 0).length;
    const withMod = out.filter((o) => o.modules > 0).length;
    console.log(`
Pages: pages that loaded / pages of the website in Table 4. Modules: distinct Wasm modules
the pages instantiated. Findings: taint flows involving Wasm. Via Wasm: findings in
which a value read from a page source passes through Wasm before it reaches a JavaScript sink.
T1, T2: findings matched by the rules. Recorded flow: "reproduced" if a finding has the sink
and all page sources of the flow recorded for the paper and passes through Wasm.

Websites instantiating Wasm: ${withMod} of 20
Websites with flows via Wasm: ${withVia} of 20
Recorded flow reproduced:     ${n("reproduced")} of 20 (other flows ${n("other flows")}, no flow ${n("no flow")}, not loaded ${n("not loaded")})`);

    const cols = ["rank", "domain", "pages", "modules", "findings", "through", "t1", "t2", "verdict", "sink", "uuid", "sinks", "errors"];
    fs.writeFileSync(args.out, [cols.join("\t"), ...out.map((o) => cols.map((c) => o[c]).join("\t"))].join("\n") + "\n");
    console.log(`wrote ${path.relative(CRAWLER, args.out)}`);
    if (!withMod) {
        console.log("FAIL: no website instantiated Wasm; check the network connection and logs/top20.log");
        process.exit(1);
    }
})().catch((e) => { console.error(e); process.exit(1); });
