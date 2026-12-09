// Loads the T1/T2 sink findings of the paper (`just load`) from stdin:
//   sql:      the pages and wasm_files rows (crawl.sql) into MariaDB
//   findings: the findings (MongoDB Extended JSON, one per line) into MongoDB, replacing
//             the findings recorded so far
//
//   tar -xJOf <archive> t1t2SinkFindings/crawl.sql      | node analysis/load.js sql [--dbHost=..] [--dbPort=..]
//   tar -xJOf <archive> t1t2SinkFindings/findings.jsonl | node analysis/load.js findings [--mongo=<url>]

const readline = require("readline");
const { MongoClient, ObjectID } = require("../mongo_server/node_modules/mongodb");
const mysql = require("../node_modules/mysql2/promise");

function parseArgs(argv) {
    const a = { mode: argv[2], mongo: "mongodb://127.0.0.1:27017", dbHost: "127.0.0.1", dbPort: "3306" };
    if (a.mode !== "sql" && a.mode !== "findings") throw new Error("usage: load.js sql|findings [options]");
    for (const s of argv.slice(3)) {
        const m = /^--([^=]+)=(.*)$/.exec(s);
        if (!m || !(m[1] in a)) throw new Error(`unknown option: ${s}`);
        a[m[1]] = m[2];
    }
    return a;
}

// The export uses two Extended JSON types, ObjectId and 32-bit integers.
function revive(_key, v) {
    if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
    const keys = Object.keys(v);
    if (keys.length !== 1 || !keys[0].startsWith("$")) return v;
    if (keys[0] === "$oid") return new ObjectID(v.$oid);
    if (keys[0] === "$numberInt") return parseInt(v.$numberInt, 10);
    throw new Error(`unsupported Extended JSON type ${keys[0]}`);
}

async function loadSql(args) {
    let sql = "";
    for await (const chunk of process.stdin) sql += chunk;
    const conn = await mysql.createConnection({
        host: args.dbHost, port: Number(args.dbPort), user: "crawler", password: "crawler",
        database: "_dhound", charset: "utf8mb4", multipleStatements: true,
    });
    await conn.query(sql);
    const [[{ n }]] = await conn.query("SELECT COUNT(*) AS n FROM pages");
    await conn.end();
    console.log(`  ${n} pages`);
}

async function loadFindings(args) {
    const client = await MongoClient.connect(args.mongo, { useUnifiedTopology: true });
    const col = client.db("dhound-findings").collection("findings");
    await col.deleteMany({});
    let n = 0;
    const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of lines) {
        if (!line) continue;
        await col.insertOne(JSON.parse(line, revive));
        if (++n % 200 === 0) console.log(`  ${n} findings`);
    }
    await client.close();
    console.log(`  ${n} findings`);
}

(async () => {
    const args = parseArgs(process.argv);
    await (args.mode === "sql" ? loadSql(args) : loadFindings(args));
})().catch(e => { console.error(e); process.exit(1); });
