// Checks the finding of the self-test page: the value sent with fetch must be the user
// agent the page reads, with every byte XORed with 0x01 in Wasm, and its flow must start
// at navigator.userAgent and pass through the module's i32.xor instructions.
const fs = require("fs");
const path = require("path");
const { MongoClient } = require("../mongo_server/node_modules/mongodb");

// Pages read navigator.userAgent from the browser profile of snippets/fingerprintStub.js.
const profile = fs.readFileSync(path.join(__dirname, "..", "snippets", "fingerprintStub.js"), "utf8");
const userAgent = JSON.parse(/\bua: ("[^"]+")/.exec(profile)[1]);

(async () => {
    const url = `mongodb://${process.env.MONGO_HOST || "127.0.0.1"}:${process.env.MONGO_PORT || "27017"}`;
    const client = await MongoClient.connect(url, { useUnifiedTopology: true });
    const findings = await client.db("dhound-findings").collection("findings")
        .find({ loc: /^http:\/\/127\.0\.0\.1:8099\//, sink: "fetch.body" }).toArray();
    await client.close();
    const expected = [...userAgent].map((c) => String.fromCharCode(c.charCodeAt(0) ^ 0x01)).join("");
    const ok = findings.find((f) => {
        const ops = (f.taint && f.taint.flow) || [];
        return f.str === expected
            && ops.some((o) => o.operation === "Navigator.userAgent" && o.source)
            && ops.some((o) => o.operation === "wasm-i32.xor");
    });
    if (!ok) {
        console.log(`FAIL: ${findings.length} fetch.body findings, none sends the user agent XORed in Wasm`);
        process.exit(1);
    }
    const xors = ok.taint.flow.filter((o) => o.operation === "wasm-i32.xor").length;
    console.log(`Source value: ${JSON.stringify(userAgent)}`);
    console.log(`Sink value:   ${JSON.stringify(ok.str)} (each byte XOR 0x01)`);
    console.log(`Full flow:    just flow ${ok.uuid}`);
    console.log(`OK: navigator.userAgent -> ${xors} wasm-i32.xor operations -> fetch.body (finding ${ok.uuid})`);
})().catch((e) => { console.error(e); process.exit(1); });
