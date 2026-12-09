const mongodb = require("mongodb");

const MongoClient = mongodb.MongoClient;

// MONGO_HOST and MONGO_PORT locate MongoDB; findings go to dhound-findings.findings.
const host = process.env.MONGO_HOST || "127.0.0.1";
const port = process.env.MONGO_PORT || "27017";
const dbname = "dhound-findings";
const col = "findings";
const mongoDbUrl = "mongodb://" + host + ":" + port + "/" + dbname;
console.log(mongoDbUrl);

const poolSize = 32;

let _db;

const initDb = callback => {
    if (_db) {
        console.log("Database is already initialized!");
        return callback(null, _db);
    }
    MongoClient.connect(mongoDbUrl, {
        poolSize: poolSize, useUnifiedTopology: true
    })
        .then(client => {
            _db = client;
            _db.db().collection(col).createIndex({ "ts": 1, "id": 1 });
            callback(null, _db);
        })
        .catch(err => {
            callback(err);
        });
};

const getDb = () => {
    if (!_db) {
        throw Error("Database not initialized");
    }
    return _db;
};

module.exports = {
    initDb,
    getDb,
    col
};
