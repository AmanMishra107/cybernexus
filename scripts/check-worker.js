import { DatabaseSync } from "node:sqlite";
import { sqlite, migrate } from "../server/store.js";
import { analyze, sample } from "../src/analyze.js";
import assert from "node:assert/strict";
import worker from "../dist/server/index.js";
const db = sqlite(new DatabaseSync(":memory:"));
await migrate(db);
const DB = {
  prepare(sql) {
    return {
      sql,
      p: [],
      bind(...p) {
        this.p = p;
        return this;
      },
      first() {
        return db.one(sql, ...this.p);
      },
      async all() {
        return { results: await db.all(sql, ...this.p) };
      },
    };
  },
  async batch(queries) {
    return (await db.batch(queries.map((q) => [q.sql, ...q.p]))).map(
      (changes) => ({ meta: { changes } }),
    );
  },
};
const origin = "https://example.test";
const get = (p, user, body) =>
  worker.fetch(
    new Request(origin + p, {
      method: body ? "POST" : "GET",
      body: JSON.stringify(body),
      headers: {
        origin,
        "Content-Type": "application/json",
        "X-CyberNexus": "1",
        ...(user ? { "oai-authenticated-user-id": user } : {}),
      },
    }),
    { DB },
  );
assert.match(await (await get("/")).text(), /id="root"/);
assert.equal((await get("/api/state")).status, 401);
assert.equal(
  (await (await get("/api/config", "one")).json()).user.role,
  "owner",
);
assert.equal((await get("/api/state", "two")).status, 401);
assert.equal(
  (await get("/api/scan", "one", await analyze("log", sample.log))).status,
  200,
);
assert.equal((await (await get("/api/state", "one")).json()).cases.length, 1);
console.log("Bundled Worker integration checks passed");
